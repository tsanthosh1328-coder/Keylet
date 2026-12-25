#include "pin.h"
#include "cbor.h"
#include "crypto.h"
#include "ctap2.h"
#include "stm32f4xx_hal.h"

#include <string.h>

/*
 * Persistent ClientPIN store in STM32F411 Sector 4:
 *   Sector 4: 0x08010000 - 0x0801FFFF (64 KB = 2048 slots * 32 bytes)
 *
 * Implements CTAP2.0 PIN/UV Auth Protocol 1:
 *   0x01 getRetries
 *   0x02 getKeyAgreement
 *   0x03 setPIN
 *   0x04 changePIN
 *   0x05 getPinToken
 */
#define PIN_SECTOR          FLASH_SECTOR_4
#define PIN_BASE_ADDR       0x08010000U
#define PIN_SECTOR_SIZE     (64U * 1024U)
#define PIN_SLOT_SIZE       32U
#define PIN_SLOT_COUNT      (PIN_SECTOR_SIZE / PIN_SLOT_SIZE)

#define PIN_MAGIC           0x50494E31U /* "PIN1" */
#define PIN_MAX_RETRIES     8U
#define PIN_HASH_SIZE       16U
#define PIN_TOKEN_SIZE      32U
#define PIN_AUTH_SIZE       16U
#define PIN_MIN_LEN         4U
#define PIN_MAX_LEN         63U

/* ClientPIN subcommands */
#define PIN_SUBCMD_GET_RETRIES        0x01U
#define PIN_SUBCMD_GET_KEY_AGREEMENT  0x02U
#define PIN_SUBCMD_SET_PIN            0x03U
#define PIN_SUBCMD_CHANGE_PIN         0x04U
#define PIN_SUBCMD_GET_PIN_TOKEN      0x05U

typedef struct {
    uint32_t magic;
    uint8_t  pin_set;
    uint8_t  retries;
    uint16_t reserved;
    uint8_t  pin_hash[PIN_HASH_SIZE];
    uint8_t  pad[8];
} pin_slot_t;

_Static_assert(sizeof(pin_slot_t) == PIN_SLOT_SIZE, "pin_slot_t must be 32 bytes");

static bool     state_pin_set = false;
static uint8_t  state_retries = PIN_MAX_RETRIES;
static uint8_t  state_pin_hash[PIN_HASH_SIZE];
static uint32_t next_slot_idx = 0U;

/* Ephemeral per-boot ECDH P-256 keypair and PIN token */
static uint8_t ka_pub[CRYPTO_P256_PUB_SIZE];
static uint8_t ka_priv[CRYPTO_P256_PRIV_SIZE];
static uint8_t pin_token[PIN_TOKEN_SIZE];
static bool    ka_ready = false;

static bool ct_eq(uint8_t const *a, uint8_t const *b, size_t len)
{
    uint8_t diff = 0U;
    for (size_t i = 0U; i < len; ++i) {
        diff |= (uint8_t)(a[i] ^ b[i]);
    }
    return diff == 0U;
}

static uint16_t write_status(uint8_t *resp, uint8_t status)
{
    resp[0] = status;
    return 1U;
}

static pin_slot_t const *slot_ptr(uint32_t idx)
{
    return (pin_slot_t const *)(PIN_BASE_ADDR + (idx * PIN_SLOT_SIZE));
}

static bool erase_pin_sector(void)
{
    FLASH_EraseInitTypeDef erase = {0};
    uint32_t err = 0U;
    erase.TypeErase    = FLASH_TYPEERASE_SECTORS;
    erase.VoltageRange = FLASH_VOLTAGE_RANGE_3;
    erase.Sector       = PIN_SECTOR;
    erase.NbSectors    = 1U;
    return HAL_FLASHEx_Erase(&erase, &err) == HAL_OK;
}

static bool persist_state(bool pin_set, uint8_t retries, uint8_t const hash[PIN_HASH_SIZE])
{
    pin_slot_t slot;
    memset(&slot, 0, sizeof(slot));
    slot.magic   = PIN_MAGIC;
    slot.pin_set = pin_set ? 1U : 0U;
    slot.retries = retries;
    if (pin_set && hash != NULL) {
        memcpy(slot.pin_hash, hash, PIN_HASH_SIZE);
    }

    HAL_FLASH_Unlock();
    bool ok = true;

    if (next_slot_idx >= PIN_SLOT_COUNT) {
        ok = erase_pin_sector();
        next_slot_idx = 0U;
    }

    if (ok) {
        uint32_t base = PIN_BASE_ADDR + (next_slot_idx * PIN_SLOT_SIZE);
        uint8_t const *raw = (uint8_t const *)&slot;
        /* Program body first, then magic last so torn writes are ignored */
        for (size_t off = 4U; off < sizeof(slot); off += 4U) {
            uint32_t word;
            memcpy(&word, raw + off, 4U);
            if (HAL_FLASH_Program(FLASH_TYPEPROGRAM_WORD, base + (uint32_t)off, word) != HAL_OK) {
                ok = false;
                break;
            }
        }
        if (ok) {
            ok = (HAL_FLASH_Program(FLASH_TYPEPROGRAM_WORD, base, PIN_MAGIC) == HAL_OK);
        }
        if (ok) {
            next_slot_idx++;
        }
    }

    HAL_FLASH_Lock();
    crypto_memzero(&slot, sizeof(slot));

    if (ok) {
        state_pin_set = pin_set;
        state_retries = retries;
        if (pin_set && hash != NULL) {
            memcpy(state_pin_hash, hash, PIN_HASH_SIZE);
        } else {
            crypto_memzero(state_pin_hash, sizeof(state_pin_hash));
        }
    }
    return ok;
}

static bool rotate_ka_keypair(void)
{
    ka_ready = crypto_p256_keygen(ka_pub, ka_priv);
    return ka_ready;
}

static void rotate_pin_token(void)
{
    (void)crypto_random_bytes(pin_token, PIN_TOKEN_SIZE);
}

/* Parse a peer P-256 COSE_Key map ({1:2, 3:-25, -1:1, -2:x(32), -3:y(32)}). */
static bool parse_peer_cose_key(cbor_dec_t *d, uint8_t peer_pub[CRYPTO_P256_PUB_SIZE])
{
    size_t mlen = 0U;
    if (!cbor_dec_map(d, &mlen)) {
        return false;
    }

    uint8_t const *x = NULL;
    uint8_t const *y = NULL;
    size_t xlen = 0U, ylen = 0U;
    int64_t kty = 0, crv = 0;

    for (size_t i = 0U; i < mlen; ++i) {
        int64_t k = 0;
        if (!cbor_dec_int(d, &k)) {
            return false;
        }
        if (k == 1) {
            if (!cbor_dec_int(d, &kty)) { return false; }
        } else if (k == -1) {
            if (!cbor_dec_int(d, &crv)) { return false; }
        } else if (k == -2) {
            if (!cbor_dec_bstr(d, &x, &xlen)) { return false; }
        } else if (k == -3) {
            if (!cbor_dec_bstr(d, &y, &ylen)) { return false; }
        } else {
            if (!cbor_dec_skip(d)) { return false; }
        }
    }

    if (kty != 2 || crv != 1 || x == NULL || y == NULL || xlen != 32U || ylen != 32U) {
        return false;
    }
    memcpy(&peer_pub[0], x, 32U);
    memcpy(&peer_pub[32], y, 32U);
    return true;
}

static bool derive_shared_secret(uint8_t const peer_pub[CRYPTO_P256_PUB_SIZE],
                                 uint8_t shared[CRYPTO_SHA256_SIZE])
{
    if (!ka_ready) {
        return false;
    }
    uint8_t ecdh_x[CRYPTO_P256_ECDH_SIZE];
    bool ok = crypto_p256_ecdh(ka_priv, peer_pub, ecdh_x);
    if (ok) {
        crypto_sha256(ecdh_x, sizeof(ecdh_x), shared);
    }
    crypto_memzero(ecdh_x, sizeof(ecdh_x));
    return ok;
}

static bool validate_new_pin_and_hash(uint8_t const *buf, size_t len,
                                      uint8_t hash_out[PIN_HASH_SIZE])
{
    if (len < 64U || (len % 16U) != 0U) {
        return false;
    }
    size_t pin_len = 0U;
    while (pin_len < len && buf[pin_len] != 0x00U) {
        pin_len++;
    }
    if (pin_len < PIN_MIN_LEN || pin_len > PIN_MAX_LEN) {
        return false;
    }
    uint8_t digest[CRYPTO_SHA256_SIZE];
    crypto_sha256(buf, pin_len, digest);
    memcpy(hash_out, digest, PIN_HASH_SIZE);
    crypto_memzero(digest, sizeof(digest));
    return true;
}

/*---------------------------------------------------------------------------
 * Public API
 *---------------------------------------------------------------------------*/
bool pin_init(void)
{
    state_pin_set = false;
    state_retries = PIN_MAX_RETRIES;
    crypto_memzero(state_pin_hash, sizeof(state_pin_hash));
    next_slot_idx = 0U;

    for (uint32_t i = 0U; i < PIN_SLOT_COUNT; ++i) {
        pin_slot_t const *cur = slot_ptr(i);
        if (cur->magic == 0xFFFFFFFFU) {
            next_slot_idx = i;
            break;
        }
        if (cur->magic == PIN_MAGIC) {
            state_pin_set = (cur->pin_set != 0U);
            state_retries = (cur->retries <= PIN_MAX_RETRIES) ? cur->retries : PIN_MAX_RETRIES;
            if (state_pin_set) {
                memcpy(state_pin_hash, cur->pin_hash, PIN_HASH_SIZE);
            }
            next_slot_idx = i + 1U;
        }
    }

    rotate_pin_token();
    return rotate_ka_keypair();
}

bool pin_is_set(void)
{
    return state_pin_set;
}

uint8_t pin_get_retries(void)
{
    return state_retries;
}

bool pin_verify_auth_param(uint8_t const *msg, size_t msg_len,
                           uint8_t const *param, size_t param_len)
{
    if (!state_pin_set || state_retries == 0U || param == NULL || param_len != PIN_AUTH_SIZE) {
        return false;
    }
    uint8_t mac[CRYPTO_SHA256_SIZE];
    crypto_hmac_sha256(pin_token, PIN_TOKEN_SIZE, msg, msg_len, mac);
    bool ok = ct_eq(mac, param, PIN_AUTH_SIZE);
    crypto_memzero(mac, sizeof(mac));
    return ok;
}

uint16_t pin_handle_cbor(uint8_t const *payload, uint16_t payload_len,
                         uint8_t *resp, uint16_t resp_max)
{
    if (payload == NULL || resp == NULL || resp_max < 1U) {
        return write_status(resp, CTAP2_ERR_INVALID_CBOR);
    }

    cbor_dec_t d;
    cbor_dec_init(&d, payload, payload_len);
    size_t top_len = 0U;
    if (!cbor_dec_map(&d, &top_len)) {
        return write_status(resp, CTAP2_ERR_INVALID_CBOR);
    }

    uint64_t proto         = 0U;
    uint64_t subcmd        = 0U;
    bool has_peer          = false;
    uint8_t peer_pub[CRYPTO_P256_PUB_SIZE];
    uint8_t const *pin_auth = NULL;
    size_t pin_auth_len     = 0U;
    uint8_t const *new_enc  = NULL;
    size_t new_enc_len      = 0U;
    uint8_t const *hash_enc = NULL;
    size_t hash_enc_len     = 0U;

    for (size_t i = 0U; i < top_len; ++i) {
        uint64_t k = 0U;
        if (!cbor_dec_uint(&d, &k)) {
            return write_status(resp, CTAP2_ERR_INVALID_CBOR);
        }
        switch (k) {
        case 1U: /* pinUvAuthProtocol */
            if (!cbor_dec_uint(&d, &proto)) {
                return write_status(resp, CTAP2_ERR_INVALID_CBOR);
            }
            break;
        case 2U: /* subCommand */
            if (!cbor_dec_uint(&d, &subcmd)) {
                return write_status(resp, CTAP2_ERR_INVALID_CBOR);
            }
            break;
        case 3U: /* keyAgreement */
            if (!parse_peer_cose_key(&d, peer_pub)) {
                return write_status(resp, CTAP2_ERR_INVALID_PARAMETER);
            }
            has_peer = true;
            break;
        case 4U: /* pinUvAuthParam */
            if (!cbor_dec_bstr(&d, &pin_auth, &pin_auth_len)) {
                return write_status(resp, CTAP2_ERR_INVALID_CBOR);
            }
            break;
        case 5U: /* newPinEnc */
            if (!cbor_dec_bstr(&d, &new_enc, &new_enc_len)) {
                return write_status(resp, CTAP2_ERR_INVALID_CBOR);
            }
            break;
        case 6U: /* pinHashEnc */
            if (!cbor_dec_bstr(&d, &hash_enc, &hash_enc_len)) {
                return write_status(resp, CTAP2_ERR_INVALID_CBOR);
            }
            break;
        default:
            if (!cbor_dec_skip(&d)) {
                return write_status(resp, CTAP2_ERR_INVALID_CBOR);
            }
            break;
        }
    }

    if (proto != 1U) {
        return write_status(resp, CTAP2_ERR_INVALID_PARAMETER);
    }

    uint8_t const iv0[CRYPTO_AES128_BLOCK] = {0};

    switch (subcmd) {
    case PIN_SUBCMD_GET_RETRIES: {
        cbor_enc_t e;
        resp[0] = CTAP2_OK;
        cbor_enc_init(&e, &resp[1], (size_t)(resp_max - 1U));
        cbor_enc_map(&e, 1U);
        cbor_enc_uint(&e, 3U);
        cbor_enc_uint(&e, state_retries);
        return e.err ? write_status(resp, CTAP2_ERR_OTHER) : (uint16_t)(1U + e.len);
    }

    case PIN_SUBCMD_GET_KEY_AGREEMENT: {
        if (!ka_ready) {
            return write_status(resp, CTAP2_ERR_OTHER);
        }
        cbor_enc_t e;
        resp[0] = CTAP2_OK;
        cbor_enc_init(&e, &resp[1], (size_t)(resp_max - 1U));
        cbor_enc_map(&e, 1U);
        cbor_enc_uint(&e, 1U);
        cbor_enc_map(&e, 5U);
        cbor_enc_int(&e, 1);                          /* kty: EC2 */
        cbor_enc_int(&e, 2);
        cbor_enc_int(&e, 3);                          /* alg: ECDH-ES+HKDF-256 */
        cbor_enc_int(&e, COSE_ALG_ECDH_ES_HKDF_256);
        cbor_enc_int(&e, -1);                         /* crv: P-256 */
        cbor_enc_int(&e, 1);
        cbor_enc_int(&e, -2);                         /* x */
        cbor_enc_bstr(&e, &ka_pub[0], 32U);
        cbor_enc_int(&e, -3);                         /* y */
        cbor_enc_bstr(&e, &ka_pub[32], 32U);
        return e.err ? write_status(resp, CTAP2_ERR_OTHER) : (uint16_t)(1U + e.len);
    }

    case PIN_SUBCMD_SET_PIN: {
        if (state_pin_set) {
            return write_status(resp, CTAP2_ERR_NOT_ALLOWED);
        }
        if (!has_peer || pin_auth == NULL || new_enc == NULL) {
            return write_status(resp, CTAP2_ERR_MISSING_PARAMETER);
        }
        if (pin_auth_len != PIN_AUTH_SIZE || new_enc_len < 64U ||
            new_enc_len > 128U || (new_enc_len % 16U) != 0U) {
            return write_status(resp, CTAP2_ERR_INVALID_LENGTH);
        }

        uint8_t shared[CRYPTO_SHA256_SIZE];
        if (!derive_shared_secret(peer_pub, shared)) {
            return write_status(resp, CTAP2_ERR_INVALID_PARAMETER);
        }

        uint8_t mac[CRYPTO_SHA256_SIZE];
        crypto_hmac_sha256(shared, sizeof(shared), new_enc, new_enc_len, mac);
        bool auth_ok = ct_eq(mac, pin_auth, PIN_AUTH_SIZE);
        crypto_memzero(mac, sizeof(mac));
        if (!auth_ok) {
            crypto_memzero(shared, sizeof(shared));
            return write_status(resp, CTAP2_ERR_PIN_AUTH_INVALID);
        }

        uint8_t pin_plain[128];
        crypto_aes256_cbc_decrypt(shared, iv0, new_enc, pin_plain, new_enc_len);
        crypto_memzero(shared, sizeof(shared));

        uint8_t new_hash[PIN_HASH_SIZE];
        bool policy_ok = validate_new_pin_and_hash(pin_plain, new_enc_len, new_hash);
        crypto_memzero(pin_plain, sizeof(pin_plain));
        if (!policy_ok) {
            return write_status(resp, CTAP2_ERR_PIN_POLICY_VIOLATION);
        }

        bool saved = persist_state(true, PIN_MAX_RETRIES, new_hash);
        crypto_memzero(new_hash, sizeof(new_hash));
        return write_status(resp, saved ? CTAP2_OK : CTAP2_ERR_OTHER);
    }

    case PIN_SUBCMD_CHANGE_PIN: {
        if (!state_pin_set) {
            return write_status(resp, CTAP2_ERR_PIN_NOT_SET);
        }
        if (state_retries == 0U) {
            return write_status(resp, CTAP2_ERR_PIN_BLOCKED);
        }
        if (!has_peer || pin_auth == NULL || new_enc == NULL || hash_enc == NULL) {
            return write_status(resp, CTAP2_ERR_MISSING_PARAMETER);
        }
        if (pin_auth_len != PIN_AUTH_SIZE || hash_enc_len != PIN_HASH_SIZE ||
            new_enc_len < 64U || new_enc_len > 128U || (new_enc_len % 16U) != 0U) {
            return write_status(resp, CTAP2_ERR_INVALID_LENGTH);
        }

        uint8_t shared[CRYPTO_SHA256_SIZE];
        if (!derive_shared_secret(peer_pub, shared)) {
            return write_status(resp, CTAP2_ERR_INVALID_PARAMETER);
        }

        /* pinAuth = LEFT(HMAC-SHA256(shared, newPinEnc || pinHashEnc), 16) */
        uint8_t mac_in[128U + PIN_HASH_SIZE];
        memcpy(&mac_in[0], new_enc, new_enc_len);
        memcpy(&mac_in[new_enc_len], hash_enc, PIN_HASH_SIZE);
        uint8_t mac[CRYPTO_SHA256_SIZE];
        crypto_hmac_sha256(shared, sizeof(shared), mac_in, new_enc_len + PIN_HASH_SIZE, mac);
        crypto_memzero(mac_in, sizeof(mac_in));
        bool auth_ok = ct_eq(mac, pin_auth, PIN_AUTH_SIZE);
        crypto_memzero(mac, sizeof(mac));
        if (!auth_ok) {
            crypto_memzero(shared, sizeof(shared));
            return write_status(resp, CTAP2_ERR_PIN_AUTH_INVALID);
        }

        uint8_t hash_plain[PIN_HASH_SIZE];
        crypto_aes256_cbc_decrypt(shared, iv0, hash_enc, hash_plain, PIN_HASH_SIZE);
        bool match = ct_eq(hash_plain, state_pin_hash, PIN_HASH_SIZE);
        crypto_memzero(hash_plain, sizeof(hash_plain));
        if (!match) {
            crypto_memzero(shared, sizeof(shared));
            uint8_t next_retries = (state_retries > 0U) ? (uint8_t)(state_retries - 1U) : 0U;
            (void)persist_state(true, next_retries, state_pin_hash);
            (void)rotate_ka_keypair();
            if (next_retries == 0U) {
                rotate_pin_token();
            }
            return write_status(resp, (next_retries == 0U)
                                          ? CTAP2_ERR_PIN_BLOCKED
                                          : CTAP2_ERR_PIN_INVALID);
        }

        uint8_t pin_plain[128];
        crypto_aes256_cbc_decrypt(shared, iv0, new_enc, pin_plain, new_enc_len);
        crypto_memzero(shared, sizeof(shared));

        uint8_t new_hash[PIN_HASH_SIZE];
        bool policy_ok = validate_new_pin_and_hash(pin_plain, new_enc_len, new_hash);
        crypto_memzero(pin_plain, sizeof(pin_plain));
        if (!policy_ok) {
            return write_status(resp, CTAP2_ERR_PIN_POLICY_VIOLATION);
        }

        bool saved = persist_state(true, PIN_MAX_RETRIES, new_hash);
        crypto_memzero(new_hash, sizeof(new_hash));
        rotate_pin_token();
        return write_status(resp, saved ? CTAP2_OK : CTAP2_ERR_OTHER);
    }

    case PIN_SUBCMD_GET_PIN_TOKEN: {
        if (!state_pin_set) {
            return write_status(resp, CTAP2_ERR_PIN_NOT_SET);
        }
        if (state_retries == 0U) {
            return write_status(resp, CTAP2_ERR_PIN_BLOCKED);
        }
        if (!has_peer || hash_enc == NULL) {
            return write_status(resp, CTAP2_ERR_MISSING_PARAMETER);
        }
        if (hash_enc_len != PIN_HASH_SIZE) {
            return write_status(resp, CTAP2_ERR_INVALID_LENGTH);
        }

        uint8_t shared[CRYPTO_SHA256_SIZE];
        if (!derive_shared_secret(peer_pub, shared)) {
            return write_status(resp, CTAP2_ERR_INVALID_PARAMETER);
        }

        uint8_t hash_plain[PIN_HASH_SIZE];
        crypto_aes256_cbc_decrypt(shared, iv0, hash_enc, hash_plain, PIN_HASH_SIZE);
        bool match = ct_eq(hash_plain, state_pin_hash, PIN_HASH_SIZE);
        crypto_memzero(hash_plain, sizeof(hash_plain));
        if (!match) {
            crypto_memzero(shared, sizeof(shared));
            uint8_t next_retries = (state_retries > 0U) ? (uint8_t)(state_retries - 1U) : 0U;
            (void)persist_state(true, next_retries, state_pin_hash);
            (void)rotate_ka_keypair();
            if (next_retries == 0U) {
                rotate_pin_token();
            }
            return write_status(resp, (next_retries == 0U)
                                          ? CTAP2_ERR_PIN_BLOCKED
                                          : CTAP2_ERR_PIN_INVALID);
        }

        if (state_retries < PIN_MAX_RETRIES) {
            (void)persist_state(true, PIN_MAX_RETRIES, state_pin_hash);
        }

        uint8_t enc_tok[PIN_TOKEN_SIZE];
        crypto_aes256_cbc_encrypt(shared, iv0, pin_token, enc_tok, PIN_TOKEN_SIZE);
        crypto_memzero(shared, sizeof(shared));

        cbor_enc_t e;
        resp[0] = CTAP2_OK;
        cbor_enc_init(&e, &resp[1], (size_t)(resp_max - 1U));
        cbor_enc_map(&e, 1U);
        cbor_enc_uint(&e, 2U);
        cbor_enc_bstr(&e, enc_tok, sizeof(enc_tok));
        crypto_memzero(enc_tok, sizeof(enc_tok));
        return e.err ? write_status(resp, CTAP2_ERR_OTHER) : (uint16_t)(1U + e.len);
    }

    default:
        return write_status(resp, CTAP2_ERR_INVALID_PARAMETER);
    }
}
