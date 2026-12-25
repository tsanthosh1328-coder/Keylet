#include "u2f.h"
#include "crypto.h"
#include "ctaphid.h"
#include "storage.h"
#include "u2f_attest.h"

#include <stdbool.h>
#include <string.h>

static bool u2f_ready = false;

void u2f_set_ready(bool ready)
{
    u2f_ready = ready;
}

bool u2f_is_ready(void)
{
    return u2f_ready;
}

static uint16_t write_sw(uint8_t *resp, uint16_t sw)
{
    resp[0] = (uint8_t)((sw >> 8) & 0xFFU);
    resp[1] = (uint8_t)(sw & 0xFFU);
    return 2U;
}

static bool ct_equal(uint8_t const *a, uint8_t const *b, size_t len)
{
    uint8_t diff = 0U;
    for (size_t i = 0U; i < len; ++i) {
        diff |= (uint8_t)(a[i] ^ b[i]);
    }
    return diff == 0U;
}

/*
 * Stateless key-handle wrapping:
 *   kh[0..31]  = AES-128-CBC(master[0..15], iv=app_param[0..15], priv_key)
 *   kh[32..63] = HMAC-SHA256(master[16..31], app_param || kh[0..31])
 */
void u2f_wrap_key_handle(uint8_t const app_param[U2F_APP_PARAM_SIZE],
                         uint8_t const priv[CRYPTO_P256_PRIV_SIZE],
                         uint8_t kh[U2F_KEY_HANDLE_SIZE])
{
    uint8_t const *master  = storage_get_master_key();
    uint8_t const *aes_key = &master[0];
    uint8_t const *mac_key = &master[16];

    crypto_aes128_cbc_encrypt(aes_key, app_param, priv, &kh[0], CRYPTO_P256_PRIV_SIZE);

    uint8_t mac_in[U2F_APP_PARAM_SIZE + CRYPTO_P256_PRIV_SIZE];
    memcpy(&mac_in[0], app_param, U2F_APP_PARAM_SIZE);
    memcpy(&mac_in[U2F_APP_PARAM_SIZE], &kh[0], CRYPTO_P256_PRIV_SIZE);
    crypto_hmac_sha256(mac_key, 16U, mac_in, sizeof(mac_in), &kh[32]);
    crypto_memzero(mac_in, sizeof(mac_in));
}

bool u2f_unwrap_key_handle(uint8_t const app_param[U2F_APP_PARAM_SIZE],
                           uint8_t const kh[U2F_KEY_HANDLE_SIZE],
                           uint8_t priv[CRYPTO_P256_PRIV_SIZE])
{
    uint8_t const *master  = storage_get_master_key();
    uint8_t const *aes_key = &master[0];
    uint8_t const *mac_key = &master[16];

    uint8_t mac_in[U2F_APP_PARAM_SIZE + CRYPTO_P256_PRIV_SIZE];
    uint8_t expected_mac[CRYPTO_SHA256_SIZE];
    memcpy(&mac_in[0], app_param, U2F_APP_PARAM_SIZE);
    memcpy(&mac_in[U2F_APP_PARAM_SIZE], &kh[0], CRYPTO_P256_PRIV_SIZE);
    crypto_hmac_sha256(mac_key, 16U, mac_in, sizeof(mac_in), expected_mac);
    crypto_memzero(mac_in, sizeof(mac_in));

    bool ok = ct_equal(expected_mac, &kh[32], CRYPTO_SHA256_SIZE);
    crypto_memzero(expected_mac, sizeof(expected_mac));
    if (!ok) {
        return false;
    }

    crypto_aes128_cbc_decrypt(aes_key, app_param, &kh[0], priv, CRYPTO_P256_PRIV_SIZE);
    return true;
}

/* Parse extended or short APDU data field inside a CTAPHID_MSG payload. */
static bool parse_apdu_data(uint8_t const *req, uint16_t req_len,
                            uint8_t const **data_out, uint16_t *data_len_out)
{
    if (req_len == 4U || (req_len == 5U && req[4] == 0x00U)) {
        *data_out     = NULL;
        *data_len_out = 0U;
        return true;
    }
    if (req_len >= 7U && req[4] == 0x00U) {
        uint16_t lc = (uint16_t)(((uint16_t)req[5] << 8) | req[6]);
        uint32_t end = 7U + lc;
        if (end == req_len || end + 2U == req_len) {
            *data_out     = (lc > 0U) ? &req[7] : NULL;
            *data_len_out = lc;
            return true;
        }
        return false;
    }
    if (req_len >= 5U && req[4] != 0x00U) {
        uint16_t lc = req[4];
        uint32_t end = 5U + lc;
        if (end == req_len || end + 1U == req_len) {
            *data_out     = &req[5];
            *data_len_out = lc;
            return true;
        }
        return false;
    }
    return false;
}

static uint16_t handle_register(uint8_t const *data, uint16_t data_len,
                                uint8_t *resp, uint16_t resp_max)
{
    if (data_len != (U2F_CHALLENGE_SIZE + U2F_APP_PARAM_SIZE)) {
        return write_sw(resp, U2F_SW_WRONG_LENGTH);
    }

    uint8_t const *challenge = &data[0];
    uint8_t const *app_param = &data[U2F_CHALLENGE_SIZE];

    /* Wait for physical PA0 button press */
    if (!ctaphid_wait_for_up(U2F_UP_TIMEOUT_MS)) {
        return write_sw(resp, U2F_SW_CONDITIONS_NOT_SAT);
    }

    /* Mix button-press timing and request bytes into PRNG */
    crypto_rng_mix(data, data_len);

    uint8_t pub[CRYPTO_P256_PUB_SIZE];
    uint8_t priv[CRYPTO_P256_PRIV_SIZE];
    if (!crypto_p256_keygen(pub, priv)) {
        crypto_memzero(priv, sizeof(priv));
        return write_sw(resp, U2F_SW_WRONG_DATA);
    }

    uint8_t key_handle[U2F_KEY_HANDLE_SIZE];
    u2f_wrap_key_handle(app_param, priv, key_handle);
    crypto_memzero(priv, sizeof(priv));

    /* Hash: 0x00 || app_param(32) || challenge(32) || key_handle(64) || 0x04 || pub(64) */
    uint8_t zero = 0x00U;
    uint8_t four = 0x04U;
    uint8_t hash[CRYPTO_SHA256_SIZE];
    crypto_sha256_ctx_t ctx;
    crypto_sha256_init(&ctx);
    crypto_sha256_update(&ctx, &zero, 1U);
    crypto_sha256_update(&ctx, app_param, U2F_APP_PARAM_SIZE);
    crypto_sha256_update(&ctx, challenge, U2F_CHALLENGE_SIZE);
    crypto_sha256_update(&ctx, key_handle, U2F_KEY_HANDLE_SIZE);
    crypto_sha256_update(&ctx, &four, 1U);
    crypto_sha256_update(&ctx, pub, CRYPTO_P256_PUB_SIZE);
    crypto_sha256_final(&ctx, hash);

    uint8_t raw_sig[CRYPTO_P256_SIG_SIZE];
    if (!crypto_p256_sign(u2f_attest_priv, hash, raw_sig)) {
        return write_sw(resp, U2F_SW_WRONG_DATA);
    }

    uint8_t der_sig[72];
    size_t der_len = crypto_sig_to_der(raw_sig, der_sig);

    size_t needed = 1U + 65U + 1U + U2F_KEY_HANDLE_SIZE +
                    sizeof(u2f_attest_cert) + der_len + 2U;
    if (needed > resp_max) {
        return 0U;
    }

    size_t off = 0U;
    resp[off++] = 0x05U;                                       /* Reserved byte */
    resp[off++] = 0x04U;                                       /* Uncompressed EC point */
    memcpy(&resp[off], pub, CRYPTO_P256_PUB_SIZE);             off += CRYPTO_P256_PUB_SIZE;
    resp[off++] = (uint8_t)U2F_KEY_HANDLE_SIZE;                /* Key handle length */
    memcpy(&resp[off], key_handle, U2F_KEY_HANDLE_SIZE);       off += U2F_KEY_HANDLE_SIZE;
    memcpy(&resp[off], u2f_attest_cert, sizeof(u2f_attest_cert));
    off += sizeof(u2f_attest_cert);
    memcpy(&resp[off], der_sig, der_len);                      off += der_len;
    off += write_sw(&resp[off], U2F_SW_NO_ERROR);
    return (uint16_t)off;
}

static uint16_t handle_authenticate(uint8_t p1,
                                    uint8_t const *data, uint16_t data_len,
                                    uint8_t *resp, uint16_t resp_max)
{
    if (data_len < (U2F_CHALLENGE_SIZE + U2F_APP_PARAM_SIZE + 1U)) {
        return write_sw(resp, U2F_SW_WRONG_LENGTH);
    }

    uint8_t const *challenge = &data[0];
    uint8_t const *app_param = &data[U2F_CHALLENGE_SIZE];
    uint8_t kh_len           = data[U2F_CHALLENGE_SIZE + U2F_APP_PARAM_SIZE];
    uint8_t const *kh        = &data[U2F_CHALLENGE_SIZE + U2F_APP_PARAM_SIZE + 1U];

    if ((uint16_t)(U2F_CHALLENGE_SIZE + U2F_APP_PARAM_SIZE + 1U + kh_len) != data_len) {
        return write_sw(resp, U2F_SW_WRONG_LENGTH);
    }

    if (kh_len != U2F_KEY_HANDLE_SIZE) {
        return write_sw(resp, U2F_SW_WRONG_DATA);
    }

    uint8_t priv[CRYPTO_P256_PRIV_SIZE];
    if (!u2f_unwrap_key_handle(app_param, kh, priv)) {
        return write_sw(resp, U2F_SW_WRONG_DATA);
    }

    /* Check-only mode: key handle belongs to us, signal presence required */
    if (p1 == U2F_AUTH_CHECK_ONLY) {
        crypto_memzero(priv, sizeof(priv));
        return write_sw(resp, U2F_SW_CONDITIONS_NOT_SAT);
    }

    uint8_t user_presence = 0x00U;
    if (p1 == U2F_AUTH_ENFORCE_UP) {
        if (!ctaphid_wait_for_up(U2F_UP_TIMEOUT_MS)) {
            crypto_memzero(priv, sizeof(priv));
            return write_sw(resp, U2F_SW_CONDITIONS_NOT_SAT);
        }
        user_presence = 0x01U;
    } else if (p1 != U2F_AUTH_DONT_ENFORCE_UP) {
        crypto_memzero(priv, sizeof(priv));
        return write_sw(resp, U2F_SW_WRONG_DATA);
    }

    crypto_rng_mix(data, data_len);

    uint32_t counter = 0U;
    if (!storage_increment_counter(&counter)) {
        crypto_memzero(priv, sizeof(priv));
        return write_sw(resp, U2F_SW_WRONG_DATA);
    }

    uint8_t ctr_be[4] = {
        (uint8_t)((counter >> 24) & 0xFFU),
        (uint8_t)((counter >> 16) & 0xFFU),
        (uint8_t)((counter >> 8) & 0xFFU),
        (uint8_t)(counter & 0xFFU)
    };

    /* Hash: app_param(32) || user_presence(1) || counter_be(4) || challenge(32) */
    uint8_t hash[CRYPTO_SHA256_SIZE];
    crypto_sha256_ctx_t ctx;
    crypto_sha256_init(&ctx);
    crypto_sha256_update(&ctx, app_param, U2F_APP_PARAM_SIZE);
    crypto_sha256_update(&ctx, &user_presence, 1U);
    crypto_sha256_update(&ctx, ctr_be, sizeof(ctr_be));
    crypto_sha256_update(&ctx, challenge, U2F_CHALLENGE_SIZE);
    crypto_sha256_final(&ctx, hash);

    uint8_t raw_sig[CRYPTO_P256_SIG_SIZE];
    bool signed_ok = crypto_p256_sign(priv, hash, raw_sig);
    crypto_memzero(priv, sizeof(priv));
    if (!signed_ok) {
        return write_sw(resp, U2F_SW_WRONG_DATA);
    }

    uint8_t der_sig[72];
    size_t der_len = crypto_sig_to_der(raw_sig, der_sig);

    size_t needed = 1U + 4U + der_len + 2U;
    if (needed > resp_max) {
        return 0U;
    }

    size_t off = 0U;
    resp[off++] = user_presence;
    memcpy(&resp[off], ctr_be, sizeof(ctr_be));  off += sizeof(ctr_be);
    memcpy(&resp[off], der_sig, der_len);        off += der_len;
    off += write_sw(&resp[off], U2F_SW_NO_ERROR);
    return (uint16_t)off;
}

/*
 * Overrides the weak ctaphid_handle_msg() hook in ctaphid.c.
 * Handles U2F (CTAP1) APDU framing: CLA | INS | P1 | P2 | ...
 */
uint16_t ctaphid_handle_msg(uint8_t const *req, uint16_t req_len,
                            uint8_t *resp, uint16_t resp_max)
{
    if (req == NULL || resp == NULL || resp_max < 2U) {
        return 0U;
    }
    if (req_len < 4U) {
        return write_sw(resp, U2F_SW_WRONG_LENGTH);
    }

    uint8_t cla = req[0];
    uint8_t ins = req[1];
    uint8_t p1  = req[2];

    if (cla != 0x00U) {
        return write_sw(resp, U2F_SW_CLA_NOT_SUPPORTED);
    }

    uint8_t const *data = NULL;
    uint16_t data_len   = 0U;
    if (!parse_apdu_data(req, req_len, &data, &data_len)) {
        return write_sw(resp, U2F_SW_WRONG_LENGTH);
    }

    switch (ins) {
    case U2F_INS_VERSION: {
        static char const version[] = "U2F_V2";
        size_t vlen = sizeof(version) - 1U;
        if (resp_max < vlen + 2U) {
            return 0U;
        }
        memcpy(resp, version, vlen);
        write_sw(&resp[vlen], U2F_SW_NO_ERROR);
        return (uint16_t)(vlen + 2U);
    }

    case U2F_INS_REGISTER:
        if (!u2f_ready) {
            return write_sw(resp, U2F_SW_WRONG_DATA);
        }
        return handle_register(data, data_len, resp, resp_max);

    case U2F_INS_AUTHENTICATE:
        if (!u2f_ready) {
            return write_sw(resp, U2F_SW_WRONG_DATA);
        }
        return handle_authenticate(p1, data, data_len, resp, resp_max);

    default:
        return write_sw(resp, U2F_SW_INS_NOT_SUPPORTED);
    }
}
