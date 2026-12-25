#include "ctap2.h"
#include "cbor.h"
#include "crypto.h"
#include "ctaphid.h"
#include "pin.h"
#include "rk.h"
#include "storage.h"
#include "u2f.h"
#include "u2f_attest.h"

#include <stdbool.h>
#include <stdint.h>
#include <string.h>

/* Fixed 16-byte AAGUID identifying Keylet (hobby CTAP2 authenticator) */
static const uint8_t keylet_aaguid[16] = {
    0x4b, 0x65, 0x79, 0x6c, 0x65, 0x74, 0x46, 0x34,
    0x31, 0x31, 0x55, 0x32, 0x46, 0x32, 0x30, 0x30
};

static uint16_t write_status(uint8_t *resp, uint8_t status)
{
    resp[0] = status;
    return 1U;
}

static bool tstr_eq(char const *s, size_t len, char const *lit)
{
    size_t l = strlen(lit);
    return (len == l) && (memcmp(s, lit, l) == 0);
}

/*---------------------------------------------------------------------------
 * 0x04: authenticatorGetInfo
 *---------------------------------------------------------------------------*/
static uint16_t handle_get_info(uint8_t *resp, uint16_t resp_max)
{
    cbor_enc_t e;
    resp[0] = CTAP2_OK;
    cbor_enc_init(&e, &resp[1], (size_t)(resp_max - 1U));

    cbor_enc_map(&e, 5U);

    /* 0x01: versions */
    cbor_enc_uint(&e, 1U);
    cbor_enc_array(&e, 2U);
    cbor_enc_tstr(&e, "FIDO_2_0");
    cbor_enc_tstr(&e, "U2F_V2");

    /* 0x03: aaguid */
    cbor_enc_uint(&e, 3U);
    cbor_enc_bstr(&e, keylet_aaguid, sizeof(keylet_aaguid));

    /* 0x04: options (canonical: len then lex -> "rk", "up", "plat", "clientPin") */
    cbor_enc_uint(&e, 4U);
    cbor_enc_map(&e, 4U);
    cbor_enc_tstr(&e, "rk");
    cbor_enc_bool(&e, true);
    cbor_enc_tstr(&e, "up");
    cbor_enc_bool(&e, true);
    cbor_enc_tstr(&e, "plat");
    cbor_enc_bool(&e, false);
    cbor_enc_tstr(&e, "clientPin");
    cbor_enc_bool(&e, pin_is_set());

    /* 0x05: maxMsgSize */
    cbor_enc_uint(&e, 5U);
    cbor_enc_uint(&e, 1200U);

    /* 0x06: pinUvAuthProtocols */
    cbor_enc_uint(&e, 6U);
    cbor_enc_array(&e, 1U);
    cbor_enc_uint(&e, 1U);

    if (e.err) {
        return write_status(resp, CTAP2_ERR_OTHER);
    }
    return (uint16_t)(1U + e.len);
}

/*---------------------------------------------------------------------------
 * Helpers for excludeList / allowList credential descriptor arrays
 *---------------------------------------------------------------------------*/
static bool parse_cred_desc_id(cbor_dec_t *d,
                               uint8_t const **id_out, size_t *id_len_out)
{
    size_t map_len = 0U;
    if (!cbor_dec_map(d, &map_len)) {
        return false;
    }

    uint8_t const *id = NULL;
    size_t id_len     = 0U;
    bool is_pubkey    = false;

    for (size_t i = 0U; i < map_len; ++i) {
        char const *k = NULL;
        size_t klen   = 0U;
        if (!cbor_dec_tstr(d, &k, &klen)) {
            return false;
        }
        if (tstr_eq(k, klen, "id")) {
            if (!cbor_dec_bstr(d, &id, &id_len)) {
                return false;
            }
        } else if (tstr_eq(k, klen, "type")) {
            char const *v = NULL;
            size_t vlen   = 0U;
            if (!cbor_dec_tstr(d, &v, &vlen)) {
                return false;
            }
            if (tstr_eq(v, vlen, "public-key")) {
                is_pubkey = true;
            }
        } else {
            if (!cbor_dec_skip(d)) {
                return false;
            }
        }
    }

    if (is_pubkey && id != NULL) {
        *id_out     = id;
        *id_len_out = id_len;
    } else {
        *id_out     = NULL;
        *id_len_out = 0U;
    }
    return true;
}

/*---------------------------------------------------------------------------
 * 0x01: authenticatorMakeCredential
 *---------------------------------------------------------------------------*/
static uint16_t handle_make_credential(uint8_t const *payload, uint16_t payload_len,
                                       uint8_t *resp, uint16_t resp_max)
{
    if (!u2f_is_ready()) {
        return write_status(resp, CTAP2_ERR_OTHER);
    }

    cbor_dec_t d;
    cbor_dec_init(&d, payload, payload_len);

    size_t top_len = 0U;
    if (!cbor_dec_map(&d, &top_len)) {
        return write_status(resp, CTAP2_ERR_INVALID_CBOR);
    }

    uint8_t const *cdh   = NULL;
    size_t cdh_len       = 0U;
    char const *rp_id    = NULL;
    size_t rp_id_len     = 0U;
    uint8_t const *user_id = NULL;
    size_t user_id_len     = 0U;
    char const *user_name  = NULL;
    size_t user_name_len   = 0U;
    bool has_user        = false;
    bool has_params      = false;
    bool supports_es256  = false;
    bool opt_rk          = false;
    bool opt_uv          = false;
    uint8_t const *excl_start = NULL;
    size_t excl_bytes         = 0U;
    size_t excl_count         = 0U;
    uint8_t const *pin_param  = NULL;
    size_t pin_param_len      = 0U;
    uint64_t pin_proto        = 1U;
    bool has_pin_param        = false;

    for (size_t i = 0U; i < top_len; ++i) {
        uint64_t key = 0U;
        if (!cbor_dec_uint(&d, &key)) {
            return write_status(resp, CTAP2_ERR_INVALID_CBOR);
        }

        switch (key) {
        case 1U: /* clientDataHash */
            if (!cbor_dec_bstr(&d, &cdh, &cdh_len)) {
                return write_status(resp, CTAP2_ERR_INVALID_CBOR);
            }
            break;

        case 2U: { /* rp */
            size_t rp_len = 0U;
            if (!cbor_dec_map(&d, &rp_len)) {
                return write_status(resp, CTAP2_ERR_INVALID_CBOR);
            }
            for (size_t j = 0U; j < rp_len; ++j) {
                char const *k = NULL;
                size_t klen   = 0U;
                if (!cbor_dec_tstr(&d, &k, &klen)) {
                    return write_status(resp, CTAP2_ERR_INVALID_CBOR);
                }
                if (tstr_eq(k, klen, "id")) {
                    if (!cbor_dec_tstr(&d, &rp_id, &rp_id_len)) {
                        return write_status(resp, CTAP2_ERR_INVALID_CBOR);
                    }
                } else {
                    if (!cbor_dec_skip(&d)) {
                        return write_status(resp, CTAP2_ERR_INVALID_CBOR);
                    }
                }
            }
            break;
        }

        case 3U: { /* user */
            size_t user_len = 0U;
            if (!cbor_dec_map(&d, &user_len)) {
                return write_status(resp, CTAP2_ERR_INVALID_CBOR);
            }
            for (size_t j = 0U; j < user_len; ++j) {
                char const *uk = NULL;
                size_t uklen   = 0U;
                if (!cbor_dec_tstr(&d, &uk, &uklen)) {
                    return write_status(resp, CTAP2_ERR_INVALID_CBOR);
                }
                if (tstr_eq(uk, uklen, "id")) {
                    if (!cbor_dec_bstr(&d, &user_id, &user_id_len)) {
                        return write_status(resp, CTAP2_ERR_INVALID_CBOR);
                    }
                } else if (tstr_eq(uk, uklen, "name")) {
                    if (!cbor_dec_tstr(&d, &user_name, &user_name_len)) {
                        return write_status(resp, CTAP2_ERR_INVALID_CBOR);
                    }
                } else {
                    if (!cbor_dec_skip(&d)) {
                        return write_status(resp, CTAP2_ERR_INVALID_CBOR);
                    }
                }
            }
            has_user = true;
            break;
        }

        case 4U: { /* pubKeyCredParams */
            size_t arr_len = 0U;
            if (!cbor_dec_array(&d, &arr_len)) {
                return write_status(resp, CTAP2_ERR_INVALID_CBOR);
            }
            has_params = true;
            for (size_t j = 0U; j < arr_len; ++j) {
                size_t mlen = 0U;
                if (!cbor_dec_map(&d, &mlen)) {
                    return write_status(resp, CTAP2_ERR_INVALID_CBOR);
                }
                int64_t alg    = 0;
                bool is_pubkey = false;
                for (size_t k = 0U; k < mlen; ++k) {
                    char const *pk = NULL;
                    size_t pklen   = 0U;
                    if (!cbor_dec_tstr(&d, &pk, &pklen)) {
                        return write_status(resp, CTAP2_ERR_INVALID_CBOR);
                    }
                    if (tstr_eq(pk, pklen, "alg")) {
                        if (!cbor_dec_int(&d, &alg)) {
                            return write_status(resp, CTAP2_ERR_INVALID_CBOR);
                        }
                    } else if (tstr_eq(pk, pklen, "type")) {
                        char const *tv = NULL;
                        size_t tvlen   = 0U;
                        if (!cbor_dec_tstr(&d, &tv, &tvlen)) {
                            return write_status(resp, CTAP2_ERR_INVALID_CBOR);
                        }
                        if (tstr_eq(tv, tvlen, "public-key")) {
                            is_pubkey = true;
                        }
                    } else {
                        if (!cbor_dec_skip(&d)) {
                            return write_status(resp, CTAP2_ERR_INVALID_CBOR);
                        }
                    }
                }
                if (is_pubkey && alg == COSE_ALG_ES256) {
                    supports_es256 = true;
                }
            }
            break;
        }

        case 5U: { /* excludeList */
            size_t before = d.pos;
            if (!cbor_dec_array(&d, &excl_count)) {
                return write_status(resp, CTAP2_ERR_INVALID_CBOR);
            }
            size_t items_start = d.pos;
            for (size_t j = 0U; j < excl_count; ++j) {
                if (!cbor_dec_skip(&d)) {
                    return write_status(resp, CTAP2_ERR_INVALID_CBOR);
                }
            }
            (void)before;
            excl_start = &d.buf[items_start];
            excl_bytes = d.pos - items_start;
            break;
        }

        case 7U: { /* options */
            size_t olen = 0U;
            if (!cbor_dec_map(&d, &olen)) {
                return write_status(resp, CTAP2_ERR_INVALID_CBOR);
            }
            for (size_t j = 0U; j < olen; ++j) {
                char const *ok = NULL;
                size_t oklen   = 0U;
                bool oval      = false;
                if (!cbor_dec_tstr(&d, &ok, &oklen) || !cbor_dec_bool(&d, &oval)) {
                    return write_status(resp, CTAP2_ERR_INVALID_CBOR);
                }
                if (tstr_eq(ok, oklen, "rk")) {
                    opt_rk = oval;
                } else if (tstr_eq(ok, oklen, "uv")) {
                    opt_uv = oval;
                }
            }
            break;
        }

        case 8U: /* pinUvAuthParam */
            if (!cbor_dec_bstr(&d, &pin_param, &pin_param_len)) {
                return write_status(resp, CTAP2_ERR_INVALID_CBOR);
            }
            has_pin_param = true;
            break;

        case 9U: /* pinUvAuthProtocol */
            if (!cbor_dec_uint(&d, &pin_proto)) {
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

    if (cdh == NULL || rp_id == NULL || rp_id_len == 0U || !has_user || !has_params) {
        return write_status(resp, CTAP2_ERR_MISSING_PARAMETER);
    }
    if (cdh_len != CRYPTO_SHA256_SIZE) {
        return write_status(resp, CTAP2_ERR_INVALID_LENGTH);
    }
    if (opt_uv) {
        return write_status(resp, CTAP2_ERR_INVALID_OPTION);
    }
    if (!supports_es256) {
        return write_status(resp, CTAP2_ERR_UNSUPPORTED_ALGORITHM);
    }
    if (opt_rk && (user_id_len > RK_MAX_USER_ID_LEN || user_name_len > RK_MAX_USER_NAME_LEN)) {
        return write_status(resp, CTAP2_ERR_INVALID_LENGTH);
    }

    /* Validate PIN/UV auth param (Protocol 1) */
    bool uv_verified = false;
    if (has_pin_param) {
        if (pin_proto != 1U || !pin_is_set()) {
            return write_status(resp, CTAP2_ERR_PIN_INVALID);
        }
        if (pin_param_len == 0U) {
            return write_status(resp, CTAP2_ERR_PIN_AUTH_INVALID);
        }
        if (!pin_verify_auth_param(cdh, cdh_len, pin_param, pin_param_len)) {
            return write_status(resp, CTAP2_ERR_PIN_AUTH_INVALID);
        }
        uv_verified = true;
    } else if (pin_is_set()) {
        return write_status(resp, CTAP2_ERR_PUAT_REQUIRED);
    }

    uint8_t rp_id_hash[CRYPTO_SHA256_SIZE];
    crypto_sha256((uint8_t const *)rp_id, rp_id_len, rp_id_hash);

    /* Check excludeList against our stateless HMAC key handles */
    if (excl_count > 0U && excl_start != NULL) {
        cbor_dec_t ed;
        cbor_dec_init(&ed, excl_start, excl_bytes);
        uint8_t tmp_priv[CRYPTO_P256_PRIV_SIZE];
        for (size_t j = 0U; j < excl_count; ++j) {
            uint8_t const *id = NULL;
            size_t id_len     = 0U;
            if (!parse_cred_desc_id(&ed, &id, &id_len)) {
                crypto_memzero(tmp_priv, sizeof(tmp_priv));
                return write_status(resp, CTAP2_ERR_INVALID_CBOR);
            }
            if (id != NULL && id_len == U2F_KEY_HANDLE_SIZE &&
                u2f_unwrap_key_handle(rp_id_hash, id, tmp_priv)) {
                crypto_memzero(tmp_priv, sizeof(tmp_priv));
                if (!ctaphid_wait_for_up(U2F_UP_TIMEOUT_MS)) {
                    return write_status(resp, CTAP2_ERR_OPERATION_DENIED);
                }
                return write_status(resp, CTAP2_ERR_CREDENTIAL_EXCLUDED);
            }
        }
        crypto_memzero(tmp_priv, sizeof(tmp_priv));
    }

    /* Require physical PA0 tap (sends KEEPALIVE UPNEEDED on CTAPHID_CBOR) */
    if (!ctaphid_wait_for_up(U2F_UP_TIMEOUT_MS)) {
        return write_status(resp, CTAP2_ERR_OPERATION_DENIED);
    }

    crypto_rng_mix(cdh, cdh_len);

    uint8_t pub[CRYPTO_P256_PUB_SIZE];
    uint8_t priv[CRYPTO_P256_PRIV_SIZE];
    if (!crypto_p256_keygen(pub, priv)) {
        crypto_memzero(priv, sizeof(priv));
        return write_status(resp, CTAP2_ERR_OTHER);
    }

    uint8_t kh[U2F_KEY_HANDLE_SIZE];
    u2f_wrap_key_handle(rp_id_hash, priv, kh);
    crypto_memzero(priv, sizeof(priv));

    if (opt_rk) {
        if (!rk_store(rp_id_hash, kh, user_id, user_id_len, user_name, user_name_len)) {
            return write_status(resp, CTAP2_ERR_KEY_STORE_FULL);
        }
    }

    uint32_t counter = 0U;
    if (!storage_increment_counter(&counter)) {
        return write_status(resp, CTAP2_ERR_OTHER);
    }

    /* Encode COSE_Key (ES256 P-256 EC2) */
    uint8_t cose_key[80];
    cbor_enc_t ce;
    cbor_enc_init(&ce, cose_key, sizeof(cose_key));
    cbor_enc_map(&ce, 5U);
    cbor_enc_int(&ce, 1);                          /* kty */
    cbor_enc_int(&ce, 2);                          /* EC2 */
    cbor_enc_int(&ce, 3);                          /* alg */
    cbor_enc_int(&ce, COSE_ALG_ES256);             /* -7 */
    cbor_enc_int(&ce, -1);                         /* crv */
    cbor_enc_int(&ce, 1);                          /* P-256 */
    cbor_enc_int(&ce, -2);                         /* x */
    cbor_enc_bstr(&ce, &pub[0], 32U);
    cbor_enc_int(&ce, -3);                         /* y */
    cbor_enc_bstr(&ce, &pub[32], 32U);
    if (ce.err) {
        return write_status(resp, CTAP2_ERR_OTHER);
    }

    /* Build authenticatorData */
    uint8_t auth_data[37U + 16U + 2U + U2F_KEY_HANDLE_SIZE + sizeof(cose_key)];
    size_t ad_len = 0U;
    memcpy(&auth_data[ad_len], rp_id_hash, 32U);               ad_len += 32U;
    auth_data[ad_len++] = (uint8_t)(0x41U | (uv_verified ? 0x04U : 0x00U)); /* UP | AT | [UV] */
    auth_data[ad_len++] = (uint8_t)((counter >> 24) & 0xFFU);
    auth_data[ad_len++] = (uint8_t)((counter >> 16) & 0xFFU);
    auth_data[ad_len++] = (uint8_t)((counter >> 8) & 0xFFU);
    auth_data[ad_len++] = (uint8_t)(counter & 0xFFU);
    memcpy(&auth_data[ad_len], keylet_aaguid, 16U);            ad_len += 16U;
    auth_data[ad_len++] = (uint8_t)((U2F_KEY_HANDLE_SIZE >> 8) & 0xFFU);
    auth_data[ad_len++] = (uint8_t)(U2F_KEY_HANDLE_SIZE & 0xFFU);
    memcpy(&auth_data[ad_len], kh, U2F_KEY_HANDLE_SIZE);       ad_len += U2F_KEY_HANDLE_SIZE;
    memcpy(&auth_data[ad_len], cose_key, ce.len);              ad_len += ce.len;

    /* Attestation signature over SHA-256(authData || clientDataHash) */
    uint8_t sig_hash[CRYPTO_SHA256_SIZE];
    crypto_sha256_ctx_t sctx;
    crypto_sha256_init(&sctx);
    crypto_sha256_update(&sctx, auth_data, ad_len);
    crypto_sha256_update(&sctx, cdh, cdh_len);
    crypto_sha256_final(&sctx, sig_hash);
    crypto_memzero(&sctx, sizeof(sctx));

    uint8_t raw_sig[CRYPTO_P256_SIG_SIZE];
    if (!crypto_p256_sign(u2f_attest_priv, sig_hash, raw_sig)) {
        return write_status(resp, CTAP2_ERR_OTHER);
    }

    uint8_t der_sig[72];
    size_t der_len = crypto_sig_to_der(raw_sig, der_sig);

    /* Encode packed attestation response */
    cbor_enc_t e;
    resp[0] = CTAP2_OK;
    cbor_enc_init(&e, &resp[1], (size_t)(resp_max - 1U));

    cbor_enc_map(&e, 3U);
    cbor_enc_uint(&e, 1U);                         /* fmt */
    cbor_enc_tstr(&e, "packed");

    cbor_enc_uint(&e, 2U);                         /* authData */
    cbor_enc_bstr(&e, auth_data, ad_len);

    cbor_enc_uint(&e, 3U);                         /* attStmt (canonical: alg, sig, x5c) */
    cbor_enc_map(&e, 3U);
    cbor_enc_tstr(&e, "alg");
    cbor_enc_int(&e, COSE_ALG_ES256);
    cbor_enc_tstr(&e, "sig");
    cbor_enc_bstr(&e, der_sig, der_len);
    cbor_enc_tstr(&e, "x5c");
    cbor_enc_array(&e, 1U);
    cbor_enc_bstr(&e, u2f_attest_cert, sizeof(u2f_attest_cert));

    if (e.err) {
        return write_status(resp, CTAP2_ERR_OTHER);
    }
    return (uint16_t)(1U + e.len);
}

/*---------------------------------------------------------------------------
 * 0x02: authenticatorGetAssertion
 *---------------------------------------------------------------------------*/
static uint16_t handle_get_assertion(uint8_t const *payload, uint16_t payload_len,
                                     uint8_t *resp, uint16_t resp_max)
{
    if (!u2f_is_ready()) {
        return write_status(resp, CTAP2_ERR_OTHER);
    }

    cbor_dec_t d;
    cbor_dec_init(&d, payload, payload_len);

    size_t top_len = 0U;
    if (!cbor_dec_map(&d, &top_len)) {
        return write_status(resp, CTAP2_ERR_INVALID_CBOR);
    }

    char const *rp_id         = NULL;
    size_t rp_id_len          = 0U;
    uint8_t const *cdh        = NULL;
    size_t cdh_len            = 0U;
    uint8_t const *allow_ptr  = NULL;
    size_t allow_bytes        = 0U;
    size_t allow_count        = 0U;
    bool opt_up               = true;
    bool opt_uv               = false;
    uint8_t const *pin_param  = NULL;
    size_t pin_param_len      = 0U;
    uint64_t pin_proto        = 1U;
    bool has_pin_param        = false;

    for (size_t i = 0U; i < top_len; ++i) {
        uint64_t key = 0U;
        if (!cbor_dec_uint(&d, &key)) {
            return write_status(resp, CTAP2_ERR_INVALID_CBOR);
        }

        switch (key) {
        case 1U: /* rpId */
            if (!cbor_dec_tstr(&d, &rp_id, &rp_id_len)) {
                return write_status(resp, CTAP2_ERR_INVALID_CBOR);
            }
            break;

        case 2U: /* clientDataHash */
            if (!cbor_dec_bstr(&d, &cdh, &cdh_len)) {
                return write_status(resp, CTAP2_ERR_INVALID_CBOR);
            }
            break;

        case 3U: { /* allowList */
            if (!cbor_dec_array(&d, &allow_count)) {
                return write_status(resp, CTAP2_ERR_INVALID_CBOR);
            }
            size_t items_start = d.pos;
            for (size_t j = 0U; j < allow_count; ++j) {
                if (!cbor_dec_skip(&d)) {
                    return write_status(resp, CTAP2_ERR_INVALID_CBOR);
                }
            }
            allow_ptr   = &d.buf[items_start];
            allow_bytes = d.pos - items_start;
            break;
        }

        case 5U: { /* options */
            size_t olen = 0U;
            if (!cbor_dec_map(&d, &olen)) {
                return write_status(resp, CTAP2_ERR_INVALID_CBOR);
            }
            for (size_t j = 0U; j < olen; ++j) {
                char const *ok = NULL;
                size_t oklen   = 0U;
                bool oval      = false;
                if (!cbor_dec_tstr(&d, &ok, &oklen) || !cbor_dec_bool(&d, &oval)) {
                    return write_status(resp, CTAP2_ERR_INVALID_CBOR);
                }
                if (tstr_eq(ok, oklen, "up")) {
                    opt_up = oval;
                } else if (tstr_eq(ok, oklen, "uv")) {
                    opt_uv = oval;
                }
            }
            break;
        }

        case 6U: /* pinUvAuthParam */
            if (!cbor_dec_bstr(&d, &pin_param, &pin_param_len)) {
                return write_status(resp, CTAP2_ERR_INVALID_CBOR);
            }
            has_pin_param = true;
            break;

        case 7U: /* pinUvAuthProtocol */
            if (!cbor_dec_uint(&d, &pin_proto)) {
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

    if (rp_id == NULL || rp_id_len == 0U || cdh == NULL) {
        return write_status(resp, CTAP2_ERR_MISSING_PARAMETER);
    }
    if (cdh_len != CRYPTO_SHA256_SIZE) {
        return write_status(resp, CTAP2_ERR_INVALID_LENGTH);
    }
    if (opt_uv) {
        return write_status(resp, CTAP2_ERR_INVALID_OPTION);
    }

    bool uv_verified = false;
    if (has_pin_param) {
        if (pin_proto != 1U || !pin_is_set()) {
            return write_status(resp, CTAP2_ERR_PIN_INVALID);
        }
        if (pin_param_len == 0U ||
            !pin_verify_auth_param(cdh, cdh_len, pin_param, pin_param_len)) {
            return write_status(resp, CTAP2_ERR_PIN_AUTH_INVALID);
        }
        uv_verified = true;
    }

    uint8_t rp_id_hash[CRYPTO_SHA256_SIZE];
    crypto_sha256((uint8_t const *)rp_id, rp_id_len, rp_id_hash);

    /* Find matching credential in allowList, or fall back to resident key store */
    uint8_t priv[CRYPTO_P256_PRIV_SIZE];
    uint8_t matched_kh[U2F_KEY_HANDLE_SIZE];
    rk_entry_t rk_match;
    bool from_rk = false;
    bool found   = false;

    if (allow_count > 0U && allow_ptr != NULL) {
        cbor_dec_t ad;
        cbor_dec_init(&ad, allow_ptr, allow_bytes);
        for (size_t j = 0U; j < allow_count; ++j) {
            uint8_t const *id = NULL;
            size_t id_len     = 0U;
            if (!parse_cred_desc_id(&ad, &id, &id_len)) {
                crypto_memzero(priv, sizeof(priv));
                return write_status(resp, CTAP2_ERR_INVALID_CBOR);
            }
            if (id != NULL && id_len == U2F_KEY_HANDLE_SIZE &&
                u2f_unwrap_key_handle(rp_id_hash, id, priv)) {
                memcpy(matched_kh, id, U2F_KEY_HANDLE_SIZE);
                found = true;
                break;
            }
        }
    } else if (rk_find_by_rp(rp_id_hash, &rk_match)) {
        if (u2f_unwrap_key_handle(rp_id_hash, rk_match.cred_id, priv)) {
            memcpy(matched_kh, rk_match.cred_id, U2F_KEY_HANDLE_SIZE);
            from_rk = true;
            found   = true;
        }
    }

    if (!found) {
        crypto_memzero(priv, sizeof(priv));
        return write_status(resp, CTAP2_ERR_NO_CREDENTIALS);
    }

    /* Require PIN/UV before disclosing or asserting a PIN-protected passkey */
    if (from_rk && pin_is_set() && !uv_verified) {
        crypto_memzero(priv, sizeof(priv));
        return write_status(resp, CTAP2_ERR_PUAT_REQUIRED);
    }

    if (opt_up) {
        if (!ctaphid_wait_for_up(U2F_UP_TIMEOUT_MS)) {
            crypto_memzero(priv, sizeof(priv));
            return write_status(resp, CTAP2_ERR_OPERATION_DENIED);
        }
    }

    crypto_rng_mix(cdh, cdh_len);

    uint32_t counter = 0U;
    if (!storage_increment_counter(&counter)) {
        crypto_memzero(priv, sizeof(priv));
        return write_status(resp, CTAP2_ERR_OTHER);
    }

    uint8_t auth_data[37U];
    memcpy(&auth_data[0], rp_id_hash, 32U);
    auth_data[32] = (uint8_t)((opt_up ? 0x01U : 0x00U) | (uv_verified ? 0x04U : 0x00U));
    auth_data[33] = (uint8_t)((counter >> 24) & 0xFFU);
    auth_data[34] = (uint8_t)((counter >> 16) & 0xFFU);
    auth_data[35] = (uint8_t)((counter >> 8) & 0xFFU);
    auth_data[36] = (uint8_t)(counter & 0xFFU);

    uint8_t sig_hash[CRYPTO_SHA256_SIZE];
    crypto_sha256_ctx_t sctx;
    crypto_sha256_init(&sctx);
    crypto_sha256_update(&sctx, auth_data, sizeof(auth_data));
    crypto_sha256_update(&sctx, cdh, cdh_len);
    crypto_sha256_final(&sctx, sig_hash);
    crypto_memzero(&sctx, sizeof(sctx));

    uint8_t raw_sig[CRYPTO_P256_SIG_SIZE];
    bool signed_ok = crypto_p256_sign(priv, sig_hash, raw_sig);
    crypto_memzero(priv, sizeof(priv));
    if (!signed_ok) {
        return write_status(resp, CTAP2_ERR_OTHER);
    }

    uint8_t der_sig[72];
    size_t der_len = crypto_sig_to_der(raw_sig, der_sig);

    cbor_enc_t e;
    resp[0] = CTAP2_OK;
    cbor_enc_init(&e, &resp[1], (size_t)(resp_max - 1U));

    cbor_enc_map(&e, from_rk ? 4U : 3U);
    cbor_enc_uint(&e, 1U);                         /* credential */
    cbor_enc_map(&e, 2U);
    cbor_enc_tstr(&e, "id");
    cbor_enc_bstr(&e, matched_kh, U2F_KEY_HANDLE_SIZE);
    cbor_enc_tstr(&e, "type");
    cbor_enc_tstr(&e, "public-key");

    cbor_enc_uint(&e, 2U);                         /* authData */
    cbor_enc_bstr(&e, auth_data, sizeof(auth_data));

    cbor_enc_uint(&e, 3U);                         /* signature */
    cbor_enc_bstr(&e, der_sig, der_len);

    if (from_rk) {
        cbor_enc_uint(&e, 4U);                     /* user (for discoverable assertion) */
        size_t ufields = (rk_match.user_name_len > 0U) ? 2U : 1U;
        cbor_enc_map(&e, ufields);
        cbor_enc_tstr(&e, "id");
        cbor_enc_bstr(&e, rk_match.user_id, rk_match.user_id_len);
        if (rk_match.user_name_len > 0U) {
            cbor_enc_tstr(&e, "name");
            cbor_enc_tstr_n(&e, (char const *)rk_match.user_name, rk_match.user_name_len);
        }
    }

    if (e.err) {
        return write_status(resp, CTAP2_ERR_OTHER);
    }
    return (uint16_t)(1U + e.len);
}

/*---------------------------------------------------------------------------
 * CTAPHID_CBOR entry point (overrides weak stub in ctaphid.c)
 *---------------------------------------------------------------------------*/
uint16_t ctaphid_handle_cbor(uint8_t const *req, uint16_t req_len,
                             uint8_t *resp, uint16_t resp_max)
{
    if (req == NULL || resp == NULL || resp_max < 1U) {
        return 0U;
    }
    if (req_len < 1U) {
        return write_status(resp, CTAP2_ERR_INVALID_LENGTH);
    }

    uint8_t cmd = req[0];
    uint8_t const *payload = (req_len > 1U) ? &req[1] : NULL;
    uint16_t payload_len   = (uint16_t)(req_len - 1U);

    switch (cmd) {
    case CTAP2_CMD_GET_INFO:
        return handle_get_info(resp, resp_max);

    case CTAP2_CMD_MAKE_CREDENTIAL:
        return handle_make_credential(payload, payload_len, resp, resp_max);

    case CTAP2_CMD_GET_ASSERTION:
        return handle_get_assertion(payload, payload_len, resp, resp_max);

    case CTAP2_CMD_CLIENT_PIN:
        return pin_handle_cbor(payload, payload_len, resp, resp_max);

    default:
        return write_status(resp, CTAP2_ERR_INVALID_COMMAND);
    }
}
