#ifndef KEYLET_U2F_H
#define KEYLET_U2F_H

#include <stdbool.h>
#include <stdint.h>
#include "crypto.h"

/* U2F (CTAP1) APDU instruction codes */
#define U2F_INS_REGISTER            0x01U
#define U2F_INS_AUTHENTICATE        0x02U
#define U2F_INS_VERSION             0x03U

/* U2F_AUTHENTICATE P1 control byte */
#define U2F_AUTH_CHECK_ONLY         0x07U
#define U2F_AUTH_ENFORCE_UP         0x03U
#define U2F_AUTH_DONT_ENFORCE_UP    0x08U

/* U2F parameter sizes */
#define U2F_CHALLENGE_SIZE          32U
#define U2F_APP_PARAM_SIZE          32U
#define U2F_KEY_HANDLE_SIZE         64U   /* 32B AES-128-CBC(priv) + 32B HMAC-SHA256 */
#define U2F_UP_TIMEOUT_MS           15000U

/* ISO 7816-4 / U2F status words */
#define U2F_SW_NO_ERROR             0x9000U
#define U2F_SW_CONDITIONS_NOT_SAT   0x6985U
#define U2F_SW_WRONG_DATA           0x6A80U
#define U2F_SW_WRONG_LENGTH         0x6700U
#define U2F_SW_CLA_NOT_SUPPORTED    0x6E00U
#define U2F_SW_INS_NOT_SUPPORTED    0x6D00U

/* Fail-closed readiness gate: call after storage_init() and crypto_self_test(). */
void u2f_set_ready(bool ready);
bool u2f_is_ready(void);

/* Shared stateless key-handle wrap/unwrap (reused by CTAP2). */
void u2f_wrap_key_handle(uint8_t const app_param[U2F_APP_PARAM_SIZE],
                         uint8_t const priv[CRYPTO_P256_PRIV_SIZE],
                         uint8_t kh[U2F_KEY_HANDLE_SIZE]);
bool u2f_unwrap_key_handle(uint8_t const app_param[U2F_APP_PARAM_SIZE],
                           uint8_t const kh[U2F_KEY_HANDLE_SIZE],
                           uint8_t priv[CRYPTO_P256_PRIV_SIZE]);

#endif /* KEYLET_U2F_H */
