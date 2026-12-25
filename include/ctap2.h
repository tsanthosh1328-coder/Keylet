#ifndef KEYLET_CTAP2_H
#define KEYLET_CTAP2_H

/* CTAP2 command bytes (first byte of CTAPHID_CBOR payload) */
#define CTAP2_CMD_MAKE_CREDENTIAL       0x01U
#define CTAP2_CMD_GET_ASSERTION         0x02U
#define CTAP2_CMD_GET_INFO              0x04U
#define CTAP2_CMD_CLIENT_PIN            0x06U

/* CTAP2 status / error codes */
#define CTAP2_OK                        0x00U
#define CTAP2_ERR_INVALID_COMMAND       0x01U
#define CTAP2_ERR_INVALID_PARAMETER     0x02U
#define CTAP2_ERR_INVALID_LENGTH        0x03U
#define CTAP2_ERR_MISSING_PARAMETER     0x0DU
#define CTAP2_ERR_INVALID_CBOR          0x12U
#define CTAP2_ERR_CREDENTIAL_EXCLUDED   0x19U
#define CTAP2_ERR_UNSUPPORTED_ALGORITHM 0x26U
#define CTAP2_ERR_OPERATION_DENIED      0x27U
#define CTAP2_ERR_KEY_STORE_FULL        0x28U
#define CTAP2_ERR_UNSUPPORTED_OPTION    0x2BU
#define CTAP2_ERR_INVALID_OPTION        0x2CU
#define CTAP2_ERR_NO_CREDENTIALS        0x2EU
#define CTAP2_ERR_NOT_ALLOWED           0x30U
#define CTAP2_ERR_PIN_INVALID           0x31U
#define CTAP2_ERR_PIN_BLOCKED           0x32U
#define CTAP2_ERR_PIN_AUTH_INVALID      0x33U
#define CTAP2_ERR_PIN_NOT_SET           0x35U
#define CTAP2_ERR_PUAT_REQUIRED         0x36U
#define CTAP2_ERR_PIN_POLICY_VIOLATION  0x37U
#define CTAP2_ERR_OTHER                 0x7FU

/* COSE algorithm IDs */
#define COSE_ALG_ES256                  (-7)
#define COSE_ALG_ECDH_ES_HKDF_256       (-25)

#endif /* KEYLET_CTAP2_H */
