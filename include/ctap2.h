#ifndef KEYLET_CTAP2_H
#define KEYLET_CTAP2_H

/* CTAP2 command bytes (first byte of CTAPHID_CBOR payload) */
#define CTAP2_CMD_MAKE_CREDENTIAL       0x01U
#define CTAP2_CMD_GET_ASSERTION         0x02U
#define CTAP2_CMD_GET_INFO              0x04U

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
#define CTAP2_ERR_UNSUPPORTED_OPTION    0x2BU
#define CTAP2_ERR_INVALID_OPTION        0x2CU
#define CTAP2_ERR_NO_CREDENTIALS        0x2EU
#define CTAP2_ERR_OTHER                 0x7FU

/* COSE algorithm ID */
#define COSE_ALG_ES256                  (-7)

#endif /* KEYLET_CTAP2_H */
