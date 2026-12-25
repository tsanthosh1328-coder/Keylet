#ifndef KEYLET_U2F_H
#define KEYLET_U2F_H

#include <stdint.h>

/* U2F (CTAP1) APDU instruction codes */
#define U2F_INS_REGISTER            0x01U
#define U2F_INS_AUTHENTICATE        0x02U
#define U2F_INS_VERSION             0x03U

/* ISO 7816-4 / U2F status words */
#define U2F_SW_NO_ERROR             0x9000U
#define U2F_SW_CONDITIONS_NOT_SAT   0x6985U
#define U2F_SW_WRONG_DATA           0x6A80U
#define U2F_SW_WRONG_LENGTH         0x6700U
#define U2F_SW_CLA_NOT_SUPPORTED    0x6E00U
#define U2F_SW_INS_NOT_SUPPORTED    0x6D00U

#endif /* KEYLET_U2F_H */
