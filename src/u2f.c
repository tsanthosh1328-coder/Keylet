#include "u2f.h"
#include "ctaphid.h"

#include <string.h>

static uint16_t write_sw(uint8_t *resp, uint16_t sw)
{
    resp[0] = (uint8_t)((sw >> 8) & 0xFFU);
    resp[1] = (uint8_t)(sw & 0xFFU);
    return 2U;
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

    if (cla != 0x00U) {
        return write_sw(resp, U2F_SW_CLA_NOT_SUPPORTED);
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
    case U2F_INS_AUTHENTICATE:
    default:
        /* Implemented in Milestone 4 */
        return write_sw(resp, U2F_SW_INS_NOT_SUPPORTED);
    }
}
