#ifndef KEYLET_CTAPHID_H
#define KEYLET_CTAPHID_H

#include <stdbool.h>
#include <stdint.h>

/* Packet layout constants (FIDO CTAPHID / U2FHID) */
#define CTAPHID_PACKET_SIZE         64U
#define CTAPHID_INIT_DATA_SIZE      57U   /* 64 - 4(CID) - 1(CMD) - 2(BCNT) */
#define CTAPHID_CONT_DATA_SIZE      59U   /* 64 - 4(CID) - 1(SEQ) */
#define CTAPHID_MAX_PAYLOAD_SIZE    1280U
#define CTAPHID_TYPE_INIT           0x80U

/* Special channel IDs */
#define CTAPHID_CID_BROADCAST       0xFFFFFFFFU

/* CTAPHID commands (bit 7 cleared) */
#define CTAPHID_PING                0x01U
#define CTAPHID_MSG                 0x03U
#define CTAPHID_LOCK                0x04U
#define CTAPHID_INIT                0x06U
#define CTAPHID_WINK                0x08U
#define CTAPHID_CBOR                0x10U
#define CTAPHID_KEEPALIVE           0x3BU
#define CTAPHID_ERROR               0x3FU

/* CTAPHID_INIT capabilities */
#define CTAPHID_CAP_WINK            0x01U
#define CTAPHID_CAP_CBOR            0x04U
#define CTAPHID_CAP_NMSG            0x08U

/* CTAPHID_ERROR codes */
#define CTAPHID_ERR_INVALID_CMD     0x01U
#define CTAPHID_ERR_INVALID_PAR     0x02U
#define CTAPHID_ERR_INVALID_LEN     0x03U
#define CTAPHID_ERR_INVALID_SEQ     0x04U
#define CTAPHID_ERR_MSG_TIMEOUT     0x05U
#define CTAPHID_ERR_CHANNEL_BUSY    0x06U
#define CTAPHID_ERR_INVALID_CID     0x0BU
#define CTAPHID_ERR_OTHER           0x7FU

/* CTAPHID_KEEPALIVE status codes */
#define CTAPHID_STATUS_PROCESSING   0x01U
#define CTAPHID_STATUS_UPNEEDED     0x02U

/* Multi-packet RX timeout (ms) */
#define CTAPHID_RX_TIMEOUT_MS       500U

/* Initialize CTAPHID framing state. */
void ctaphid_init(void);

/* Call from main loop to handle timeouts, TX pumping, and WINK LED timing. */
void ctaphid_task(void);

/* Feed one 64-byte HID OUT packet received from TinyUSB. */
void ctaphid_rx_packet(uint8_t const *packet, uint16_t len);

/* Call from tud_hid_report_complete_cb() when an IN report finishes. */
void ctaphid_tx_complete(void);

/* Returns true while a CTAPHID_WINK visual blink sequence is active. */
bool ctaphid_is_winking(void);

/*
 * Wait for a physical PA0 button tap while pumping USB and sending
 * CTAPHID_KEEPALIVE (UPNEEDED) every 100 ms. Returns true if tapped before
 * timeout_ms expires, false on timeout.
 */
bool ctaphid_wait_for_up(uint32_t timeout_ms);

/*
 * Application hook for CTAPHID_MSG (U2F APDU) payloads.
 * Returns response length written to `resp` (max `resp_max`), or 0 on error.
 * Default weak implementation returns SW_INS_NOT_SUPPORTED (0x6D00).
 */
uint16_t ctaphid_handle_msg(uint8_t const *req, uint16_t req_len,
                            uint8_t *resp, uint16_t resp_max);

/*
 * Application hook for CTAPHID_CBOR (CTAP2) payloads.
 * Returns response length written to `resp` (max `resp_max`), or 0 on error.
 * Default weak implementation returns CTAP2_ERR_INVALID_COMMAND (0x01).
 */
uint16_t ctaphid_handle_cbor(uint8_t const *req, uint16_t req_len,
                             uint8_t *resp, uint16_t resp_max);

#endif /* KEYLET_CTAPHID_H */
