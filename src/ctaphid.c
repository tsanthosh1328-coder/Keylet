#include "ctaphid.h"
#include "board.h"
#include "tusb.h"

#include <stdarg.h>
#include <stdio.h>
#include <string.h>

/*---------------------------------------------------------------------------
 * Debug logging over CDC (safe no-op when no terminal is connected)
 *---------------------------------------------------------------------------*/
static void dbg_log(char const *msg)
{
    if (!tud_cdc_connected()) {
        return;
    }
    tud_cdc_write(msg, strlen(msg));
    tud_cdc_write_flush();
}

__attribute__((format(printf, 1, 2)))
static void dbg_logf(char const *fmt, ...)
{
    if (!tud_cdc_connected()) {
        return;
    }
    char buf[96];
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    if (n > 0) {
        size_t len = ((size_t)n < sizeof(buf)) ? (size_t)n : (sizeof(buf) - 1U);
        tud_cdc_write(buf, len);
        tud_cdc_write_flush();
    }
}

/*---------------------------------------------------------------------------
 * Internal state
 *---------------------------------------------------------------------------*/
typedef enum {
    RX_IDLE = 0,
    RX_CONT,
    RX_READY
} rx_state_t;

static struct {
    rx_state_t state;
    uint32_t   cid;
    uint8_t    cmd;
    uint16_t   expected_len;
    uint16_t   received_len;
    uint8_t    next_seq;
    uint32_t   start_ms;
    uint8_t    buf[CTAPHID_MAX_PAYLOAD_SIZE];
} rx;

static struct {
    bool     active;
    bool     in_flight;
    bool     is_first;
    uint32_t cid;
    uint8_t  cmd;
    uint16_t total_len;
    uint16_t sent_len;
    uint8_t  seq;
    uint8_t  buf[CTAPHID_MAX_PAYLOAD_SIZE];
} tx;

static uint32_t next_cid = 0x00000001U;
static uint32_t active_cid = 0U;
static uint8_t  active_cmd = 0U;

/* WINK LED sequence state */
static bool     wink_active   = false;
static uint32_t wink_end_ms   = 0U;
static uint32_t wink_toggle_ms = 0U;

/*---------------------------------------------------------------------------
 * Helpers
 *---------------------------------------------------------------------------*/
static uint32_t read_cid(uint8_t const *p)
{
    return ((uint32_t)p[0])       |
           ((uint32_t)p[1] << 8)  |
           ((uint32_t)p[2] << 16) |
           ((uint32_t)p[3] << 24);
}

static void write_cid(uint8_t *p, uint32_t cid)
{
    p[0] = (uint8_t)(cid & 0xFFU);
    p[1] = (uint8_t)((cid >> 8) & 0xFFU);
    p[2] = (uint8_t)((cid >> 16) & 0xFFU);
    p[3] = (uint8_t)((cid >> 24) & 0xFFU);
}

static uint32_t alloc_cid(void)
{
    uint32_t cid = next_cid++;
    if (next_cid == 0U || next_cid == CTAPHID_CID_BROADCAST) {
        next_cid = 1U;
    }
    return cid;
}

static void rx_reset(void)
{
    rx.state        = RX_IDLE;
    rx.cid          = 0U;
    rx.cmd          = 0U;
    rx.expected_len = 0U;
    rx.received_len = 0U;
    rx.next_seq     = 0U;
    rx.start_ms     = 0U;
}

static void tx_try_send_packet(void)
{
    if (!tx.active || tx.in_flight || !tud_hid_ready()) {
        return;
    }

    uint8_t pkt[CTAPHID_PACKET_SIZE];
    memset(pkt, 0, sizeof(pkt));
    write_cid(pkt, tx.cid);

    uint16_t remaining = (uint16_t)(tx.total_len - tx.sent_len);
    uint16_t chunk;

    if (tx.is_first) {
        pkt[4] = (uint8_t)(tx.cmd | CTAPHID_TYPE_INIT);
        pkt[5] = (uint8_t)((tx.total_len >> 8) & 0xFFU);
        pkt[6] = (uint8_t)(tx.total_len & 0xFFU);
        chunk  = (remaining > CTAPHID_INIT_DATA_SIZE)
                     ? CTAPHID_INIT_DATA_SIZE
                     : remaining;
        if (chunk > 0U) {
            memcpy(&pkt[7], &tx.buf[tx.sent_len], chunk);
        }
        tx.is_first = false;
    } else {
        pkt[4] = (uint8_t)(tx.seq++ & 0x7FU);
        chunk  = (remaining > CTAPHID_CONT_DATA_SIZE)
                     ? CTAPHID_CONT_DATA_SIZE
                     : remaining;
        if (chunk > 0U) {
            memcpy(&pkt[5], &tx.buf[tx.sent_len], chunk);
        }
    }

    if (tud_hid_report(0, pkt, sizeof(pkt))) {
        tx.sent_len = (uint16_t)(tx.sent_len + chunk);
        tx.in_flight = true;
    }
}

static bool tx_start(uint32_t cid, uint8_t cmd,
                     uint8_t const *payload, uint16_t len)
{
    if (tx.active || len > CTAPHID_MAX_PAYLOAD_SIZE) {
        return false;
    }
    tx.active    = true;
    tx.in_flight = false;
    tx.is_first  = true;
    tx.cid       = cid;
    tx.cmd       = cmd;
    tx.total_len = len;
    tx.sent_len  = 0U;
    tx.seq       = 0U;
    if (len > 0U && payload != NULL) {
        memcpy(tx.buf, payload, len);
    }
    tx_try_send_packet();
    return true;
}

static void send_error(uint32_t cid, uint8_t err)
{
    dbg_logf("CTAPHID ERR cid=0x%08lx code=0x%02x\r\n",
             (unsigned long)cid, (unsigned)err);
    (void)tx_start(cid, CTAPHID_ERROR, &err, 1U);
}

/*---------------------------------------------------------------------------
 * Command handlers
 *---------------------------------------------------------------------------*/
static void dispatch_message(void)
{
    uint32_t cid = rx.cid;
    uint8_t  cmd = rx.cmd;
    uint16_t len = rx.expected_len;

    dbg_logf("CTAPHID RX  cid=0x%08lx cmd=0x%02x len=%u\r\n",
             (unsigned long)cid, (unsigned)cmd, (unsigned)len);

    switch (cmd) {
    case CTAPHID_INIT: {
        if (len != 8U) {
            send_error(cid, CTAPHID_ERR_INVALID_LEN);
            break;
        }
        uint8_t resp[17];
        memcpy(&resp[0], rx.buf, 8U);            /* Echo 8-byte nonce */
        uint32_t new_cid = (cid == CTAPHID_CID_BROADCAST) ? alloc_cid() : cid;
        write_cid(&resp[8], new_cid);
        resp[12] = 2U;                           /* CTAPHID protocol version */
        resp[13] = 1U;                           /* Device version major */
        resp[14] = 0U;                           /* Device version minor */
        resp[15] = 0U;                           /* Device version build */
        resp[16] = (uint8_t)(CTAPHID_CAP_WINK | CTAPHID_CAP_CBOR); /* WINK + CBOR + MSG */
        dbg_logf("CTAPHID INIT -> cid=0x%08lx cap=0x%02x len=%u\r\n",
                 (unsigned long)new_cid, (unsigned)resp[16], (unsigned)sizeof(resp));
        tx_start(cid, CTAPHID_INIT, resp, sizeof(resp));
        break;
    }

    case CTAPHID_PING:
        if (cid == CTAPHID_CID_BROADCAST) {
            send_error(cid, CTAPHID_ERR_INVALID_CID);
            break;
        }
        tx_start(cid, CTAPHID_PING, rx.buf, len);
        break;

    case CTAPHID_WINK:
        if (cid == CTAPHID_CID_BROADCAST) {
            send_error(cid, CTAPHID_ERR_INVALID_CID);
            break;
        }
        if (len != 0U) {
            send_error(cid, CTAPHID_ERR_INVALID_LEN);
            break;
        }
        wink_active    = true;
        wink_end_ms    = HAL_GetTick() + 1000U;
        wink_toggle_ms = HAL_GetTick();
        LED_ON();
        dbg_log("CTAPHID WINK\r\n");
        tx_start(cid, CTAPHID_WINK, NULL, 0U);
        break;

    case CTAPHID_MSG: {
        if (cid == CTAPHID_CID_BROADCAST) {
            send_error(cid, CTAPHID_ERR_INVALID_CID);
            break;
        }
        active_cid = cid;
        active_cmd = CTAPHID_MSG;
        static uint8_t msg_resp[CTAPHID_MAX_PAYLOAD_SIZE];
        uint16_t resp_len = ctaphid_handle_msg(rx.buf, len,
                                               msg_resp, sizeof(msg_resp));
        active_cid = 0U;
        active_cmd = 0U;
        if (resp_len == 0U || resp_len > CTAPHID_MAX_PAYLOAD_SIZE) {
            send_error(cid, CTAPHID_ERR_OTHER);
        } else {
            uint32_t sw = (resp_len >= 2U)
                              ? (((uint32_t)msg_resp[resp_len - 2U] << 8) | msg_resp[resp_len - 1U])
                              : 0U;
            dbg_logf("CTAPHID TX  cid=0x%08lx len=%u sw=0x%04lx\r\n",
                     (unsigned long)cid, (unsigned)resp_len, (unsigned long)sw);
            if (!tx_start(cid, CTAPHID_MSG, msg_resp, resp_len)) {
                send_error(cid, CTAPHID_ERR_OTHER);
            }
        }
        break;
    }

    case CTAPHID_CBOR: {
        if (cid == CTAPHID_CID_BROADCAST) {
            send_error(cid, CTAPHID_ERR_INVALID_CID);
            break;
        }
        active_cid = cid;
        active_cmd = CTAPHID_CBOR;
        static uint8_t cbor_resp[CTAPHID_MAX_PAYLOAD_SIZE];
        uint16_t resp_len = ctaphid_handle_cbor(rx.buf, len,
                                                cbor_resp, sizeof(cbor_resp));
        active_cid = 0U;
        active_cmd = 0U;
        if (resp_len == 0U || resp_len > CTAPHID_MAX_PAYLOAD_SIZE) {
            send_error(cid, CTAPHID_ERR_OTHER);
        } else {
            dbg_logf("CTAP2   TX  cid=0x%08lx len=%u st=0x%02x\r\n",
                     (unsigned long)cid, (unsigned)resp_len, (unsigned)cbor_resp[0]);
            if (!tx_start(cid, CTAPHID_CBOR, cbor_resp, resp_len)) {
                send_error(cid, CTAPHID_ERR_OTHER);
            }
        }
        break;
    }

    default:
        send_error(cid, CTAPHID_ERR_INVALID_CMD);
        break;
    }

    rx_reset();
}

/*---------------------------------------------------------------------------
 * Default weak U2F APDU handler (replaced in Milestone 3 by src/u2f.c)
 *---------------------------------------------------------------------------*/
__attribute__((weak))
uint16_t ctaphid_handle_msg(uint8_t const *req, uint16_t req_len,
                            uint8_t *resp, uint16_t resp_max)
{
    (void)req;
    (void)req_len;
    if (resp_max < 2U) {
        return 0U;
    }
    /* ISO 7816-4 SW_INS_NOT_SUPPORTED (0x6D00) until Milestone 3 */
    resp[0] = 0x6DU;
    resp[1] = 0x00U;
    return 2U;
}

__attribute__((weak))
uint16_t ctaphid_handle_cbor(uint8_t const *req, uint16_t req_len,
                             uint8_t *resp, uint16_t resp_max)
{
    (void)req;
    (void)req_len;
    if (resp_max < 1U) {
        return 0U;
    }
    resp[0] = 0x01U; /* CTAP2_ERR_INVALID_COMMAND */
    return 1U;
}

/*---------------------------------------------------------------------------
 * Public API
 *---------------------------------------------------------------------------*/
void ctaphid_init(void)
{
    rx_reset();
    memset(&tx, 0, sizeof(tx));
    next_cid    = 0x00000001U;
    active_cid  = 0U;
    active_cmd  = 0U;
    wink_active = false;
}

void ctaphid_rx_packet(uint8_t const *packet, uint16_t len)
{
    if (packet == NULL || len < CTAPHID_PACKET_SIZE) {
        return;
    }

    uint32_t cid = read_cid(packet);
    if (cid == 0U) {
        send_error(cid, CTAPHID_ERR_INVALID_CID);
        return;
    }

    /* Reject concurrent packets while dispatching or awaiting dispatch */
    if (active_cid != 0U || rx.state == RX_READY) {
        send_error(cid, CTAPHID_ERR_CHANNEL_BUSY);
        return;
    }

    bool is_init = (packet[4] & CTAPHID_TYPE_INIT) != 0U;

    if (is_init) {
        uint8_t  cmd  = (uint8_t)(packet[4] & 0x7FU);
        uint16_t bcnt = (uint16_t)(((uint16_t)packet[5] << 8) | packet[6]);

        /* Ignore packets while another channel owns an active transaction */
        if (rx.state == RX_CONT && cid != rx.cid) {
            send_error(cid, CTAPHID_ERR_CHANNEL_BUSY);
            return;
        }

        /* CTAPHID_INIT on the active channel aborts/resyncs the transaction */
        if (rx.state == RX_CONT && cid == rx.cid && cmd == CTAPHID_INIT) {
            rx_reset();
        } else if (rx.state == RX_CONT && cid == rx.cid) {
            send_error(cid, CTAPHID_ERR_INVALID_SEQ);
            rx_reset();
            return;
        }

        if (bcnt > CTAPHID_MAX_PAYLOAD_SIZE) {
            send_error(cid, CTAPHID_ERR_INVALID_LEN);
            return;
        }

        rx.cid          = cid;
        rx.cmd          = cmd;
        rx.expected_len = bcnt;
        rx.received_len = 0U;
        rx.next_seq     = 0U;
        rx.start_ms     = HAL_GetTick();

        uint16_t copy = (bcnt > CTAPHID_INIT_DATA_SIZE)
                            ? CTAPHID_INIT_DATA_SIZE
                            : bcnt;
        if (copy > 0U) {
            memcpy(rx.buf, &packet[7], copy);
        }
        rx.received_len = copy;

        if (rx.received_len >= rx.expected_len) {
            rx.state = RX_READY;
        } else {
            rx.state = RX_CONT;
        }
    } else {
        /* Continuation packet */
        uint8_t seq = packet[4];

        if (rx.state != RX_CONT || cid != rx.cid) {
            /* Unexpected continuation packet: drop silently per spec if idle */
            if (rx.state == RX_CONT && cid != rx.cid) {
                send_error(cid, CTAPHID_ERR_CHANNEL_BUSY);
            }
            return;
        }

        if (seq != rx.next_seq) {
            send_error(cid, CTAPHID_ERR_INVALID_SEQ);
            rx_reset();
            return;
        }

        uint16_t remaining = (uint16_t)(rx.expected_len - rx.received_len);
        uint16_t copy = (remaining > CTAPHID_CONT_DATA_SIZE)
                            ? CTAPHID_CONT_DATA_SIZE
                            : remaining;
        if (copy > 0U) {
            memcpy(&rx.buf[rx.received_len], &packet[5], copy);
        }
        rx.received_len = (uint16_t)(rx.received_len + copy);
        rx.next_seq++;

        if (rx.received_len >= rx.expected_len) {
            rx.state = RX_READY;
        }
    }
}

void ctaphid_tx_complete(void)
{
    if (!tx.active) {
        return;
    }
    tx.in_flight = false;
    if (tx.sent_len >= tx.total_len) {
        tx.active = false;
    } else {
        tx_try_send_packet();
    }
}

bool ctaphid_is_winking(void)
{
    return wink_active;
}

bool ctaphid_wait_for_up(uint32_t timeout_ms)
{
    uint32_t start     = HAL_GetTick();
    uint32_t last_ka   = start;
    uint32_t last_led  = start;
    bool     confirmed = false;

    dbg_log("U2F waiting for PA0 tap...\r\n");
    LED_ON();

    while ((HAL_GetTick() - start) < timeout_ms) {
        tud_task();
        /* Feed independent watchdog while waiting on user tap */
        IWDG->KR = 0xAAAAU;
        uint32_t now = HAL_GetTick();

        /* Blink PC13 briskly to prompt user tap */
        if ((now - last_led) >= 120U) {
            last_led = now;
            LED_TOGGLE();
        }

        /*
         * Send CTAPHID_KEEPALIVE(UPNEEDED) every 100 ms during CTAP2
         * (CTAPHID_CBOR) requests only. Omitted on CTAP1 U2F (CTAPHID_MSG)
         * because Chromium/Brave drops the subsequent MSG response.
         */
        if (active_cmd == CTAPHID_CBOR && active_cid != 0U &&
            tud_hid_ready() && (now - last_ka) >= 100U) {
            last_ka = now;
            uint8_t pkt[CTAPHID_PACKET_SIZE];
            memset(pkt, 0, sizeof(pkt));
            write_cid(pkt, active_cid);
            pkt[4] = (uint8_t)(CTAPHID_KEEPALIVE | CTAPHID_TYPE_INIT);
            pkt[5] = 0x00U;
            pkt[6] = 0x01U;
            pkt[7] = CTAPHID_STATUS_UPNEEDED;
            (void)tud_hid_report(0, pkt, sizeof(pkt));
        }

        if (BTN_PRESSED()) {
            /* Brief debounce */
            uint32_t db_start = HAL_GetTick();
            while ((HAL_GetTick() - db_start) < 25U) {
                tud_task();
            }
            if (BTN_PRESSED()) {
                confirmed = true;
                break;
            }
        }
    }

    LED_OFF();
    if (confirmed) {
        dbg_log("U2F PA0 tap confirmed\r\n");
    } else {
        dbg_log("U2F PA0 tap timed out\r\n");
    }

    /* Wait briefly for any in-flight KEEPALIVE packet to clear */
    uint32_t flush_start = HAL_GetTick();
    while (!tud_hid_ready() && (HAL_GetTick() - flush_start) < 100U) {
        tud_task();
    }
    return confirmed;
}

void ctaphid_task(void)
{
    uint32_t now = HAL_GetTick();

    /* Abort stalled multi-packet transactions */
    if (rx.state == RX_CONT && (now - rx.start_ms) >= CTAPHID_RX_TIMEOUT_MS) {
        uint32_t cid = rx.cid;
        rx_reset();
        send_error(cid, CTAPHID_ERR_MSG_TIMEOUT);
    }

    /* Dispatch completed message when TX is free */
    if (rx.state == RX_READY && !tx.active) {
        dispatch_message();
    }

    /* Keep pumping multi-packet TX if waiting on endpoint readiness */
    tx_try_send_packet();

    /* Rapid PC13 blink during CTAPHID_WINK */
    if (wink_active) {
        if ((int32_t)(now - wink_end_ms) >= 0) {
            wink_active = false;
            LED_OFF();
        } else if ((now - wink_toggle_ms) >= 75U) {
            wink_toggle_ms = now;
            LED_TOGGLE();
        }
    }
}
