#ifndef KEYLET_TUSB_CONFIG_H
#define KEYLET_TUSB_CONFIG_H

#ifdef __cplusplus
extern "C" {
#endif

/* MCU & OS configuration */
#ifndef CFG_TUSB_MCU
#define CFG_TUSB_MCU          OPT_MCU_STM32F4
#endif

#define CFG_TUSB_OS           OPT_OS_NONE
#define CFG_TUSB_RHPORT0_MODE OPT_MODE_DEVICE

/* Endpoint 0 max packet size */
#define CFG_TUD_ENDPOINT0_SIZE 64

/* Enabled device classes: FIDO HID (CTAPHID) + Debug CDC */
#define CFG_TUD_HID           1
#define CFG_TUD_CDC           1
#define CFG_TUD_MSC           0
#define CFG_TUD_MIDI          0
#define CFG_TUD_VENDOR        0

/* HID report buffer size (CTAPHID requires 64-byte packets) */
#define CFG_TUD_HID_EP_BUFSIZE 64

/* CDC FIFO buffer sizes */
#define CFG_TUD_CDC_RX_BUFSIZE 256
#define CFG_TUD_CDC_TX_BUFSIZE 256

#ifdef __cplusplus
}
#endif

#endif /* KEYLET_TUSB_CONFIG_H */
