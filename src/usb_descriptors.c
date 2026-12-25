#include "crypto.h"
#include "stm32f4xx_hal.h"
#include "tusb.h"

#include <stdio.h>
#include <string.h>

/* Development VID/PID (pid.codes-style hobby testing; replace if shipping) */
#define USB_VID   0xCAFE
#define USB_PID   0x4004
#define USB_BCD   0x0200

/* Interface numbers */
enum {
    ITF_NUM_HID = 0,
    ITF_NUM_CDC,
    ITF_NUM_CDC_DATA,
    ITF_NUM_TOTAL
};

/* Endpoints (STM32F411 OTG_FS has EP0..EP3) */
#define EPNUM_HID_OUT   0x01
#define EPNUM_HID_IN    0x81

#define EPNUM_CDC_NOTIF 0x82
#define EPNUM_CDC_OUT   0x03
#define EPNUM_CDC_IN    0x83

/* Device descriptor */
static tusb_desc_device_t const desc_device = {
    .bLength            = sizeof(tusb_desc_device_t),
    .bDescriptorType    = TUSB_DESC_DEVICE,
    .bcdUSB             = USB_BCD,

    /* Composite device using Interface Association Descriptors (IAD) */
    .bDeviceClass       = TUSB_CLASS_MISC,
    .bDeviceSubClass    = MISC_SUBCLASS_COMMON,
    .bDeviceProtocol    = MISC_PROTOCOL_IAD,
    .bMaxPacketSize0    = CFG_TUD_ENDPOINT0_SIZE,

    .idVendor           = USB_VID,
    .idProduct          = USB_PID,
    .bcdDevice          = 0x0100,

    .iManufacturer      = 0x01,
    .iProduct           = 0x02,
    .iSerialNumber      = 0x03,

    .bNumConfigurations = 0x01
};

uint8_t const *tud_descriptor_device_cb(void)
{
    return (uint8_t const *)&desc_device;
}

/* FIDO U2F / CTAPHID report descriptor (Usage Page 0xF1D0, 64-byte IN/OUT) */
static uint8_t const desc_hid_report[] = {
    TUD_HID_REPORT_DESC_FIDO_U2F(CFG_TUD_HID_EP_BUFSIZE)
};

uint8_t const *tud_hid_descriptor_report_cb(uint8_t instance)
{
    (void)instance;
    return desc_hid_report;
}

/* Configuration descriptor */
#define CONFIG_TOTAL_LEN (TUD_CONFIG_DESC_LEN + TUD_HID_INOUT_DESC_LEN + TUD_CDC_DESC_LEN)

static uint8_t const desc_configuration[] = {
    /* Config number, interface count, string index, total length, attributes, power (mA) */
    TUD_CONFIG_DESCRIPTOR(1, ITF_NUM_TOTAL, 0, CONFIG_TOTAL_LEN, 0x00, 100),

    /* FIDO CTAPHID: itf, stridx, boot proto, report desc len, epout, epin, epsize, interval (ms) */
    TUD_HID_INOUT_DESCRIPTOR(ITF_NUM_HID, 4, HID_ITF_PROTOCOL_NONE,
                             sizeof(desc_hid_report),
                             EPNUM_HID_OUT, EPNUM_HID_IN,
                             CFG_TUD_HID_EP_BUFSIZE, 5),

    /* Debug CDC: itf, stridx, ep notif, ep notif size, epout, epin, epsize */
    TUD_CDC_DESCRIPTOR(ITF_NUM_CDC, 5,
                       EPNUM_CDC_NOTIF, 8,
                       EPNUM_CDC_OUT, EPNUM_CDC_IN, 64)
};

uint8_t const *tud_descriptor_configuration_cb(uint8_t index)
{
    (void)index;
    return desc_configuration;
}

/* String descriptors */
static char const *const string_desc_arr[] = {
    (const char[]){0x09, 0x04},   /* 0: English (0x0409) */
    "Keylet",                     /* 1: Manufacturer */
    "Keylet U2F Token",           /* 2: Product */
    "",                           /* 3: Serial (populated from STM32 96-bit UID) */
    "Keylet FIDO HID",            /* 4: HID interface */
    "Keylet Debug CDC"            /* 5: CDC interface */
};

static uint16_t desc_str[32 + 1];

uint16_t const *tud_descriptor_string_cb(uint8_t index, uint16_t langid)
{
    (void)langid;
    size_t chr_count;

    if (index == 0) {
        memcpy(&desc_str[1], string_desc_arr[0], 2);
        chr_count = 1;
    } else if (index == 3) {
        /* Hash 96-bit MCU UID with a label so raw UID_BASE is not exposed */
        static uint8_t const label[] = "KEYLET-SERIAL-V1";
        uint32_t uid[3] = {
            *(volatile uint32_t *)(UID_BASE + 0U),
            *(volatile uint32_t *)(UID_BASE + 4U),
            *(volatile uint32_t *)(UID_BASE + 8U)
        };
        uint8_t digest[CRYPTO_SHA256_SIZE];
        crypto_sha256_ctx_t ctx;
        crypto_sha256_init(&ctx);
        crypto_sha256_update(&ctx, label, sizeof(label) - 1U);
        crypto_sha256_update(&ctx, (uint8_t const *)uid, sizeof(uid));
        crypto_sha256_final(&ctx, digest);

        char serial[25];
        for (size_t i = 0U; i < 12U; ++i) {
            (void)snprintf(&serial[i * 2U], 3U, "%02X", digest[i]);
        }
        chr_count = 24U;
        for (size_t i = 0U; i < chr_count; i++) {
            desc_str[1 + i] = (uint16_t)serial[i];
        }
    } else {
        if (index >= (sizeof(string_desc_arr) / sizeof(string_desc_arr[0]))) {
            return NULL;
        }

        char const *str = string_desc_arr[index];
        chr_count = strlen(str);
        if (chr_count > 32) {
            chr_count = 32;
        }

        for (size_t i = 0; i < chr_count; i++) {
            desc_str[1 + i] = (uint16_t)str[i];
        }
    }

    desc_str[0] = (uint16_t)((TUSB_DESC_STRING << 8) | (2 * chr_count + 2));
    return desc_str;
}
