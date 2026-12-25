# Keylet

Keylet is a hobby U2F (CTAP1) hardware security key firmware for the STM32F411CEU6 (WeAct Studio Black Pill V2.0), built with PlatformIO (`stm32cube`) and TinyUSB.

It enumerates over the native USB-C port as a composite device exposing a 64-byte FIDO `CTAPHID` interface (Usage Page `0xF1D0`) alongside a USB CDC serial port for debug logging.

> [!NOTE]
> The STM32F411CEU6 has no dedicated hardware Secure Element or hardware TRNG. Keylet is intended for learning and hobby experiments, not as the sole security key for critical accounts.

## Current status

USB enumeration, `CTAPHID` framing, `U2F_VERSION`, crypto primitives, and Flash storage are verified on hardware:

- 96 MHz SYSCLK and exact 48 MHz USB clock from the 25 MHz HSE crystal.
- Onboard `PC13` LED heartbeat (500 ms interval, 100 ms while `PA0` is held).
- Composite TinyUSB device (`cafe:4004`, `Keylet U2F Token`) with FIDO `0xF1D0` HID (64-byte IN/OUT) and CDC serial output on `/dev/ttyACM0`.
- `CTAPHID` framing (`INIT`, single- and multi-packet `PING`, `WINK`, `ERROR`, and 500 ms RX timeout), verified with `tools/test_ctaphid.py`.
- `U2F_VERSION` (`INS=0x03`) returning `"U2F_V2"` (`0x9000`).
- `SHA-256`, `HMAC-SHA256`, `AES-128` (block + CBC), and `micro-ecc` P-256 (`uECC_PLATFORM=0` portable C), passing startup self-tests (`crypto=OK`).
- Persistent master key and append-only monotonic counter in STM32F411 Sector 7 (`0x08060000`, `storage=OK counter=0`).
- `U2F_REGISTER` and `U2F_AUTHENTICATE` are stubbed to `0x6D00` and are not implemented yet. See [SPEC.md](SPEC.md) for the full architecture and milestone list.

## Hardware requirements

No external components are required:

- WeAct Studio Black Pill V2.0 (`STM32F411CEU6`, 512 KB Flash, 128 KB SRAM, 25 MHz HSE)
- ST-Link V2 programmer for SWD flashing and debugging
- Data-capable USB-C cable

| Pin | Function | Notes |
| :--- | :--- | :--- |
| `PA0` | User button (`KEY`) | Active-low, internal pull-up |
| `PC13` | Status LED | Active-low onboard blue LED |
| `PA11`, `PA12` | `USB_OTG_FS_DM`, `USB_OTG_FS_DP` | `AF10`, native USB-C port |
| `PA13`, `PA14` | `SWDIO`, `SWCLK` | ST-Link SWD interface |

> [!WARNING]
> Do not power the Black Pill simultaneously from ST-Link `3.3 V` and USB-C. Disconnect ST-Link `3.3 V` (or unplug ST-Link) before connecting USB-C.

## Project structure

```text
Keylet/
├── platformio.ini          # PlatformIO environment (blackpill_f411ce, stm32cube)
├── SPEC.md                 # Architecture, pinout, and protocol specification
├── include/
│   ├── board.h             # LED, button, and USB pin definitions
│   └── tusb_config.h       # TinyUSB device configuration (HID + CDC)
├── src/
│   ├── main.c              # Clock tree, GPIO/USB init, TinyUSB loop, callbacks
│   └── usb_descriptors.c   # Composite FIDO HID (0xF1D0) and CDC descriptors
└── lib/
    └── tinyusb/            # TinyUSB git submodule (v0.21.0)
```

## Build and flash

Clone with submodules so `lib/tinyusb` is populated:

```bash
git clone --recurse-submodules https://github.com/tsanthosh1328-coder/Keylet.git
cd Keylet
```

Build the firmware:

```bash
pio run
```

Flash via ST-Link:

```bash
pio run --target upload
```

## Verify enumeration

After flashing, disconnect ST-Link `3.3 V` and connect the Black Pill USB-C port to your host machine.

Check that the composite device enumerates on Linux:

```bash
lsusb | grep -i cafe
```

Expected output:

```text
Bus 003 Device 008: ID cafe:4004 Keylet Keylet U2F Token
```

Open the debug CDC serial monitor:

```bash
pio device monitor
```

Expected output (every 2 seconds):

```text
Keylet alive (HID 0xF1D0 + CDC)
```

> [!TIP]
> On Linux, `ModemManager` can probe newly attached `/dev/ttyACM*` devices for several seconds before releasing the port, which delays the first lines in `pio device monitor`.

## Further reading

See [SPEC.md](SPEC.md) for the clock tree details, `CTAPHID` command table, U2F APDU layout, and milestone plan.
