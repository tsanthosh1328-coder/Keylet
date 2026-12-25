# Keylet

Keylet is a hobby U2F (CTAP1) hardware security key firmware for the STM32F411CEU6 (WeAct Studio Black Pill V2.0), built with PlatformIO (`stm32cube`) and TinyUSB.

It enumerates over the native USB-C port as a composite device exposing a 64-byte FIDO `CTAPHID` interface (Usage Page `0xF1D0`) alongside a USB CDC serial port for debug logging.

> [!NOTE]
> The STM32F411CEU6 has no dedicated hardware Secure Element or hardware TRNG. Keylet is intended for learning and hobby experiments, not as the sole security key for critical accounts.

## Current status

The full U2F (CTAP1) flow is implemented and verified end-to-end on hardware:

- 96 MHz SYSCLK and exact 48 MHz USB clock from the 25 MHz HSE crystal.
- Onboard `PC13` LED heartbeat (500 ms interval, 100 ms while `PA0` is held).
- Composite TinyUSB device (`cafe:4004`, `Keylet U2F Token`) with a unique USB serial derived from the STM32 96-bit UID, FIDO `0xF1D0` HID (64-byte IN/OUT), and CDC serial output on `/dev/ttyACM0`.
- `CTAPHID` framing (`INIT`, single- and multi-packet `PING`, `WINK`, `KEEPALIVE`, `ERROR`, and 500 ms RX timeout), verified with `tools/test_ctaphid.py`.
- `U2F_VERSION` (`INS=0x03`) returning `"U2F_V2"` (`0x9000`).
- `U2F_REGISTER` (`INS=0x01`) with `PA0` tap confirmation, stateless 64-byte key handles (`AES-128-CBC` + `HMAC-SHA256`), and a self-signed P-256 X.509 DER attestation certificate (`282` bytes).
- `U2F_AUTHENTICATE` (`INS=0x02`) supporting `check-only` (`0x07`), `enforce-UP` (`0x03`), and `dont-enforce-UP` (`0x08`) with origin verification and persistent monotonic counter increments in STM32F411 Sector 7 (`0x08060000`).
- `SHA-256`, `HMAC-SHA256`, `AES-128` (block + CBC), and `micro-ecc` P-256 (`uECC_PLATFORM=0` portable C), passing startup self-tests (`crypto=OK`, `storage=OK`).
- Verified end-to-end with `tools/test_u2f.py` (attestation and assertion ECDSA signatures verified on host) and in Brave on `https://webauthn.io` (registration and authentication). See [SPEC.md](SPEC.md) for the full architecture and milestone list.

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
│   ├── usb_descriptors.c   # Composite FIDO HID (0xF1D0) and CDC descriptors
│   ├── ctaphid.c           # CTAPHID packet framing and PA0 presence wait
│   ├── u2f.c               # U2F_REGISTER, U2F_AUTHENTICATE, U2F_VERSION
│   ├── crypto.c            # SHA-256, HMAC-SHA256, AES-128, P-256, PRNG
│   ├── storage.c           # Sector 7 master key and wear-leveled counter
│   └── uecc_build.c        # Compiles lib/micro-ecc (P-256 only)
├── tools/
│   ├── 99-keylet.rules     # Linux udev rule (hidraw access + ignore ModemManager)
│   ├── test_ctaphid.py     # CTAPHID framing test script
│   └── test_u2f.py         # End-to-end U2F registration/auth test script
└── lib/
    ├── tinyusb/            # TinyUSB git submodule (v0.21.0)
    └── micro-ecc/          # micro-ecc git submodule (P-256 ECDSA)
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

Expected output (press Enter if connected after boot):

```text
Keylet ready (CTAPHID 0xF1D0 + CDC) | step=4 crypto=OK storage=OK counter=0
```

Run the `CTAPHID` framing test:

```bash
python3 tools/test_ctaphid.py
```

Run the end-to-end U2F test (requires `cryptography`; prompts twice to tap `PA0`):

```bash
python3 tools/test_u2f.py
```

### Browser test (`https://webauthn.io`)

On Linux, install [tools/99-keylet.rules](tools/99-keylet.rules) so Chromium-based browsers can access `/dev/hidraw*` and `ModemManager` ignores the debug CDC port:

```bash
sudo cp tools/99-keylet.rules /etc/udev/rules.d/
sudo udevadm control --reload-rules && sudo udevadm trigger
```

Then unplug and replug the Black Pill USB-C cable. On `https://webauthn.io`, select:

- **Registration:** User Verification `Discouraged`, Attachment `Cross-Platform`, Discoverable Credential `Discouraged`, Attestation `None`, Public Key Algorithms `ES256` only, Hint `Security Key`.
- **Authentication:** User Verification `Discouraged`, Hint `Security Key`.

### Using on real websites

- Keylet works on sites that accept **U2F / hardware 2FA security keys** (password plus tap), such as test accounts on GitHub, GitLab, Bitwarden, or self-hosted Nextcloud.
- Passwordless **passkeys** (discoverable credentials stored on the device) require CTAP2 / FIDO2 (`CTAPHID_CBOR`), which is not implemented yet.
- Always keep a backup 2FA method or recovery codes on any real account. Regular `pio run --target upload` leaves Flash Sector 7 (`0x08060000`) intact, so your master key and counter survive firmware updates.

> [!TIP]
> On Linux, `ModemManager` can probe newly attached `/dev/ttyACM*` devices for several seconds before releasing the port, which delays the first lines in `pio device monitor`.

## Further reading

See [SPEC.md](SPEC.md) for the clock tree details, `CTAPHID` command table, U2F APDU layout, and milestone plan.
