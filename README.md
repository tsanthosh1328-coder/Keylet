# Keylet

A **FIDO2 (CTAP2.0) and U2F (CTAP1) hardware security key** built on the STM32F411CEU6 (Black Pill V2.0) with PlatformIO (`stm32cube`) and TinyUSB.

Plug it into USB-C, unlock with your device PIN, tap the onboard `KEY` button (`PA0`), and use it for hardware 2FA or passwordless passkeys on sites like **GitHub** and **webauthn.io**.

> [!NOTE]
> The STM32F411CEU6 has no hardware Secure Element or TRNG. Treat Keylet as a learning/hobby key and keep a backup 2FA method on any real account.

## Features

- Native FIDO `CTAPHID` over USB-C (`cafe:4004`, Usage Page `0xF1D0`) plus a debug CDC serial console
- **CTAP2.0 passkeys:** `GetInfo`, `MakeCredential`, `GetAssertion`, and `ClientPIN` (Protocol 1: ECDH P-256 + AES-256-CBC + HMAC-SHA256) with `packed` attestation and `KEEPALIVE` support
- **Discoverable credentials (`rk: true`):** up to 512 wrapped resident keys in Flash Sector 5 (`0x08020000`) for passwordless login
- **Device PIN (`ClientPIN`):** stored as `LEFT(SHA-256(pin), 16)` in Flash Sector 4 (`0x08010000`) with an 8-attempt retry lockout
- **U2F (CTAP1) backwards compatibility:** `U2F_VERSION`, `U2F_REGISTER`, and `U2F_AUTHENTICATE`
- Power-loss-safe A/B dual-sector Flash storage (Sectors 6 & 7) for the device master key and monotonic counter
- Hardened C implementation: `crypto_memzero()` on stack secrets, hashed USB serial, ADC noise seeding, `IWDG` watchdog, and zero warnings under strict GCC flags

## Hardware

Just a bare **Black Pill V2.0 (`STM32F411CEU6`)**, an **ST-Link V2** for flashing, and a data-capable **USB-C cable**. No external components needed.

> [!WARNING]
> Do not power the Black Pill from ST-Link `3.3 V` and USB-C at the same time.

## Quick start

Clone with submodules:

```bash
git clone --recurse-submodules https://github.com/tsanthosh1328-coder/Keylet.git
cd Keylet
```

Build and flash via ST-Link:

```bash
pio run --target upload
```

Install the Linux udev rule so browsers can access `/dev/hidraw*` (and `ModemManager` ignores the debug CDC port):

```bash
sudo cp tools/99-keylet.rules /etc/udev/rules.d/
sudo udevadm control --reload-rules && sudo udevadm trigger
```

Unplug and replug the Black Pill USB-C cable. To inspect debug logs, run `pio device monitor` and press Enter.

## Trying it in a browser

Keylet works as a plug-and-play USB security key and passkey on **Linux, Windows, and macOS** (no drivers needed; only Linux needs the udev rule above).

Tested on **Brave** at **webauthn.io** and **GitHub** (create a 4+ character device PIN when first prompted, then tap `PA0`).

## Flash protection (optional)

To block SWD Flash dumps with STM32 RDP Level 1 (and revert/erase the board later), follow [tools/RDP.md](tools/RDP.md). Do not enable RDP Level 2 (`0xCC`), which is permanent.

## Built with

- [PlatformIO](https://platformio.org/) (`stm32cube`)
- [TinyUSB](https://github.com/hathach/tinyusb) (`v0.21.0`)
- [micro-ecc](https://github.com/kmackay/micro-ecc) (P-256 ECDSA & ECDH)

## License

MIT - see [LICENSE](LICENSE) for details.

## Author

Santhosh - EE Student, IIT Bombay  
[github.com/tsanthosh1328-coder](https://github.com/tsanthosh1328-coder)
