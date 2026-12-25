# Keylet

An **U2F (CTAP1) hardware security key** built on the STM32F411CEU6 (Black Pill V2.0) with PlatformIO (`stm32cube`) and TinyUSB.

Plug it into USB-C, tap the onboard `KEY` button (`PA0`), and use it as a hardware 2FA security key in Chromium-based browsers and Firefox.

> [!NOTE]
> The STM32F411CEU6 has no hardware Secure Element or TRNG. Treat Keylet as a learning/hobby key and keep a backup 2FA method on any real account.

## Features

- Native FIDO `CTAPHID` over USB-C (`cafe:4004`, Usage Page `0xF1D0`) plus a debug CDC serial console
- Full U2F flow: `U2F_VERSION`, `U2F_REGISTER`, and `U2F_AUTHENTICATE` (`check-only`, `enforce-UP`, `dont-enforce-UP`)
- Stateless 64-byte origin-bound key handles (`AES-128-CBC` + `HMAC-SHA256`) and a self-signed P-256 X.509 attestation cert
- Physical presence tap on `PA0` with brisk `PC13` LED feedback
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

Install the Linux udev rule so browsers and test scripts can access `/dev/hidraw*` (and `ModemManager` ignores the debug CDC port):

```bash
sudo cp tools/99-keylet.rules /etc/udev/rules.d/
sudo udevadm control --reload-rules && sudo udevadm trigger
```

Unplug and replug the Black Pill USB-C cable, then run the verification scripts:

```bash
python3 tools/test_ctaphid.py
python3 tools/test_u2f.py   # requires `cryptography`; tap PA0 when prompted
```

To inspect debug logs, run `pio device monitor` and press Enter.

## Trying it in a browser

Keylet works as a plug-and-play USB security key on **Linux, Windows, and macOS** (no drivers needed; only Linux needs the udev rule above). The `tools/test_*.py` scripts use Linux `/dev/hidraw*` directly.

On real websites, Keylet works anywhere **hardware 2FA security keys** (password + tap) are accepted. Passwordless **passkeys** require CTAP2/FIDO2 (`CTAPHID_CBOR`), which is not implemented yet.

## Documentation

See [SPEC.md](SPEC.md) for the pinout, clock tree, `CTAPHID`/U2F protocol overview, Flash layout, and security notes.

## Built with

- [PlatformIO](https://platformio.org/) (`stm32cube`)
- [TinyUSB](https://github.com/hathach/tinyusb) (`v0.21.0`)
- [micro-ecc](https://github.com/kmackay/micro-ecc) (P-256 ECDSA)

## License

MIT - see [LICENSE](LICENSE) for details.

## Author

Santhosh - EE Student, IIT Bombay  
[github.com/tsanthosh1328-coder](https://github.com/tsanthosh1328-coder)
