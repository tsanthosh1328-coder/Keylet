# Keylet specification

Target: **STM32F411CEU6** (Black Pill V2.0, 512 KB Flash, 128 KB SRAM, 25 MHz HSE)  
Stack: **PlatformIO (`stm32cube`)** | **TinyUSB** (`v0.21.0`) | **micro-ecc** (`uECC_PLATFORM=0`, P-256 only)

## Pinout and clocks

| Pin(s) | Function | Notes |
| :--- | :--- | :--- |
| `PA0` | User button (`KEY`) | Active-low, internal pull-up |
| `PC13` | Status LED | Active-low (500 ms idle, 120 ms awaiting tap) |
| `PA11`, `PA12` | `USB_OTG_FS_DM`, `USB_OTG_FS_DP` | `AF10`, native USB-C (`NOVBUSSENS` set) |
| `PA13`, `PA14` | `SWDIO`, `SWCLK` | ST-Link SWD |

Clock tree: 25 MHz HSE -> PLL (`M=25, N=192, P=2, Q=4`) -> **96 MHz SYSCLK**, **48 MHz APB1**, **96 MHz APB2**, exact **48 MHz USB**.  
Watchdog: `IWDG` (~8.2 s timeout via ~32 kHz LSI `/64`, reload `4095`), fed in the main loop and while waiting for `PA0`.

## USB interfaces

Composite device (`VID 0xCAFE`, `PID 0x4004`):

- **HID (`0xF1D0`):** 64-byte interrupt IN/OUT for `CTAPHID` (native OS/browser WebAuthn).
- **CDC:** Virtual COM port (`115200` baud) for `CTAPHID` debug logs and status banner (press Enter to reprint).
- **Serial number:** First 12 bytes of `SHA-256("KEYLET-SERIAL-V1" || UID_BASE)` as 24 uppercase hex chars.

## Protocol summary

### CTAPHID (`src/ctaphid.c`)

64-byte init/continuation packets (max payload `1024` bytes, `500 ms` RX timeout, busy rejection via `ERR_CHANNEL_BUSY` during active dispatch).

| Code | Command | Notes |
| :--- | :--- | :--- |
| `0x01` | `CTAPHID_PING` | Single- and multi-packet echo |
| `0x03` | `CTAPHID_MSG` | Dispatches to U2F APDU handler |
| `0x06` | `CTAPHID_INIT` | Allocates CID, reports protocol v2, `CAP_WINK` |
| `0x08` | `CTAPHID_WINK` | 1 s rapid `PC13` blink |
| `0x3F` | `CTAPHID_ERROR` | Protocol, framing, and busy errors |

`CTAPHID_KEEPALIVE` (`0x3B`) is intentionally not sent during CTAP1 `CTAPHID_MSG` requests, since Chromium/Brave drops the subsequent `MSG` response if `0x3B` arrives first.

### U2F / CTAP1 (`src/u2f.c`)

- **`U2F_VERSION` (`0x03`):** Returns `"U2F_V2"` + `0x9000`.
- **`U2F_REGISTER` (`0x01`):** Waits for `PA0` tap (15 s timeout -> `0x6985`), generates a P-256 keypair, wraps the private key into a 64-byte stateless key handle, signs with the self-signed P-256 X.509 attestation cert (`include/u2f_attest.h`), and returns `0x05 || 0x04 || pub(64) || 64 || kh(64) || cert || der_sig || 0x9000`.
- **`U2F_AUTHENTICATE` (`0x02`):** Validates HMAC and unwraps key handle with `app_param` (`0x6A80` on mismatch). Supports `check-only` (`0x07` -> `0x6985`), `enforce-UP` (`0x03`), and `dont-enforce-UP` (`0x08`). Increments the Flash counter and returns `up || counter_be32 || der_sig || 0x9000`.

Key handle format (64 bytes): `AES-128-CBC(master[0..15], iv=app_param[0..15], priv)` || `HMAC-SHA256(master[16..31], app_param || ct)`.

## Flash storage (`src/storage.c`)

Power-loss-safe A/B ping-pong across **Sector 6 (`0x08040000`)** and **Sector 7 (`0x08060000`)**, 128 KB each:

- Header (64 bytes): `magic ("KEY2")`, `generation`, `master_key (32 B)`, `commit_flag (0x5A5A5A5A)` written last.
- Log: Append-only 32-bit monotonic counter slots (`~32,752` increments per rollover). On rollover, the inactive bank is written and committed completely before the old bank is erased.
- Regular `pio run --target upload` only writes lower firmware sectors and preserves registrations.
- Automatically migrates legacy single-sector V1 Sector 7 headers (`"KEYL"`) into Sector 6 on first boot.

## Security notes

- `crypto_memzero()` uses a `volatile uint8_t *` loop plus a compiler memory barrier (`__attribute__((noinline))`) to prevent dead-store elimination of stack secrets.
- `crypto_rng_init()` seeds a SHA-256 counter DRBG with `UID_BASE`, `HAL_GetTick()`, `SysTick->VAL`, and 64 bits of ADC1 internal temp sensor (CH18) LSB noise. This is still a hobby PRNG, not a certified TRNG.
- AES-128 uses standard S-box tables (minimal cache-timing exposure on Cortex-M4 without D-cache, though not bitsliced).
- Enabling STM32 `RDP` Level 1 blocks casual SWD dumping of Sectors 6 and 7; reverting to Level 0 triggers a full mass erase.

## Future upgrade path: CTAP2 (FIDO2)

The existing `CTAPHID`, `SHA-256`, `AES-128`, `micro-ecc` P-256, and A/B Flash layers can be reused directly. Passkeys require `CTAPHID_CBOR` (`0x10`), a minimal CBOR codec, `KEEPALIVE` during `CBOR` requests, discoverable credential storage in Flash, and optional `ClientPIN` (`ECDH` + `HMAC-SHA256`).
