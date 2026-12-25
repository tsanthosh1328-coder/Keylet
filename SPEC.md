# Keylet — U2F (CTAP1) Hardware Security Key Specification

Target MCU: **STM32F411CEU6** (Black Pill V2.0, 128 KB SRAM, 512 KB Flash, 25 MHz HSE)  
Toolchain: **PlatformIO (`framework = stm32cube`)** | **TinyUSB** | **ST-Link (SWD)**

> **Scope note:** Keylet is a hobby/learning hardware authenticator. Because the STM32F411CEU6 has no dedicated hardware Secure Element or hardware TRNG, do not use it as the sole key for critical accounts.

---

## 1. Hardware & Pinout

No external components are required to get started—everything runs on the bare Black Pill.

| Pin(s) | Function | Notes |
| :--- | :--- | :--- |
| `PA0` | User presence button (`KEY`) | Onboard button, active-low (internal pull-up enabled) |
| `PC13` | Status LED | Onboard blue LED, active-low |
| `PA11`, `PA12` | `USB_OTG_FS_DM`, `USB_OTG_FS_DP` | `AF10` — Native USB-C port |
| `PA13`, `PA14` | `SWDIO`, `SWCLK` | ST-Link SWD flashing & debugging |
| `PH0`, `PH1` | `OSC_IN`, `OSC_OUT` | 25 MHz HSE crystal |

### Clock Tree
- **HSE:** `25 MHz`
- **PLL:** `PLLM = 25`, `PLLN = 192`, `PLLP = 2`, `PLLQ = 4`
  - **SYSCLK / HCLK:** `96.000 MHz` *(chosen so USB gets exact `48.000 MHz`)*
  - **APB1:** `48 MHz`
  - **APB2:** `96 MHz`
  - **USB OTG FS:** `48.000 MHz` (exact)

---

## 2. USB Architecture (TinyUSB Composite Device)

Keylet enumerates as a composite USB device over the single USB-C port:

1. **HID Interface — FIDO `CTAPHID`**
   - Usage Page: `0xF1D0` (FIDO Alliance)
   - Report size: `64` bytes IN + `64` bytes OUT interrupt endpoints
   - Recognized natively by Chrome, Firefox, and OS WebAuthn stacks (no driver needed)
2. **CDC Interface — Debug Serial** *(enabled during development)*
   - Virtual COM port (`115200` baud) for logging `CTAPHID` commands, errors, and state transitions without stalling browser tests

---

## 3. Protocol Layers

```text
Browser / OS WebAuthn
        │
        ▼
  USB OTG FS (TinyUSB)
        │  64-byte Interrupt IN/OUT (Usage Page 0xF1D0)
        ▼
   CTAPHID Layer
   (init/continuation framing, CID allocation, PING, WINK, MSG, KEEPALIVE)
        │
        ▼
   U2F / CTAP1 APDU Layer
   (REGISTER, AUTHENTICATE, VERSION)
        │
        ▼
   Crypto & Presence Layer
   (SHA-256, ECDSA P-256, AES-128 key-handle wrap, PA0 tap + PC13 blink)
```

### Key CTAPHID Commands
| Code | Name | Purpose |
| :--- | :--- | :--- |
| `0x03` | `CTAPHID_MSG` | Carries U2F (`CTAP1`) APDU requests/responses |
| `0x06` | `CTAPHID_INIT` | Allocates a 4-byte channel ID (`CID`) and reports device capabilities |
| `0x01` | `CTAPHID_PING` | Echo test |
| `0x08` | `CTAPHID_WINK` | Blinks `PC13` LED to identify device |
| `0x3B` | `CTAPHID_KEEPALIVE` | Sent every ~100 ms while waiting for user button tap |
| `0x3F` | `CTAPHID_ERROR` | Protocol framing/busy error response |

### Key U2F (CTAP1) APDU Commands
| `INS` | Name | Behavior |
| :--- | :--- | :--- |
| `0x01` | `U2F_REGISTER` | Generate P-256 keypair, wrap private key into key handle, wait for `PA0` tap, return public key + key handle + attestation cert + signature |
| `0x02` | `U2F_AUTHENTICATE` | Unwrap/verify key handle + `application` hash, check user presence (`PA0` tap), increment counter, sign `app || presence || counter || challenge` |
| `0x03` | `U2F_VERSION` | Return ASCII `"U2F_V2"` |

---

## 4. Planned Project Layout

```text
Keylet/
├── platformio.ini          # PlatformIO config (blackpill_f411ce, stm32cube)
├── SPEC.md                 # Architecture & protocol spec
├── include/
│   ├── board.h             # Pin definitions & clock/HAL helpers
│   ├── tusb_config.h       # TinyUSB configuration (HID + CDC)
│   └── stm32f4xx_hal_conf.h
├── src/
│   ├── main.c              # Entry point, clock init, GPIO, USB loop
│   ├── usb_descriptors.c   # Composite FIDO HID (0xF1D0) + CDC descriptors
│   ├── ctaphid.c           # CTAPHID packet assembly/reassembly (Milestone 2)
│   └── u2f.c               # U2F APDU handling & crypto (Milestones 3-4)
└── lib/
    └── tinyusb/            # TinyUSB submodule / library (added in Milestone 1)
```

---

## 5. Milestones

- [x] **Milestone 1 — Bring-up & USB Enumeration:** 96 MHz/48 MHz clock, `PC13` LED blink, `PA0` button read, TinyUSB composite HID (`0xF1D0`) + CDC debug port visible to Linux (`lsusb`).
- [x] **Milestone 2 — `CTAPHID` Framing:** Handle `INIT`, `PING`, `WINK`, `ERROR`, and multi-packet reassembly for `MSG` frames.
- [x] **Milestone 3 — `U2F_VERSION` & Crypto Primitives:** Respond `"U2F_V2"` over `CTAPHID_MSG`; integrate `SHA-256`, `micro-ecc` (P-256), and `AES-128` for key handles; persist counter in Flash.
- [x] **Milestone 4 — `U2F_REGISTER` & `U2F_AUTHENTICATE`:** Full browser registration and login tested on `webauthn.io` with `PA0` button tap and `KEEPALIVE` blinks.
- [x] **Milestone 5 — Polish:** Proper `README.md`, Flash counter wear-leveling, optional `RDP` readout protection notes, and optional CTAP2 (FIDO2) upgrade path.

---

## 6. Flash Persistence & Security Notes

- **Sector 7 (`0x08060000`, 128 KB):** Stores a 64-byte header (`"KEYL"` magic + 32-byte device master key) followed by an append-only log of 32-bit monotonic counters (`~32,752` increments before a sector erase/compaction). Regular `pio run --target upload` updates firmware in Sectors 0–2 and preserves registrations.
- **USB Serial Number:** Derived dynamically from the STM32F411 96-bit `UID_BASE` (`0x1FFF7A10`, 24 hex characters).
- **Optional Flash Readout Protection (`RDP` Level 1):** Can be enabled via STM32CubeProgrammer or OpenOCD to block casual SWD dumping of Sector 7's master key. Reverting `RDP` Level 1 back to Level 0 triggers a **full mass erase** (wiping the master key and counter).
- **CTAP2 (FIDO2) Upgrade Path:** The existing `CTAPHID` framing layer, `SHA-256`, `AES-128`, `micro-ecc` P-256, and Sector 7 storage can be reused directly. Adding passkeys requires `CTAPHID_CBOR` (`0x10`), a minimal CBOR encoder/decoder, `KEEPALIVE` during `CBOR` requests, discoverable credential records in Flash, and optional `ClientPIN` (`ECDH` + `HMAC-SHA256`).
