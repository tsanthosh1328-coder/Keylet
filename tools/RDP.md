# Flash protection (RDP Level 1)

Use STM32 Readout Protection (RDP) Level 1 to block SWD reads and writes to Flash over ST-Link while Keylet continues running normally over USB-C.

> [!WARNING]
> Keep USB-C unplugged while ST-Link is powering the board. Never set RDP Level 2 (`0xCC`), which permanently disables SWD and cannot be reverted.

## Set up OpenOCD path

These commands use PlatformIO's bundled OpenOCD:

```bash
O=~/.platformio/packages/tool-openocd
```

## Check current RDP status and Flash readability

```bash
$O/bin/openocd -s $O/openocd/scripts \
-f interface/stlink.cfg -f target/stm32f4x.cfg \
-c init -c halt \
-c "echo OPTCR=[read_memory 0x40023C14 32 1]" \
-c "echo SEC6=[read_memory 0x08040000 32 1]" -c exit
```

- Level 0 (unlocked): `OPTCR` bits `[15:8]` are `0xAA` (for example `0xfffaaed`) and `SEC6` returns `0x4b455932` (`"KEY2"`).
- Level 1 (locked): `OPTCR` bits `[15:8]` are `0x00` (for example `0xfff00ed`) and reading `SEC6` fails.

## Lock to RDP Level 1

```bash
$O/bin/openocd -s $O/openocd/scripts \
-f interface/stlink.cfg -f target/stm32f4x.cfg \
-c init -c halt -c "stm32f2x lock 0" -c exit
```

Unplug ST-Link completely for about 2 seconds so the option bytes take effect. Re-run the check command above to confirm `SEC6` can no longer be read, then unplug ST-Link and use Keylet over USB-C as usual.

## Revert to RDP Level 0 (mass erase)

> [!CAUTION]
> Reverting to RDP Level 0 triggers a hardware mass erase of Flash Sectors 0-7, wiping the firmware, device PIN, master key, and all passkeys.

```bash
$O/bin/openocd -s $O/openocd/scripts \
-f interface/stlink.cfg -f target/stm32f4x.cfg \
-c init -c halt -c "stm32f2x unlock 0" -c exit
```

Unplug ST-Link completely for about 2 seconds, plug it back in, and reflash with `pio run --target upload`.
