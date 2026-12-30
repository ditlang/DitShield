# DitShield Bare-Metal Hardware Bring-Up Kit

> **Verification Disclaimer (Honest Status):** The bare-metal ELF images produced by `boards/build_boards.sh` (`ditshield-esp32c3.elf` and `ditshield-vf2.elf`) are **cross-compiled and ELF-verified in the build environment only**. They have **NOT yet been physically flashed onto silicon** or validated on real ESP32-C3, VisionFive 2, or RP2040 hardware. Treat this kit as an unvalidated bring-up baseline and verify voltage levels, boot ROM/OpenSBI handoff, and UART pinouts before connecting hardware.

## Directory Layout

| Path | Target | ISA | Load / Entry Address | UART0 Base |
| :--- | :--- | :--- | :--- | :--- |
| `boards/esp32c3/` | ESP32-C3 | `RV32IMC` (`ilp32`) | IRAM `0x40380000` / DRAM `0x3FC80000` | `0x60000000` |
| `boards/visionfive2/` | VisionFive 2 (JH7110) | `RV64GC` (`lp64d`) | `0x40200000` (OpenSBI payload) | `0x10000000` (16550) |
| `boards/build_boards.sh` | Build script | `clang` + `ld.lld` | Standalone (no `build/sdk/*` dependency) | — |

## Building the Bring-Up ELFs

```bash
chmod +x boards/build_boards.sh
./boards/build_boards.sh
```

Outputs:
- `build/boards/ditshield-esp32c3.elf`
- `build/boards/ditshield-vf2.elf`

---

## ESP32-C3 (RV32IMC)

### Memory & Register Notes
- Internal SRAM (400 KiB) is aliased at `0x40380000` (IRAM, I-bus) and `0x3FC80000` (DRAM, D-bus) with a `0x00700000` offset.
- `.text` is linked at `0x40380000` (128 KiB window); `.rodata`, `.data`, `.bss`, and the 16 KiB stack start at `0x3FCA0000` in DRAM to avoid aliasing `.text` and stay below ROM-reserved SRAM (`~0x3FCDF060`).
- `start.S` disables TIMG0 (`0x6001F048`), TIMG1 (`0x60020048`), and RTC (`0x60008090`) watchdogs, enables SWD auto-feed (`0x600080AC`), zeros `.bss`, prints a banner on UART0 (`0x60000000`), and enters `wfi`.

### Flashing with `esptool.py`
The ESP32-C3 ROM bootloader expects an ESP image format (`.bin`) generated from the ELF rather than a raw ELF file. Install `esptool` (`pip install esptool`), hold `BOOT` while tapping `RESET` to enter download mode, then:

```bash
# Convert ELF to ESP32-C3 image format
esptool.py --chip esp32c3 elf2image \
    --flash_mode dio --flash_freq 80m --flash_size 4MB \
    -o build/boards/ditshield-esp32c3.bin \
    build/boards/ditshield-esp32c3.elf

# Flash to the default application offset (0x0 for direct ROM boot test)
esptool.py --chip esp32c3 --port /dev/ttyACM0 --baud 460800 \
    write_flash -z 0x0 build/boards/ditshield-esp32c3.bin
```

> Note: For direct-to-IRAM testing without overwriting flash, you can also inspect or load segments with OpenOCD (`openocd -f board/esp32c3-builtin.cfg`) over USB-JTAG.

### Serial Verification
Connect to the USB-UART bridge (or USB-Serial/JTAG console) at **115200 8N1**:

```bash
picocom -b 115200 /dev/ttyACM0
# or: screen /dev/ttyACM0 115200
```

Expected banner after reset:

```text
[DitShield] ESP32-C3 (RV32IMC) bare-metal bring-up OK
```

---

## VisionFive 2 (RV64GC / StarFive JH7110)

### Memory & Register Notes
- Linked at `0x40200000` (standard OpenSBI/U-Boot payload load address).
- Entered in **S-mode** when launched from U-Boot/OpenSBI (`a0 = hartid`, `a1 = dtb`). `start.S` avoids M-mode CSRs (`mstatus`/`mie`) and only masks `sie`.
- JH7110 UART0 (`0x10000000`) is a DesignWare APB UART (16550-compatible, `reg-shift = 2`, `reg-io-width = 4`): `THR` is at `+0x00`, `LSR` is at `+0x14`, and bit `0x20` is `THRE`.

### Convert ELF to Flat Binary
```bash
llvm-objcopy -O binary build/boards/ditshield-vf2.elf build/boards/ditshield-vf2.bin
# or: riscv64-unknown-elf-objcopy -O binary build/boards/ditshield-vf2.elf build/boards/ditshield-vf2.bin
```

### Boot via U-Boot `tftp`
On the VisionFive 2 U-Boot prompt (interrupt autoboot over serial):

```text
StarFive # setenv ipaddr 192.168.1.50
StarFive # setenv serverip 192.168.1.10
StarFive # tftpboot 0x40200000 ditshield-vf2.bin
StarFive # go 0x40200000
```

### Boot via SD Card (U-Boot)
Copy `ditshield-vf2.bin` to the FAT partition of the microSD card (partition 1), then at the U-Boot prompt:

```text
StarFive # fatload mmc 1:1 0x40200000 ditshield-vf2.bin
StarFive # go 0x40200000
```

### Serial Verification
Wire a **3.3V** USB-to-TTL adapter to the VisionFive 2 40-pin header:
- Header Pin 6 (`GND`) → Adapter `GND`
- Header Pin 8 (`GPIO5 / UART0_TX`) → Adapter `RX`
- Header Pin 10 (`GPIO6 / UART0_RX`) → Adapter `TX`

Open the console at **115200 8N1**:

```bash
picocom -b 115200 /dev/ttyUSB0
```

Expected banner:

```text
[DitShield] VisionFive 2 (RV64GC / JH7110) bare-metal bring-up OK
```

---

## RP2040 Bring-Up Notes

- **Architecture distinction:** The RP2040 is a **dual-core ARM Cortex-M0+** (`armv6m-none-eabi`), **not** RISC-V. Do not flash the ESP32-C3 or VisionFive 2 ELFs onto an RP2040.
- To target RP2040 in a future bring-up step, add a separate `boards/rp2040/` target with:
  - Flash XIP origin at `0x10000000` (with a 256-byte boot2 stage + CRC32 at offset `0x00`) and SRAM at `0x20000000` (264 KiB).
  - Vector table at the start of the application image (`.vectors` with initial `SP` and `Reset_Handler`).
  - UART0 peripheral at `0x40034000` (PL011) clocked after releasing `RESETS` and configuring `IO_BANK0` pin mux (e.g., GP0 TX / GP1 RX).
- **Flashing & verification (once built):** Convert the ELF to UF2 with `elf2uf2` or `picotool`, hold `BOOTSEL` while plugging in USB to mount `RPI-RP2`, copy the `.uf2` file onto the drive, and monitor UART0 (GP0/GP1) or USB CDC at **115200 8N1**.
