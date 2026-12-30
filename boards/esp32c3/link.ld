/*
 * DitShield Bare-Metal Linker Script — ESP32-C3 (RV32IMC)
 *
 * ESP32-C3 internal SRAM (400 KiB physical) is mapped onto two aliased
 * bus windows:
 *   - IRAM (instruction bus): 0x40380000 .. 0x403E0000
 *   - DRAM (data bus):        0x3FC80000 .. 0x3FCE0000
 *
 * Physical offset between aliases is 0x00700000 (0x40380000 - 0x3FC80000).
 * Code (.text) is placed at the base of IRAM (0x40380000..0x403A0000).
 * Data/rodata/BSS/stack are offset to 0x3FCA0000 inside DRAM so they do
 * not collide with .text on the shared physical SRAM, and kept below the
 * ROM-reserved SRAM region (~0x3FCDF060).
 */

OUTPUT_ARCH("riscv")
ENTRY(_start)

MEMORY
{
    IRAM (rx)  : ORIGIN = 0x40380000, LENGTH = 0x00020000  /* 128 KiB SRAM (I-bus) */
    DRAM (rwx) : ORIGIN = 0x3FC80000, LENGTH = 0x00060000  /* 384 KiB SRAM (D-bus) */
}

SECTIONS
{
    .text 0x40380000 : ALIGN(4)
    {
        KEEP(*(.text.entry))
        *(.text .text.*)
    } > IRAM

    /* Start data sections past the 128 KiB IRAM window (0x3FC80000 + 0x20000). */
    .rodata 0x3FCA0000 : ALIGN(4)
    {
        *(.rodata .rodata.*)
        *(.srodata .srodata.*)
    } > DRAM

    .data : ALIGN(4)
    {
        __data_start = .;
        *(.data .data.*)
        *(.sdata .sdata.*)
        __data_end = .;
    } > DRAM

    .bss (NOLOAD) : ALIGN(4)
    {
        __bss_start = .;
        *(.bss .bss.*)
        *(.sbss .sbss.*)
        *(COMMON)
        . = ALIGN(4);
        __bss_end = .;
    } > DRAM

    /* Reserve a 16 KiB stack safely below ROM data at ~0x3FCDF060. */
    . = ALIGN(16);
    _stack_bottom = .;
    . += 0x4000;
    . = ALIGN(16);
    _stack_top = .;

    ASSERT(_stack_top <= 0x3FCDC000, "ESP32-C3 stack overlaps ROM-reserved SRAM")

    /DISCARD/ :
    {
        *(.eh_frame)
        *(.eh_frame_hdr)
        *(.note .note.*)
    }
}
