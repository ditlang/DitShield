/*
 * DitShield Bare-Metal Linker Script — VisionFive 2 (RV64GC / StarFive JH7110)
 *
 * Linked for the standard OpenSBI/U-Boot payload load address (0x40200000).
 * Memory region covers a 16 MiB window in LPDDR4 for bare-metal bring-up.
 */

OUTPUT_ARCH("riscv")
ENTRY(_start)

MEMORY
{
    RAM (rwx) : ORIGIN = 0x40200000, LENGTH = 0x01000000  /* 16 MiB payload window */
}

SECTIONS
{
    .text 0x40200000 : ALIGN(8)
    {
        KEEP(*(.text.entry))
        *(.text .text.*)
    } > RAM

    .rodata : ALIGN(8)
    {
        *(.rodata .rodata.*)
        *(.srodata .srodata.*)
    } > RAM

    .data : ALIGN(8)
    {
        __data_start = .;
        *(.data .data.*)
        *(.sdata .sdata.*)
        __data_end = .;
    } > RAM

    .bss (NOLOAD) : ALIGN(8)
    {
        __bss_start = .;
        *(.bss .bss.*)
        *(.sbss .sbss.*)
        *(COMMON)
        . = ALIGN(8);
        __bss_end = .;
    } > RAM

    /* 64 KiB bare-metal stack (16-byte aligned). */
    . = ALIGN(16);
    _stack_bottom = .;
    . += 0x10000;
    . = ALIGN(16);
    _stack_top = .;

    /DISCARD/ :
    {
        *(.eh_frame)
        *(.eh_frame_hdr)
        *(.note .note.*)
    }
}
