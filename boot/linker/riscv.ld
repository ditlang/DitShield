/* DitOS / boot/linker/riscv.ld — Minimal RISC-V linker script (IoT / QEMU virt @ 0x80000000) */
ENTRY(_start)

SECTIONS
{
    . = 0x80000000;

    .text : ALIGN(16) {
        *(.text.boot)
        *(.text*)
    }

    .rodata : ALIGN(16) {
        *(.rodata*)
    }

    .data : ALIGN(16) {
        *(.data*)
    }

    .bss : ALIGN(16) {
        _bss_start = .;
        *(.bss*)
        *(COMMON)
        _bss_end = .;
    }

    . = ALIGN(16);
    . += 0x800; /* 2 KiB MCU/boot stack */
    _stack_top = .;
}
