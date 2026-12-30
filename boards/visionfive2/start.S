/*
 * DitShield Bare-Metal Entry — VisionFive 2 (RV64GC / StarFive JH7110)
 *
 * Loaded at 0x40200000 (standard OpenSBI/U-Boot payload address).
 * When entered via OpenSBI/U-Boot, the boot hart is in S-mode with:
 *   a0 = hartid (on JH7110 U74 cluster this is typically 1..4, not 0)
 *   a1 = pointer to Flattened Device Tree (DTB)
 *
 * Minimal bring-up stub:
 *   1. Mask supervisor interrupts (S-mode safe; avoids M-mode CSR traps)
 *   2. Initialize stack pointer
 *   3. Zero .bss
 *   4. Print bring-up banner over UART0 (16550 / DW-APB-UART @ 0x10000000)
 *   5. Enter halt/idle loop
 */

.equ UART0_BASE,       0x10000000  /* JH7110 UART0 (DW-APB-UART, 16550-compat) */
.equ UART0_THR_OFF,    0x00        /* Transmit Holding Register (reg-shift = 2) */
.equ UART0_LSR_OFF,    0x14        /* Line Status Register (5 << 2) */
.equ UART0_LSR_THRE,   0x20        /* Bit 5: TX Holding Register Empty */

    .section .text.entry, "ax", @progbits
    .global _start
    .type   _start, @function
    .align  3
_start:
    /* 1. Mask supervisor interrupts (safe under OpenSBI S-mode entry). */
    csrw    sie, zero

    /* 2. Set up stack pointer (16-byte aligned). */
    la      sp, _stack_top

    /* 3. Zero .bss section (8-byte aligned). */
    la      t0, __bss_start
    la      t1, __bss_end
.Lbss_loop:
    bgeu    t0, t1, .Lbss_done
    sd      zero, 0(t0)
    addi    t0, t0, 8
    j       .Lbss_loop
.Lbss_done:

    /* 4. Print bring-up banner over UART0 16550. */
    la      a0, boot_banner
    call    uart_puts

    /* 5. Halt / idle loop. */
.Lidle:
    wfi
    j       .Lidle
    .size   _start, . - _start

/*
 * uart_putc(uint8_t c in a0)
 * Waits for LSR.THRE (bit 5) and writes one character using 32-bit MMIO width
 * as required by the JH7110 DesignWare APB UART (reg-io-width = 4).
 */
    .section .text, "ax", @progbits
    .global uart_putc
    .type   uart_putc, @function
    .align  3
uart_putc:
    li      t0, UART0_BASE
.Luart_wait:
    lw      t1, UART0_LSR_OFF(t0)
    andi    t1, t1, UART0_LSR_THRE
    beqz    t1, .Luart_wait
    sw      a0, UART0_THR_OFF(t0)
    ret
    .size   uart_putc, . - uart_putc

/*
 * uart_puts(const char *s in a0)
 * Prints a NUL-terminated string over UART0.
 */
    .global uart_puts
    .type   uart_puts, @function
    .align  3
uart_puts:
    addi    sp, sp, -16
    sd      ra, 8(sp)
    sd      s0, 0(sp)
    mv      s0, a0
.Lputs_loop:
    lbu     a0, 0(s0)
    beqz    a0, .Lputs_done
    call    uart_putc
    addi    s0, s0, 1
    j       .Lputs_loop
.Lputs_done:
    ld      s0, 0(sp)
    ld      ra, 8(sp)
    addi    sp, sp, 16
    ret
    .size   uart_puts, . - uart_puts

    .section .rodata, "a", @progbits
    .align  3
boot_banner:
    .asciz "\r\n[DitShield] VisionFive 2 (RV64GC / JH7110) bare-metal bring-up OK\r\n"
