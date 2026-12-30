/*
 * DitShield Bare-Metal Entry — ESP32-C3 (RV32IMC)
 *
 * Minimal bring-up stub:
 *   1. Mask interrupts (M-mode)
 *   2. Disable TIMG0/TIMG1/RTC watchdogs and enable SWD auto-feed
 *   3. Initialize stack pointer
 *   4. Zero .bss
 *   5. Print bring-up banner over UART0 (0x60000000)
 *   6. Enter watchdog-safe idle loop
 */

.equ UART0_FIFO_REG,        0x60000000  /* UART0 TX/RX FIFO */
.equ UART0_STATUS_REG,      0x6000001C  /* UART0 status; [23:16] = TXFIFO_CNT */
.equ UART0_TXFIFO_MAX,      126         /* Leave headroom in 128-byte FIFO */

.equ TIMG0_WDTCONFIG0_REG,  0x6001F048
.equ TIMG0_WDTWPROTECT_REG, 0x6001F064
.equ TIMG1_WDTCONFIG0_REG,  0x60020048
.equ TIMG1_WDTWPROTECT_REG, 0x60020064
.equ TIMG_WDT_WKEY_VALUE,   0x50D83AA1

.equ RTC_CNTL_WDTCONFIG0,   0x60008090
.equ RTC_CNTL_WDTWPROTECT,  0x600080A8
.equ RTC_CNTL_SWD_CONF,     0x600080AC
.equ RTC_CNTL_SWD_WPROTECT, 0x600080B0
.equ RTC_WDT_WKEY_VALUE,    0x50D83AA1
.equ RTC_SWD_WKEY_VALUE,    0x8F1D312A
.equ RTC_SWD_AUTO_FEED_EN,  0x40000000  /* Bit 30 */

    .section .text.entry, "ax", @progbits
    .global _start
    .type   _start, @function
    .align  2
_start:
    /* 1. Disable interrupts. */
    csrw    mstatus, zero
    csrw    mie, zero

    /* 2. Disable Timer Group 0 & 1 watchdogs. */
    li      t0, TIMG0_WDTWPROTECT_REG
    li      t1, TIMG_WDT_WKEY_VALUE
    sw      t1, 0(t0)
    li      t0, TIMG0_WDTCONFIG0_REG
    sw      zero, 0(t0)

    li      t0, TIMG1_WDTWPROTECT_REG
    sw      t1, 0(t0)
    li      t0, TIMG1_WDTCONFIG0_REG
    sw      zero, 0(t0)

    /* Disable RTC watchdog and enable super-watchdog (SWD) auto-feed. */
    li      t0, RTC_CNTL_WDTWPROTECT
    li      t1, RTC_WDT_WKEY_VALUE
    sw      t1, 0(t0)
    li      t0, RTC_CNTL_WDTCONFIG0
    sw      zero, 0(t0)

    li      t0, RTC_CNTL_SWD_WPROTECT
    li      t1, RTC_SWD_WKEY_VALUE
    sw      t1, 0(t0)
    li      t0, RTC_CNTL_SWD_CONF
    lw      t1, 0(t0)
    li      t2, RTC_SWD_AUTO_FEED_EN
    or      t1, t1, t2
    sw      t1, 0(t0)

    /* 3. Set up stack pointer (16-byte aligned). */
    la      sp, _stack_top

    /* 4. Zero .bss section (4-byte aligned). */
    la      t0, __bss_start
    la      t1, __bss_end
.Lbss_loop:
    bgeu    t0, t1, .Lbss_done
    sw      zero, 0(t0)
    addi    t0, t0, 4
    j       .Lbss_loop
.Lbss_done:

    /* 5. Print bring-up banner over UART0. */
    la      a0, boot_banner
    call    uart_puts

    /* 6. Watchdog-safe idle loop. */
.Lidle:
    wfi
    j       .Lidle
    .size   _start, . - _start

/*
 * uart_putc(uint8_t c in a0)
 * Waits for space in the ESP32-C3 UART0 TX FIFO and writes one byte.
 */
    .section .text, "ax", @progbits
    .global uart_putc
    .type   uart_putc, @function
    .align  2
uart_putc:
    li      t0, UART0_STATUS_REG
.Luart_wait:
    lw      t1, 0(t0)
    srli    t1, t1, 16
    andi    t1, t1, 0xFF
    li      t2, UART0_TXFIFO_MAX
    bgeu    t1, t2, .Luart_wait
    li      t0, UART0_FIFO_REG
    sw      a0, 0(t0)
    ret
    .size   uart_putc, . - uart_putc

/*
 * uart_puts(const char *s in a0)
 * Prints a NUL-terminated string over UART0.
 */
    .global uart_puts
    .type   uart_puts, @function
    .align  2
uart_puts:
    addi    sp, sp, -16
    sw      ra, 12(sp)
    sw      s0, 8(sp)
    mv      s0, a0
.Lputs_loop:
    lbu     a0, 0(s0)
    beqz    a0, .Lputs_done
    call    uart_putc
    addi    s0, s0, 1
    j       .Lputs_loop
.Lputs_done:
    lw      s0, 8(sp)
    lw      ra, 12(sp)
    addi    sp, sp, 16
    ret
    .size   uart_puts, . - uart_puts

    .section .rodata, "a", @progbits
    .align  2
boot_banner:
    .asciz "\r\n[DitShield] ESP32-C3 (RV32IMC) bare-metal bring-up OK\r\n"
