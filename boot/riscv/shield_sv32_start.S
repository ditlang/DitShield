/* DitShield / boot/riscv/shield_sv32_start.S
 * Bare-metal RISC-V (RV32) Per-Session Sv32 U=1 Page Table Isolation.
 * Zero Linux, zero libc.
 *
 * Links pure-Dit module:
 *   - ds_policy.dt (dit_f1)
 *
 * Memory map (4 MiB Sv32 superpages):
 *   PT_SESS_A = 0x80100000 (ASID=1):
 *     - VA 0x10000000 -> PA 0x10000000 (UART,   V|R|W|A|D   = 0xC7, U=0)
 *     - VA 0x80000000 -> PA 0x80000000 (kernel, V|R|W|X|A|D = 0xCF, U=0)
 *     - VA 0x40000000 -> PA 0x80400000 (Sess A, V|R|W|U|A|D = 0xD7, U=1)
 *     (PA 0x80800000 is NOT mapped in PT_SESS_A)
 *
 *   PT_SESS_B = 0x80104000 (ASID=2):
 *     - VA 0x10000000 -> PA 0x10000000 (UART,   V|R|W|A|D   = 0xC7, U=0)
 *     - VA 0x80000000 -> PA 0x80000000 (kernel, V|R|W|X|A|D = 0xCF, U=0)
 *     - VA 0x40000000 -> PA 0x80800000 (Sess B, V|R|W|U|A|D = 0xD7, U=1)
 *     (PA 0x80400000 is NOT mapped in PT_SESS_B)
 */
.section .text.boot
.global _start

.equ UART_BASE,      0x10000000
.equ KERNEL_BASE,    0x80000000

.equ PT_SESS_A,      0x80100000
.equ PT_SESS_B,      0x80104000

.equ SESS_VA,        0x40000000
.equ SESS_A_PA,      0x80400000
.equ SESS_B_PA,      0x80800000

.equ MARKER_A,       0xAAAA1111
.equ MARKER_B,       0xBBBB2222

/* Sv32 PTE flags */
.equ PTE_UART,       0x000000C7   /* V|R|W|A|D       (U=0) */
.equ PTE_KERN,       0x000000CF   /* V|R|W|X|A|D     (U=0) */
.equ PTE_USER_RW,    0x000000D7   /* V|R|W|U|A|D     (U=1) */

/* Sv32 satp values: MODE=1 (bit 31) | (ASID << 22) | (PT_PA >> 12) */
.equ SATP_SESS_A,    0x80480100   /* MODE=1, ASID=1, PPN=0x80100 */
.equ SATP_SESS_B,    0x80880104   /* MODE=1, ASID=2, PPN=0x80104 */

_start:
    /* Set up stack and zero BSS */
    la sp, _stack_top
    la t0, _bss_start
    la t1, _bss_end
1:  bge t0, t1, 2f
    sw zero, 0(t0)
    addi t0, t0, 4
    j 1b
2:
    /* Install M-mode trap handler */
    la t0, trap_entry
    csrw mtvec, t0

    /* Open PMP0 (NAPOT RWX) so S-mode can access mapped physical memory */
    li t0, 0xFFFFFFFF
    csrw pmpaddr0, t0
    li t0, 0x1F
    csrw pmpcfg0, t0

    /* Banner */
    la a0, msg_boot
    call uart_puts

    /* Clear first word of Session A and B physical pages before enabling Sv32 */
    li t0, SESS_A_PA
    sw zero, 0(t0)
    li t0, SESS_B_PA
    sw zero, 0(t0)

    /* Zero PT_SESS_A (4 KiB) */
    li t0, PT_SESS_A
    li t1, PT_SESS_A + 4096
3:  sw zero, 0(t0)
    addi t0, t0, 4
    blt t0, t1, 3b

    /* Zero PT_SESS_B (4 KiB) */
    li t0, PT_SESS_B
    li t1, PT_SESS_B + 4096
4:  sw zero, 0(t0)
    addi t0, t0, 4
    blt t0, t1, 4b

    /* Populate PT_SESS_A (0x80100000) */
    li t0, PT_SESS_A
    li t1, ((UART_BASE >> 2) | PTE_UART)       /* VPN[1]=64  -> offset 0x100 */
    sw t1, (64 * 4)(t0)
    li t1, ((KERNEL_BASE >> 2) | PTE_KERN)     /* VPN[1]=512 -> offset 0x800 */
    li t2, (512 * 4)
    add t2, t0, t2
    sw t1, 0(t2)
    li t1, ((SESS_A_PA >> 2) | PTE_USER_RW)    /* VPN[1]=256 -> offset 0x400 */
    sw t1, (256 * 4)(t0)

    /* Populate PT_SESS_B (0x80104000) */
    li t0, PT_SESS_B
    li t1, ((UART_BASE >> 2) | PTE_UART)       /* VPN[1]=64  -> offset 0x100 */
    sw t1, (64 * 4)(t0)
    li t1, ((KERNEL_BASE >> 2) | PTE_KERN)     /* VPN[1]=512 -> offset 0x800 */
    li t2, (512 * 4)
    add t2, t0, t2
    sw t1, 0(t2)
    li t1, ((SESS_B_PA >> 2) | PTE_USER_RW)    /* VPN[1]=256 -> offset 0x400 */
    sw t1, (256 * 4)(t0)

    la a0, msg_pt_ok
    call uart_puts

    /* Verify pure-Dit policy gate dit_f1 is linked and enforces ring_mode=0 */
    li a0, 10
    li a1, 0
    li a2, 1
    call dit_f1
    beqz a0, shield_fail

    li a0, 120
    li a1, 0
    li a2, 1
    call dit_f1
    bnez a0, shield_fail

    la a0, msg_policy_ok
    call uart_puts

    /* Load PT_SESS_A into satp and flush TLB before entering S-mode */
    li t0, SATP_SESS_A
    csrw satp, t0
    sfence.vma zero, zero

    /* Drop from M-mode to S-mode (MPP=01) with SUM=1 so S-mode accesses U=1 pages */
    li t0, 0x00001800               /* clear MPP */
    csrc mstatus, t0
    li t0, (0x00000800 | 0x00040000) /* MPP=S (01), SUM=1 (bit 18) */
    csrs mstatus, t0
    la t0, smode_entry
    csrw mepc, t0
    mret

/* Runs in S-mode with Sv32 hardware translation active */
smode_entry:
    /* Step 1: Under PT_SESS_A, write MARKER_A (0xAAAA1111) to VA 0x40000000 */
    li s0, SESS_VA
    li s1, MARKER_A
    sw s1, 0(s0)
    lw t0, 0(s0)
    bne t0, s1, shield_fail

    la a0, msg_a_write
    call uart_puts

    /* Step 2: Switch satp to PT_SESS_B + sfence.vma, write MARKER_B (0xBBBB2222) to same VA 0x40000000 */
    li t0, SATP_SESS_B
    csrw satp, t0
    sfence.vma zero, zero

    li s2, MARKER_B
    sw s2, 0(s0)
    lw t0, 0(s0)
    bne t0, s2, shield_fail

    la a0, msg_b_write
    call uart_puts

    /* Step 3: Switch satp back to PT_SESS_A + sfence.vma, prove VA 0x40000000 still holds 0xAAAA1111 */
    li t0, SATP_SESS_A
    csrw satp, t0
    sfence.vma zero, zero

    lw t0, 0(s0)
    bne t0, s1, shield_fail

    la a0, msg_a_verify
    call uart_puts

    la a0, msg_done
    call uart_puts

halt:
    wfi
    j halt

shield_fail:
    la a0, msg_fail
    call uart_puts
    j halt

/* M-mode trap handler for unexpected exceptions */
.align 4
trap_entry:
    la a0, msg_trap
    call uart_puts
    j halt

uart_putc:
    li t0, UART_BASE
    sb a0, 0(t0)
    ret

uart_puts:
    addi sp, sp, -8
    sw ra, 4(sp)
    sw s0, 0(sp)
    mv s0, a0
1:  lbu a0, 0(s0)
    beqz a0, 2f
    call uart_putc
    addi s0, s0, 1
    j 1b
2:  lw s0, 0(sp)
    lw ra, 4(sp)
    addi sp, sp, 8
    ret

.section .rodata
msg_boot:      .asciz "DitShield Sv32: per-session U=1 page table isolation boot\r\n"
msg_pt_ok:     .asciz "[ok] Built PT_SESS_A (0x80100000 -> PA 0x80400000) & PT_SESS_B (0x80104000 -> PA 0x80800000)\r\n"
msg_policy_ok: .asciz "[ok] Pure-Dit ds_policy.dt dit_f1 verified (allow=1, deny=0)\r\n"
msg_a_write:   .asciz "[ok] PT_SESS_A: wrote 0xAAAA1111 to VA 0x40000000\r\n"
msg_b_write:   .asciz "[ok] PT_SESS_B: wrote 0xBBBB2222 to VA 0x40000000\r\n"
msg_a_verify:  .asciz "[ok] PT_SESS_A: VA 0x40000000 still holds 0xAAAA1111\r\n"
msg_done:      .asciz "SHIELD_SV32_ISOLATION_VERIFIED\r\n"
msg_fail:      .asciz "[FAIL] Sv32 isolation check failed\r\n"
msg_trap:      .asciz "[FAIL] Unexpected M-mode trap\r\n"
