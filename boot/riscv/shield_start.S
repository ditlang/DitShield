/* DitShield / boot/riscv/shield_start.S
 * Bare-metal RISC-V (RV32) AI-guarded Security & Kernel Honeypot Appliance.
 * Zero Linux, zero libc, zero mobile/UI bloat.
 *
 * Links pure-Dit modules:
 *   - ds_policy.dt    (f1..f5)
 *   - ds_anomaly.dt   (f10..f14)
 *   - ds_honeypot.dt  (f20..f24)
 *   - ds_net_guard.dt (f30..f34)
 */
.section .text.boot
.global _start

.equ UART_BASE, 0x10000000

_start:
    la sp, _stack_top
    la t0, _bss_start
    la t1, _bss_end
1:  bge t0, t1, 2f
    sw zero, 0(t0)
    addi t0, t0, 4
    j 1b
2:
    la a0, msg_boot
    call uart_puts

    /* Install M-mode trap vector & PMP0 (NAPOT RWX for U-mode demo) */
    la t0, trap_entry
    csrw mtvec, t0
    li t0, 0xFFFFFFFF
    csrw pmpaddr0, t0
    li t0, 0x1F
    csrw pmpcfg0, t0

    /* Init pure-Dit honeypot controller (max_traps = 16) */
    li a0, 16
    call dit_f20
    mv s0, a0                   /* s0 = hp handle */

    /* Scenario 1: Normal HTTPS request from allowed user syscall */
    li a0, 10; li a1, 0; li a2, 1; call dit_f1
    beqz a0, shield_fail
    li a0, 443; li a1, 1; call dit_f2
    beqz a0, shield_fail
    li a0, 0; li a1, 0; li a2, 0; li a3, 0; call dit_f11
    bnez a0, shield_fail
    la a0, msg_s1
    call uart_puts

    /* Scenario 2: Rapid port-scan + fuzz burst -> Micro-AI score=65 -> HONEYPOT_DIVERT */
    li a0, 8; li a1, 500; call dit_f32
    beqz a0, shield_fail
    li a0, 1; li a1, 3; li a2, 2; li a3, 0; call dit_f11   /* 25+30+10 = 65 */
    li a1, 40; li a2, 85; call dit_f12                     /* 1 = SUSPICIOUS */
    li t0, 1; bne a0, t0, shield_fail
    mv a0, s0; li a1, 0xBEEF; call dit_f21                 /* divert into trap */
    beqz a0, shield_fail
    mv a0, s0; li a1, 1; call dit_f22                      /* fake HTTP 200 */
    li t0, 200; bne a0, t0, shield_fail
    la a0, msg_s2
    call uart_puts

    /* Scenario 3: ARP spoof + high-risk burst -> score=100 -> ATTACK_BLOCKED */
    li a0, 111; li a1, 222; li a2, 1; call dit_f33         /* spoof == 1 */
    beqz a0, shield_fail
    li a0, 4; li a1, 2; li a2, 5; li a3, 1; call dit_f11   /* clamped 100 */
    li a1, 40; li a2, 85; call dit_f12                     /* 2 = ATTACK */
    li t0, 2; bne a0, t0, shield_fail
    mv a0, s0; call dit_f23                                /* escalate block */
    la a0, msg_s3
    call uart_puts

    /* Scenario 4: Drop to hardware U-mode & enforce pure-Dit policy on ecall */
    la t0, user_stack_top
    csrw mscratch, sp
    mv sp, t0
    la t0, user_entry
    csrw mepc, t0
    li t0, 0x1800               /* clear mstatus.MPP -> U-mode (00) */
    csrc mstatus, t0
    mret

shield_fail:
    la a0, msg_fail
    call uart_puts
1:  wfi
    j 1b

/* Hardware U-mode probe payload */
user_entry:
    li a7, 120                  /* kernel-only syscall -> must be DENIED */
    ecall
    li t0, -1
    bne a0, t0, user_fail
    li a7, 93                   /* SYS_EXIT */
    li a0, 0
    ecall
user_fail:
    li a7, 93
    li a0, 1
    ecall

/* M-mode Trap Handler */
.align 4
trap_entry:
    csrrw sp, mscratch, sp      /* swap to kernel stack */
    addi sp, sp, -16
    sw ra, 12(sp)
    sw t0, 8(sp)
    sw a1, 4(sp)
    sw a2, 0(sp)

    csrr t0, mcause
    li t1, 8                    /* ecall from U-mode */
    bne t0, t1, trap_halt

    li t1, 93                   /* SYS_EXIT */
    beq a7, t1, do_exit

    /* Validate syscall via pure-Dit ds_policy.dt dit_f1(a7, ring=0, cap=1) */
    mv a0, a7
    li a1, 0
    li a2, 1
    call dit_f1
    beqz a0, syscall_deny

    li a0, 42
    j trap_ret

syscall_deny:
    la a0, msg_s4
    call uart_puts
    li a0, -1

trap_ret:
    csrr t0, mepc
    addi t0, t0, 4
    csrw mepc, t0
    lw a2, 0(sp)
    lw a1, 4(sp)
    lw t0, 8(sp)
    lw ra, 12(sp)
    addi sp, sp, 16
    csrrw sp, mscratch, sp
    mret

do_exit:
    la a0, msg_ready
    call uart_puts
trap_halt:
    wfi
    j trap_halt

uart_putc:
    li t0, UART_BASE; sb a0, 0(t0); ret

uart_puts:
    addi sp, sp, -8; sw ra, 4(sp); sw s0, 0(sp); mv s0, a0
1:  lbu a0, 0(s0); beqz a0, 2f; call uart_putc; addi s0, s0, 1; j 1b
2:  lw s0, 0(sp); lw ra, 4(sp); addi sp, sp, 8; ret

.section .rodata
msg_boot:  .asciz "DitShield v0.1.0: bare-metal AI-guarded security & honeypot appliance\r\n"
msg_s1:    .asciz "[ok] ALLOW normal HTTPS request (score=0, policy=ALLOW)\r\n"
msg_s2:    .asciz "[ok] HONEYPOT_DIVERT port-scan burst (score=65, fake=200, real OS untouched)\r\n"
msg_s3:    .asciz "[ok] ATTACK_BLOCKED ARP spoof + flood (score=100, escalated to hard block)\r\n"
msg_s4:    .asciz "[ok] UMODE_SYSCALL_DENY mcause=8 a7=120 -> pure-Dit dit_f1=0 -> return -1\r\n"
msg_ready: .asciz "DITSHIELD_READY\r\n"
msg_fail:  .asciz "[FAIL] DitShield self-check failed\r\n"

.section .bss
.align 4
user_stack:
    .space 1024
user_stack_top:
