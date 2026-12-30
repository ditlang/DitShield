/* DitShield / boot/riscv/shield_net_start.S
 * Live bare-metal RISC-V (RV32) VirtIO-Net v2 RX/TX Packet Filter.
 * Zero Linux, zero libc, zero external OS.
 *
 * Links pure-Dit modules:
 *   - ds_anomaly.dt   (f10..f14)
 *   - ds_honeypot.dt  (f20..f24)
 *   - ds_net_guard.dt (f30..f34)
 *
 * 1. Probes virtio-mmio (0x10001000..0x10008000) for virtio-net-device (ID=1),
 *    initializes RX queue 0 (4 buffers) & TX queue 1.
 * 2. Sends a real 54B Ethernet+ARP Request (10.0.2.15 -> 10.0.2.2), polls RX queue 0
 *    for the real ARP Reply from QEMU SLIRP (filtered via dit_f34 ds_pkt_size_ok),
 *    and extracts the gateway's real 6-byte src MAC.
 * 3. Builds a real 54B IPv4+ICMP Echo Request (ping 10.0.2.2) with RFC 1071
 *    checksums folded via pure-Dit dit_f30 (ds_fold16).
 * 4. Transmits on TX queue 1 and polls RX queue 0 for the real ICMP Echo Reply,
 *    filtering every incoming frame through dit_f34 (ds_pkt_size_ok(len, 1500))
 *    and dit_f31 (ds_ip_ok(ver_ihl, total_len)) for IPv4 packets.
 * 5. Feeds a simulated port-scan burst check into pure-Dit dit_f32(8, 500),
 *    dit_f11, dit_f12, and dit_f21 (+ dit_f22 fake reply).
 * 6. Prints SHIELD_NET_READY on UART.
 */
.section .text.boot
.global _start

.equ UART_BASE,      0x10000000
.equ VIRTIO_MAGIC,   0x74726976
.equ VIRTIO_NET_ID,  1

/* VirtIO-MMIO v2 offsets */
.equ MMIO_MAGIC,         0x000
.equ MMIO_DEVICE_ID,     0x008
.equ MMIO_DEV_FEAT_SEL,  0x014
.equ MMIO_DRV_FEAT,      0x020
.equ MMIO_DRV_FEAT_SEL,  0x024
.equ MMIO_QUEUE_SEL,     0x030
.equ MMIO_QUEUE_NUM,     0x038
.equ MMIO_QUEUE_READY,   0x044
.equ MMIO_QUEUE_NOTIFY,  0x050
.equ MMIO_STATUS,        0x070
.equ MMIO_DESC_LOW,      0x080
.equ MMIO_DESC_HIGH,     0x084
.equ MMIO_AVAIL_LOW,     0x090
.equ MMIO_AVAIL_HIGH,    0x094
.equ MMIO_USED_LOW,      0x0a0
.equ MMIO_USED_HIGH,     0x0a4

/* Bare-metal RAM layout (4 KiB aligned) */
.equ RX_DESC,      0x80110000
.equ RX_AVAIL,     0x80111000
.equ RX_USED,      0x80112000
.equ RX_BUFS,      0x80113000   /* 4 * 2048 B = 8 KiB */
.equ TX_DESC,      0x80120000
.equ TX_AVAIL,     0x80121000
.equ TX_USED,      0x80122000
.equ TX_BUF_ARP,   0x80123000   /* 12B hdr + 14B Eth + 28B ARP = 54B */
.equ TX_BUF_ICMP,  0x80123100   /* 12B hdr + 14B Eth + 20B IPv4 + 8B ICMP = 54B */
.equ GW_MAC_BUF,   0x80124000   /* extracted 6-byte gateway MAC */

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

    /* Init pure-Dit honeypot controller (max_traps = 16) */
    li a0, 16
    call dit_f20
    mv s7, a0                   /* s7 = hp handle */

    /* 1. Probe & Init VirtIO-Net v2 RX/TX */
    call net_probe
    beqz a0, no_net
    mv s10, a0                  /* s10 = virtio-net MMIO base */
    li s9, 0                    /* s9 = rx_last_used_idx */
    li s8, 0                    /* s8 = tx_next_idx */

    mv a0, s10
    call net_init_rx_tx
    la a0, msg_net_init
    call uart_puts

    /* 2. Transmit real 54B Ethernet+ARP Request (10.0.2.15 -> 10.0.2.2) */
    mv a0, s10
    call net_tx_arp_request
    la a0, msg_arp_tx
    call uart_puts

    /* Poll RX queue 0 for real ARP Reply and extract gateway 6-byte src MAC */
    call net_rx_poll_arp
    beqz a0, arp_timeout

    la a0, msg_arp_rx
    call uart_puts
    li a0, GW_MAC_BUF
    call uart_print_mac
    la a0, msg_crlf
    call uart_puts

    /* 3. Build real 54B IPv4 + ICMP Echo Request (ping 10.0.2.2, csum via dit_f30) */
    call net_build_icmp_ping

    /* 4. Transmit ICMP Echo Request on TX queue 1 */
    mv a0, s10
    call net_tx_icmp_ping
    la a0, msg_ping_tx
    call uart_puts

    /* Poll RX queue 0 for real ICMP Echo Reply (filtered via dit_f34 + dit_f31) */
    call net_rx_poll_icmp
    beqz a0, ping_timeout

    la a0, msg_ping_ok
    call uart_puts

    /* 5. Simulated port-scan burst check into pure-Dit dit_f32 + dit_f11 + dit_f12 + dit_f21 */
    li a0, 8
    li a1, 500
    call dit_f32                /* ds_scan_detect(8, 500) -> 1 */
    beqz a0, shield_fail

    li a0, 1
    li a1, 3
    li a2, 2
    li a3, 0
    call dit_f11                /* ds_score_events(1,3,2,0) -> 25+30+10 = 65 */
    li a1, 40
    li a2, 85
    call dit_f12                /* ds_classify(65, 40, 85) -> 1 (SUSPICIOUS) */
    li t0, 1
    bne a0, t0, shield_fail

    mv a0, s7
    li a1, 0xBEEF
    call dit_f21                /* ds_hp_divert(hp, 0xBEEF) -> 1 */
    beqz a0, shield_fail

    mv a0, s7
    li a1, 1
    call dit_f22                /* ds_hp_fake_reply(hp, 1) -> 200 */
    li t0, 200
    bne a0, t0, shield_fail

    la a0, msg_scan_ok
    call uart_puts

    /* 6. Ready */
    la a0, msg_ready
    call uart_puts
    j halt

arp_timeout:
    la a0, msg_arp_to
    call uart_puts
    j halt

ping_timeout:
    la a0, msg_ping_to
    call uart_puts
    j halt

no_net:
    la a0, msg_nonet
    call uart_puts
    j halt

shield_fail:
    la a0, msg_fail
    call uart_puts

halt:
1:  wfi
    j 1b

/* --- VirtIO-Net v2 RX/TX Driver --- */
net_probe:
    li t0, 0x10001000
    li t1, 0x10009000
    li t2, VIRTIO_MAGIC
    li t3, VIRTIO_NET_ID
1:  bge t0, t1, 2f
    lw t4, MMIO_MAGIC(t0)
    bne t4, t2, 3f
    lw t4, MMIO_DEVICE_ID(t0)
    beq t4, t3, 4f
3:  li t5, 0x1000
    add t0, t0, t5
    j 1b
2:  li a0, 0
    ret
4:  mv a0, t0
    ret

net_init_rx_tx:
    mv t0, a0
    sw zero, MMIO_STATUS(t0)
    li t1, 1; sw t1, MMIO_STATUS(t0)        /* ACKNOWLEDGE */
    li t1, 3; sw t1, MMIO_STATUS(t0)        /* DRIVER */
    sw zero, MMIO_DEV_FEAT_SEL(t0)
    sw zero, MMIO_DRV_FEAT_SEL(t0)
    sw zero, MMIO_DRV_FEAT(t0)              /* software checksums (no offload) */
    li t1, 1; sw t1, MMIO_DRV_FEAT_SEL(t0)
    sw t1, MMIO_DRV_FEAT(t0)                /* VIRTIO_F_VERSION_1 */
    li t1, 11; sw t1, MMIO_STATUS(t0)       /* FEATURES_OK */

    /* Clear RX & TX ring memory */
    li t2, RX_DESC; li t3, RX_USED; li t4, 0x1000; add t3, t3, t4
1:  bge t2, t3, 2f; sw zero, 0(t2); addi t2, t2, 4; j 1b
2:  li t2, TX_DESC; li t3, TX_USED; li t4, 0x1000; add t3, t3, t4
3:  bge t2, t3, 4f; sw zero, 0(t2); addi t2, t2, 4; j 3b
4:
    /* Configure Queue 0 (RX) with 4 pre-posted 2048B buffers */
    sw zero, MMIO_QUEUE_SEL(t0)
    li t1, 4; sw t1, MMIO_QUEUE_NUM(t0)
    li t1, RX_DESC;  sw t1, MMIO_DESC_LOW(t0);  sw zero, MMIO_DESC_HIGH(t0)
    li t1, RX_AVAIL; sw t1, MMIO_AVAIL_LOW(t0); sw zero, MMIO_AVAIL_HIGH(t0)
    li t1, RX_USED;  sw t1, MMIO_USED_LOW(t0);  sw zero, MMIO_USED_HIGH(t0)

    li t1, 0
5:  li t2, 4; bge t1, t2, 6f
    slli t3, t1, 4; li t4, RX_DESC; add t4, t4, t3
    slli t5, t1, 11; li t6, RX_BUFS; add t6, t6, t5   /* 2048 B stride */
    sw t6, 0(t4); sw zero, 4(t4)
    li t5, 2048; sw t5, 8(t4)
    li t5, 2; sh t5, 12(t4)                 /* VRING_DESC_F_WRITE */
    sh zero, 14(t4)
    slli t3, t1, 1; li t4, RX_AVAIL; add t4, t4, t3
    sh t1, 4(t4)
    addi t1, t1, 1; j 5b
6:  fence w, w
    li t4, RX_AVAIL; li t1, 4; sh t1, 2(t4)
    li t1, 1; sw t1, MMIO_QUEUE_READY(t0)

    /* Configure Queue 1 (TX) */
    li t1, 1; sw t1, MMIO_QUEUE_SEL(t0)
    li t1, 4; sw t1, MMIO_QUEUE_NUM(t0)
    li t1, TX_DESC;  sw t1, MMIO_DESC_LOW(t0);  sw zero, MMIO_DESC_HIGH(t0)
    li t1, TX_AVAIL; sw t1, MMIO_AVAIL_LOW(t0); sw zero, MMIO_AVAIL_HIGH(t0)
    li t1, TX_USED;  sw t1, MMIO_USED_LOW(t0);  sw zero, MMIO_USED_HIGH(t0)
    li t1, 1; sw t1, MMIO_QUEUE_READY(t0)

    li t1, 15; sw t1, MMIO_STATUS(t0)       /* DRIVER_OK */
    fence rw, rw
    sw zero, MMIO_QUEUE_NOTIFY(t0)          /* kick RX queue 0 */
    ret

/* Generic TX helper: a0 = mmio_base, a1 = buf_addr, a2 = len */
net_tx_send:
    andi t1, s8, 3                          /* desc slot = s8 % 4 */
    slli t2, t1, 4
    li t3, TX_DESC
    add t3, t3, t2
    sw a1, 0(t3); sw zero, 4(t3)
    sw a2, 8(t3)
    sh zero, 12(t3); sh zero, 14(t3)

    li t4, TX_AVAIL
    slli t5, t1, 1
    add t5, t4, t5
    sh t1, 4(t5)                            /* avail.ring[slot] = desc slot */
    fence w, w
    addi s8, s8, 1
    sh s8, 2(t4)                            /* avail.idx = s8 */
    fence rw, rw
    li t6, 1
    sw t6, MMIO_QUEUE_NOTIFY(a0)            /* kick TX queue 1 */

    li t4, TX_USED
1:  lhu t5, 2(t4)
    bne t5, s8, 1b
    ret

/* Build & send 12B virtio_net_hdr + 42B Ethernet/ARP Request (54B) */
net_tx_arp_request:
    addi sp, sp, -8; sw ra, 4(sp); sw a0, 0(sp)
    la t1, arp_req_pkt
    li t2, TX_BUF_ARP
    li t3, 54
1:  beqz t3, 2f
    lbu t4, 0(t1); sb t4, 0(t2)
    addi t1, t1, 1; addi t2, t2, 1; addi t3, t3, -1; j 1b
2:
    lw a0, 0(sp)
    li a1, TX_BUF_ARP
    li a2, 54
    call net_tx_send
    lw ra, 4(sp); addi sp, sp, 8
    ret

/* Poll RX queue 0 for ARP Reply (EtherType 0x0806, OPER 2),
 * filtered via pure-Dit dit_f34 (ds_pkt_size_ok(len, 1500)).
 * Extracts 6B src MAC -> GW_MAC_BUF. */
net_rx_poll_arp:
    addi sp, sp, -16; sw ra, 12(sp); sw s0, 8(sp); sw s1, 4(sp)
    li s0, RX_USED
    li s1, 5000000
1:  fence r, r
    lhu t2, 2(s0)
    bne t2, s9, 2f
    addi s1, s1, -1
    bnez s1, 1b
    li a0, 0
    j 9f
2:
    /* Consume used ring entry at s9 % 4 */
    andi t4, s9, 3
    slli t4, t4, 3
    add t4, s0, t4
    lw t5, 4(t4)                            /* desc id */
    lw t6, 8(t4)                            /* total bytes written (incl. 12B virtio hdr) */
    addi s9, s9, 1

    /* Filter frame size via pure-Dit dit_f34(eth_len, 1500) */
    li t0, 12
    blt t6, t0, 1b
    addi a0, t6, -12
    li a1, 1500
    slli t6, t5, 11
    li t3, RX_BUFS
    add t3, t3, t6                          /* t3 = packet buffer */
    sw t3, 0(sp)
    call dit_f34
    lw t3, 0(sp)
    beqz a0, 1b

    /* Check EtherType == 0x0806 at +24..+25 and ARP OPER == 0x0002 at +32..+33 */
    lbu t4, 24(t3); li t6, 0x08; bne t4, t6, 1b
    lbu t4, 25(t3); li t6, 0x06; bne t4, t6, 1b
    lbu t4, 32(t3); bnez t4, 1b
    lbu t4, 33(t3); li t6, 0x02; bne t4, t6, 1b

    /* Extract gateway's real 6-byte Ethernet source MAC from offset 18..23 */
    li t4, GW_MAC_BUF
    li t5, 6
    addi t3, t3, 18
3:  beqz t5, 4f
    lbu t6, 0(t3); sb t6, 0(t4)
    addi t3, t3, 1; addi t4, t4, 1; addi t5, t5, -1; j 3b
4:
    li a0, 1
9:  lw s1, 4(sp); lw s0, 8(sp); lw ra, 12(sp); addi sp, sp, 16
    ret

/* RFC 1071 ones-complement 16-bit checksum using pure-Dit dit_f30 (ds_fold16)
 * a0 = pointer to header bytes, a1 = byte length
 * returns a0 = 16-bit checksum (host order, ready to store big-endian) */
net_csum16:
    addi sp, sp, -8; sw ra, 4(sp); sw s0, 0(sp)
    li t0, 0                                /* 32-bit accumulator */
1:  li t1, 2
    blt a1, t1, 2f
    lbu t2, 0(a0)
    slli t2, t2, 8
    lbu t3, 1(a0)
    or t2, t2, t3
    add t0, t0, t2
    addi a0, a0, 2
    addi a1, a1, -2
    j 1b
2:  beqz a1, 3f
    lbu t2, 0(a0)
    slli t2, t2, 8
    add t0, t0, t2
3:
    mv a0, t0
    call dit_f30                            /* pure-Dit ds_fold16(sum) -> 65535 - folded */
    lw s0, 0(sp); lw ra, 4(sp); addi sp, sp, 8
    ret

/* Build 54B packet at TX_BUF_ICMP:
 *   0..11:  virtio_net_hdr (12B zeros)
 *   12..25: Ethernet header (dst = GW_MAC_BUF, src = 52:54:00:12:34:56, type = 0x0800)
 *   26..45: IPv4 header (20B, proto = 1, 10.0.2.15 -> 10.0.2.2, RFC 1071 csum)
 *   46..53: ICMP Echo Request (8B, type = 8, code = 0, id = 0x1234, seq = 1, csum) */
net_build_icmp_ping:
    addi sp, sp, -8; sw ra, 4(sp); sw s0, 0(sp)

    /* Clear 64 bytes */
    li t0, TX_BUF_ICMP
    li t1, 64
1:  beqz t1, 2f; sw zero, 0(t0); addi t0, t0, 4; addi t1, t1, -4; j 1b
2:
    li s0, TX_BUF_ICMP

    /* Ethernet dst MAC = extracted gateway MAC (6 bytes at offset 12) */
    li t0, GW_MAC_BUF
    addi t1, s0, 12
    li t2, 6
3:  beqz t2, 4f
    lbu t3, 0(t0); sb t3, 0(t1)
    addi t0, t0, 1; addi t1, t1, 1; addi t2, t2, -1; j 3b
4:
    /* Ethernet src MAC = 52:54:00:12:34:56 (offset 18) */
    li t0, 0x52; sb t0, 18(s0)
    li t0, 0x54; sb t0, 19(s0)
    sb zero, 20(s0)
    li t0, 0x12; sb t0, 21(s0)
    li t0, 0x34; sb t0, 22(s0)
    li t0, 0x56; sb t0, 23(s0)
    /* EtherType = 0x0800 (IPv4) */
    li t0, 0x08; sb t0, 24(s0)
    sb zero, 25(s0)

    /* IPv4 Header (20B at offset 26..45) */
    li t0, 0x45; sb t0, 26(s0)              /* Version=4, IHL=5 */
    sb zero, 27(s0)                         /* TOS/DSCP */
    sb zero, 28(s0); li t0, 28; sb t0, 29(s0) /* Total Length = 28 (20 IP + 8 ICMP) */
    sb zero, 30(s0); li t0, 1;  sb t0, 31(s0) /* Identification = 0x0001 */
    sb zero, 32(s0); sb zero, 33(s0)        /* Flags/Frag Offset = 0 */
    li t0, 64;   sb t0, 34(s0)              /* TTL = 64 */
    li t0, 1;    sb t0, 35(s0)              /* Protocol = 1 (ICMP) */
    sb zero, 36(s0); sb zero, 37(s0)        /* Header checksum = 0 before compute */
    /* Src IP = 10.0.2.15 */
    li t0, 10; sb t0, 38(s0); sb zero, 39(s0); li t0, 2; sb t0, 40(s0); li t0, 15; sb t0, 41(s0)
    /* Dst IP = 10.0.2.2 */
    li t0, 10; sb t0, 42(s0); sb zero, 43(s0); li t0, 2; sb t0, 44(s0); li t0, 2;  sb t0, 45(s0)

    /* Compute & store real IPv4 header checksum (offset 36..37) */
    addi a0, s0, 26
    li a1, 20
    call net_csum16
    srli t0, a0, 8; sb t0, 36(s0)
    sb a0, 37(s0)

    /* ICMP Echo Request (8B at offset 46..53) */
    li t0, 8;    sb t0, 46(s0)              /* Type = 8 (Echo Request) */
    sb zero, 47(s0)                         /* Code = 0 */
    sb zero, 48(s0); sb zero, 49(s0)        /* Checksum = 0 before compute */
    li t0, 0x12; sb t0, 50(s0)              /* Identifier high */
    li t0, 0x34; sb t0, 51(s0)              /* Identifier low */
    sb zero, 52(s0); li t0, 1; sb t0, 53(s0) /* Sequence = 1 */

    /* Compute & store real ICMP checksum (offset 48..49) */
    addi a0, s0, 46
    li a1, 8
    call net_csum16
    srli t0, a0, 8; sb t0, 48(s0)
    sb a0, 49(s0)

    lw s0, 0(sp); lw ra, 4(sp); addi sp, sp, 8
    ret

net_tx_icmp_ping:
    li a1, TX_BUF_ICMP
    li a2, 54
    j net_tx_send

/* Poll RX queue 0 for real ICMP Echo Reply:
 * Filtered via pure-Dit dit_f34(eth_len, 1500) and dit_f31(ver_ihl, total_len).
 * Matches EtherType 0x0800, proto 1, ICMP type 0. */
net_rx_poll_icmp:
    addi sp, sp, -16; sw ra, 12(sp); sw s0, 8(sp); sw s1, 4(sp)
    li s0, RX_USED
    li s1, 5000000
1:  fence r, r
    lhu t2, 2(s0)
    bne t2, s9, 2f
    addi s1, s1, -1
    bnez s1, 1b
    li a0, 0
    j 9f
2:
    andi t4, s9, 3
    slli t4, t4, 3
    add t4, s0, t4
    lw t5, 4(t4)                            /* desc id */
    lw t6, 8(t4)                            /* total bytes written (incl. 12B virtio hdr) */
    addi s9, s9, 1

    /* Filter frame size via pure-Dit dit_f34(eth_len, 1500) */
    li t0, 12
    blt t6, t0, 1b
    addi a0, t6, -12
    li a1, 1500
    slli t6, t5, 11
    li t3, RX_BUFS
    add t3, t3, t6                          /* t3 = packet buffer */
    sw t3, 0(sp)
    call dit_f34
    lw t3, 0(sp)
    beqz a0, 1b

    /* EtherType == 0x0800 (IPv4) */
    lbu t4, 24(t3); li t6, 0x08; bne t4, t6, 1b
    lbu t4, 25(t3); bnez t4, 1b

    /* Validate IPv4 header with pure-Dit dit_f31(ver_ihl, total_len) */
    lbu a0, 26(t3)
    lbu t4, 28(t3); slli t4, t4, 8; lbu t5, 29(t3); or a1, t4, t5
    sw t3, 0(sp)
    call dit_f31
    lw t3, 0(sp)
    beqz a0, 1b

    /* Protocol == 1 (ICMP) at offset 35 */
    lbu t4, 35(t3); li t6, 1; bne t4, t6, 1b

    /* ICMP Type == 0 (Echo Reply) at offset 26 + IHL*4 */
    lbu t4, 26(t3)
    andi t4, t4, 0x0f
    slli t4, t4, 2
    add t4, t3, t4
    lbu t5, 26(t4)
    bnez t5, 1b

    li a0, 1
9:  lw s1, 4(sp); lw s0, 8(sp); lw ra, 12(sp); addi sp, sp, 16
    ret

/* --- UART Helpers --- */
uart_putc:
    li t0, UART_BASE; sb a0, 0(t0); ret

uart_puts:
    addi sp, sp, -8; sw ra, 4(sp); sw s0, 0(sp); mv s0, a0
1:  lbu a0, 0(s0); beqz a0, 2f; call uart_putc; addi s0, s0, 1; j 1b
2:  lw s0, 0(sp); lw ra, 4(sp); addi sp, sp, 8; ret

uart_print_hex_nibble:
    andi a0, a0, 0xf
    li t0, 10
    blt a0, t0, 1f
    addi a0, a0, ('a' - 10)
    j uart_putc
1:  addi a0, a0, '0'
    j uart_putc

uart_print_hex_byte:
    addi sp, sp, -8; sw ra, 4(sp); sw s0, 0(sp); mv s0, a0
    srli a0, s0, 4; call uart_print_hex_nibble
    mv a0, s0; call uart_print_hex_nibble
    lw s0, 0(sp); lw ra, 4(sp); addi sp, sp, 8; ret

uart_print_mac:
    addi sp, sp, -12; sw ra, 8(sp); sw s0, 4(sp); sw s1, 0(sp)
    mv s0, a0
    li s1, 0
1:  add t0, s0, s1; lbu a0, 0(t0); call uart_print_hex_byte
    addi s1, s1, 1
    li t0, 6; beq s1, t0, 2f
    li a0, ':'; call uart_putc
    j 1b
2:  lw s1, 0(sp); lw s0, 4(sp); lw ra, 8(sp); addi sp, sp, 12; ret

.section .rodata
msg_boot:     .asciz "DitShield Net RV32 v0.1.0: live VirtIO-Net v2 RX/TX packet filter\r\n"
msg_net_init: .asciz "[ok] virtio-net v2 RX/TX split virtqueues initialized\r\n"
msg_arp_tx:   .asciz "[ok] ARP_TX 54B request (10.0.2.15 -> 10.0.2.2)\r\n"
msg_arp_rx:   .asciz "[ok] ARP_REPLY 10.0.2.2 (ds_pkt_size_ok=1) gw_mac="
msg_arp_to:   .asciz "[FAIL] ARP_REPLY timeout\r\n"
msg_ping_tx:  .asciz "[ok] PING_TX 54B IPv4+ICMP Echo Request (dit_f30 csum)\r\n"
msg_ping_ok:  .asciz "[ok] PING_REPLY 10.0.2.2 (ds_pkt_size_ok=1, ds_ip_ok=1 -> ALLOW)\r\n"
msg_ping_to:  .asciz "[FAIL] PING_REPLY timeout\r\n"
msg_scan_ok:  .asciz "[ok] HONEYPOT_DIVERT port-scan burst (dit_f32=1, dit_f11=65, dit_f12=1, dit_f21=1, fake=200)\r\n"
msg_ready:    .asciz "SHIELD_NET_READY\r\n"
msg_nonet:    .asciz "[FAIL] virtio-net device not found\r\n"
msg_fail:     .asciz "[FAIL] DitShield Net filter check failed\r\n"
msg_crlf:     .asciz "\r\n"

/* 12B virtio_net_hdr (zeros) + 14B Ethernet + 28B ARP Request (10.0.2.15 -> 10.0.2.2) */
.align 4
arp_req_pkt:
    .byte 0,0,0,0,0,0,0,0,0,0,0,0                       /* virtio_net_hdr (12B) */
    .byte 0xff,0xff,0xff,0xff,0xff,0xff                 /* dst MAC broadcast */
    .byte 0x52,0x54,0x00,0x12,0x34,0x56                 /* src MAC */
    .byte 0x08,0x06                                     /* EtherType ARP */
    .byte 0x00,0x01                                     /* HTYPE Ethernet */
    .byte 0x08,0x00                                     /* PTYPE IPv4 */
    .byte 0x06,0x04                                     /* HLEN=6, PLEN=4 */
    .byte 0x00,0x01                                     /* OPER=1 (request) */
    .byte 0x52,0x54,0x00,0x12,0x34,0x56                 /* SHA */
    .byte 10,0,2,15                                     /* SPA 10.0.2.15 */
    .byte 0,0,0,0,0,0                                   /* THA */
    .byte 10,0,2,2                                      /* TPA 10.0.2.2 (QEMU gateway) */
