# DitShield

**KB-scale bare-metal AI-guarded security microkernel & kernel honeypot appliance** written in pure [Dit](https://github.com/ditlang/Dit) — zero Linux, zero libc, zero mobile/UI bloat.

DitShield is intentionally separated from [DitOS](https://github.com/ditlang/DitOS) so enterprise and edge teams can deploy an auditable, single-purpose **active defense & deception gateway** in front of (or as a MicroVM inside) their existing Linux/cloud infrastructure without replacing their primary servers or mobile OS.

## Architecture (3-Layer Defense-in-Depth)

1. **Deterministic Policy Guard** (`src/shield/ds_policy.dt`, `f1..f5`) — deny-by-default syscall/capability checks, edge port allowlist (`53/80/443`), rate limiting, and risk verdict (`ALLOW` / `HONEYPOT` / `DROP`).
2. **Micro-AI Anomaly Scorer** (`src/shield/ds_anomaly.dt`, `f10..f14`) — fixed-point INT8 weighted anomaly scoring (`0..100`) with latency budget guard (no LLM inside ring-0!).
3. **Kernel Honeypot / Deception Sandbox** (`src/shield/ds_honeypot.dt`, `f20..f24`) — diverts suspicious sessions into fake-success isolation (`HTTP 200`), logs attacker signatures, and escalates repeat offenders.
4. **Edge Network Guard** (`src/shield/ds_net_guard.dt`, `f30..f34`) — IPv4 header validation, one's-complement `fold16` checksum, rapid port-scan detection, ARP spoof check, and MTU bounds guard.

## Quick Start

```bash
chmod +x ditshield tools/*.sh
./ditshield test     # 32/32 pure-Dit assertions
./ditshield build    # builds bare-metal build/ditshield-rv32.elf
./ditshield run      # boots live in QEMU RISC-V 32
```

## Honest Maturity Note

- **Live-verified in QEMU RV32**: normal request `ALLOW`, port-scan `HONEYPOT_DIVERT` (`fake=200`), ARP spoof + flood `ATTACK_BLOCKED`, and hardware `U-mode` `ecall` denial (`a7=120 -> -1`) via `mtvec` + PMP0 + pure-Dit `dit_f1`.
- **Not yet completed**: live `virtio-net` packet-in/out proxy forwarding inside DitShield, RFC-verified TLS 1.3 / AEAD crypto, per-process Sv32 `U=1` page tables, and physical silicon certification.

## License

Dual-licensed under **MIT** OR **Apache-2.0**.
