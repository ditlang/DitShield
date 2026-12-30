# DitShield Production Checklist

This checklist is an honest operational guide for deploying DitShield v0.3.x today (embeddable SDK and experimental bare-metal RV32 images).

## 1. Shadow-Mode Rollout

- [ ] Start in **observe/shadow mode**: evaluate requests through `DitShield` alongside existing edge rules without enforcing `DITSHIELD_DROP` or `DITSHIELD_HONEYPOT`.
- [ ] Log `(verdict, score, decoy_template, req_count)` and compare false-positive rate against baseline traffic for at least 7 days.
- [ ] Promote in stages: `1%` -> `10%` -> `50%` -> `100%` traffic enforcement, keeping rollback to the previous `libditshield.so` / config snapshot one step away.
- [ ] Verify release tarball integrity with `sha256sum -c SHA256SUMS.txt` before deployment.

## 2. Fail-Open Policy

- [ ] Wrap SDK calls in a timeout/error boundary that **fails open** (`ALLOW`) only when the host explicitly chooses availability over strict blocking; document the chosen mode per route.
- [ ] Alert immediately on any fail-open event (zero silent bypasses).
- [ ] For high-risk endpoints (admin/auth/control-plane), prefer **fail-closed** (`DROP`) with a separate out-of-band recovery path.

## 3. Validated Hot-Reload

- [ ] Generate policy proposals offline using `tools/ditshield_hunter.py` (never run it inline in the request path or ring-0).
- [ ] Validate every policy JSON before loading it into a running process:
  ```bash
  python3 tools/validate_policy.py proposal.json
  ```
- [ ] Require human sign-off (`"requires_human_approval": true`, `"auto_deploy": false`). Reject any proposal that fails bounds checks (`0 <= warn_thresh < block_thresh <= 100`, `1 <= max_rate_per_window <= 1000000`, `1 <= max_traps <= 65536`, `1 <= mem_limit_kb <= 1048576`).
- [ ] Apply reloads atomically by constructing a new config snapshot and swapping only after validation succeeds; keep the last known-good config for rollback.

## 4. Observability

- [ ] Export counters for `ALLOW`, `HONEYPOT`, and `DROP` verdicts, plus anomaly score histogram (`p50`, `p90`, `p99`).
- [ ] Track sandbox resets, honeypot trap saturation (`max_traps`), and policy-reload success/failure counts.
- [ ] Rate-limit security logs and redact source IPs/payloads before forwarding to offline analytics.
- [ ] Verify benchmark latency headroom with `./ditshield bench` after policy or compiler upgrades.

## 5. Hardware Bring-Up Steps (Bare-Metal RV32)

The current ELFs target QEMU `virt` (`rv32im`). Bringing them up on physical silicon requires board-specific linker scripts and peripheral drivers:

- **ESP32-C3 (RV32IMC)**:
  - [ ] Provide ESP32-C3 memory map (flash XIP + SRAM) and UART0/interrupt init.
  - [ ] Disable/account for compressed (`C`) instructions if the toolchain emits them, or build with matching `-march`.
  - [ ] Replace VirtIO-Net driver with ESP-IDF / Wi-Fi MAC RX/TX hook.
- **RP2040 (dual ARM Cortex-M0+ — not RV32)**:
  - [ ] Re-target `ditc`/LLVM backend to `thumbv6m-none-eabi` (the RV32 ELFs will not run on RP2040).
  - [ ] Port minimal startup code, XIP boot2, and USB/PIO/SPI-Ethernet (e.g. W5500) frame hook.
- **VisionFive 2 (RV64GC)**:
  - [ ] Build 64-bit (`rv64`) images and update Sv32 page-table policy code to Sv39.
  - [ ] Add StarFive JH7110 UART/GMAC driver and test under OpenSBI before attempting M-mode boot.

## 6. Known Gaps Before Bare-Metal v1.0

These items are **not yet implemented** and block standalone bare-metal production use:

- **No stateful TCP or TLS stack**: `ditshield-net-rv32.elf` inspects L2/L3 packets (ARP/IPv4/ICMP/basic header guards) in QEMU VirtIO-Net, not full TCP connection tracking, HTTP parsing, or TLS 1.3 termination.
- **No native `<<` / `>>` bitwise shift ops in `ditc`**: crypto primitives (SHA-256, HMAC, HKDF) currently rely on helper/reference verification paths rather than full native `ditc`-emitted shift instructions for bare-metal line-rate crypto.
- **No signed policy bundles or TPM/measured-boot attestation** for OTA policy/firmware updates.
- **Limited physical NIC driver coverage**: only QEMU `virt` VirtIO-Net is tested in CI today.
