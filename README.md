# DitShield

**KB-scale bare-metal AI-guarded security microkernel, polymorphic honeypot & ephemeral sandbox** written in pure [Dit](https://github.com/ditlang/Dit) — zero Linux, zero libc, zero mobile/UI bloat.

[![Version](https://img.shields.io/badge/version-v0.3.0-0ea5e9)](#measured-benchmarks)
[![Footprint](https://img.shields.io/badge/RV32_ELF-11_KB-22c55e)](#measured-benchmarks)
[![Latency](https://img.shields.io/badge/decision_engine-42.64_ns%2Fop-a855f7)](#measured-benchmarks)
[![License](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-f59e0b)](#license)

DitShield is intentionally separated from [DitOS](https://github.com/ditlang/DitOS) so teams can deploy an auditable, single-purpose **active defense & deception layer** in front of (or as a MicroVM beside) their existing Linux, cloud, or edge servers **without replacing their primary infrastructure**.

---

## Why Developers Care

- **~11 KB bare-metal image** (`text=3,357 B`) — boots in a moment with zero OS legacy attack surface.
- **No LLM in ring-0** — uses a deterministic fixed-point INT8 anomaly scorer (`42.64 ns/op` on host `x86_64` VM micro-benchmark) and **pre-compiled polymorphic decoys** instead of slow, prompt-injectable real-time code generation.
- **Ephemeral-by-default sandboxes** — single-use execution state wiped clean after every untrusted request or AI agent action.
- **Proof-carrying `'DITP'` gate** — enforces static `ditc` effects (`@i/@f/@t/@n`), RAM budget, and checksum **before** a single instruction executes.
- **Readable end-to-end** — 7 tiny pure-Dit modules + clean RV32 assembly you can audit in an afternoon.

---

## Architecture

```text
Incoming Traffic / Untrusted API / AI Agent Action
                        │
                        ▼
┌──────────────────────────────────────────────────────────┐
│ 1. Edge & Policy Guard   (ds_net_guard.dt + ds_policy.dt)│  L3/L4, ports, rate-limit, ecall
├──────────────────────────────────────────────────────────┤
│ 2. Micro-AI Scorer       (ds_anomaly.dt)                 │  INT8 fixed-point score (0..100)
├──────────────────────────────────────────────────────────┤
│    ├── NORMAL     ──► Forward to real server / app       │
│    ├── SUSPICIOUS ──► 3. Polymorphic Decoy / Honeypot    │  ds_honeypot.dt + ds_decoy.dt
│    └── ATTACK     ──► DROP & escalate fingerprint        │
├──────────────────────────────────────────────────────────┤
│ 4. Isolation Layer       (ds_ephemeral.dt + ds_ditp_gate)│  Single-use wipe + Sv32 U=1 ASIDs
└──────────────────────────────────────────────────────────┘
                        │  sanitized telemetry logs
                        ▼
        Offline Threat Hunter (tools/ditshield_hunter.py)
        → Human-reviewed JSON policy proposal → CI → Rollout
```

| Module | Functions | Responsibility |
|---|---|---|
| [`src/shield/ds_policy.dt`](src/shield/ds_policy.dt) | `f1..f5` | Deny-by-default syscall/cap checks, port allowlist (`53/80/443`), rate limit, verdict |
| [`src/shield/ds_anomaly.dt`](src/shield/ds_anomaly.dt) | `f10..f14` | Fixed-point INT8 weighted anomaly scorer (`0..100`), EWMA smoothing, latency budget |
| [`src/shield/ds_honeypot.dt`](src/shield/ds_honeypot.dt) | `f20..f24` | Deception trap state machine, fake-success replies (`200`), repeat-attacker escalation |
| [`src/shield/ds_net_guard.dt`](src/shield/ds_net_guard.dt) | `f30..f34` | `fold16` checksum, IPv4 validation, rapid port-scan detector, ARP spoof & MTU checks |
| [`src/shield/ds_decoy.dt`](src/shield/ds_decoy.dt) | `f40..f44` | Per-session rotating decoy template (`0..7`), tarpit delay (`50..400ms`), status codes |
| [`src/shield/ds_ephemeral.dt`](src/shield/ds_ephemeral.dt) | `f50..f54` | Single-use sandbox lifecycle (`exec` → `wipe` → `clean`) with zero persistence |
| [`src/shield/ds_ditp_gate.dt`](src/shield/ds_ditp_gate.dt) | `f60..f64` | Load-time `'DITP'` magic (`0x44495450`), `@i/@f/@t/@n` effect mask, RAM & CRC gate |

---

## Quick Start

Requires `clang`, `lld`, `python3`, `qemu-system-riscv32`, and sibling repo [`ditlang/Dit`](https://github.com/ditlang/Dit) at `../Dit` (override with `DIT_DIR=/path/to/Dit`).

```bash
git clone https://github.com/ditlang/Dit.git
git clone https://github.com/ditlang/DitShield.git
cd DitShield
chmod +x ditshield tools/*.sh tools/ditshield_hunter.py tools/ditshield_crypto_rfc.py

./ditshield test         # 50/50 pure-Dit assertions across all 7 modules
./ditshield sdk          # builds C/C++ (.a/.so/.h) & Python SDKs + runs examples
./ditshield crypto-rfc   # FIPS 180-4 SHA-256, RFC 4231 HMAC & RFC 8448 HKDF vectors
./ditshield bench        # 200,000-request FPR/TPR/latency micro-benchmark
./ditshield build        # builds build/ditshield-rv32.elf (~11 KB)
./ditshield run          # boots core appliance live in QEMU RV32
./ditshield run-net      # boots live VirtIO-Net RX/TX packet filter in QEMU RV32
./ditshield run-sv32     # boots per-session Sv32 U=1 page-table isolation demo
```

---

## How to Implement DitShield on Your Server

You do **not** need to replace your existing Linux/cloud server. Choose the integration pattern that fits your stack:

### Pattern 1 — Recommended: Cloudflare (Edge) + DitShield (Internal / On-Prem)
Let Cloudflare/CDN absorb global Tbps volumetric DDoS and terminate public TLS/HTTP3. Place DitShield **inside your infrastructure** to guard internal east-west APIs, trap bots that slip past WAF rules into polymorphic decoys, and isolate untrusted AI agent actions.

### Pattern 2 — Run as an Isolated Sidecar VM (QEMU / KVM / Firecracker)
Attach DitShield to your host network bridge (`tap0`) or user-mode SLIRP to inspect live packets with `virtio-net`:

```bash
# Build & test with QEMU user-mode networking (no root required)
./ditshield build-net
qemu-system-riscv32 -machine virt -nographic -bios none \
  -global virtio-mmio.force-legacy=false \
  -kernel build/ditshield-net-rv32.elf \
  -netdev user,id=net0 -device virtio-net-device,netdev=net0

# Production/staging bridge example (replace tap0 with your host TAP interface)
qemu-system-riscv32 -machine virt -nographic -bios none \
  -global virtio-mmio.force-legacy=false \
  -kernel build/ditshield-net-rv32.elf \
  -netdev tap,id=net0,ifname=tap0,script=no,downscript=no \
  -device virtio-net-device,netdev=net0
```

> **Note:** `shield_net_start.S` currently implements live ARP + IPv4/ICMP filtering and honeypot diversion on QEMU SLIRP. Full stateful TCP/TLS proxy forwarding is on the roadmap below.

### Pattern 3 — Embeddable SDKs (C/C++, Python, Go, Rust, PHP, Ruby, Java, C#, Node/TS)
Build once with `./ditshield sdk` to generate `build/sdk/ditshield_sdk.h`, `build/sdk/libditshield.a` (`11 KB`), and `build/sdk/libditshield.so` (`17 KB`). Every SDK shares sensible defaults and full overrides via `DitShieldConfig` (`warn_thresh`, `block_thresh`, `max_rate_per_window`, `max_traps`, `max_reqs_per_sandbox`, `port_allow_mask`, `allowed_effects`, `mem_limit_kb`, `decoy_seed`, `enable_honeypot`).

| Language | Path | Mechanism | Run Example |
|---|---|---|---|
| **C / C++** | [`sdk/c/ditshield_sdk.h`](sdk/c/ditshield_sdk.h) | Header-only + `libditshield.a` | `./ditshield sdk` |
| **Python** | [`sdk/python/ditshield_sdk.py`](sdk/python/ditshield_sdk.py) | Stdlib `ctypes` (zero deps) | `python3 sdk/python/example.py` |
| **Go** | [`sdk/go/ditshield.go`](sdk/go/ditshield.go) | `cgo` static `libditshield.a` | `go -C sdk/go run ./example` |
| **Rust** | [`sdk/rust/src/lib.rs`](sdk/rust/src/lib.rs) | `extern "C"` static `libditshield.a` | `cargo run --manifest-path sdk/rust/Cargo.toml --example basic` |
| **PHP 8** | [`sdk/php/DitShield.php`](sdk/php/DitShield.php) | Built-in `ext-ffi` (zero Composer deps) | `php -d ffi.enable=1 sdk/php/example.php` |
| **Ruby** | [`sdk/ruby/ditshield_sdk.rb`](sdk/ruby/ditshield_sdk.rb) | Stdlib `Fiddle` (zero gem deps) | `ruby sdk/ruby/example.rb` |
| **Java 21** | [`sdk/java/DitShield.java`](sdk/java/DitShield.java) | Panama FFM (`--enable-preview`) | `javac --enable-preview --release 21 -d build/sdk/java sdk/java/*.java && java --enable-preview --enable-native-access=ALL-UNNAMED -cp build/sdk/java Example` |
| **C# / .NET** | [`sdk/csharp/DitShield.cs`](sdk/csharp/DitShield.cs) | P/Invoke `DllImport` | `LD_LIBRARY_PATH=$PWD/build/sdk dotnet run --project sdk/csharp/DitShieldExample.csproj` |
| **Node.js / TS** | [`sdk/node/ditshield.js`](sdk/node/ditshield.js) | ESM + `.d.ts` via `koffi` | `npm i koffi && node sdk/node/example.js` |

**Quick import (Go):**
```go
cfg := ditshield.DefaultConfig()
cfg.MaxRatePerWindow = 200
s := ditshield.New(&cfg)
res := s.CheckAPI(ditshield.Request{Port: 443, ReqCount: 12, PortProbes: 3, SessionID: 42})
```

**Quick import (Rust):**
```rust
let mut cfg = Config::default();
cfg.max_rate_per_window = 200;
let mut shield = DitShield::new(cfg);
let res = shield.check_api(&Request { port: 443, req_count: 12, port_probes: 3, ..Default::default() });
```

**Quick import (PHP 8):**
```php
$shield = new DitShield(new DitShieldConfig(maxRatePerWindow: 200));
$res = $shield->checkApi(port: 443, reqCount: 12, portProbes: 3, sessionId: 42);
```

**Quick import (Python):**
```python
from sdk.python.ditshield_sdk import ALLOW, HONEYPOT, DROP, DitShield, DitShieldConfig

shield = DitShield(DitShieldConfig(max_rate_per_window=200, enable_honeypot=True))
res = shield.check_api(port=443, req_count=12, port_probes=3, session_id=42)
```

### Pattern 4 — Run the Safe Offline Threat Hunter Loop
Never let an LLM mutate kernel code in real time. Feed sanitized telemetry logs into `ditshield hunter` to generate a **human-reviewable JSON policy proposal**:

```bash
./ditshield hunter path/to/telemetry.jsonl --out build/policy_proposal.json
# Output always sets "requires_human_approval": true and "auto_deploy": false
```

---

## Measured Benchmarks

> **Scope Disclaimer:** Timings below are **host `x86_64`/VM micro-benchmarks** of the compiled pure-Dit decision engine (`clang -O2`, `clock_gettime(CLOCK_MONOTONIC)`). They do **not** represent full-stack NIC line-rate throughput or physical silicon. Full output: [`docs/BENCHMARKS.md`](docs/BENCHMARKS.md).

| Workload (synthetic deterministic) | Requests | Flagged | Avg Latency | Throughput |
|---|---:|---:|---:|---:|
| Normal (`FPR = 0.0000%`) | `100,000` | `0` | `39.41 ns/op` | `25.38M /s` |
| Attack (`TPR = 100.0000%`) | `100,000` | `100,000` | `45.87 ns/op` | `21.80M /s` |
| **Combined** | **`200,000`** | **`100,000`** | **`42.64 ns/op`** | **`23.45M /s`** |

**Per-module micro-benchmarks (100k iterations each):** `ds_policy` `15.11 ns/op` · `ds_anomaly` `11.64 ns/op` · `ds_honeypot` `9.10 ns/op` · `ds_net_guard` `11.59 ns/op`.

**Bare-metal RV32IM ELF sizes:**

| Image | Size | What It Proves Live in QEMU |
|---|---:|---|
| `build/ditshield-rv32.elf` | **`11 KB`** (`text=3,357 B`) | Policy `ALLOW`, `HONEYPOT_DIVERT`, `ATTACK_BLOCKED`, `U-mode` `ecall` deny |
| `build/ditshield-net-rv32.elf` | **`12.5 KB`** | Live `virtio-net` v2 RX/TX ARP + `PING_REPLY 10.0.2.2` filter + honeypot |
| `build/ditshield-sv32-rv32.elf` | **`7.9 KiB`** | Per-session Sv32 `U=1` page tables (ASID 1 vs ASID 2 on same VA `0x40000000`) |

---

## How DitShield Compares

| Category | Competitors | Where DitShield Differs |
|---|---|---|
| **Honeypot / Deception** | Cowrie, OpenCanary, T-Pot | `11 KB` bare-metal (zero Linux/Python) with built-in polymorphic decoy rotation. |
| **Edge Firewall / IDS** | Suricata, CrowdSec, Cilium | Combines L3/L4 packet guard with `U-mode` syscall & `'DITP'` effect-lock checks. |
| **Micro-Sandbox** | Firecracker, gVisor, Wasmtime | Tiny KB-scale ephemeral-by-default state; ideal for constrained edge/AI agent guards. |
| **Global Edge WAF** | Cloudflare | **Complementary, not a replacement:** Cloudflare absorbs Tbps internet DDoS; DitShield protects on-prem, air-gapped, internal APIs & local AI agents. |

---

## Honest Maturity & Roadmap (Want to Contribute?)

**Live-verified today (QEMU RV32 & host VM):**
- 7 pure-Dit modules (`50/50` assertions in `./ditshield test`)
- Bare-metal `ALLOW` / `HONEYPOT_DIVERT` / `ATTACK_BLOCKED` / `U-mode` `ecall` deny (`DITSHIELD_READY`)
- Live `virtio-net` v2 RX/TX ARP + ICMP `PING_REPLY 10.0.2.2` filtering (`SHIELD_NET_READY`)
- Per-session Sv32 `U=1` page-table isolation (`SHIELD_SV32_ISOLATION_VERIFIED`)
- Clean-room FIPS 180-4 SHA-256, RFC 4231 HMAC-SHA256 & RFC 8448 HKDF vectors (`./ditshield crypto-rfc`)
- Offline threat hunter producing human-reviewed JSON proposals (`./ditshield hunter`)

**Great open areas for contributors:**
- [ ] Stateful TCP proxy / HTTP/1.1 reverse-proxy forwarding on `virtio-net`
- [ ] Port RFC-verified SHA-256 / HMAC / AEAD into pure-Dit/ASM (once `ditc` gains native `<<`/`>>`)
- [ ] Real-world traffic replay benchmark for honest non-synthetic FPR/p99 latency
- [ ] Physical hardware bring-up (RP2040 / ESP32-C3 / VisionFive 2 / Raspberry Pi)

---

## Documentation

- [`docs/POLYMORPHIC_DECOYS.md`](docs/POLYMORPHIC_DECOYS.md)
- [`docs/EPHEMERAL_SANDBOX.md`](docs/EPHEMERAL_SANDBOX.md)
- [`docs/PROOF_CARRYING_DITP.md`](docs/PROOF_CARRYING_DITP.md)
- [`docs/OFFLINE_THREAT_HUNTER.md`](docs/OFFLINE_THREAT_HUNTER.md)
- [`docs/CRYPTO_RFC_VECTORS.md`](docs/CRYPTO_RFC_VECTORS.md)
- [`docs/BENCHMARKS.md`](docs/BENCHMARKS.md)
- [`docs/REAL_TRAFFIC_BENCH.md`](docs/REAL_TRAFFIC_BENCH.md)
- [`docs/PRODUCTION_CHECKLIST.md`](docs/PRODUCTION_CHECKLIST.md)

## Ditlang Ecosystem

[Dit](https://github.com/ditlang/Dit) · [DitOS](https://github.com/ditlang/DitOS) · **DitShield** · [DitNative](https://github.com/ditlang/DitNative) · [DitDesktop](https://github.com/ditlang/DitDesktop) · [DitEditor](https://github.com/ditlang/DitEditor) · [ditmotion](https://github.com/ditlang/ditmotion) · [Website](https://ditlang.github.io)

## License

Dual-licensed under **[MIT](LICENSE-MIT)** OR **[Apache-2.0](LICENSE-APACHE)**.
