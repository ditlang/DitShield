# DitShield Fuzzing & Modeled Traffic-Replay Benchmark

> **Scope Disclaimer:** Both harnesses in this report run **in-process on the host x86_64 Linux VM** linked directly against `build/sdk/libditshield.a`. The replay benchmark uses a **deterministic, seeded modeled mixed HTTP/API request stream** — it is **not** live internet traffic over a physical NIC, kernel XDP/eBPF path, or TLS termination stack. Real-world deployment FPR/TPR, latency, and tail jitter depend on actual client distributions, socket/TLS parsing, OS scheduling, and hardware.

## Reproduce

```bash
clang -O2 -Wall -Wextra tools/fuzz_shield.c build/sdk/libditshield.a -o build/fuzz_shield
clang -O2 -Wall -Wextra tools/replay_bench.c build/sdk/libditshield.a -o build/replay_bench
./build/fuzz_shield
./build/replay_bench
```

Both tools use direct `extern int32_t dit_f*(int32_t, int32_t, int32_t, int32_t)` declarations matching `build/sdk/ditshield_sdk_raw.ll` (no dependency on `sdk/c/ditshield_sdk.h`).

---

## 1. Fuzz & Property Testing (`tools/fuzz_shield.c`)

- **PRNG:** deterministic `xorshift64` (`seed=0xd17541e1d2026`)
- **Edge-case mixing:** 25% of generated inputs draw from adversarial boundaries (`0`, `-1`, `1`, `INT32_MIN`, `INT32_MAX`, ports `52/53/54/80/443`, syscall `99/100/101`, MTU `1500`, `DITP_MAGIC ± 1`, `65535/65536/65537`).
- **Iterations:** 100,000 iterations/module across all 7 pure-Dit modules (`2,600,583` total property checks).

| Module | Functions | Checks | Status |
|---|---|---:|---|
| `ds_policy` | `f1..f5` | 500,484 | PASS |
| `ds_anomaly` | `f10..f14` | 500,003 | PASS |
| `ds_honeypot` | `f20..f24` | 100,016 | PASS |
| `ds_net_guard` | `f30..f34` | 500,004 | PASS |
| `ds_decoy` | `f40..f44` | 400,032 | PASS |
| `ds_ephemeral` | `f50..f54` | 100,032 | PASS |
| `ds_ditp_gate` | `f60..f64` | 500,012 | PASS |
| **Total** | **35 functions** | **2,600,583** | **0 crashes / 0 hard invariant failures** |

Core security invariants verified:
- Zero crashes, hangs, or out-of-range verdict codes on all 35 exported functions.
- `ds_policy.f1` always denies negative `syscall_id` and unknown `ring_mode`.
- `ds_decoy` always keeps `template_id` in `[0, 7]`, `tarpit_ms` in `[50, 400]`, and `fake_status` in `{200, 401, 404}`.
- `ds_ephemeral` enforces `max_reqs` (clamping `< 1` to `1`) and restores clean state on `f52` wipe.
- `ds_ditp_gate` rejects wrong magic, undeclared/forbidden effect bits, mismatched CRC, and RAM/code sums exceeding `limit_kb` (including overflow-safe `code_kb > limit_kb - ram_kb`).

### Honest Edge-Case Findings in Pure-Dit Modules (`src/shield/*` unmodified)

These findings occur on adversarial/unvalidated `int32_t` inputs and are recorded here so callers or future module revisions can harden them:

| ID | Module | Finding | Hits | Deterministic Sample |
|---|---|---|---:|---|
| `F1` | `ds_policy.f4` | 32-bit signed overflow in `blocked_calls*2 + bad_pkts` downgrades risk to `LOW(0)` | 12,677 | `(1, 2147483647) -> 0` |
| `F2` | `ds_anomaly.f11` | 32-bit signed overflow in weighted sum wraps negative and clamps to `0` (false `NORMAL`) | 6,518 | `(100000000, 0, 0, 0) -> 0` |
| `F3` | `ds_anomaly.f14` | 32-bit signed overflow in `(prev*3 + new) / 4` wraps outside `[0, 100]` | 2,344 | `(2147483647, 2147483647) -> -1` |
| `F4` | `ds_anomaly.f12` | Inverted thresholds (`warn_thresh > block_thresh`) return `NORMAL(0)` even when `score >= block_thresh` | 24,530 | `(50, 80, 30) -> 0` |
| `F5` | `ds_net_guard.f30` | Negative checksum accumulator produces value outside 16-bit `[0, 65535]` due to signed div/mod | 39,592 | `(-1) -> 65536` |
| `F6` | `ds_net_guard.f31` | IPv4 `total_len < IHL*4` (e.g., `IHL=15` -> 60B header, `total_len=20`) is accepted | 290 | `(79, 20) -> 1` |
| `F7` | `ds_net_guard.f32` | Negative `window_ms` satisfies `!(window_ms > 1000)` and triggers scan alert `1` | 22,553 | `(10, -1) -> 1` |
| `F8` | `ds_ephemeral.f51` | Negative `bytes_written` is accepted without guard (can decrement `dirty_bytes`) | 13,515 | `(2, -1778476081) -> 1` |

---

## 2. Modeled Mixed HTTP/API Traffic-Replay Benchmark (`tools/replay_bench.c`)

- **Total requests:** `500,000` (pre-generated with deterministic `xorshift64`, `seed=0x20261230d1754`)
- **Pipeline evaluated per request:** `dit_f31` (IPv4) → `dit_f34` (MTU) → `dit_f32` (scan detect) → `dit_f2` (port allow) → `dit_f1` (syscall allow) → `dit_f3` (rate limit) → `dit_f4` (risk level) → `dit_f5` (policy verdict) → `dit_f11` (anomaly score) → `dit_f14` (EWMA) → `dit_f12` (classify `warn=30, block=65`), plus `dit_f21`/`dit_f41` honeypot/decoy diversion on suspicious hits (`42,499` diversions).
- **Reference timer overhead:** `clock_gettime(CLOCK_MONOTONIC)` averaged `25.3 ns/call`.

### Traffic Mix & Flag Rate

| Class | Target Mix | Total | Flagged | Flagged % |
|---|---:|---:|---:|---:|
| Normal user (incl. retries/auth typos) | 80% | 400,206 | 3,917 | 0.98% |
| Bursty legitimate crawlers/webhooks | 10% | 49,743 | 4,163 | 8.37% |
| Low-and-slow probes/scans | 6% | 29,861 | 24,963 | 83.60% |
| Overt attacks / bad ports / ecalls | 4% | 20,190 | 20,190 | 100.00% |

### Detection Confusion Matrix

| Metric | Value |
|---|---:|
| True Positives (`TP`) | 45,153 |
| False Positives (`FP`) | 8,080 |
| True Negatives (`TN`) | 441,869 |
| False Negatives (`FN`) | 4,898 |
| False Positive Rate (`FPR`) | **1.796%** |
| True Positive Rate (`TPR`) | **90.214%** |
| False Negative Rate (`FNR`) | **9.786%** |
| Precision | **84.821%** |

### Latency & Throughput (Host x86_64 VM)

| Measurement | Value |
|---|---:|
| Per-request `avg` (incl. `clock_gettime` + decoy divert) | 61.21 ns/op |
| Per-request `p50` | 53 ns |
| Per-request `p95` | 81 ns |
| Per-request `p99` | 137 ns |
| Per-request `max` | 642,512 ns |
| Throughput (with per-request timing) | 10,511,760 req/s (10.51 Mreq/s) |
| Bulk decision-path `avg` (no per-req `clock_gettime`) | **31.60 ns/op** |
| Bulk decision-path throughput | **31,648,528 req/s (31.65 Mreq/s)** |

The single `642,512 ns` max spike reflects host VM OS preemption during the 500,000-request timed loop.
