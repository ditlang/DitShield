# DitShield Benchmarks (Decision Engine Micro-Benchmark)

> **Scope Disclaimer:** The numbers below are **host x86_64/VM micro-benchmarks** of the compiled pure-Dit decision engine logic (`ds_policy`, `ds_anomaly`, `ds_honeypot`, `ds_net_guard`) linked directly with a C driver (`clang -O2`). They do **not** represent full-stack NIC line-rate throughput, OS/kernel driver overhead, memory-bus contention, or physical silicon performance.

## Test Environment

- **Date:** 2026-12-30
- **Host / OS:** Linux `x86_64` (VM)
- **Compiler:** `Ubuntu clang version 18.1.3 (1ubuntu1)` (`-O2`)
- **Clock Source:** `clock_gettime(CLOCK_MONOTONIC)`
- **Harness:** [`tools/bench_shield.sh`](../tools/bench_shield.sh)

## How to Reproduce

```bash
./tools/bench_shield.sh
```

The script compiles the 4 core pure-Dit modules (`src/shield/ds_policy.dt`, `src/shield/ds_anomaly.dt`, `src/shield/ds_honeypot.dt`, `src/shield/ds_net_guard.dt`) through `ditc` to LLVM IR, compiles the IR and a C driver with `clang -O2`, and runs:

- **100,000 normal requests** (valid syscalls `0..99`, ports `80`/`443`/`53`, within rate limit, valid IPv4/MTU, `< 6` unique ports, matching ARP MAC, anomaly score `< 40`) → measures **False Positive Rate (FPR)**.
- **100,000 attack/scan/spoof requests** (rotating across blocked syscalls/exploits, rapid port scans, ARP spoofing, and malformed/oversized packet floods) → measures **Detection Rate (TPR)**.
- **Per-module micro-benchmarks** (100,000 iterations each).

## Exact Measured Output

```text
================================================================================
DitShield Decision Engine Micro-Benchmark (host x86_64/VM, clang -O2)
NOTE: Measures compiled pure-Dit decision logic ONLY.
      NOT full-stack NIC throughput, kernel driver overhead, or physical silicon.
================================================================================

1. End-to-End Decision Engine Workload (200,000 total requests)
+----------------------+-----------+-----------+------------+------------------+
| Workload             |  Requests |  Flagged  | Avg Lat/op | Throughput (d/s) |
+----------------------+-----------+-----------+------------+------------------+
| Normal (FPR test)    |    100000 |         0 |   39.41 ns |         25375700 |
| Attack (TPR test)    |    100000 |    100000 |   45.87 ns |         21800090 |
| Combined             |    200000 |    100000 |   42.64 ns |         23452391 |
+----------------------+-----------+-----------+------------+------------------+

2. Detection Accuracy Summary (synthetic deterministic workloads)
+-----------------------------+----------------------+-------------------------+
| Metric                      | Count                | Rate                    |
+-----------------------------+----------------------+-------------------------+
| False Positive Rate (FPR)   |      0 / 100000      |  0.0000%                |
| Detection Rate (TPR)        | 100000 / 100000      | 100.0000%                |
| Honeypot Diverted (total)   | 100000 / 100000      | 100.0000%                |
| Hard-Block Escalations      |  16666               | (cls == 2 ATTACK)       |
+-----------------------------+----------------------+-------------------------+

3. Per-Module Micro-Benchmarks (100,000 iterations each)
+------------------+---------------------+------------+------------------+
| Module           | Functions Exercised | Avg Lat/op | Throughput (d/s) |
+------------------+---------------------+------------+------------------+
| ds_policy        | f1,f2,f3,f4,f5      |   15.11 ns |         66161239 |
| ds_anomaly       | f11,f12,f13,f14     |   11.64 ns |         85877010 |
| ds_honeypot      | f21,f22,f23         |    9.10 ns |        109864877 |
| ds_net_guard     | f30,f31,f32,f33,f34 |   11.59 ns |         86315610 |
+------------------+---------------------+------------+------------------+
```

## Bare-Metal RV32IM ELF Footprint (`build/ditshield-rv32.elf`)

| Metric | Size |
|---|---|
| Total ELF file size | `11256` bytes (~11 KiB) |
| `.text` | `3357` bytes |
| `.data` | `0` bytes |
| `.bss` | `2056` bytes |
| `dec` (text + data + bss) | `5413` bytes (`0x1525`) |

## Limitations & Required Physical Hardware Certification

These results only verify correctness and decision-engine execution speed under synthetic, deterministic inputs inside a cloud VM:

1. **Synthetic Traffic Accuracy:** The `0.0000%` FPR and `100.0000%` TPR reflect deterministic synthetic test vectors matched to the current rule thresholds. They do **not** establish real-world false-positive or false-negative rates against ambiguous, adversarial, or production traffic.
2. **Decision Engine Only:** Timing covers pure-Dit function calls in RAM/cache with no packet DMA, NIC descriptor ring handling, interrupt latency, context switching, or L2/L3 parsing overhead.
3. **Host ISA vs. Target Silicon:** Micro-benchmark timings were collected on an `x86_64` VM, not on a physical RISC-V RV32IM core, FPGA softcore, or embedded appliance.
4. **Certification Still Required:** Physical hardware lab certification — including sustained NIC line-rate stress tests (1G/10G/25G as applicable), worst-case tail latency (p99/p99.9), thermal/power bounds, and real-world traffic replay FPR evaluation — is still required before any production deployment claims.
