#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
DIT_DIR="${DIT_DIR:-$ROOT/../Dit}"
BUILD="$ROOT/build"
mkdir -p "$BUILD"

DITC="$DIT_DIR/build/ditc"
if [[ ! -x "$DITC" ]]; then
  mkdir -p "$DIT_DIR/build"
  clang -O3 -Wno-override-module -x ir "$DIT_DIR/compiler/ditc.ll" -o "$DITC"
fi

COMBINED="$BUILD/bench_core.dt"
CORE_LL="$BUILD/bench_core.ll"
CORE_OBJ="$BUILD/bench_core.o"
DRIVER_C="$BUILD/bench_shield.c"
BIN="$BUILD/bench_shield"

# Compile the 4 core pure-Dit modules: ds_policy, ds_anomaly, ds_honeypot, ds_net_guard
cat "$ROOT/src/shield/ds_policy.dt" \
    "$ROOT/src/shield/ds_anomaly.dt" \
    "$ROOT/src/shield/ds_honeypot.dt" \
    "$ROOT/src/shield/ds_net_guard.dt" \
  | grep -vE '^\s*(#|$)' > "$COMBINED"

"$DITC" < "$COMBINED" > "$CORE_LL"
clang -O2 -Wno-override-module -c -x ir "$CORE_LL" -o "$CORE_OBJ"

cat > "$DRIVER_C" << 'EOF'
#define _POSIX_C_SOURCE 200809L
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <time.h>

/* Pure-Dit compiled function signatures (uniform 4-arg i32 ABI from ditc) */
/* ds_policy.dt (f1..f5) */
extern int32_t dit_f1(int32_t syscall_id, int32_t ring_mode, int32_t cap_mask, int32_t _u);
extern int32_t dit_f2(int32_t port, int32_t allow_mask, int32_t _u0, int32_t _u1);
extern int32_t dit_f3(int32_t req_count, int32_t max_per_window, int32_t _u0, int32_t _u1);
extern int32_t dit_f4(int32_t blocked_calls, int32_t bad_pkts, int32_t _u0, int32_t _u1);
extern int32_t dit_f5(int32_t syscall_ok, int32_t risk_level, int32_t _u0, int32_t _u1);

/* ds_anomaly.dt (f10..f14) */
extern int32_t dit_f10(int32_t val, int32_t _u0, int32_t _u1, int32_t _u2);
extern int32_t dit_f11(int32_t bad_ecall, int32_t port_probes, int32_t net_burst, int32_t fails);
extern int32_t dit_f12(int32_t score, int32_t warn_thresh, int32_t block_thresh, int32_t _u);
extern int32_t dit_f13(int32_t est_us, int32_t slack_us, int32_t _u0, int32_t _u1);
extern int32_t dit_f14(int32_t prev_score, int32_t new_score, int32_t _u0, int32_t _u1);

/* ds_honeypot.dt (f20..f24) */
extern int32_t dit_f20(int32_t max_traps, int32_t _u0, int32_t _u1, int32_t _u2);
extern int32_t dit_f21(int32_t hp, int32_t attacker_sig, int32_t _u0, int32_t _u1);
extern int32_t dit_f22(int32_t hp, int32_t req_kind, int32_t _u0, int32_t _u1);
extern int32_t dit_f23(int32_t hp, int32_t _u0, int32_t _u1, int32_t _u2);
extern int32_t dit_f24(int32_t hp, int32_t _u0, int32_t _u1, int32_t _u2);

/* ds_net_guard.dt (f30..f34) */
extern int32_t dit_f30(int32_t sum, int32_t _u0, int32_t _u1, int32_t _u2);
extern int32_t dit_f31(int32_t ver_ihl, int32_t total_len, int32_t _u0, int32_t _u1);
extern int32_t dit_f32(int32_t unique_ports, int32_t window_ms, int32_t _u0, int32_t _u1);
extern int32_t dit_f33(int32_t known_mac, int32_t seen_mac, int32_t locked, int32_t _u);
extern int32_t dit_f34(int32_t pkt_len, int32_t mtu, int32_t _u0, int32_t _u1);

static inline uint64_t now_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

static const int32_t ALLOW_PORTS[3] = {80, 443, 53};
static volatile int64_t g_sink = 0;

int main(void) {
    const int N = 100000;
    int32_t hp = dit_f20(N, 0, 0, 0);
    int64_t sink = 0;

    /* Warmup */
    for (int i = 0; i < 1000; i++) {
        int32_t sc = dit_f1(i % 90, 0, 1, 0);
        int32_t pt = dit_f2(ALLOW_PORTS[i % 3], 1, 0, 0);
        int32_t rt = dit_f3((i % 90) + 1, 100, 0, 0);
        int32_t s  = dit_f11(0, i % 3, i % 4, 0);
        sink += sc + pt + rt + s + dit_f31(0x45, 64 + (i % 1400), 0, 0);
    }

    /* 1. Normal traffic benchmark: 100,000 benign requests */
    int32_t fp_count = 0;
    int32_t ewma = 0;
    uint64_t t0 = now_ns();
    for (int i = 0; i < N; i++) {
        int32_t syscall_id   = i % 100;                  /* valid user syscall (0..99) */
        int32_t port         = ALLOW_PORTS[i % 3];       /* HTTP/HTTPS/DNS */
        int32_t req_count    = (i % 100) + 1;            /* within max_per_window=100 */
        int32_t ver_ihl      = 0x45;                     /* IPv4, IHL=5 */
        int32_t total_len    = 40 + (i % 1460);          /* >= 20 */
        int32_t pkt_len      = 64 + (i % 1437);          /* 14 <= pkt_len <= 1500 */
        int32_t unique_ports = 1 + (i % 5);              /* < 6 */
        int32_t window_ms    = 1000;
        int32_t mac          = 1000 + (i % 256);         /* matching ARP MAC */

        int32_t sc_ok   = dit_f1(syscall_id, 0, 1, 0);
        int32_t port_ok = dit_f2(port, 1, 0, 0);
        int32_t rate_ok = dit_f3(req_count, 100, 0, 0);
        int32_t risk    = dit_f4(0, 0, 0, 0);
        int32_t verdict = dit_f5(sc_ok, risk, 0, 0);

        int32_t score   = dit_f11(0, i % 3, i % 4, 0);   /* max = 2*10 + 3*5 = 35 < 40 */
        int32_t cls     = dit_f12(score, 40, 85, 0);
        int32_t bud_ok  = dit_f13(10, 100, 0, 0);
        ewma            = dit_f14(ewma, score, 0, 0);

        int32_t csum    = dit_f30(65536 + (i & 0xFFFF), 0, 0, 0);
        int32_t ip_ok   = dit_f31(ver_ihl, total_len, 0, 0);
        int32_t scan    = dit_f32(unique_ports, window_ms, 0, 0);
        int32_t spoof   = dit_f33(mac, mac, 1, 0);
        int32_t pkt_ok  = dit_f34(pkt_len, 1500, 0, 0);

        int32_t flagged = (!sc_ok || !port_ok || !rate_ok || !ip_ok || !pkt_ok ||
                           scan || spoof || cls > 0 || verdict > 0);
        fp_count += flagged;
        sink += csum + bud_ok + ewma + flagged;
    }
    uint64_t t1 = now_ns();
    double norm_ns = (double)(t1 - t0);
    double norm_avg_ns = norm_ns / (double)N;
    double norm_dps = (double)N * 1e9 / norm_ns;
    double fpr_pct = (double)fp_count * 100.0 / (double)N;

    /* 2. Attack/scan/spoof traffic benchmark: 100,000 malicious requests */
    int32_t tp_count = 0;
    int32_t trapped = 0;
    int32_t blocked = 0;
    ewma = 0;
    uint64_t t2 = now_ns();
    for (int i = 0; i < N; i++) {
        int kind = i & 3;
        int32_t syscall_id = 10, port = 443, req_count = 10;
        int32_t bad_calls = 0, bad_pkts = 0;
        int32_t bad_ecall = 0, port_probes = 0, net_burst = 0, fails = 0;
        int32_t ver_ihl = 0x45, total_len = 64, pkt_len = 128;
        int32_t unique_ports = 2, window_ms = 1000;
        int32_t known_mac = 111, seen_mac = 111;

        if (kind == 0) {
            /* Blocked syscall / exploit attempt */
            syscall_id = 100 + (i % 150);
            bad_calls  = 2 + (i % 4);
            bad_ecall  = 2 + (i % 3);
            fails      = 1 + (i % 3);
        } else if (kind == 1) {
            /* Rapid port scan */
            port         = 23;
            unique_ports = 6 + (i % 15);
            window_ms    = 200 + (i % 800);
            port_probes  = 4 + (i % 5);
            bad_pkts     = 2;
        } else if (kind == 2) {
            /* ARP spoof */
            known_mac = 1000 + (i % 64);
            seen_mac  = known_mac + 1;
            bad_pkts  = 4 + (i % 6);
            fails     = 2;
        } else {
            /* Malformed/oversized packet + rate flood */
            if (i & 4) {
                ver_ihl   = 0x35;
                total_len = 12;
            } else {
                pkt_len   = 2000;
            }
            req_count = 150 + (i % 50);
            net_burst = 8 + (i % 9);
            bad_pkts  = 5;
        }

        int32_t sc_ok   = dit_f1(syscall_id, 0, 1, 0);
        int32_t port_ok = dit_f2(port, 1, 0, 0);
        int32_t rate_ok = dit_f3(req_count, 100, 0, 0);
        int32_t risk    = dit_f4(bad_calls, bad_pkts, 0, 0);
        int32_t verdict = dit_f5(sc_ok, risk, 0, 0);

        int32_t score   = dit_f11(bad_ecall, port_probes, net_burst, fails);
        int32_t cls     = dit_f12(score, 40, 85, 0);
        int32_t bud_ok  = dit_f13(10, 100, 0, 0);
        ewma            = dit_f14(ewma, score, 0, 0);

        int32_t csum    = dit_f30(65536 + (i & 0xFFFF), 0, 0, 0);
        int32_t ip_ok   = dit_f31(ver_ihl, total_len, 0, 0);
        int32_t scan    = dit_f32(unique_ports, window_ms, 0, 0);
        int32_t spoof   = dit_f33(known_mac, seen_mac, 1, 0);
        int32_t pkt_ok  = dit_f34(pkt_len, 1500, 0, 0);

        int32_t flagged = (!sc_ok || !port_ok || !rate_ok || !ip_ok || !pkt_ok ||
                           scan || spoof || cls > 0 || verdict > 0);
        if (flagged) {
            tp_count++;
            trapped += dit_f21(hp, 0x10000 + i, 0, 0);
            sink += dit_f22(hp, kind, 0, 0);
            if (cls == 2) {
                blocked = dit_f23(hp, 0, 0, 0);
            }
        }
        sink += csum + bud_ok + ewma;
    }
    uint64_t t3 = now_ns();
    double atk_ns = (double)(t3 - t2);
    double atk_avg_ns = atk_ns / (double)N;
    double atk_dps = (double)N * 1e9 / atk_ns;
    double tpr_pct = (double)tp_count * 100.0 / (double)N;
    int32_t hp_total = dit_f24(hp, 0, 0, 0);

    /* Combined decision engine summary */
    double total_ns = norm_ns + atk_ns;
    double total_dps = (double)(2 * N) * 1e9 / total_ns;
    double total_avg_ns = total_ns / (double)(2 * N);

    /* 3. Per-module micro-benchmarks (100,000 iterations each) */
    uint64_t mp0 = now_ns();
    for (int i = 0; i < N; i++) {
        int32_t a = dit_f1(i % 128, 0, 1, 0);
        int32_t b = dit_f2(ALLOW_PORTS[i % 3], 1, 0, 0);
        int32_t c = dit_f3(i % 120, 100, 0, 0);
        int32_t r = dit_f4(i % 5, i % 5, 0, 0);
        sink += dit_f5(a, r, 0, 0) + b + c;
    }
    uint64_t mp1 = now_ns();

    uint64_t ma0 = now_ns();
    for (int i = 0; i < N; i++) {
        int32_t s = dit_f11(i % 4, i % 6, i % 8, i % 4);
        sink += dit_f12(s, 40, 85, 0) + dit_f13(10, 100, 0, 0) + dit_f14(ewma, s, 0, 0);
    }
    uint64_t ma1 = now_ns();

    int32_t hp_mod = dit_f20(N, 0, 0, 0);
    uint64_t mh0 = now_ns();
    for (int i = 0; i < N; i++) {
        sink += dit_f21(hp_mod, i, 0, 0) + dit_f22(hp_mod, i & 3, 0, 0) + dit_f23(hp_mod, 0, 0, 0);
    }
    uint64_t mh1 = now_ns();

    uint64_t mn0 = now_ns();
    for (int i = 0; i < N; i++) {
        sink += dit_f30(65536 + i, 0, 0, 0)
              + dit_f31(0x45, 64 + (i % 1400), 0, 0)
              + dit_f32(i % 12, 500, 0, 0)
              + dit_f33(111, (i & 1) ? 111 : 222, 1, 0)
              + dit_f34(64 + (i % 1500), 1500, 0, 0);
    }
    uint64_t mn1 = now_ns();

    g_sink = sink;

    printf("================================================================================\n");
    printf("DitShield Decision Engine Micro-Benchmark (host x86_64/VM, clang -O2)\n");
    printf("NOTE: Measures compiled pure-Dit decision logic ONLY.\n");
    printf("      NOT full-stack NIC throughput, kernel driver overhead, or physical silicon.\n");
    printf("================================================================================\n\n");

    printf("1. End-to-End Decision Engine Workload (200,000 total requests)\n");
    printf("+----------------------+-----------+-----------+------------+------------------+\n");
    printf("| Workload             |  Requests |  Flagged  | Avg Lat/op | Throughput (d/s) |\n");
    printf("+----------------------+-----------+-----------+------------+------------------+\n");
    printf("| Normal (FPR test)    | %9d | %9d | %7.2f ns | %16.0f |\n",
           N, fp_count, norm_avg_ns, norm_dps);
    printf("| Attack (TPR test)    | %9d | %9d | %7.2f ns | %16.0f |\n",
           N, tp_count, atk_avg_ns, atk_dps);
    printf("| Combined             | %9d | %9d | %7.2f ns | %16.0f |\n",
           2 * N, fp_count + tp_count, total_avg_ns, total_dps);
    printf("+----------------------+-----------+-----------+------------+------------------+\n\n");

    printf("2. Detection Accuracy Summary (synthetic deterministic workloads)\n");
    printf("+-----------------------------+----------------------+-------------------------+\n");
    printf("| Metric                      | Count                | Rate                    |\n");
    printf("+-----------------------------+----------------------+-------------------------+\n");
    printf("| False Positive Rate (FPR)   | %6d / %6d      | %7.4f%%                |\n",
           fp_count, N, fpr_pct);
    printf("| Detection Rate (TPR)        | %6d / %6d      | %7.4f%%                |\n",
           tp_count, N, tpr_pct);
    printf("| Honeypot Diverted (total)   | %6d / %6d      | %7.4f%%                |\n",
           hp_total, N, (double)hp_total * 100.0 / (double)N);
    printf("| Hard-Block Escalations      | %6d               | (cls == 2 ATTACK)       |\n",
           blocked);
    printf("+-----------------------------+----------------------+-------------------------+\n\n");

    printf("3. Per-Module Micro-Benchmarks (100,000 iterations each)\n");
    printf("+------------------+---------------------+------------+------------------+\n");
    printf("| Module           | Functions Exercised | Avg Lat/op | Throughput (d/s) |\n");
    printf("+------------------+---------------------+------------+------------------+\n");
    printf("| ds_policy        | f1,f2,f3,f4,f5      | %7.2f ns | %16.0f |\n",
           (double)(mp1 - mp0) / (double)N, (double)N * 1e9 / (double)(mp1 - mp0));
    printf("| ds_anomaly       | f11,f12,f13,f14     | %7.2f ns | %16.0f |\n",
           (double)(ma1 - ma0) / (double)N, (double)N * 1e9 / (double)(ma1 - ma0));
    printf("| ds_honeypot      | f21,f22,f23         | %7.2f ns | %16.0f |\n",
           (double)(mh1 - mh0) / (double)N, (double)N * 1e9 / (double)(mh1 - mh0));
    printf("| ds_net_guard     | f30,f31,f32,f33,f34 | %7.2f ns | %16.0f |\n",
           (double)(mn1 - mn0) / (double)N, (double)N * 1e9 / (double)(mn1 - mn0));
    printf("+------------------+---------------------+------------+------------------+\n");

    (void)trapped;
    return (fp_count == 0 && tp_count == N) ? 0 : 1;
}
EOF

clang -O2 -Wall -Wextra -o "$BIN" "$DRIVER_C" "$CORE_OBJ"
"$BIN"
