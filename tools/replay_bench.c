/*
 * DitShield / tools/replay_bench.c
 * Deterministic modeled mixed HTTP/API traffic-replay micro-benchmark
 * running on host x86_64 VM against build/sdk/libditshield.a.
 *
 * IMPORTANT SCOPE NOTE:
 *   This is a deterministic, seeded modeled traffic-replay micro-benchmark
 *   executed in-process on the host x86_64 Linux VM. It is NOT live internet
 *   traffic over a physical NIC, kernel XDP/eBPF path, or TLS termination stack.
 *
 * Traffic mix (500,000 requests):
 *   - 80% normal user HTTP/API traffic (incl. occasional retries & auth typos)
 *   - 10% bursty legitimate crawlers & webhooks
 *   -  6% low-and-slow probes & port scans
 *   -  4% overt attacks, bad ports, forbidden ecalls, malformed packets
 *
 * Note: Uses direct extern declarations matching build/sdk/ditshield_sdk_raw.ll
 * (does not include sdk/c/ditshield_sdk.h).
 */

#define _POSIX_C_SOURCE 200809L

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

/* Direct ABI declarations for build/sdk/libditshield.a */
extern int32_t dit_f1(int32_t p0, int32_t p1, int32_t p2, int32_t p3);
extern int32_t dit_f2(int32_t p0, int32_t p1, int32_t p2, int32_t p3);
extern int32_t dit_f3(int32_t p0, int32_t p1, int32_t p2, int32_t p3);
extern int32_t dit_f4(int32_t p0, int32_t p1, int32_t p2, int32_t p3);
extern int32_t dit_f5(int32_t p0, int32_t p1, int32_t p2, int32_t p3);

extern int32_t dit_f11(int32_t p0, int32_t p1, int32_t p2, int32_t p3);
extern int32_t dit_f12(int32_t p0, int32_t p1, int32_t p2, int32_t p3);
extern int32_t dit_f14(int32_t p0, int32_t p1, int32_t p2, int32_t p3);

extern int32_t dit_f20(int32_t p0, int32_t p1, int32_t p2, int32_t p3);
extern int32_t dit_f21(int32_t p0, int32_t p1, int32_t p2, int32_t p3);

extern int32_t dit_f31(int32_t p0, int32_t p1, int32_t p2, int32_t p3);
extern int32_t dit_f32(int32_t p0, int32_t p1, int32_t p2, int32_t p3);
extern int32_t dit_f34(int32_t p0, int32_t p1, int32_t p2, int32_t p3);

extern int32_t dit_f40(int32_t p0, int32_t p1, int32_t p2, int32_t p3);
extern int32_t dit_f41(int32_t p0, int32_t p1, int32_t p2, int32_t p3);

#define TOTAL_REQS 500000U
#define HIST_BINS  4096U /* 1 ns resolution up to 4095 ns; overflow bin = 4095 */

typedef struct {
    int32_t syscall_id;
    int32_t cap_mask;
    int32_t dst_port;
    int32_t req_count;
    int32_t rate_max;
    int32_t blocked_calls;
    int32_t bad_pkts;
    int32_t bad_ecall;
    int32_t port_probes;
    int32_t net_burst;
    int32_t fails;
    int32_t ver_ihl;
    int32_t total_len;
    int32_t pkt_len;
    int32_t unique_ports;
    int32_t window_ms;
    uint8_t is_malicious; /* Ground-truth label: 0=benign, 1=malicious */
    uint8_t cls_id;       /* 0=normal, 1=crawler/webhook, 2=low-slow, 3=overt */
} Request;

static uint64_t rng_state = 0x20261230D1754ULL;

static uint64_t xorshift64(void) {
    uint64_t x = rng_state;
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    rng_state = x;
    return x;
}

static inline uint64_t now_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

static void generate_request(Request *req, uint32_t idx) {
    static const int32_t good_ports[3] = {80, 443, 53};
    static const int32_t bad_ports[6] = {22, 23, 3389, 8080, 5432, 31337};
    uint64_t r = xorshift64();
    uint32_t bucket = (uint32_t)(r % 100ULL);
    uint64_t r2 = xorshift64();

    req->ver_ihl = 0x45;
    req->cap_mask = 1;
    req->rate_max = 120;
    req->blocked_calls = 0;
    req->bad_pkts = 0;
    req->bad_ecall = 0;
    req->port_probes = 0;
    req->net_burst = 0;
    req->fails = 0;

    if (bucket < 80U) {
        /* 80% Normal user HTTP/API traffic (with occasional retries & auth typos) */
        req->cls_id = 0;
        req->is_malicious = 0;
        req->syscall_id = (int32_t)(r2 % 64ULL);
        req->dst_port = good_ports[(r2 >> 8) % 2ULL]; /* 80 or 443 */
        req->req_count = 1 + (int32_t)((r2 >> 16) % 60ULL);
        req->total_len = 60 + (int32_t)((r2 >> 24) % 1300ULL);
        req->pkt_len = req->total_len;
        req->unique_ports = 1;
        req->window_ms = 5000;

        /* 2.5% chance of an auth typo / retry (fails = 1..2) */
        if ((r2 & 0x3FULL) == 0ULL) {
            req->fails = 1 + (int32_t)((r2 >> 32) % 2ULL);
        }
        /* ~0.2% rare legitimate client retry burst hitting 3+ fails or small burst */
        if ((r2 & 0x1FFULL) == 0x1FFULL) {
            req->fails = 2;
            req->net_burst = 2;
        }
    } else if (bucket < 90U) {
        /* 10% Bursty legitimate crawlers & webhooks */
        req->cls_id = 1;
        req->is_malicious = 0;
        req->syscall_id = (int32_t)(r2 % 80ULL);
        req->dst_port = good_ports[(r2 >> 8) % 3ULL];
        req->req_count = 40 + (int32_t)((r2 >> 16) % 85ULL); /* ~4% exceed 120 */
        req->total_len = 128 + (int32_t)((r2 >> 24) % 1200ULL);
        req->pkt_len = req->total_len;
        req->unique_ports = 1 + (int32_t)((r2 >> 32) % 2ULL);
        req->window_ms = 1000;
        req->net_burst = 1 + (int32_t)((r2 >> 36) % 5ULL); /* occasionally spikes to 5 */
        if (((r2 >> 40) % 20ULL) == 0ULL) {
            req->fails = 1; /* occasional 401/webhook signature retry */
        }
        /* ~1% webhook retry storm triggers high burst score (realistic FP) */
        if (((r2 >> 45) % 100ULL) == 0ULL) {
            req->net_burst = 6;
            req->fails = 1;
        }
    } else if (bucket < 96U) {
        /* 6% Low-and-slow probes & stealth scans */
        req->cls_id = 2;
        req->is_malicious = 1;
        req->syscall_id = (int32_t)(r2 % 90ULL);
        req->dst_port = (((r2 >> 8) % 5ULL) == 0ULL) ? bad_ports[r2 % 6ULL] : good_ports[(r2 >> 10) % 2ULL];
        req->req_count = 5 + (int32_t)((r2 >> 16) % 50ULL);
        req->total_len = 40 + (int32_t)((r2 >> 24) % 400ULL);
        req->pkt_len = req->total_len;
        req->unique_ports = 2 + (int32_t)((r2 >> 32) % 6ULL); /* 2..7 */
        req->window_ms = 800 + (int32_t)((r2 >> 36) % 3000ULL);
        req->port_probes = 1 + (int32_t)((r2 >> 40) % 4ULL); /* 1..4 */
        req->fails = (int32_t)((r2 >> 44) % 3ULL);           /* 0..2 */
        req->net_burst = (int32_t)((r2 >> 48) % 2ULL);       /* 0..1 */
        /* Note: some low-and-slow probes with good_port, low probes, 0 fails slip under threshold (realistic FN) */
    } else {
        /* 4% Overt attacks, bad ports, forbidden ecalls, malformed packets */
        req->cls_id = 3;
        req->is_malicious = 1;
        uint32_t kind = (uint32_t)((idx + r2) % 4ULL);
        req->total_len = 64 + (int32_t)((r2 >> 24) % 900ULL);
        req->pkt_len = req->total_len;
        if (kind == 0) {
            /* Forbidden syscall / ecall attempt */
            req->syscall_id = 100 + (int32_t)((r2 >> 8) % 150ULL);
            req->dst_port = good_ports[r2 % 2ULL];
            req->bad_ecall = 1 + (int32_t)((r2 >> 16) % 3ULL);
            req->blocked_calls = 2 + (int32_t)((r2 >> 20) % 4ULL);
            req->req_count = 30;
            req->unique_ports = 1;
            req->window_ms = 500;
        } else if (kind == 1) {
            /* Disallowed port + rapid scan */
            req->syscall_id = 10;
            req->dst_port = bad_ports[(r2 >> 8) % 6ULL];
            req->port_probes = 4 + (int32_t)((r2 >> 16) % 8ULL);
            req->unique_ports = 8 + (int32_t)((r2 >> 20) % 20ULL);
            req->window_ms = 300;
            req->bad_pkts = 3;
            req->req_count = 90;
        } else if (kind == 2) {
            /* Malformed IPv4 header / oversized packet */
            req->syscall_id = 12;
            req->dst_port = 80;
            req->ver_ihl = 0x60; /* non-IPv4 version */
            req->pkt_len = 1600; /* exceeds MTU 1500 */
            req->total_len = 12; /* truncated */
            req->bad_pkts = 4;
            req->net_burst = 6;
            req->req_count = 150;
            req->unique_ports = 3;
            req->window_ms = 600;
        } else {
            /* Credential stuffing + burst flood */
            req->syscall_id = 20;
            req->dst_port = 443;
            req->fails = 4 + (int32_t)((r2 >> 16) % 6ULL);
            req->net_burst = 5 + (int32_t)((r2 >> 20) % 8ULL);
            req->req_count = 140 + (int32_t)((r2 >> 24) % 100ULL);
            req->blocked_calls = 3;
            req->unique_ports = 2;
            req->window_ms = 400;
        }
    }
}

static uint32_t percentile_ns(const uint64_t *hist, uint64_t total, double pct) {
    uint64_t target = (uint64_t)((pct / 100.0) * (double)total);
    if (target == 0) target = 1;
    uint64_t acc = 0;
    for (uint32_t i = 0; i < HIST_BINS; i++) {
        acc += hist[i];
        if (acc >= target) return i;
    }
    return HIST_BINS - 1;
}

int main(void) {
    Request *reqs = (Request *)malloc(sizeof(Request) * TOTAL_REQS);
    if (!reqs) {
        fprintf(stderr, "Failed to allocate request buffer\n");
        return 1;
    }

    /* Pre-generate all 500,000 requests so generation is excluded from timed path */
    for (uint32_t i = 0; i < TOTAL_REQS; i++) {
        generate_request(&reqs[i], i);
    }

    /* Initialize honeypot & decoy modules */
    int32_t hp = dit_f20(100000, 0, 0, 0);
    int32_t decoy = dit_f40(0x51A1ED, 0, 0, 0);

    /* Measure clock_gettime overhead baseline (10,000 back-to-back calls) */
    uint64_t clk_start = now_ns();
    volatile uint64_t sink = 0;
    for (int i = 0; i < 10000; i++) {
        sink += now_ns();
    }
    uint64_t clk_end = now_ns();
    double clk_ns = (double)(clk_end - clk_start) / 10000.0;

    static uint64_t hist[HIST_BINS];
    memset(hist, 0, sizeof(hist));

    uint64_t tp = 0, fp = 0, tn = 0, fn = 0;
    uint64_t cls_total[4] = {0, 0, 0, 0};
    uint64_t cls_flagged[4] = {0, 0, 0, 0};
    uint64_t max_ns = 0;
    uint64_t sum_per_req_ns = 0;
    int32_t prev_score = 0;
    uint64_t decoy_diverts = 0;

    /* 1. Timed per-request replay with histogram (includes clock_gettime overhead) */
    uint64_t wall_t0 = now_ns();
    for (uint32_t i = 0; i < TOTAL_REQS; i++) {
        const Request *r = &reqs[i];
        uint64_t t0 = now_ns();

        int32_t ip_ok = dit_f31(r->ver_ihl, r->total_len, 0, 0);
        int32_t pkt_ok = dit_f34(r->pkt_len, 1500, 0, 0);
        int32_t scan_hit = dit_f32(r->unique_ports, r->window_ms, 0, 0);
        int32_t port_ok = dit_f2(r->dst_port, 1, 0, 0);

        int32_t sys_ok = dit_f1(r->syscall_id, 0, r->cap_mask, 0);
        int32_t rate_ok = dit_f3(r->req_count, r->rate_max, 0, 0);
        int32_t risk = dit_f4(r->blocked_calls, r->bad_pkts, 0, 0);
        int32_t pol_v = dit_f5(sys_ok, risk, 0, 0);

        int32_t score = dit_f11(r->bad_ecall, r->port_probes, r->net_burst, r->fails);
        int32_t ewma = dit_f14(prev_score, score, 0, 0);
        int32_t anom_v = dit_f12(score, 30, 65, 0);
        prev_score = ewma;

        int flagged = (pol_v != 0) || (anom_v != 0) || (!ip_ok) || (!pkt_ok) ||
                      (!port_ok) || (!rate_ok) || scan_hit;

        if (flagged && (anom_v == 1 || pol_v == 1)) {
            dit_f21(hp, (int32_t)(i ^ (uint32_t)r->dst_port), 0, 0);
            dit_f41(decoy, (int32_t)i, 0, 0);
            decoy_diverts++;
        }

        uint64_t dt = now_ns() - t0;
        sum_per_req_ns += dt;
        if (dt > max_ns) max_ns = dt;
        if (dt >= HIST_BINS) {
            hist[HIST_BINS - 1]++;
        } else {
            hist[dt]++;
        }

        cls_total[r->cls_id]++;
        if (flagged) {
            cls_flagged[r->cls_id]++;
            if (r->is_malicious) tp++;
            else fp++;
        } else {
            if (r->is_malicious) fn++;
            else tn++;
        }
    }
    uint64_t wall_t1 = now_ns();
    double wall_total_ns = (double)(wall_t1 - wall_t0);

    /* 2. Tight pure-throughput pass (no per-request clock_gettime calls) */
    volatile int32_t guard_sink = 0;
    prev_score = 0;
    uint64_t bulk_t0 = now_ns();
    for (uint32_t i = 0; i < TOTAL_REQS; i++) {
        const Request *r = &reqs[i];
        int32_t ip_ok = dit_f31(r->ver_ihl, r->total_len, 0, 0);
        int32_t pkt_ok = dit_f34(r->pkt_len, 1500, 0, 0);
        int32_t scan_hit = dit_f32(r->unique_ports, r->window_ms, 0, 0);
        int32_t port_ok = dit_f2(r->dst_port, 1, 0, 0);
        int32_t sys_ok = dit_f1(r->syscall_id, 0, r->cap_mask, 0);
        int32_t rate_ok = dit_f3(r->req_count, r->rate_max, 0, 0);
        int32_t risk = dit_f4(r->blocked_calls, r->bad_pkts, 0, 0);
        int32_t pol_v = dit_f5(sys_ok, risk, 0, 0);
        int32_t score = dit_f11(r->bad_ecall, r->port_probes, r->net_burst, r->fails);
        prev_score = dit_f14(prev_score, score, 0, 0);
        int32_t anom_v = dit_f12(score, 30, 65, 0);
        guard_sink += (pol_v | anom_v | ip_ok | pkt_ok | port_ok | rate_ok | scan_hit);
    }
    uint64_t bulk_t1 = now_ns();
    double bulk_ns = (double)(bulk_t1 - bulk_t0);
    double bulk_avg_ns = bulk_ns / (double)TOTAL_REQS;
    double bulk_rps = (double)TOTAL_REQS / (bulk_ns / 1e9);

    uint32_t p50 = percentile_ns(hist, TOTAL_REQS, 50.0);
    uint32_t p95 = percentile_ns(hist, TOTAL_REQS, 95.0);
    uint32_t p99 = percentile_ns(hist, TOTAL_REQS, 99.0);
    double avg_per_req_ns = (double)sum_per_req_ns / (double)TOTAL_REQS;
    double wall_rps = (double)TOTAL_REQS / (wall_total_ns / 1e9);

    double fpr = (fp + tn) > 0 ? (100.0 * (double)fp / (double)(fp + tn)) : 0.0;
    double tpr = (tp + fn) > 0 ? (100.0 * (double)tp / (double)(tp + fn)) : 0.0;
    double fnr = (tp + fn) > 0 ? (100.0 * (double)fn / (double)(tp + fn)) : 0.0;
    double precision = (tp + fp) > 0 ? (100.0 * (double)tp / (double)(tp + fp)) : 0.0;

    (void)sink;
    (void)guard_sink;

    printf("DitShield Modeled Mixed HTTP/API Traffic-Replay Benchmark\n");
    printf("NOTE: Deterministic host x86_64 VM micro-benchmark (NOT live internet NIC/TLS traffic)\n");
    printf("================================================================\n");
    printf("Total requests    : %u\n", TOTAL_REQS);
    printf("Decoy diversions  : %llu\n", (unsigned long long)decoy_diverts);
    printf("clock_gettime avg : %.1f ns/call (reference overhead)\n\n", clk_ns);

    printf("Traffic Breakdown:\n");
    printf("  Normal user (80%%)       : %6llu total | %6llu flagged (%.2f%%)\n",
           (unsigned long long)cls_total[0], (unsigned long long)cls_flagged[0],
           cls_total[0] ? 100.0 * (double)cls_flagged[0] / (double)cls_total[0] : 0.0);
    printf("  Crawlers/webhooks (10%%) : %6llu total | %6llu flagged (%.2f%%)\n",
           (unsigned long long)cls_total[1], (unsigned long long)cls_flagged[1],
           cls_total[1] ? 100.0 * (double)cls_flagged[1] / (double)cls_total[1] : 0.0);
    printf("  Low-and-slow probes (6%%): %6llu total | %6llu flagged (%.2f%%)\n",
           (unsigned long long)cls_total[2], (unsigned long long)cls_flagged[2],
           cls_total[2] ? 100.0 * (double)cls_flagged[2] / (double)cls_total[2] : 0.0);
    printf("  Overt attacks (4%%)      : %6llu total | %6llu flagged (%.2f%%)\n\n",
           (unsigned long long)cls_total[3], (unsigned long long)cls_flagged[3],
           cls_total[3] ? 100.0 * (double)cls_flagged[3] / (double)cls_total[3] : 0.0);

    printf("Detection Confusion Matrix:\n");
    printf("  TP : %llu\n", (unsigned long long)tp);
    printf("  FP : %llu\n", (unsigned long long)fp);
    printf("  TN : %llu\n", (unsigned long long)tn);
    printf("  FN : %llu\n", (unsigned long long)fn);
    printf("  FPR       : %.3f%%\n", fpr);
    printf("  TPR       : %.3f%%\n", tpr);
    printf("  FNR       : %.3f%%\n", fnr);
    printf("  Precision : %.3f%%\n\n", precision);

    printf("Per-Request Latency Histogram (CLOCK_MONOTONIC, includes clock overhead):\n");
    printf("  avg ns/op : %.2f ns\n", avg_per_req_ns);
    printf("  p50       : %u ns\n", p50);
    printf("  p95       : %u ns\n", p95);
    printf("  p99       : %u ns\n", p99);
    printf("  max       : %llu ns\n", (unsigned long long)max_ns);
    printf("  throughput (with per-req timing) : %.0f req/s (%.2f Mreq/s)\n\n",
           wall_rps, wall_rps / 1e6);

    printf("Bulk Pipeline Throughput (no per-req clock_gettime, pure decision path):\n");
    printf("  avg ns/op : %.2f ns\n", bulk_avg_ns);
    printf("  throughput: %.0f req/s (%.2f Mreq/s)\n", bulk_rps, bulk_rps / 1e6);
    printf("================================================================\n");

    free(reqs);
    return 0;
}
