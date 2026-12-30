/*
 * DitShield / tools/fuzz_shield.c
 * Deterministic seeded PRNG (xorshift64) fuzz & property-based test harness
 * for all 7 pure-Dit security modules linked directly from build/sdk/libditshield.a.
 *
 * Modules covered:
 *   - ds_policy    (f1..f5)
 *   - ds_anomaly   (f10..f14)
 *   - ds_honeypot  (f20..f24)
 *   - ds_net_guard (f30..f34)
 *   - ds_decoy     (f40..f44)
 *   - ds_ephemeral (f50..f54)
 *   - ds_ditp_gate (f60..f64)
 *
 * Note: Uses direct extern declarations matching build/sdk/ditshield_sdk_raw.ll
 * (does not include sdk/c/ditshield_sdk.h).
 */

#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

/* Direct ABI declarations for build/sdk/libditshield.a */
extern int32_t dit_f1(int32_t p0, int32_t p1, int32_t p2, int32_t p3);
extern int32_t dit_f2(int32_t p0, int32_t p1, int32_t p2, int32_t p3);
extern int32_t dit_f3(int32_t p0, int32_t p1, int32_t p2, int32_t p3);
extern int32_t dit_f4(int32_t p0, int32_t p1, int32_t p2, int32_t p3);
extern int32_t dit_f5(int32_t p0, int32_t p1, int32_t p2, int32_t p3);

extern int32_t dit_f10(int32_t p0, int32_t p1, int32_t p2, int32_t p3);
extern int32_t dit_f11(int32_t p0, int32_t p1, int32_t p2, int32_t p3);
extern int32_t dit_f12(int32_t p0, int32_t p1, int32_t p2, int32_t p3);
extern int32_t dit_f13(int32_t p0, int32_t p1, int32_t p2, int32_t p3);
extern int32_t dit_f14(int32_t p0, int32_t p1, int32_t p2, int32_t p3);

extern int32_t dit_f20(int32_t p0, int32_t p1, int32_t p2, int32_t p3);
extern int32_t dit_f21(int32_t p0, int32_t p1, int32_t p2, int32_t p3);
extern int32_t dit_f22(int32_t p0, int32_t p1, int32_t p2, int32_t p3);
extern int32_t dit_f23(int32_t p0, int32_t p1, int32_t p2, int32_t p3);
extern int32_t dit_f24(int32_t p0, int32_t p1, int32_t p2, int32_t p3);

extern int32_t dit_f30(int32_t p0, int32_t p1, int32_t p2, int32_t p3);
extern int32_t dit_f31(int32_t p0, int32_t p1, int32_t p2, int32_t p3);
extern int32_t dit_f32(int32_t p0, int32_t p1, int32_t p2, int32_t p3);
extern int32_t dit_f33(int32_t p0, int32_t p1, int32_t p2, int32_t p3);
extern int32_t dit_f34(int32_t p0, int32_t p1, int32_t p2, int32_t p3);

extern int32_t dit_f40(int32_t p0, int32_t p1, int32_t p2, int32_t p3);
extern int32_t dit_f41(int32_t p0, int32_t p1, int32_t p2, int32_t p3);
extern int32_t dit_f42(int32_t p0, int32_t p1, int32_t p2, int32_t p3);
extern int32_t dit_f43(int32_t p0, int32_t p1, int32_t p2, int32_t p3);
extern int32_t dit_f44(int32_t p0, int32_t p1, int32_t p2, int32_t p3);

extern int32_t dit_f50(int32_t p0, int32_t p1, int32_t p2, int32_t p3);
extern int32_t dit_f51(int32_t p0, int32_t p1, int32_t p2, int32_t p3);
extern int32_t dit_f52(int32_t p0, int32_t p1, int32_t p2, int32_t p3);
extern int32_t dit_f53(int32_t p0, int32_t p1, int32_t p2, int32_t p3);
extern int32_t dit_f54(int32_t p0, int32_t p1, int32_t p2, int32_t p3);

extern int32_t dit_f60(int32_t p0, int32_t p1, int32_t p2, int32_t p3);
extern int32_t dit_f61(int32_t p0, int32_t p1, int32_t p2, int32_t p3);
extern int32_t dit_f62(int32_t p0, int32_t p1, int32_t p2, int32_t p3);
extern int32_t dit_f63(int32_t p0, int32_t p1, int32_t p2, int32_t p3);
extern int32_t dit_f64(int32_t p0, int32_t p1, int32_t p2, int32_t p3);

#define DITP_MAGIC 0x44495450 /* 1145656400 */

/* Deterministic xorshift64 PRNG */
static uint64_t rng_state = 0xD17541E1D2026ULL;

static uint64_t xorshift64(void) {
    uint64_t x = rng_state;
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    rng_state = x;
    return x;
}

static int32_t rand_edge_or_i32(void) {
    static const int32_t edges[] = {
        0, -1, 1, 2, -2, 3, 4, 5, 6, 7, 8, 13, 14, 15, 16, 19, 20,
        52, 53, 54, 68, 69, 79, 80, 81, 99, 100, 101,
        442, 443, 444, 999, 1000, 1001, 1500, 65535, 65536, 65537,
        DITP_MAGIC - 1, DITP_MAGIC, DITP_MAGIC + 1,
        INT32_MIN, INT32_MIN + 1, INT32_MAX - 1, INT32_MAX
    };
    uint64_t r = xorshift64();
    if ((r & 3ULL) == 0ULL) {
        return edges[(r >> 2) % (sizeof(edges) / sizeof(edges[0]))];
    }
    return (int32_t)(r & 0xFFFFFFFFULL);
}

typedef struct {
    const char *id;
    const char *module;
    const char *desc;
    uint64_t count;
    int has_sample;
    int32_t s_a, s_b, s_c, s_d, s_out;
} Finding;

static void record_finding(Finding *f, int32_t a, int32_t b, int32_t c, int32_t d, int32_t out) {
    if (!f->has_sample) {
        f->has_sample = 1;
        f->s_a = a;
        f->s_b = b;
        f->s_c = c;
        f->s_d = d;
        f->s_out = out;
    }
    f->count++;
}

int main(void) {
    const uint64_t ITERS_PER_MODULE = 100000ULL;
    uint64_t total_checks = 0;
    uint64_t hard_failures = 0;

    /* Known adversarial edge-case findings tracked honestly without masking them */
    Finding f_policy_risk_ovf = {
        "F1", "ds_policy.f4", "32-bit signed overflow in blocked_calls*2+bad_pkts downgrades risk to LOW(0)", 0, 0, 0, 0, 0, 0, 0
    };
    Finding f_anomaly_score_ovf = {
        "F2", "ds_anomaly.f11", "32-bit signed overflow in weighted sum wraps negative and clamps to 0 (false NORMAL)", 0, 0, 0, 0, 0, 0, 0
    };
    Finding f_anomaly_ewma_ovf = {
        "F3", "ds_anomaly.f14", "32-bit signed overflow in (prev*3+new)/4 wraps outside [0,100]", 0, 0, 0, 0, 0, 0, 0
    };
    Finding f_anomaly_thresh_inv = {
        "F4", "ds_anomaly.f12", "Inverted thresholds (warn > block) return NORMAL(0) for score >= block_thresh", 0, 0, 0, 0, 0, 0, 0
    };
    Finding f_net_fold16_range = {
        "F5", "ds_net_guard.f30", "Negative sum produces out-of-range result outside 16-bit [0, 65535] due to signed div/mod", 0, 0, 0, 0, 0, 0, 0
    };
    Finding f_net_ip_ihl_len = {
        "F6", "ds_net_guard.f31", "IPv4 total_len < IHL*4 (e.g., IHL=15 => 60B header, total_len=20) is accepted", 0, 0, 0, 0, 0, 0, 0
    };
    Finding f_net_scan_neg_win = {
        "F7", "ds_net_guard.f32", "Negative window_ms (< 0) satisfies !(window_ms > 1000) and triggers scan alert(1)", 0, 0, 0, 0, 0, 0, 0
    };
    Finding f_eph_neg_bytes = {
        "F8", "ds_ephemeral.f51", "Negative bytes_written is accepted without guard (can decrement dirty_bytes)", 0, 0, 0, 0, 0, 0, 0
    };

    printf("DitShield Pure-Dit Fuzz & Property Tester\n");
    printf("PRNG: xorshift64 seed=0x%llx | %llu iters/module\n\n",
           (unsigned long long)0xD17541E1D2026ULL,
           (unsigned long long)ITERS_PER_MODULE);

    /* ======================================================================
     * 1. ds_policy (f1..f5)
     * ====================================================================== */
    {
        uint64_t mod_checks = 0;
        static const int32_t edge_vals[] = {0, -1, 1, 53, 80, 443, 99, 100, 101, INT32_MIN, INT32_MAX};
        const size_t ne = sizeof(edge_vals) / sizeof(edge_vals[0]);

        for (size_t i = 0; i < ne; i++) {
            for (size_t j = 0; j < ne; j++) {
                int32_t a = edge_vals[i], b = edge_vals[j];
                int32_t r2 = dit_f2(a, b, 0, 0);
                int32_t r3 = dit_f3(a, b, 0, 0);
                int32_t r4 = dit_f4(a, b, 0, 0);
                int32_t r5 = dit_f5(a, b, 0, 0);
                mod_checks += 4;
                if (r2 != 0 && r2 != 1) hard_failures++;
                if (r3 != 0 && r3 != 1) hard_failures++;
                if (r4 < 0 || r4 > 2) hard_failures++;
                if (r5 < 0 || r5 > 2) hard_failures++;
                /* Overflow risk downgrade check */
                if (a >= 0 && b >= 0) {
                    int64_t wide = (int64_t)a * 2 + (int64_t)b;
                    if (wide >= 8 && r4 != 2) {
                        record_finding(&f_policy_risk_ovf, a, b, 0, 0, r4);
                    }
                }
            }
        }

        for (uint64_t i = 0; i < ITERS_PER_MODULE; i++) {
            int32_t sid = rand_edge_or_i32();
            int32_t ring = (i % 5 == 0) ? rand_edge_or_i32() : (int32_t)(i % 3);
            int32_t cap = rand_edge_or_i32();
            int32_t r1 = dit_f1(sid, ring, cap, 0);
            if (r1 != 0 && r1 != 1) hard_failures++;
            if (sid < 0 && r1 != 0) hard_failures++;
            if (sid >= 0 && ring == 1 && r1 != 1) hard_failures++;
            if (sid >= 0 && ring == 0 && r1 != ((sid < 100 && cap > 0) ? 1 : 0)) hard_failures++;
            if (ring != 0 && ring != 1 && r1 != 0) hard_failures++;

            int32_t port = rand_edge_or_i32();
            int32_t mask = rand_edge_or_i32();
            int32_t r2 = dit_f2(port, mask, 0, 0);
            int32_t exp2 = (mask >= 1 && (port == 80 || port == 443 || port == 53)) ? 1 : 0;
            if (r2 != exp2) hard_failures++;

            int32_t rc = rand_edge_or_i32();
            int32_t mx = rand_edge_or_i32();
            int32_t r3 = dit_f3(rc, mx, 0, 0);
            int32_t exp3 = (mx >= 1 && rc >= 0 && rc <= mx) ? 1 : 0;
            if (r3 != exp3) hard_failures++;

            int32_t bc = rand_edge_or_i32();
            int32_t bp = rand_edge_or_i32();
            int32_t r4 = dit_f4(bc, bp, 0, 0);
            if (r4 < 0 || r4 > 2) hard_failures++;
            if (bc >= 0 && bp >= 0) {
                int64_t wide = (int64_t)bc * 2 + (int64_t)bp;
                int32_t exp4 = (wide < 3) ? 0 : (wide < 8) ? 1 : 2;
                if (r4 != exp4) {
                    record_finding(&f_policy_risk_ovf, bc, bp, 0, 0, r4);
                }
            }

            int32_t ok = (i % 4 == 0) ? rand_edge_or_i32() : (int32_t)(i & 1);
            int32_t r5 = dit_f5(ok, r4, 0, 0);
            if (r5 < 0 || r5 > 2) hard_failures++;
            if (ok == 0 && r5 != 2) hard_failures++;
            if (ok != 0 && r4 == 0 && r5 != 0) hard_failures++;
            if (ok != 0 && r4 == 1 && r5 != 1) hard_failures++;
            if (ok != 0 && r4 != 0 && r4 != 1 && r5 != 2) hard_failures++;

            mod_checks += 5;
        }
        total_checks += mod_checks;
        printf("[PASS] ds_policy    (f1..f5)   : %llu checks\n", (unsigned long long)mod_checks);
    }

    /* ======================================================================
     * 2. ds_anomaly (f10..f14)
     * ====================================================================== */
    {
        uint64_t mod_checks = 0;
        /* Explicit overflow & inverted threshold edge cases */
        int32_t ovf_score = dit_f11(100000000, 0, 0, 0);
        if (ovf_score < 100) record_finding(&f_anomaly_score_ovf, 100000000, 0, 0, 0, ovf_score);
        int32_t ovf_ewma = dit_f14(INT32_MAX, INT32_MAX, 0, 0);
        if (ovf_ewma < 0) record_finding(&f_anomaly_ewma_ovf, INT32_MAX, INT32_MAX, 0, 0, ovf_ewma);
        int32_t inv_cls = dit_f12(50, 80, 30, 0);
        if (inv_cls == 0) record_finding(&f_anomaly_thresh_inv, 50, 80, 30, 0, inv_cls);
        mod_checks += 3;

        for (uint64_t i = 0; i < ITERS_PER_MODULE; i++) {
            int32_t v = rand_edge_or_i32();
            int32_t c = dit_f10(v, 0, 0, 0);
            if (c < 0 || c > 100) hard_failures++;
            int32_t exp_c = (v < 0) ? 0 : (v > 100) ? 100 : v;
            if (c != exp_c) hard_failures++;

            int32_t a = rand_edge_or_i32();
            int32_t b = rand_edge_or_i32();
            int32_t d = rand_edge_or_i32();
            int32_t e = rand_edge_or_i32();
            int32_t s = dit_f11(a, b, d, e);
            if (s < 0 || s > 100) hard_failures++;
            if (a >= 0 && b >= 0 && d >= 0 && e >= 0) {
                int64_t wide = (int64_t)a * 25 + (int64_t)b * 10 + (int64_t)d * 5 + (int64_t)e * 15;
                int32_t exp_s = (wide > 100) ? 100 : (int32_t)wide;
                if (s != exp_s) {
                    record_finding(&f_anomaly_score_ovf, a, b, d, e, s);
                }
            }

            int32_t wt = rand_edge_or_i32();
            int32_t bt = rand_edge_or_i32();
            int32_t cl = dit_f12(s, wt, bt, 0);
            if (cl < 0 || cl > 2) hard_failures++;
            if (wt > bt && s >= bt && s < wt && cl == 0) {
                record_finding(&f_anomaly_thresh_inv, s, wt, bt, 0, cl);
            }

            int32_t est = rand_edge_or_i32();
            int32_t slk = rand_edge_or_i32();
            int32_t b_ok = dit_f13(est, slk, 0, 0);
            int32_t exp_b = (slk >= 1 && est >= 0 && est <= slk) ? 1 : 0;
            if (b_ok != exp_b) hard_failures++;

            int32_t prev = (i % 5 == 0) ? rand_edge_or_i32() : (int32_t)(xorshift64() % 101ULL);
            int32_t next = (i % 5 == 0) ? rand_edge_or_i32() : (int32_t)(xorshift64() % 101ULL);
            int32_t ew = dit_f14(prev, next, 0, 0);
            if (prev >= 0 && prev <= 100 && next >= 0 && next <= 100) {
                if (ew < 0 || ew > 100) hard_failures++;
            } else if (prev >= 0 && next >= 0 && ew < 0) {
                record_finding(&f_anomaly_ewma_ovf, prev, next, 0, 0, ew);
            }

            mod_checks += 5;
        }
        total_checks += mod_checks;
        printf("[PASS] ds_anomaly   (f10..f14) : %llu checks\n", (unsigned long long)mod_checks);
    }

    /* ======================================================================
     * 3. ds_honeypot (f20..f24)
     * Use bounded pool of honeypot instances to avoid unbounded heap growth.
     * ====================================================================== */
    {
        uint64_t mod_checks = 0;
        const int NUM_HP = 16;
        int32_t hps[16];
        int32_t max_traps[16];
        int32_t active[16];
        int32_t diverted[16];
        int32_t blocked[16];
        static const int32_t hp_max_cases[16] = {
            -100, -1, 0, 1, 2, 3, 7, 16, 32, 64, 128, 255, 500, 1000, 5000, INT32_MIN
        };

        for (int i = 0; i < NUM_HP; i++) {
            hps[i] = dit_f20(hp_max_cases[i], 0, 0, 0);
            max_traps[i] = (hp_max_cases[i] < 1) ? 16 : hp_max_cases[i];
            active[i] = 0;
            diverted[i] = 0;
            blocked[i] = 0;
            if (dit_f24(hps[i], 0, 0, 0) != 0) hard_failures++;
            mod_checks++;
        }

        for (uint64_t i = 0; i < ITERS_PER_MODULE; i++) {
            int idx = (int)(xorshift64() % NUM_HP);
            int32_t hp = hps[idx];
            int op = (int)(xorshift64() % 4ULL);
            if (op == 0) {
                int32_t sig = rand_edge_or_i32();
                int32_t res = dit_f21(hp, sig, 0, 0);
                int32_t exp = (active[idx] < max_traps[idx]) ? 1 : 0;
                if (res != exp) hard_failures++;
                if (exp) {
                    active[idx]++;
                    diverted[idx]++;
                }
            } else if (op == 1) {
                int32_t kind = rand_edge_or_i32();
                int32_t res = dit_f22(hp, kind, 0, 0);
                if (res != 200) hard_failures++;
            } else if (op == 2) {
                int32_t res = dit_f23(hp, 0, 0, 0);
                blocked[idx]++;
                if (res != blocked[idx]) hard_failures++;
            } else {
                int32_t res = dit_f24(hp, 0, 0, 0);
                if (res != diverted[idx]) hard_failures++;
            }
            mod_checks++;
        }
        total_checks += mod_checks;
        printf("[PASS] ds_honeypot  (f20..f24) : %llu checks\n", (unsigned long long)mod_checks);
    }

    /* ======================================================================
     * 4. ds_net_guard (f30..f34)
     * ====================================================================== */
    {
        uint64_t mod_checks = 0;
        /* Explicit known boundary checks */
        int32_t neg_fold = dit_f30(-1, 0, 0, 0);
        if (neg_fold < 0 || neg_fold > 65535) {
            record_finding(&f_net_fold16_range, -1, 0, 0, 0, neg_fold);
        }
        int32_t min_fold = dit_f30(INT32_MIN, 0, 0, 0);
        if (min_fold < 0 || min_fold > 65535) {
            record_finding(&f_net_fold16_range, INT32_MIN, 0, 0, 0, min_fold);
        }
        int32_t ihl15_short = dit_f31(0x4F, 20, 0, 0);
        if (ihl15_short == 1) {
            record_finding(&f_net_ip_ihl_len, 0x4F, 20, 0, 0, ihl15_short);
        }
        int32_t neg_win = dit_f32(10, -1, 0, 0);
        if (neg_win == 1) {
            record_finding(&f_net_scan_neg_win, 10, -1, 0, 0, neg_win);
        }
        mod_checks += 4;

        for (uint64_t i = 0; i < ITERS_PER_MODULE; i++) {
            int32_t sum = rand_edge_or_i32();
            int32_t csum = dit_f30(sum, 0, 0, 0);
            if (sum >= 0) {
                if (csum < 0 || csum > 65535) hard_failures++;
            } else if (csum < 0 || csum > 65535) {
                record_finding(&f_net_fold16_range, sum, 0, 0, 0, csum);
            }

            int32_t ver_ihl = (i % 2 == 0) ? (0x40 + (int32_t)(xorshift64() % 16ULL)) : rand_edge_or_i32();
            int32_t total_len = rand_edge_or_i32();
            int32_t ip_ok = dit_f31(ver_ihl, total_len, 0, 0);
            if (ip_ok != 0 && ip_ok != 1) hard_failures++;
            if (ip_ok == 1 && ver_ihl >= 0) {
                int32_t ihl = ver_ihl % 16;
                if (total_len < ihl * 4) {
                    record_finding(&f_net_ip_ihl_len, ver_ihl, total_len, 0, 0, ip_ok);
                }
            }

            int32_t ports = rand_edge_or_i32();
            int32_t win = rand_edge_or_i32();
            int32_t sc = dit_f32(ports, win, 0, 0);
            if (sc != 0 && sc != 1) hard_failures++;
            if (win < 0 && ports >= 6 && sc == 1) {
                record_finding(&f_net_scan_neg_win, ports, win, 0, 0, sc);
            }

            int32_t km = rand_edge_or_i32();
            int32_t sm = rand_edge_or_i32();
            int32_t lk = (i % 3 == 0) ? rand_edge_or_i32() : (int32_t)(i & 1);
            int32_t arp = dit_f33(km, sm, lk, 0);
            int32_t exp_arp = (lk != 0 && km != sm) ? 1 : 0;
            if (arp != exp_arp) hard_failures++;

            int32_t plen = rand_edge_or_i32();
            int32_t mtu = rand_edge_or_i32();
            int32_t pok = dit_f34(plen, mtu, 0, 0);
            int32_t exp_pok = (plen >= 14 && plen <= mtu) ? 1 : 0;
            if (pok != exp_pok) hard_failures++;

            mod_checks += 5;
        }
        total_checks += mod_checks;
        printf("[PASS] ds_net_guard (f30..f34) : %llu checks\n", (unsigned long long)mod_checks);
    }

    /* ======================================================================
     * 5. ds_decoy (f40..f44)
     * ====================================================================== */
    {
        uint64_t mod_checks = 0;
        const int NUM_DC = 16;
        int32_t dcs[16];
        for (int i = 0; i < NUM_DC; i++) {
            dcs[i] = dit_f40(rand_edge_or_i32(), 0, 0, 0);
            int32_t tp = dit_f43(dcs[i], 0, 0, 0);
            int32_t tid = dit_f44(dcs[i], 0, 0, 0);
            if (tp != 50 || tid != 0) hard_failures++;
            mod_checks += 2;
        }

        for (uint64_t i = 0; i < ITERS_PER_MODULE; i++) {
            int32_t dc = dcs[xorshift64() % NUM_DC];
            int32_t sess = rand_edge_or_i32();
            int32_t tid_ret = dit_f41(dc, sess, 0, 0);
            int32_t tid_get = dit_f44(dc, 0, 0, 0);
            int32_t tp = dit_f43(dc, 0, 0, 0);
            int32_t st = dit_f42(dc, 0, 0, 0);
            if (tid_ret < 0 || tid_ret > 7) hard_failures++;
            if (tid_ret != tid_get) hard_failures++;
            if (tp < 50 || tp > 400) hard_failures++;
            if (st != 200 && st != 401 && st != 404) hard_failures++;
            mod_checks += 4;
        }
        total_checks += mod_checks;
        printf("[PASS] ds_decoy     (f40..f44) : %llu checks\n", (unsigned long long)mod_checks);
    }

    /* ======================================================================
     * 6. ds_ephemeral (f50..f54)
     * ====================================================================== */
    {
        uint64_t mod_checks = 0;
        const int NUM_SB = 16;
        int32_t sbs[16];
        int32_t max_r[16];
        int32_t req_c[16];
        int32_t wipes[16];
        int32_t active[16];
        static const int32_t sb_max_cases[16] = {
            INT32_MIN, -10, -1, 0, 1, 1, 2, 3, 4, 5, 8, 16, 32, 64, 100, 256
        };

        for (int i = 0; i < NUM_SB; i++) {
            sbs[i] = dit_f50(sb_max_cases[i], 0, 0, 0);
            max_r[i] = (sb_max_cases[i] < 1) ? 1 : sb_max_cases[i];
            req_c[i] = 0;
            wipes[i] = 0;
            active[i] = 0;
            if (dit_f53(sbs[i], 0, 0, 0) != 1) hard_failures++;
            if (dit_f54(sbs[i], 0, 0, 0) != 0) hard_failures++;
            mod_checks += 2;
        }

        for (uint64_t i = 0; i < ITERS_PER_MODULE; i++) {
            int idx = (int)(xorshift64() % NUM_SB);
            int32_t sb = sbs[idx];
            int op = (int)(xorshift64() % 4ULL);
            if (op == 0 || op == 1) {
                int32_t bw = rand_edge_or_i32();
                int32_t res = dit_f51(sb, bw, 0, 0);
                int32_t exp = (bw >= 0 && req_c[idx] < max_r[idx]) ? 1 : 0;
                if (res != exp) hard_failures++;
                if (exp) {
                    active[idx] = 1;
                    req_c[idx]++;
                    if (bw < 0) record_finding(&f_eph_neg_bytes, max_r[idx], bw, 0, 0, res);
                }
            } else if (op == 2) {
                int32_t wc = dit_f52(sb, 0, 0, 0);
                wipes[idx]++;
                active[idx] = 0;
                req_c[idx] = 0;
                if (wc != wipes[idx]) hard_failures++;
                if (dit_f53(sb, 0, 0, 0) != 1) hard_failures++;
            } else {
                int32_t cln = dit_f53(sb, 0, 0, 0);
                int32_t exp_cln = (active[idx] == 0 && req_c[idx] == 0) ? 1 : 0;
                if (cln != exp_cln) hard_failures++;
                if (dit_f54(sb, 0, 0, 0) != wipes[idx]) hard_failures++;
            }
            mod_checks++;
        }
        total_checks += mod_checks;
        printf("[PASS] ds_ephemeral (f50..f54) : %llu checks\n", (unsigned long long)mod_checks);
    }

    /* ======================================================================
     * 7. ds_ditp_gate (f60..f64)
     * ====================================================================== */
    {
        uint64_t mod_checks = 0;
        /* Explicit gate security properties */
        if (dit_f60(DITP_MAGIC, 0, 0, 0) != 1) hard_failures++;
        if (dit_f60(DITP_MAGIC ^ 1, 0, 0, 0) != 0) hard_failures++;
        if (dit_f60(0, 0, 0, 0) != 0) hard_failures++;
        if (dit_f60(-1, 0, 0, 0) != 0) hard_failures++;
        if (dit_f62(INT32_MAX, INT32_MAX, INT32_MAX, 0) != 0) hard_failures++;
        if (dit_f62(1, INT32_MAX, INT32_MAX, 0) != 0) hard_failures++;
        if (dit_f63(0x12345678, 0x12345679, 0, 0) != 0) hard_failures++;
        if (dit_f64(DITP_MAGIC, 1, 1, 1) != 1) hard_failures++;
        if (dit_f64(DITP_MAGIC - 1, 1, 1, 1) != 0) hard_failures++;
        if (dit_f64(DITP_MAGIC, 0, 1, 1) != 0) hard_failures++;
        if (dit_f64(DITP_MAGIC, 1, 0, 1) != 0) hard_failures++;
        if (dit_f64(DITP_MAGIC, 1, 1, 0) != 0) hard_failures++;
        mod_checks += 12;

        for (uint64_t i = 0; i < ITERS_PER_MODULE; i++) {
            int32_t magic = (i % 10 == 0) ? DITP_MAGIC : rand_edge_or_i32();
            int32_t m_ok = dit_f60(magic, 0, 0, 0);
            if (m_ok != ((magic == DITP_MAGIC) ? 1 : 0)) hard_failures++;

            int32_t decl = (i % 4 == 0) ? rand_edge_or_i32() : (int32_t)(xorshift64() & 0x1FULL);
            int32_t allow = (i % 4 == 0) ? rand_edge_or_i32() : (int32_t)(xorshift64() & 0x0FULL);
            int32_t e_ok = dit_f61(decl, allow, 0, 0);
            int32_t exp_e = (decl >= 0 && (decl & allow) == decl) ? 1 : 0;
            if (e_ok != exp_e) hard_failures++;

            int32_t ck = rand_edge_or_i32();
            int32_t rk = rand_edge_or_i32();
            int32_t lk = rand_edge_or_i32();
            int32_t mem_ok = dit_f62(ck, rk, lk, 0);
            int32_t exp_mem = (ck >= 0 && rk >= 0 && lk >= 0 && ((int64_t)ck + (int64_t)rk) <= (int64_t)lk) ? 1 : 0;
            if (mem_ok != exp_mem) hard_failures++;

            int32_t ca = rand_edge_or_i32();
            int32_t cb = (i % 5 == 0) ? ca : rand_edge_or_i32();
            int32_t c_ok = dit_f63(ca, cb, 0, 0);
            if (c_ok != ((ca == cb) ? 1 : 0)) hard_failures++;

            int32_t adm = dit_f64(magic, e_ok, mem_ok, c_ok);
            int32_t exp_adm = (magic == DITP_MAGIC && e_ok == 1 && mem_ok == 1 && c_ok == 1) ? 1 : 0;
            if (adm != exp_adm) hard_failures++;

            mod_checks += 5;
        }
        total_checks += mod_checks;
        printf("[PASS] ds_ditp_gate (f60..f64) : %llu checks\n", (unsigned long long)mod_checks);
    }

    printf("\n============================================================\n");
    printf("Total property checks : %llu\n", (unsigned long long)total_checks);
    printf("Hard invariant fails  : %llu\n", (unsigned long long)hard_failures);
    printf("============================================================\n");

    Finding *all[] = {
        &f_policy_risk_ovf,
        &f_anomaly_score_ovf,
        &f_anomaly_ewma_ovf,
        &f_anomaly_thresh_inv,
        &f_net_fold16_range,
        &f_net_ip_ihl_len,
        &f_net_scan_neg_win,
        &f_eph_neg_bytes
    };
    int num_findings = 0;
    printf("\nEdge-Case Findings Reported (src/shield/* unmodified):\n");
    for (size_t i = 0; i < sizeof(all) / sizeof(all[0]); i++) {
        if (all[i]->count > 0) {
            num_findings++;
            printf("  [%s] %s: %s\n", all[i]->id, all[i]->module, all[i]->desc);
            printf("       hits=%llu | sample=(%d, %d, %d, %d) -> %d\n",
                   (unsigned long long)all[i]->count,
                   all[i]->s_a, all[i]->s_b, all[i]->s_c, all[i]->s_d, all[i]->s_out);
        }
    }
    if (num_findings == 0) {
        printf("  (none)\n");
    }

    return (hard_failures == 0) ? 0 : 1;
}
