#ifndef DITSHIELD_SDK_H
#define DITSHIELD_SDK_H

/*
 * DitShield Embeddable SDK v0.3.0 (C / C++ header)
 *
 * Wraps the 7 compiled pure-Dit DitShield modules (libditshield.a / libditshield.so):
 *   ds_policy (f1..f5), ds_anomaly (f10..f14), ds_honeypot (f20..f24),
 *   ds_net_guard (f30..f34), ds_decoy (f40..f44), ds_ephemeral (f50..f54),
 *   ds_ditp_gate (f60..f64).
 */

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Raw pure-Dit module symbols emitted by ditc */
extern int32_t dit_f1(int32_t syscall_id, int32_t ring_mode, int32_t cap_mask);
extern int32_t dit_f2(int32_t port, int32_t allow_mask);
extern int32_t dit_f3(int32_t req_count, int32_t max_per_window);
extern int32_t dit_f4(int32_t blocked_calls, int32_t bad_pkts);
extern int32_t dit_f5(int32_t syscall_ok, int32_t risk_level);

extern int32_t dit_f11(int32_t bad_ecall, int32_t port_probes, int32_t net_burst, int32_t fails);
extern int32_t dit_f12(int32_t score, int32_t warn_thresh, int32_t block_thresh);
extern int32_t dit_f13(int32_t est_us, int32_t slack_us);
extern int32_t dit_f14(int32_t prev_score, int32_t new_score);

extern int32_t dit_f20(int32_t max_traps);
extern int32_t dit_f21(int32_t hp, int32_t attacker_sig);
extern int32_t dit_f22(int32_t hp, int32_t req_kind);
extern int32_t dit_f23(int32_t hp);
extern int32_t dit_f24(int32_t hp);

extern int32_t dit_f30(int32_t sum);
extern int32_t dit_f31(int32_t ver_ihl, int32_t total_len);
extern int32_t dit_f32(int32_t unique_ports, int32_t window_ms);
extern int32_t dit_f33(int32_t known_mac, int32_t seen_mac, int32_t locked);
extern int32_t dit_f34(int32_t pkt_len, int32_t mtu);

extern int32_t dit_f40(int32_t seed);
extern int32_t dit_f41(int32_t decoy, int32_t session_id);
extern int32_t dit_f42(int32_t decoy);
extern int32_t dit_f43(int32_t decoy);
extern int32_t dit_f44(int32_t decoy);

extern int32_t dit_f50(int32_t max_reqs);
extern int32_t dit_f51(int32_t sb, int32_t bytes_written);
extern int32_t dit_f52(int32_t sb);
extern int32_t dit_f53(int32_t sb);
extern int32_t dit_f54(int32_t sb);

extern int32_t dit_f60(int32_t magic);
extern int32_t dit_f61(int32_t declared_eff, int32_t allowed_eff);
extern int32_t dit_f62(int32_t code_kb, int32_t ram_kb, int32_t limit_kb);
extern int32_t dit_f63(int32_t crc_actual, int32_t crc_expected);
extern int32_t dit_f64(int32_t magic, int32_t eff_ok, int32_t mem_ok, int32_t crc_ok);

/* SDK Verdicts */
#define DITSHIELD_ALLOW     0
#define DITSHIELD_HONEYPOT  1
#define DITSHIELD_DROP      2

/* Effect bitmask for proof-carrying DITP packages */
#define DITSHIELD_EFF_IO    1
#define DITSHIELD_EFF_FS    2
#define DITSHIELD_EFF_TIME  4
#define DITSHIELD_EFF_NET   8
#define DITSHIELD_DITP_MAGIC 1145656400 /* 'DITP' BE (0x44495450) */

typedef struct {
    int32_t warn_thresh;          /* Default: 40 (divert to honeypot) */
    int32_t block_thresh;         /* Default: 85 (hard drop) */
    int32_t max_rate_per_window;  /* Default: 100 */
    int32_t max_traps;            /* Default: 16 */
    int32_t max_reqs_per_sandbox; /* Default: 1 (ephemeral-by-default) */
    int32_t port_allow_mask;      /* Default: 1 (allows 53/80/443) */
    int32_t allowed_effects;      /* Default: DITSHIELD_EFF_IO | DITSHIELD_EFF_NET */
    int32_t mem_limit_kb;         /* Default: 64 */
    int32_t decoy_seed;           /* Default: 42 */
    int32_t enable_honeypot;      /* Default: 1 (0 = drop suspicious instead of diverting) */
} DitShieldConfig;

typedef struct {
    DitShieldConfig cfg;
    int32_t hp_handle;
    int32_t decoy_handle;
    int32_t sandbox_handle;
    int32_t last_score;
} DitShield;

typedef struct {
    int32_t syscall_id;    /* e.g. 10 (user) or 120 (kernel-only) */
    int32_t ring_mode;     /* 0 = user, 1 = kernel */
    int32_t cap_mask;      /* 1 = valid capability */
    int32_t port;          /* e.g. 80, 443, 53 */
    int32_t req_count;     /* requests in current window */
    int32_t bad_ecall;     /* count of denied syscalls */
    int32_t port_probes;   /* count of probed ports */
    int32_t net_burst;     /* burst factor */
    int32_t auth_fails;    /* failed auth attempts */
    int32_t session_id;    /* used for polymorphic decoy rotation */
    int32_t attacker_sig;  /* fingerprint hash/id for honeypot tracking */
} DitShieldRequest;

typedef struct {
    int32_t verdict;        /* DITSHIELD_ALLOW | DITSHIELD_HONEYPOT | DITSHIELD_DROP */
    int32_t score;          /* 0..100 */
    int32_t decoy_status;   /* fake HTTP status (200/401/404) when HONEYPOT */
    int32_t decoy_tarpit_ms;/* tarpit delay hint when HONEYPOT */
    int32_t decoy_template; /* rotated template id (0..7) when HONEYPOT */
} DitShieldResult;

static inline DitShieldConfig ditshield_default_config(void) {
    DitShieldConfig c;
    c.warn_thresh = 40;
    c.block_thresh = 85;
    c.max_rate_per_window = 100;
    c.max_traps = 16;
    c.max_reqs_per_sandbox = 1;
    c.port_allow_mask = 1;
    c.allowed_effects = DITSHIELD_EFF_IO | DITSHIELD_EFF_NET;
    c.mem_limit_kb = 64;
    c.decoy_seed = 42;
    c.enable_honeypot = 1;
    return c;
}

static inline void ditshield_init(DitShield *ds, const DitShieldConfig *cfg) {
    ds->cfg = cfg ? *cfg : ditshield_default_config();
    ds->hp_handle = dit_f20(ds->cfg.max_traps);
    ds->decoy_handle = dit_f40(ds->cfg.decoy_seed);
    ds->sandbox_handle = dit_f50(ds->cfg.max_reqs_per_sandbox);
    ds->last_score = 0;
}

static inline DitShieldResult ditshield_check_api(DitShield *ds, const DitShieldRequest *req) {
    DitShieldResult res;
    res.verdict = DITSHIELD_ALLOW;
    res.score = 0;
    res.decoy_status = 0;
    res.decoy_tarpit_ms = 0;
    res.decoy_template = 0;

    int32_t sc_ok   = dit_f1(req->syscall_id, req->ring_mode, req->cap_mask);
    int32_t port_ok = dit_f2(req->port, ds->cfg.port_allow_mask);
    int32_t rate_ok = dit_f3(req->req_count, ds->cfg.max_rate_per_window);
    int32_t score   = dit_f11(req->bad_ecall, req->port_probes, req->net_burst, req->auth_fails);
    int32_t cls     = dit_f12(score, ds->cfg.warn_thresh, ds->cfg.block_thresh);

    ds->last_score = dit_f14(ds->last_score, score);
    res.score = score;

    if (!sc_ok || !port_ok || !rate_ok || cls == 2) {
        dit_f23(ds->hp_handle);
        res.verdict = DITSHIELD_DROP;
        return res;
    }

    if (cls == 1) {
        if (!ds->cfg.enable_honeypot) {
            dit_f23(ds->hp_handle);
            res.verdict = DITSHIELD_DROP;
            return res;
        }
        dit_f21(ds->hp_handle, req->attacker_sig);
        dit_f41(ds->decoy_handle, req->session_id);
        res.verdict = DITSHIELD_HONEYPOT;
        res.decoy_status = dit_f42(ds->decoy_handle);
        res.decoy_tarpit_ms = dit_f43(ds->decoy_handle);
        res.decoy_template = dit_f44(ds->decoy_handle);
        return res;
    }

    return res;
}

static inline int32_t ditshield_check_package(
    const DitShield *ds,
    int32_t magic,
    int32_t declared_eff,
    int32_t code_kb,
    int32_t ram_kb,
    int32_t crc_actual,
    int32_t crc_expected
) {
    int32_t eff_ok = dit_f61(declared_eff, ds->cfg.allowed_effects);
    int32_t mem_ok = dit_f62(code_kb, ram_kb, ds->cfg.mem_limit_kb);
    int32_t crc_ok = dit_f63(crc_actual, crc_expected);
    return dit_f64(magic, eff_ok, mem_ok, crc_ok);
}

static inline int32_t ditshield_sandbox_exec(DitShield *ds, int32_t bytes_written) {
    return dit_f51(ds->sandbox_handle, bytes_written);
}

static inline int32_t ditshield_sandbox_wipe(DitShield *ds) {
    return dit_f52(ds->sandbox_handle);
}

static inline int32_t ditshield_sandbox_clean(const DitShield *ds) {
    return dit_f53(ds->sandbox_handle);
}

static inline int32_t ditshield_honeypot_diverted(const DitShield *ds) {
    return dit_f24(ds->hp_handle);
}

#ifdef __cplusplus
}
#endif

#endif /* DITSHIELD_SDK_H */
