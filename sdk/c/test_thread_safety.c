#include <assert.h>
#include <inttypes.h>
#include <limits.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include "ditshield_sdk.h"

#define NUM_THREADS 8
#define REQS_PER_THREAD 25000
#define TOTAL_REQS ((uint64_t)NUM_THREADS * (uint64_t)REQS_PER_THREAD)

typedef struct {
    DitShield *ds;
    int tid;
    uint64_t local_allow;
    uint64_t local_honeypot;
    uint64_t local_drop;
} WorkerArgs;

static void *worker_fn(void *arg) {
    WorkerArgs *w = (WorkerArgs *)arg;
    for (int i = 0; i < REQS_PER_THREAD; i++) {
        DitShieldRequest req = {
            .syscall_id = 10,
            .ring_mode = 0,
            .cap_mask = 1,
            .port = 443,
            .req_count = 1,
            .bad_ecall = 0,
            .port_probes = 0,
            .net_burst = 0,
            .auth_fails = 0,
            .session_id = (w->tid * 100000) + i,
            .attacker_sig = 0x1000 + w->tid
        };

        int bucket = (i + w->tid) % 4;
        if (bucket == 0) {
            /* Normal ALLOW */
        } else if (bucket == 1) {
            /* Suspicious -> score = 25 + 30 + 10 = 65 -> HONEYPOT */
            req.bad_ecall = 1;
            req.port_probes = 3;
            req.net_burst = 2;
        } else if (bucket == 2) {
            /* High anomaly -> score = 100 -> DROP */
            req.bad_ecall = 4;
        } else {
            /* Bad port -> DROP */
            req.port = 23;
        }

        DitShieldResult res = ditshield_check_api(w->ds, &req);
        if (res.verdict == DITSHIELD_ALLOW) {
            w->local_allow++;
        } else if (res.verdict == DITSHIELD_HONEYPOT) {
            w->local_honeypot++;
        } else if (res.verdict == DITSHIELD_DROP) {
            w->local_drop++;
        } else {
            assert(0 && "unexpected verdict");
        }
    }
    return NULL;
}

static void test_concurrent_checks(void) {
    DitShieldConfig cfg = ditshield_default_config();
    cfg.warn_thresh = 35;
    cfg.block_thresh = 85;
    cfg.max_rate_per_window = 100;
    cfg.enable_honeypot = 1;
    cfg.monitor_only = 0;
    cfg.window_max_requests = 10000;

    DitShield ds;
    ditshield_init(&ds, &cfg);

    pthread_t threads[NUM_THREADS];
    WorkerArgs args[NUM_THREADS];

    for (int t = 0; t < NUM_THREADS; t++) {
        args[t].ds = &ds;
        args[t].tid = t;
        args[t].local_allow = 0;
        args[t].local_honeypot = 0;
        args[t].local_drop = 0;
        int rc = pthread_create(&threads[t], NULL, worker_fn, &args[t]);
        assert(rc == 0);
    }

    uint64_t expected_allow = 0;
    uint64_t expected_honeypot = 0;
    uint64_t expected_drop = 0;

    for (int t = 0; t < NUM_THREADS; t++) {
        int rc = pthread_join(threads[t], NULL);
        assert(rc == 0);
        expected_allow += args[t].local_allow;
        expected_honeypot += args[t].local_honeypot;
        expected_drop += args[t].local_drop;
    }

    assert(ds.total_requests == TOTAL_REQS);
    assert(ds.allowed_count == expected_allow);
    assert(ds.honeypot_count == expected_honeypot);
    assert(ds.dropped_count == expected_drop);
    assert(ds.allowed_count + ds.honeypot_count + ds.dropped_count == TOTAL_REQS);
    assert(ds.shadow_flagged_count == 0);
    assert(ds.window_requests > 0 && ds.window_requests <= (uint64_t)cfg.window_max_requests);

    char buf[256];
    char expected_json[256];
    int n = ditshield_metrics_json(&ds, buf, sizeof(buf));
    assert(n > 0 && (size_t)n < sizeof(buf));
    snprintf(
        expected_json,
        sizeof(expected_json),
        "{\"total\":%" PRIu64 ",\"allow\":%" PRIu64 ",\"honeypot\":%" PRIu64
        ",\"drop\":%" PRIu64 ",\"shadow_flagged\":%" PRIu64 "}",
        ds.total_requests,
        ds.allowed_count,
        ds.honeypot_count,
        ds.dropped_count,
        ds.shadow_flagged_count
    );
    assert(strcmp(buf, expected_json) == 0);

    ditshield_reset_window(&ds);
    assert(ds.window_requests == 0);

    printf("[ok] concurrent (%d x %d = %" PRIu64 " reqs): %s\n",
           NUM_THREADS, REQS_PER_THREAD, TOTAL_REQS, buf);

    ditshield_destroy(&ds);
}

static void test_shadow_mode(void) {
    DitShieldConfig cfg = ditshield_default_config();
    cfg.warn_thresh = 35;
    cfg.block_thresh = 85;
    cfg.monitor_only = 1;

    DitShield ds;
    ditshield_init(&ds, &cfg);

    DitShieldRequest base = {
        .syscall_id = 10, .ring_mode = 0, .cap_mask = 1,
        .port = 443, .req_count = 1,
        .bad_ecall = 0, .port_probes = 0, .net_burst = 0, .auth_fails = 0,
        .session_id = 1, .attacker_sig = 0xCAFE
    };

    /* 1. Normal request stays ALLOW, shadow_flagged stays 0 */
    DitShieldResult r1 = ditshield_check_api(&ds, &base);
    assert(r1.verdict == DITSHIELD_ALLOW);
    assert(r1.would_verdict == DITSHIELD_ALLOW);
    assert(ds.shadow_flagged_count == 0);

    /* 2. Suspicious request -> ALLOW in verdict, HONEYPOT in would_verdict */
    DitShieldRequest susp = base;
    susp.bad_ecall = 1;
    susp.port_probes = 3;
    DitShieldResult r2 = ditshield_check_api(&ds, &susp);
    assert(r2.verdict == DITSHIELD_ALLOW);
    assert(r2.would_verdict == DITSHIELD_HONEYPOT);
    assert(ds.shadow_flagged_count == 1);

    /* 3. Blocked request -> ALLOW in verdict, DROP in would_verdict */
    DitShieldRequest drop = base;
    drop.port = 23;
    DitShieldResult r3 = ditshield_check_api(&ds, &drop);
    assert(r3.verdict == DITSHIELD_ALLOW);
    assert(r3.would_verdict == DITSHIELD_DROP);
    assert(ds.shadow_flagged_count == 2);

    assert(ds.total_requests == 3);
    assert(ds.allowed_count == 3);
    assert(ds.honeypot_count == 0);
    assert(ds.dropped_count == 0);

    char buf[256];
    int n = ditshield_metrics_json(&ds, buf, sizeof(buf));
    assert(n > 0 && (size_t)n < sizeof(buf));
    assert(strcmp(buf, "{\"total\":3,\"allow\":3,\"honeypot\":0,\"drop\":0,\"shadow_flagged\":2}") == 0);
    printf("[ok] shadow mode: %s\n", buf);

    ditshield_destroy(&ds);
}

static void test_clamping_and_fail_open(void) {
    DitShieldConfig cfg = ditshield_default_config();
    cfg.warn_thresh = 35;
    cfg.block_thresh = 85;
    cfg.fail_open = 1;

    DitShield ds;
    ditshield_init(&ds, &cfg);

    /* Negative probes/fails cannot offset real bad_ecall=2 (score must stay 50, HONEYPOT) */
    DitShieldRequest neg_spoof = {
        .syscall_id = 10, .ring_mode = 0, .cap_mask = 1,
        .port = 443, .req_count = 1,
        .bad_ecall = 2,
        .port_probes = -100,
        .net_burst = INT32_MIN,
        .auth_fails = -50,
        .session_id = 9, .attacker_sig = 42
    };
    DitShieldResult r1 = ditshield_check_api(&ds, &neg_spoof);
    assert(r1.score == 50);
    assert(r1.verdict == DITSHIELD_HONEYPOT);

    /* Extreme INT32_MAX must saturate at 100 without signed overflow wraparound */
    DitShieldRequest extreme = neg_spoof;
    extreme.bad_ecall = INT32_MAX;
    extreme.port_probes = INT32_MAX;
    extreme.net_burst = INT32_MAX;
    extreme.auth_fails = INT32_MAX;
    DitShieldResult r2 = ditshield_check_api(&ds, &extreme);
    assert(r2.score == 100);
    assert(r2.verdict == DITSHIELD_DROP);

    /* Negative req_count must still be rejected by policy */
    DitShieldRequest neg_rate = neg_spoof;
    neg_rate.bad_ecall = 0;
    neg_rate.port_probes = 0;
    neg_rate.net_burst = 0;
    neg_rate.auth_fails = 0;
    neg_rate.req_count = -5;
    DitShieldResult r3 = ditshield_check_api(&ds, &neg_rate);
    assert(r3.verdict == DITSHIELD_DROP);

    /* fail_open=1 returns ALLOW on NULL req; fail_open=0 returns DROP */
    DitShieldResult r_open = ditshield_check_api(&ds, NULL);
    assert(r_open.verdict == DITSHIELD_ALLOW);

    DitShieldConfig closed_cfg = ditshield_default_config();
    closed_cfg.fail_open = 0;
    DitShield ds_closed;
    ditshield_init(&ds_closed, &closed_cfg);
    DitShieldResult r_closed = ditshield_check_api(&ds_closed, NULL);
    assert(r_closed.verdict == DITSHIELD_DROP);

    printf("[ok] clamping (neg spoof score=%d, INT32_MAX score=%d) + fail_open/fail_closed\n",
           r1.score, r2.score);

    ditshield_destroy(&ds_closed);
    ditshield_destroy(&ds);
}

int main(void) {
    test_concurrent_checks();
    test_shadow_mode();
    test_clamping_and_fail_open();
    printf("ok: all DitShield SDK hardening & thread-safety tests passed\n");
    return 0;
}
