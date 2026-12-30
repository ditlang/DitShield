#include <stdio.h>
#include <assert.h>
#include "ditshield_sdk.h"

int main(void) {
    /* 1. Zero-hassle default config (or override any field you want) */
    DitShieldConfig cfg = ditshield_default_config();
    cfg.warn_thresh = 35;
    cfg.block_thresh = 85;
    cfg.max_rate_per_window = 100;
    cfg.enable_honeypot = 1;

    DitShield ds;
    ditshield_init(&ds, &cfg);

    /* 2. Normal API hit -> ALLOW */
    DitShieldRequest normal = {
        .syscall_id = 10, .ring_mode = 0, .cap_mask = 1,
        .port = 443, .req_count = 5,
        .bad_ecall = 0, .port_probes = 0, .net_burst = 0, .auth_fails = 0,
        .session_id = 1, .attacker_sig = 0
    };
    DitShieldResult r1 = ditshield_check_api(&ds, &normal);
    assert(r1.verdict == DITSHIELD_ALLOW);
    printf("[ok] normal API -> ALLOW (score=%d)\n", r1.score);

    /* 3. Suspicious bot / port-scan burst -> HONEYPOT with polymorphic decoy */
    DitShieldRequest scan = normal;
    scan.bad_ecall = 1; scan.port_probes = 3; scan.net_burst = 2;
    scan.session_id = 77; scan.attacker_sig = 0xBEEF;
    DitShieldResult r2 = ditshield_check_api(&ds, &scan);
    assert(r2.verdict == DITSHIELD_HONEYPOT);
    printf("[ok] scan burst -> HONEYPOT (score=%d, fake_status=%d, tarpit=%dms, tpl=%d)\n",
           r2.score, r2.decoy_status, r2.decoy_tarpit_ms, r2.decoy_template);

    /* 4. Critical attack -> DROP */
    DitShieldRequest atk = normal;
    atk.port = 23;
    DitShieldResult r3 = ditshield_check_api(&ds, &atk);
    assert(r3.verdict == DITSHIELD_DROP);
    printf("[ok] port 23 -> DROP\n");

    /* 5. Ephemeral sandbox lifecycle (single-use + wipe) */
    assert(ditshield_sandbox_clean(&ds) == 1);
    assert(ditshield_sandbox_exec(&ds, 64) == 1);
    assert(ditshield_sandbox_clean(&ds) == 0);
    assert(ditshield_sandbox_wipe(&ds) == 1);
    assert(ditshield_sandbox_clean(&ds) == 1);
    printf("[ok] ephemeral sandbox exec -> wipe -> clean\n");

    /* 6. Proof-carrying DITP package gate */
    assert(ditshield_check_package(&ds, DITSHIELD_DITP_MAGIC, DITSHIELD_EFF_IO, 16, 16, 123, 123) == 1);
    assert(ditshield_check_package(&ds, DITSHIELD_DITP_MAGIC, DITSHIELD_EFF_FS, 16, 16, 123, 123) == 0);
    printf("[ok] proof-carrying DITP gate (allow IO, block undeclared FS)\n");

    /* 7. Observability metrics JSON + cleanup */
    assert(r1.would_verdict == DITSHIELD_ALLOW);
    assert(r2.would_verdict == DITSHIELD_HONEYPOT);
    assert(r3.would_verdict == DITSHIELD_DROP);
    char metrics_buf[256];
    assert(ditshield_metrics_json(&ds, metrics_buf, sizeof(metrics_buf)) > 0);
    printf("[ok] metrics=%s\n", metrics_buf);

    printf("ok: DitShield C SDK example passed (honeypot_diverted=%d)\n",
           ditshield_honeypot_diverted(&ds));
    ditshield_destroy(&ds);
    return 0;
}
