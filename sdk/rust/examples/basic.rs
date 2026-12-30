use ditshield_sdk::{Config, DitShield, Request, Verdict, DITP_MAGIC, EFF_FS, EFF_IO};

fn main() {
    let mut cfg = Config::default();
    cfg.max_rate_per_window = 200;
    let mut shield = DitShield::new(cfg);

    let r1 = shield.check_api(&Request {
        port: 443,
        req_count: 5,
        ..Default::default()
    });
    assert_eq!(r1.verdict, Verdict::Allow);
    assert_eq!(r1.score, 0);
    println!("[ok] normal API -> ALLOW (score={})", r1.score);

    let r2 = shield.check_api(&Request {
        port: 443,
        req_count: 12,
        port_probes: 3,
        net_burst: 2,
        auth_fails: 1,
        session_id: 42,
        attacker_sig: 0xBEEF,
        ..Default::default()
    });
    assert_eq!(r2.verdict, Verdict::Honeypot);
    println!(
        "[ok] scan burst -> HONEYPOT (score={}, fake={}, tarpit={}ms, tpl={})",
        r2.score, r2.decoy_status, r2.decoy_tarpit_ms, r2.decoy_template
    );

    let r3 = shield.check_api(&Request {
        port: 23,
        ..Default::default()
    });
    assert_eq!(r3.verdict, Verdict::Drop);
    println!("[ok] port 23 -> DROP");

    shield.sandbox_exec(128);
    shield.sandbox_wipe();
    assert!(shield.sandbox_clean());
    println!("[ok] ephemeral sandbox exec -> wipe -> clean");

    assert!(shield.check_package(DITP_MAGIC, EFF_IO, 8, 16, 123, 123));
    assert!(!shield.check_package(DITP_MAGIC, EFF_FS, 8, 16, 123, 123));
    println!("[ok] proof-carrying DITP gate (allow IO, block undeclared FS)");

    println!(
        "ok: DitShield Rust SDK example passed (honeypot_diverted={})",
        shield.honeypot_diverted()
    );
}
