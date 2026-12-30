#!/usr/bin/env python3
from ditshield_sdk import (
    ALLOW,
    DROP,
    EFF_FS,
    EFF_IO,
    HONEYPOT,
    DitShield,
    DitShieldConfig,
)


def main() -> None:
    cfg = DitShieldConfig(warn_thresh=35, block_thresh=85, max_rate_per_window=100)
    shield = DitShield(cfg)

    r1 = shield.check_api(port=443, req_count=5)
    assert r1.verdict == ALLOW
    print(f"[ok] normal API -> {r1.verdict_name} (score={r1.score})")

    r2 = shield.check_api(port=443, bad_ecall=1, port_probes=3, net_burst=2, session_id=77, attacker_sig=0xBEEF)
    assert r2.verdict == HONEYPOT
    print(f"[ok] scan burst -> {r2.verdict_name} (score={r2.score}, fake={r2.decoy_status}, tarpit={r2.decoy_tarpit_ms}ms, tpl={r2.decoy_template})")

    r3 = shield.check_api(port=23)
    assert r3.verdict == DROP
    print(f"[ok] port 23 -> {r3.verdict_name}")

    assert shield.sandbox_clean() is True
    assert shield.sandbox_exec(64) is True
    assert shield.sandbox_clean() is False
    assert shield.sandbox_wipe() == 1
    assert shield.sandbox_clean() is True
    print("[ok] ephemeral sandbox exec -> wipe -> clean")

    assert shield.check_package(declared_eff=EFF_IO, code_kb=16, ram_kb=16, crc_actual=123, crc_expected=123) is True
    assert shield.check_package(declared_eff=EFF_FS, code_kb=16, ram_kb=16, crc_actual=123, crc_expected=123) is False
    print("[ok] proof-carrying DITP gate (allow IO, block undeclared FS)")

    print(f"ok: DitShield Python SDK example passed (honeypot_diverted={shield.honeypot_diverted()})")


if __name__ == "__main__":
    main()
