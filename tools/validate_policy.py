#!/usr/bin/env python3
"""Zero-dependency policy JSON validator for safe DitShield hot-reload.

Accepts both:
- Offline hunter proposals from tools/ditshield_hunter.py (fields under "recommendations")
- Flat SDK DitShieldConfig override objects
"""

from __future__ import annotations

import argparse
import json
import sys
from typing import Any, Dict, List, Tuple

RATE_MIN, RATE_MAX = 1, 1_000_000
TRAPS_MIN, TRAPS_MAX = 1, 65_536
MEM_MIN, MEM_MAX = 1, 1_048_576
THRESH_MIN, THRESH_MAX = 0, 100
PORT_MIN, PORT_MAX = 1, 65_535

POLICY_FIELDS = {
    "warn_thresh",
    "block_thresh",
    "max_rate_per_window",
    "max_traps",
    "mem_limit_kb",
}


def _is_strict_int(val: Any) -> bool:
    return isinstance(val, int) and not isinstance(val, bool)


def _check_int_range(
    obj: Dict[str, Any], key: str, lo: int, hi: int, errors: List[str]
) -> None:
    if key not in obj:
        return
    val = obj[key]
    if not _is_strict_int(val):
        errors.append(f"{key} must be an integer (got {type(val).__name__}: {val!r})")
    elif not (lo <= val <= hi):
        errors.append(f"{key}={val} out of bounds [{lo}, {hi}]")


def validate_policy(data: Any) -> Tuple[bool, List[str]]:
    errors: List[str] = []

    if not isinstance(data, dict):
        return False, ["Policy root must be a JSON object"]

    # Safety governance flags (enforced whenever present)
    if "requires_human_approval" in data:
        if data["requires_human_approval"] is not True:
            errors.append(
                f"requires_human_approval must be true (got {data['requires_human_approval']!r})"
            )
    if "auto_deploy" in data:
        if data["auto_deploy"] is not False:
            errors.append(
                f"auto_deploy must be false (got {data['auto_deploy']!r})"
            )

    # Support both ditshield_hunter.py proposals and flat DitShieldConfig overrides
    if isinstance(data.get("recommendations"), dict):
        cfg = data["recommendations"]
        scope = "recommendations"
    elif "recommendations" in data:
        errors.append("recommendations must be a JSON object")
        cfg = {}
        scope = "recommendations"
    else:
        cfg = data
        scope = "root"

    present_policy_keys = [k for k in POLICY_FIELDS if k in cfg]
    if not present_policy_keys:
        errors.append(
            f"No recognized policy fields found in {scope} "
            f"(expected at least one of {sorted(POLICY_FIELDS)})"
        )

    _check_int_range(cfg, "warn_thresh", THRESH_MIN, THRESH_MAX, errors)
    _check_int_range(cfg, "block_thresh", THRESH_MIN, THRESH_MAX, errors)
    _check_int_range(cfg, "max_rate_per_window", RATE_MIN, RATE_MAX, errors)
    _check_int_range(cfg, "max_traps", TRAPS_MIN, TRAPS_MAX, errors)
    _check_int_range(cfg, "mem_limit_kb", MEM_MIN, MEM_MAX, errors)

    if "warn_thresh" in cfg and "block_thresh" in cfg:
        w, b = cfg["warn_thresh"], cfg["block_thresh"]
        if _is_strict_int(w) and _is_strict_int(b) and not (w < b):
            errors.append(
                f"warn_thresh ({w}) must be strictly less than block_thresh ({b})"
            )

    if "blocked_ports" in cfg:
        ports = cfg["blocked_ports"]
        if not isinstance(ports, list):
            errors.append("blocked_ports must be a list of integers")
        else:
            for p in ports:
                if not _is_strict_int(p) or not (PORT_MIN <= p <= PORT_MAX):
                    errors.append(f"blocked_ports entry {p!r} must be an integer in [{PORT_MIN}, {PORT_MAX}]")

    return len(errors) == 0, errors


def _run_self_test() -> int:
    valid_cases: List[Tuple[str, Any]] = [
        (
            "hunter_proposal",
            {
                "schema_version": "1.0",
                "tool": "ditshield_hunter",
                "requires_human_approval": True,
                "auto_deploy": False,
                "recommendations": {
                    "warn_thresh": 35,
                    "block_thresh": 75,
                    "blocked_ports": [22, 23, 8080],
                },
            },
        ),
        (
            "flat_sdk_override",
            {
                "warn_thresh": 40,
                "block_thresh": 85,
                "max_rate_per_window": 1000,
                "max_traps": 64,
                "mem_limit_kb": 128,
            },
        ),
        (
            "boundary_values",
            {
                "warn_thresh": 0,
                "block_thresh": 100,
                "max_rate_per_window": 1_000_000,
                "max_traps": 65_536,
                "mem_limit_kb": 1_048_576,
                "requires_human_approval": True,
                "auto_deploy": False,
            },
        ),
    ]

    invalid_cases: List[Tuple[str, Any]] = [
        ("warn_eq_block", {"warn_thresh": 50, "block_thresh": 50}),
        ("warn_gt_block", {"warn_thresh": 80, "block_thresh": 40}),
        ("block_over_100", {"warn_thresh": 40, "block_thresh": 101}),
        ("warn_negative", {"warn_thresh": -1, "block_thresh": 80}),
        ("rate_zero", {"max_rate_per_window": 0}),
        ("rate_too_high", {"max_rate_per_window": 1_000_001}),
        ("traps_zero", {"max_traps": 0}),
        ("traps_too_high", {"max_traps": 65_537}),
        ("mem_zero", {"mem_limit_kb": 0}),
        ("mem_too_high", {"mem_limit_kb": 1_048_577}),
        ("auto_deploy_true", {"warn_thresh": 40, "block_thresh": 80, "auto_deploy": True}),
        ("no_human_approval", {"warn_thresh": 40, "block_thresh": 80, "requires_human_approval": False}),
        ("bool_as_int", {"warn_thresh": True, "block_thresh": 80}),
        ("empty_object", {}),
        ("bad_port", {"warn_thresh": 40, "block_thresh": 80, "blocked_ports": [0, 70000]}),
        ("non_object_root", ["not", "an", "object"]),
    ]

    failed = 0
    for name, payload in valid_cases:
        ok, errs = validate_policy(payload)
        if not ok:
            print(f"FAIL valid case '{name}': unexpected errors: {errs}", file=sys.stderr)
            failed += 1

    for name, payload in invalid_cases:
        ok, errs = validate_policy(payload)
        if ok:
            print(f"FAIL invalid case '{name}': unexpectedly passed", file=sys.stderr)
            failed += 1

    total = len(valid_cases) + len(invalid_cases)
    if failed:
        print(f"Self-test FAILED ({failed}/{total} cases failed)", file=sys.stderr)
        return 1

    print(f"Self-test PASSED ({len(valid_cases)} valid, {len(invalid_cases)} invalid)")
    return 0


def main(argv: List[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Validate a DitShield JSON policy proposal or SDK config override."
    )
    parser.add_argument(
        "input",
        nargs="?",
        default="-",
        help="Path to JSON policy file (default: stdin).",
    )
    parser.add_argument(
        "--self-test",
        action="store_true",
        help="Run built-in valid/invalid policy validation tests.",
    )
    args = parser.parse_args(argv)

    if args.self_test:
        return _run_self_test()

    try:
        if args.input == "-":
            raw = sys.stdin.read()
        else:
            with open(args.input, "r", encoding="utf-8") as f:
                raw = f.read()
        data = json.loads(raw)
    except (OSError, json.JSONDecodeError) as exc:
        print(f"ERROR: failed to load policy JSON: {exc}", file=sys.stderr)
        return 1

    ok, errors = validate_policy(data)
    if not ok:
        print("INVALID policy JSON:", file=sys.stderr)
        for err in errors:
            print(f"  - {err}", file=sys.stderr)
        return 1

    print("VALID policy JSON")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
