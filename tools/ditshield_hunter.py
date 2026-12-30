#!/usr/bin/env python3
"""DitShield Pillar 4: Offline AI Threat Hunter Tool.

Zero-dependency Python 3 offline telemetry analyzer.
- Runs strictly offline (NOT in ring-0, NOT auto-deploying).
- Never mutates src/shield/*.dt or any other repository file directly.
- Emits a sanitized, human-reviewable JSON policy proposal with
  "requires_human_approval": true.
"""

from __future__ import annotations

import argparse
from collections import Counter, defaultdict
from datetime import datetime, timezone
import hashlib
import json
import re
import sys
from typing import Any, Dict, Iterable, List, Optional, Tuple

# Default allowlist mirrors src/shield/ds_policy.dt (f2: ds_port_allow)
EDGE_ALLOWLIST_PORTS = frozenset({53, 80, 443})

DEFAULT_WARN_THRESH = 40
DEFAULT_BLOCK_THRESH = 80

KV_RE = re.compile(r"([a-zA-Z_][a-zA-Z0-9_]*)=(\"[^\"]*\"|'[^']*'|\S+)")
IPV4_RE = re.compile(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b")
PORT_HINT_RE = re.compile(r"\bport[:=]\s*(\d{1,5})\b", re.IGNORECASE)
SYSCALL_HINT_RE = re.compile(r"\b(?:syscall|a7|ecall)[:=]\s*(-?\d+)\b", re.IGNORECASE)
SCORE_HINT_RE = re.compile(r"\bscore[:=]\s*(\d{1,3})\b", re.IGNORECASE)


def _to_int(value: Any) -> Optional[int]:
    if value is None or isinstance(value, bool):
        return None
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def _redact_src(raw_src: str) -> str:
    """Anonymize source IP/identifier for safe human-reviewable summaries."""
    src = raw_src.strip()
    if not src:
        return "unknown"
    m = IPV4_RE.fullmatch(src)
    if m:
        parts = m.group(1).split(".")
        return f"{parts[0]}.{parts[1]}.{parts[2]}.x"
    if ":" in src:
        # IPv6: retain only first two groups
        parts = src.split(":")
        return ":".join(parts[:2]) + "::x"
    return src[:32]


def _signature_id(src: str, kind: str) -> str:
    digest = hashlib.sha256(f"{src}|{kind}".encode("utf-8", errors="ignore")).hexdigest()
    return f"sig_{digest[:10]}"


def _parse_plain_text(line: str) -> Optional[Dict[str, Any]]:
    """Parse plain-text telemetry lines (key=value or structured kernel logs)."""
    event: Dict[str, Any] = {}
    for match in KV_RE.finditer(line):
        key = match.group(1).lower()
        val = match.group(2).strip("\"'")
        event[key] = val

    if "src" not in event:
        ip_m = IPV4_RE.search(line)
        if ip_m:
            event["src"] = ip_m.group(1)

    if "port" not in event:
        port_m = PORT_HINT_RE.search(line)
        if port_m:
            event["port"] = port_m.group(1)

    if "syscall" not in event:
        sc_m = SYSCALL_HINT_RE.search(line)
        if sc_m:
            event["syscall"] = sc_m.group(1)

    if "score" not in event:
        score_m = SCORE_HINT_RE.search(line)
        if score_m:
            event["score"] = score_m.group(1)

    if "kind" not in event:
        upper = line.upper()
        if "PORT_SCAN" in upper or "SCAN" in upper:
            event["kind"] = "port_scan"
        elif "ARP" in upper and "SPOOF" in upper:
            event["kind"] = "arp_spoof"
        elif "FLOOD" in upper or "BURST" in upper:
            event["kind"] = "flood"
        elif "HONEYPOT" in upper or "DIVERT" in upper:
            event["kind"] = "honeypot_divert"
        elif "ECALL" in upper or "SYSCALL" in upper or "DENY" in upper or "BLOCK" in upper:
            event["kind"] = "blocked_syscall"
        elif "ATTACK" in upper:
            event["kind"] = "attack"
        elif event:
            event["kind"] = "unknown"

    if not event:
        return None
    return _normalize_event(event)


def _normalize_event(raw: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    if not isinstance(raw, dict):
        return None

    src = str(raw.get("src") or raw.get("source") or raw.get("ip") or "unknown").strip()
    kind = str(raw.get("kind") or raw.get("event") or raw.get("type") or "unknown").strip().lower()
    port = _to_int(raw.get("port") if "port" in raw else raw.get("dport"))
    syscall = _to_int(raw.get("syscall") if "syscall" in raw else raw.get("a7"))
    score = _to_int(raw.get("score"))
    if score is not None:
        score = max(0, min(100, score))

    # Ignore completely empty objects
    if src == "unknown" and kind == "unknown" and port is None and syscall is None and score is None:
        return None

    return {
        "src": src,
        "src_redacted": _redact_src(src),
        "kind": kind,
        "port": port,
        "syscall": syscall,
        "score": score,
        "sig": _signature_id(src, kind),
    }


def parse_telemetry(lines: Iterable[str]) -> Tuple[List[Dict[str, Any]], int]:
    events: List[Dict[str, Any]] = []
    skipped = 0
    for raw_line in lines:
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        parsed: Optional[Dict[str, Any]] = None
        if line.startswith("{"):
            try:
                obj = json.loads(line)
                if isinstance(obj, dict):
                    parsed = _normalize_event(obj)
            except json.JSONDecodeError:
                parsed = None
        if parsed is None:
            parsed = _parse_plain_text(line)
        if parsed is None:
            skipped += 1
        else:
            events.append(parsed)
    return events, skipped


def _percentile(sorted_values: List[int], pct: float) -> Optional[int]:
    if not sorted_values:
        return None
    idx = int(round((len(sorted_values) - 1) * pct))
    idx = max(0, min(len(sorted_values) - 1, idx))
    return sorted_values[idx]


def _choose_decoy_template(
    kind_counts: Counter[str],
    suspicious_port_counts: Counter[int],
    syscall_counts: Counter[int],
) -> Tuple[str, str]:
    top_ports = [p for p, _ in suspicious_port_counts.most_common(5)]
    top_kind = kind_counts.most_common(1)[0][0] if kind_counts else "none"

    if any(p in {22, 23, 2323} for p in top_ports):
        return (
            "telnet_ssh_honeypot_v1",
            "Repeated probes targeted remote-admin ports (22/23/2323).",
        )
    if any(p in {8080, 8443, 8000, 8888, 9000} for p in top_ports):
        return (
            "http_admin_decoy_v1",
            "Repeated probes targeted alternate HTTP/admin console ports.",
        )
    if any(p in {3306, 5432, 6379, 27017} for p in top_ports):
        return (
            "db_trap_v1",
            "Repeated probes targeted database/cache service ports.",
        )
    if top_kind in {"blocked_syscall", "syscall_abuse", "ecall_denied"} or (
        syscall_counts and sum(syscall_counts.values()) >= max(2, kind_counts.get("port_scan", 0))
    ):
        return (
            "ecall_sandbox_trap_v1",
            "Blocked syscall/ecall activity dominated the telemetry window.",
        )
    if top_kind in {"port_scan", "scan"} or top_ports:
        return (
            "generic_port_tarpit_v1",
            "Port scanning activity dominated the telemetry window.",
        )
    if top_kind in {"arp_spoof", "flood"}:
        return (
            "edge_rate_tarpit_v1",
            "Network flood/ARP spoofing events dominated the telemetry window.",
        )
    return (
        "default_http_200_v1",
        "No specialized attack pattern dominated; keep baseline fake-success decoy.",
    )


def analyze_events(
    events: List[Dict[str, Any]],
    skipped_lines: int,
    current_warn: int = DEFAULT_WARN_THRESH,
    current_block: int = DEFAULT_BLOCK_THRESH,
    top_n: int = 10,
) -> Dict[str, Any]:
    kind_counts: Counter[str] = Counter()
    syscall_counts: Counter[int] = Counter()
    suspicious_port_counts: Counter[int] = Counter()
    all_port_counts: Counter[int] = Counter()
    scores: List[int] = []
    unique_sources = set()

    sig_stats: Dict[str, Dict[str, Any]] = defaultdict(
        lambda: {
            "count": 0,
            "src_redacted": "unknown",
            "scores": [],
            "kinds": Counter(),
            "ports": Counter(),
            "syscalls": Counter(),
        }
    )

    for ev in events:
        unique_sources.add(ev["src_redacted"])
        kind_counts[ev["kind"]] += 1

        st = sig_stats[ev["sig"]]
        st["count"] += 1
        st["src_redacted"] = ev["src_redacted"]
        st["kinds"][ev["kind"]] += 1

        port = ev["port"]
        if port is not None and 0 < port <= 65535:
            all_port_counts[port] += 1
            st["ports"][port] += 1
            if port not in EDGE_ALLOWLIST_PORTS:
                suspicious_port_counts[port] += 1

        sc = ev["syscall"]
        if sc is not None:
            syscall_counts[sc] += 1
            st["syscalls"][sc] += 1

        score = ev["score"]
        if score is not None:
            scores.append(score)
            st["scores"].append(score)

    top_signatures = []
    for sig, st in sorted(
        sig_stats.items(),
        key=lambda item: (item[1]["count"], max(item[1]["scores"], default=0)),
        reverse=True,
    )[:top_n]:
        sc_list = st["scores"]
        top_signatures.append(
            {
                "signature": sig,
                "src_redacted": st["src_redacted"],
                "events": st["count"],
                "max_score": max(sc_list) if sc_list else None,
                "avg_score": round(sum(sc_list) / len(sc_list), 1) if sc_list else None,
                "kinds": dict(st["kinds"].most_common(5)),
                "top_ports": [p for p, _ in st["ports"].most_common(5)],
                "top_syscalls": [s for s, _ in st["syscalls"].most_common(5)],
            }
        )

    repeated_syscalls = [
        {"syscall": sc, "count": cnt}
        for sc, cnt in syscall_counts.most_common(top_n)
        if cnt >= 2
    ]
    if not repeated_syscalls and syscall_counts:
        repeated_syscalls = [
            {"syscall": sc, "count": cnt}
            for sc, cnt in syscall_counts.most_common(top_n)
        ]

    suspicious_ports = [
        {"port": p, "count": cnt}
        for p, cnt in suspicious_port_counts.most_common(top_n)
    ]

    scores_sorted = sorted(scores)
    score_stats = {
        "scored_events": len(scores_sorted),
        "min": scores_sorted[0] if scores_sorted else None,
        "max": scores_sorted[-1] if scores_sorted else None,
        "avg": round(sum(scores_sorted) / len(scores_sorted), 1) if scores_sorted else None,
        "p50": _percentile(scores_sorted, 0.50),
        "p90": _percentile(scores_sorted, 0.90),
        "above_current_warn": sum(1 for s in scores_sorted if s >= current_warn),
        "above_current_block": sum(1 for s in scores_sorted if s >= current_block),
    }

    # Conservative offline threshold adjustment recommendations
    rationale: List[str] = []
    rec_warn = current_warn
    rec_block = current_block

    if scores_sorted:
        near_warn = [s for s in scores_sorted if max(20, current_warn - 10) <= s < current_warn]
        if len(near_warn) >= 2 or (score_stats["p50"] is not None and score_stats["p50"] >= current_warn):
            rec_warn = max(25, current_warn - 5)
            rationale.append(
                f"Lowered warn_thresh {current_warn} -> {rec_warn} due to elevated anomaly score distribution."
            )
        elif score_stats["max"] is not None and score_stats["max"] < 20 and len(scores_sorted) >= 5:
            rec_warn = min(60, current_warn + 5)
            rationale.append(
                f"Raised warn_thresh {current_warn} -> {rec_warn} because observed scores remained low."
            )
        else:
            rationale.append(f"Retained warn_thresh at {rec_warn}; current sensitivity fits observed data.")

        near_block = [s for s in scores_sorted if max(rec_warn + 10, current_block - 15) <= s < current_block]
        high_repeat = len([s for s in scores_sorted if s >= current_block])
        if len(near_block) >= 2 or high_repeat >= 3:
            rec_block = max(rec_warn + 15, current_block - 5)
            rationale.append(
                f"Lowered block_thresh {current_block} -> {rec_block} to contain repeated high-risk bursts earlier."
            )
        else:
            rationale.append(f"Retained block_thresh at {rec_block}; no repeated high-risk spillover detected.")
    else:
        rationale.append("No numeric anomaly scores present; retained default warn/block thresholds.")

    # Ensure safe gap between warn and block
    if rec_block < rec_warn + 10:
        rec_block = min(95, rec_warn + 10)

    blocked_ports = sorted(p for p, cnt in suspicious_port_counts.items() if cnt >= 2)
    if not blocked_ports and suspicious_port_counts:
        blocked_ports = sorted(p for p, _ in suspicious_port_counts.most_common(top_n))
    if blocked_ports:
        rationale.append(
            f"Recommended explicit blocking/diversion for non-allowlisted ports: {blocked_ports}."
        )
    else:
        rationale.append("No non-allowlisted suspicious ports observed.")

    decoy_template, decoy_reason = _choose_decoy_template(
        kind_counts, suspicious_port_counts, syscall_counts
    )
    rationale.append(f"Selected decoy template '{decoy_template}': {decoy_reason}")

    return {
        "schema_version": "1.0",
        "tool": "ditshield_hunter",
        "mode": "offline_read_only",
        "generated_at": datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z"),
        "requires_human_approval": True,
        "auto_deploy": False,
        "mutates_kernel_source": False,
        "target_policy_files": [
            "src/shield/ds_policy.dt",
            "src/shield/ds_anomaly.dt",
            "src/shield/ds_honeypot.dt",
        ],
        "summary": {
            "event_count": len(events),
            "skipped_lines": skipped_lines,
            "unique_sources": len(unique_sources),
            "event_kinds": dict(kind_counts.most_common()),
            "top_attacker_signatures": top_signatures,
            "repeated_blocked_syscalls": repeated_syscalls,
            "suspicious_ports": suspicious_ports,
            "score_stats": score_stats,
        },
        "recommendations": {
            "warn_thresh": rec_warn,
            "block_thresh": rec_block,
            "current_warn_thresh": current_warn,
            "current_block_thresh": current_block,
            "blocked_ports": blocked_ports,
            "recommended_decoy_template": decoy_template,
            "rationale": rationale,
        },
        "next_steps": [
            "Review sanitized summary and rationale for false positives.",
            "If approved, manually update policy constants in src/shield/*.dt.",
            "Run ./ditshield test && ./ditshield build before staged rollout.",
        ],
    }


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="DitShield offline AI threat hunter (read-only telemetry analyzer)."
    )
    parser.add_argument(
        "input",
        nargs="?",
        default="-",
        help="Path to JSONL or plain-text telemetry log file (default: stdin).",
    )
    parser.add_argument(
        "--out",
        "-o",
        help="Write JSON policy proposal to this file instead of stdout.",
    )
    parser.add_argument(
        "--current-warn",
        type=int,
        default=DEFAULT_WARN_THRESH,
        help=f"Current warn_thresh in ds_anomaly.dt (default: {DEFAULT_WARN_THRESH}).",
    )
    parser.add_argument(
        "--current-block",
        type=int,
        default=DEFAULT_BLOCK_THRESH,
        help=f"Current block_thresh in ds_anomaly.dt (default: {DEFAULT_BLOCK_THRESH}).",
    )
    parser.add_argument(
        "--top",
        type=int,
        default=10,
        help="Maximum items per summary list (default: 10).",
    )
    args = parser.parse_args(argv)

    if args.input == "-":
        lines = sys.stdin.readlines()
    else:
        with open(args.input, "r", encoding="utf-8", errors="replace") as f:
            lines = f.readlines()

    events, skipped = parse_telemetry(lines)
    proposal = analyze_events(
        events,
        skipped_lines=skipped,
        current_warn=args.current_warn,
        current_block=args.current_block,
        top_n=max(1, args.top),
    )

    payload = json.dumps(proposal, indent=2) + "\n"
    if args.out:
        with open(args.out, "w", encoding="utf-8") as f:
            f.write(payload)
    else:
        sys.stdout.write(payload)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
