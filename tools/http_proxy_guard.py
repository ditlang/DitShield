#!/usr/bin/env python3
"""
DitShield Local HTTP/1.1 Reverse-Proxy Guard (zero external pip dependencies).

Uses Python's stdlib http.server.ThreadingHTTPServer and inspects every request
through sdk/python/ditshield_sdk.py (ctypes -> build/sdk/libditshield.so).

Features:
  - Per-client sliding-window tracking (request rate, short-window burst count,
    /login auth failures, sensitive probe paths, and traversal/severe probes).
  - Shadow mode (--monitor-only): computes and records verdicts without blocking
    or returning decoy responses.
  - Enforce mode (default): returns fake decoy HTTP status/body on HONEYPOT,
    403 JSON on DROP, and forwards ALLOW requests to the origin HTTP server.
  - Exposes live JSON counters at GET /__ditshield/metrics.
"""

from __future__ import annotations

import argparse
from collections import deque
import http.client
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import sys
import threading
import time
from typing import Deque, Dict, Optional, Tuple
from urllib.parse import unquote, urlsplit
import zlib

REPO_ROOT = Path(__file__).resolve().parents[1]
SDK_PY_DIR = REPO_ROOT / "sdk" / "python"
if str(SDK_PY_DIR) not in sys.path:
    sys.path.insert(0, str(SDK_PY_DIR))

from ditshield_sdk import (  # noqa: E402
    ALLOW,
    DROP,
    HONEYPOT,
    DitShield,
    DitShieldConfig,
    DitShieldResult,
)

METRICS_PATH = "/__ditshield/metrics"

HOP_BY_HOP_HEADERS = frozenset(
    {
        "connection",
        "keep-alive",
        "proxy-authenticate",
        "proxy-authorization",
        "te",
        "trailers",
        "transfer-encoding",
        "upgrade",
    }
)

SEVERE_PATTERNS = (
    "/../",
    "../",
    "..\\",
    "/etc/passwd",
    "/proc/self",
    "\x00",
)

PROBE_PATTERNS = (
    "/.env",
    "/.git",
    "/admin",
    "/wp-admin",
    "/wp-login",
    "/phpmyadmin",
    "/actuator",
    "/server-status",
)

DECOY_TEMPLATES = (
    ("application/json", '{"status":"ok","items":[],"page":1}'),
    ("application/json", '{"error":"unauthorized","message":"invalid credentials"}'),
    ("text/html; charset=utf-8", "<html><body><h1>404 Not Found</h1></body></html>"),
    ("text/plain; charset=utf-8", "# generated decoy\nAPP_ENV=sandbox\nAPI_KEY=decoy_0000\n"),
    ("application/json", '{"service":"gateway","version":"0.0.0-decoy","healthy":true}'),
    ("text/html; charset=utf-8", "<html><body><form><input name='user'><input type='password'></form></body></html>"),
    ("application/json", '{"session":"expired","retry_after":30}'),
    ("text/plain; charset=utf-8", "resource temporarily unavailable"),
)


def classify_path(raw_target: str) -> Tuple[bool, bool, str]:
    """Return (is_severe, is_probe, normalized_path)."""
    parsed = urlsplit(raw_target)
    raw_path = parsed.path or "/"
    decoded_once = unquote(raw_path)
    decoded_twice = unquote(decoded_once)
    candidates = (
        raw_path.lower(),
        decoded_once.lower(),
        decoded_twice.lower(),
    )
    query_lower = unquote(parsed.query).lower()

    is_severe = any(
        pat in c for pat in SEVERE_PATTERNS for c in candidates
    ) or any(pat in query_lower for pat in SEVERE_PATTERNS)

    is_probe = is_severe or any(
        pat in c for pat in PROBE_PATTERNS for c in candidates
    )
    return is_severe, is_probe, raw_path


class _ClientWindow:
    __slots__ = ("req_times", "auth_fails", "probes", "severe")

    def __init__(self) -> None:
        self.req_times: Deque[float] = deque()
        self.auth_fails: Deque[float] = deque()
        self.probes: Deque[float] = deque()
        self.severe: Deque[float] = deque()

    def prune(self, cutoff: float) -> None:
        while self.req_times and self.req_times[0] < cutoff:
            self.req_times.popleft()
        while self.auth_fails and self.auth_fails[0] < cutoff:
            self.auth_fails.popleft()
        while self.probes and self.probes[0] < cutoff:
            self.probes.popleft()
        while self.severe and self.severe[0] < cutoff:
            self.severe.popleft()

    def count_burst(self, burst_cutoff: float) -> int:
        # Walk backwards from most recent timestamps while within burst window.
        count = 0
        for ts in reversed(self.req_times):
            if ts >= burst_cutoff:
                count += 1
            else:
                break
        return count


class GuardState:
    """Thread-safe wrapper around DitShield SDK state, per-client windows, and metrics."""

    def __init__(
        self,
        *,
        origin_host: str,
        origin_port: int,
        monitor_only: bool = False,
        window_sec: float = 10.0,
        burst_window_sec: float = 1.0,
        burst_thresh: int = 15,
        max_tarpit_ms: int = 0,
        config: Optional[DitShieldConfig] = None,
        lib_path: Optional[str | Path] = None,
        quiet: bool = False,
    ) -> None:
        self.origin_host = origin_host
        self.origin_port = origin_port
        self.monitor_only = monitor_only
        self.window_sec = max(0.5, window_sec)
        self.burst_window_sec = max(0.05, burst_window_sec)
        self.burst_thresh = max(1, burst_thresh)
        self.max_tarpit_ms = max(0, max_tarpit_ms)
        self.quiet = quiet
        self.started_at = time.monotonic()

        self.config = config or DitShieldConfig(
            warn_thresh=35,
            block_thresh=85,
            max_rate_per_window=100,
        )
        self.shield = DitShield(config=self.config, lib_path=lib_path)

        self._lock = threading.Lock()
        self._clients: Dict[str, _ClientWindow] = {}

        # Counters
        self.total_requests = 0
        self.allow_count = 0
        self.honeypot_count = 0
        self.drop_count = 0
        self.forwarded_count = 0
        self.honeypot_enforced = 0
        self.drop_enforced = 0
        self.shadow_would_honeypot = 0
        self.shadow_would_drop = 0
        self.origin_errors = 0
        self.auth_failures_recorded = 0
        self.max_score_seen = 0
        self.total_inspect_ns = 0
        self.metrics_scrapes = 0

    def inspect(self, client_ip: str, raw_target: str) -> Tuple[DitShieldResult, bool, int]:
        """Inspect one HTTP request. Returns (result, is_login_path, req_count)."""
        is_severe, is_probe, norm_path = classify_path(raw_target)
        is_login = norm_path == "/login" or norm_path.startswith("/login?") or norm_path.startswith("/login/")
        now = time.monotonic()
        cutoff = now - self.window_sec
        burst_cutoff = now - self.burst_window_sec

        session_id = zlib.crc32(client_ip.encode("utf-8")) & 0x7FFFFFFF
        attacker_sig = zlib.crc32(f"{client_ip}:{norm_path}".encode("utf-8")) & 0x7FFFFFFF

        with self._lock:
            t0 = time.perf_counter_ns()
            cw = self._clients.get(client_ip)
            if cw is None:
                cw = _ClientWindow()
                self._clients[client_ip] = cw
            cw.prune(cutoff)
            cw.req_times.append(now)
            if is_severe:
                cw.severe.append(now)
            if is_probe:
                cw.probes.append(now)

            req_count = len(cw.req_times)
            recent_burst = cw.count_burst(burst_cutoff)
            net_burst = max(0, recent_burst - self.burst_thresh)
            bad_ecall = min(len(cw.severe), 10)
            port_probes = min(len(cw.probes), 10)
            auth_fails = min(len(cw.auth_fails), 10)

            res = self.shield.check_api(
                syscall_id=10,
                ring_mode=0,
                cap_mask=1,
                port=443,
                req_count=req_count,
                bad_ecall=bad_ecall,
                port_probes=port_probes,
                net_burst=min(net_burst, 20),
                auth_fails=auth_fails,
                session_id=session_id,
                attacker_sig=attacker_sig,
            )

            self.total_requests += 1
            if res.score > self.max_score_seen:
                self.max_score_seen = res.score
            if res.verdict == ALLOW:
                self.allow_count += 1
            elif res.verdict == HONEYPOT:
                self.honeypot_count += 1
                if self.monitor_only:
                    self.shadow_would_honeypot += 1
                else:
                    self.honeypot_enforced += 1
            else:
                self.drop_count += 1
                if self.monitor_only:
                    self.shadow_would_drop += 1
                else:
                    self.drop_enforced += 1

            self.total_inspect_ns += time.perf_counter_ns() - t0

        return res, is_login, req_count

    def record_auth_failure(self, client_ip: str) -> None:
        now = time.monotonic()
        with self._lock:
            cw = self._clients.get(client_ip)
            if cw is None:
                cw = _ClientWindow()
                self._clients[client_ip] = cw
            cw.auth_fails.append(now)
            self.auth_failures_recorded += 1

    def record_forwarded(self) -> None:
        with self._lock:
            self.forwarded_count += 1

    def record_origin_error(self) -> None:
        with self._lock:
            self.origin_errors += 1

    def snapshot_metrics(self) -> dict:
        with self._lock:
            self.metrics_scrapes += 1
            total = self.total_requests
            avg_inspect_us = (self.total_inspect_ns / total / 1000.0) if total else 0.0
            return {
                "mode": "monitor-only" if self.monitor_only else "enforce",
                "uptime_sec": round(time.monotonic() - self.started_at, 3),
                "total_requests": total,
                "allow": self.allow_count,
                "honeypot": self.honeypot_count,
                "drop": self.drop_count,
                "forwarded": self.forwarded_count,
                "honeypot_enforced": self.honeypot_enforced,
                "drop_enforced": self.drop_enforced,
                "shadow_would_honeypot": self.shadow_would_honeypot,
                "shadow_would_drop": self.shadow_would_drop,
                "auth_failures_recorded": self.auth_failures_recorded,
                "origin_errors": self.origin_errors,
                "max_score_seen": self.max_score_seen,
                "avg_inspect_us": round(avg_inspect_us, 3),
                "active_clients": len(self._clients),
                "honeypot_diverted_sdk": self.shield.honeypot_diverted(),
                "config": {
                    "warn_thresh": self.config.warn_thresh,
                    "block_thresh": self.config.block_thresh,
                    "max_rate_per_window": self.config.max_rate_per_window,
                    "window_sec": self.window_sec,
                    "burst_window_sec": self.burst_window_sec,
                    "burst_thresh": self.burst_thresh,
                    "enable_honeypot": self.config.enable_honeypot,
                },
            }


def make_proxy_handler(state: GuardState) -> type[BaseHTTPRequestHandler]:
    class DitShieldProxyHandler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        timeout = 10

        def log_message(self, format: str, *args) -> None:  # noqa: A002
            if not state.quiet:
                super().log_message(format, *args)

        def _client_ip(self) -> str:
            # NOTE: In production only trust X-Forwarded-For behind a known ingress.
            xff = self.headers.get("X-Forwarded-For")
            if xff:
                first = xff.split(",", 1)[0].strip()
                if first:
                    return first
            return self.client_address[0]

        def _send_bytes(
            self,
            status: int,
            body: bytes,
            content_type: str = "application/json",
            extra_headers: Optional[Dict[str, str]] = None,
        ) -> None:
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            if extra_headers:
                for k, v in extra_headers.items():
                    self.send_header(k, v)
            self.end_headers()
            if self.command != "HEAD" and body:
                self.wfile.write(body)

        def _handle(self) -> None:
            parsed = urlsplit(self.path)
            if parsed.path == METRICS_PATH and self.command in ("GET", "HEAD"):
                payload = json.dumps(state.snapshot_metrics()).encode("utf-8")
                self._send_bytes(200, payload, "application/json", {"Cache-Control": "no-store"})
                return

            client_ip = self._client_ip()
            content_length = int(self.headers.get("Content-Length", "0") or "0")
            body = self.rfile.read(content_length) if content_length > 0 else b""

            result, is_login, _req_count = state.inspect(client_ip, self.path)

            if not state.monitor_only:
                if result.verdict == DROP:
                    payload = json.dumps(
                        {
                            "error": "forbidden",
                            "guard": "ditshield",
                            "verdict": "DROP",
                            "score": result.score,
                        }
                    ).encode("utf-8")
                    self._send_bytes(
                        403,
                        payload,
                        "application/json",
                        {
                            "X-DitShield-Verdict": "DROP",
                            "X-DitShield-Score": str(result.score),
                        },
                    )
                    return

                if result.verdict == HONEYPOT:
                    if is_login:
                        state.record_auth_failure(client_ip)
                    if state.max_tarpit_ms > 0 and result.decoy_tarpit_ms > 0:
                        time.sleep(min(result.decoy_tarpit_ms, state.max_tarpit_ms) / 1000.0)
                    tpl_idx = result.decoy_template % len(DECOY_TEMPLATES)
                    ct, decoy_body = DECOY_TEMPLATES[tpl_idx]
                    status = result.decoy_status if result.decoy_status in (200, 401, 404) else 404
                    self._send_bytes(
                        status,
                        decoy_body.encode("utf-8"),
                        ct,
                        {
                            "X-DitShield-Verdict": "HONEYPOT",
                            "X-DitShield-Score": str(result.score),
                            "X-DitShield-Tarpit-Ms": str(result.decoy_tarpit_ms),
                            "X-DitShield-Template": str(result.decoy_template),
                        },
                    )
                    return

            # Forward ALLOW (or any shadow-mode request) to origin server.
            fwd_headers = {}
            for key, val in self.headers.items():
                if key.lower() in HOP_BY_HOP_HEADERS or key.lower() == "host":
                    continue
                fwd_headers[key] = val
            fwd_headers["Host"] = f"{state.origin_host}:{state.origin_port}"
            fwd_headers["X-Forwarded-For"] = client_ip
            fwd_headers["Connection"] = "close"

            conn: Optional[http.client.HTTPConnection] = None
            try:
                conn = http.client.HTTPConnection(
                    state.origin_host, state.origin_port, timeout=10
                )
                conn.request(self.command, self.path, body=body or None, headers=fwd_headers)
                resp = conn.getresponse()
                resp_body = resp.read()
                status = resp.status
                reason = resp.reason
                resp_headers = resp.getheaders()
            except OSError as exc:
                state.record_origin_error()
                err_body = json.dumps({"error": "bad_gateway", "detail": str(exc)}).encode("utf-8")
                self._send_bytes(502, err_body, "application/json")
                return
            finally:
                if conn is not None:
                    conn.close()

            state.record_forwarded()
            if is_login and status in (401, 403):
                state.record_auth_failure(client_ip)

            self.send_response(status, reason)
            for key, val in resp_headers:
                kl = key.lower()
                if kl in HOP_BY_HOP_HEADERS or kl == "content-length":
                    continue
                self.send_header(key, val)
            self.send_header("Content-Length", str(len(resp_body)))
            self.send_header(
                "X-DitShield-Verdict",
                f"SHADOW-{result.verdict_name}" if state.monitor_only else result.verdict_name,
            )
            self.send_header("X-DitShield-Score", str(result.score))
            self.end_headers()
            if self.command != "HEAD" and resp_body:
                self.wfile.write(resp_body)

        do_GET = _handle
        do_POST = _handle
        do_PUT = _handle
        do_DELETE = _handle
        do_PATCH = _handle
        do_HEAD = _handle
        do_OPTIONS = _handle

    return DitShieldProxyHandler


class DitShieldProxyServer(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True
    request_queue_size = 128

    def __init__(self, server_address: Tuple[str, int], state: GuardState) -> None:
        self.guard_state = state
        super().__init__(server_address, make_proxy_handler(state))


def parse_args(argv: Optional[list[str]] = None) -> argparse.Namespace:
    p = argparse.ArgumentParser(description="DitShield local HTTP/1.1 reverse-proxy guard")
    p.add_argument("--listen-host", default="127.0.0.1")
    p.add_argument("--listen-port", type=int, default=8080)
    p.add_argument("--origin-host", default="127.0.0.1")
    p.add_argument("--origin-port", type=int, required=True)
    p.add_argument("--monitor-only", action="store_true", help="Shadow mode: log/count verdicts without blocking")
    p.add_argument("--warn-thresh", type=int, default=35)
    p.add_argument("--block-thresh", type=int, default=85)
    p.add_argument("--max-rate", type=int, default=100)
    p.add_argument("--window-sec", type=float, default=10.0)
    p.add_argument("--burst-window-sec", type=float, default=1.0)
    p.add_argument("--burst-thresh", type=int, default=15)
    p.add_argument("--max-tarpit-ms", type=int, default=0, help="Cap decoy tarpit sleep in ms (0 disables sleep)")
    p.add_argument("--no-honeypot", action="store_true", help="Escalate HONEYPOT verdicts directly to DROP")
    p.add_argument("--lib-path", default=None, help="Path to libditshield.so")
    p.add_argument("--quiet", action="store_true")
    return p.parse_args(argv)


def main(argv: Optional[list[str]] = None) -> int:
    args = parse_args(argv)
    cfg = DitShieldConfig(
        warn_thresh=args.warn_thresh,
        block_thresh=args.block_thresh,
        max_rate_per_window=args.max_rate,
        enable_honeypot=not args.no_honeypot,
    )
    state = GuardState(
        origin_host=args.origin_host,
        origin_port=args.origin_port,
        monitor_only=args.monitor_only,
        window_sec=args.window_sec,
        burst_window_sec=args.burst_window_sec,
        burst_thresh=args.burst_thresh,
        max_tarpit_ms=args.max_tarpit_ms,
        config=cfg,
        lib_path=args.lib_path,
        quiet=args.quiet,
    )
    server = DitShieldProxyServer((args.listen_host, args.listen_port), state)
    host, port = server.server_address
    mode = "monitor-only" if args.monitor_only else "enforce"
    print(
        f"DitShield HTTP proxy guard listening on http://{host}:{port} -> "
        f"http://{args.origin_host}:{args.origin_port} (mode={mode}, metrics={METRICS_PATH})",
        flush=True,
    )
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
