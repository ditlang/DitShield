#!/usr/bin/env python3
"""
End-to-end concurrent HTTP/1.1 TCP socket load test for tools/http_proxy_guard.py.

Starts an ephemeral mock origin server and the DitShield reverse-proxy guard on
free loopback ports (127.0.0.1:0), sends concurrent real HTTP/1.1 requests over
raw TCP sockets across four traffic classes (normal GET/POST, /login brute force,
sensitive/traversal probes, and burst traffic), and verifies both --monitor-only
(shadow mode) and enforce mode assertions.

Zero external pip dependencies (Python standard library only).
"""

from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor, as_completed
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import socket
import sys
import threading
import time
from typing import Dict, List, Optional, Tuple

REPO_ROOT = Path(__file__).resolve().parents[1]
TOOLS_DIR = REPO_ROOT / "tools"
if str(TOOLS_DIR) not in sys.path:
    sys.path.insert(0, str(TOOLS_DIR))

from http_proxy_guard import (  # noqa: E402
    METRICS_PATH,
    DitShieldConfig,
    DitShieldProxyServer,
    GuardState,
)


class _OriginHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    timeout = 10

    def log_message(self, format: str, *args) -> None:  # noqa: A002
        return

    def _send(self, status: int, body: bytes, content_type: str = "application/json") -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        if self.command != "HEAD" and body:
            self.wfile.write(body)

    def do_GET(self) -> None:  # noqa: N802
        if self.path == "/health":
            self._send(200, b'{"status":"ok"}')
        elif self.path.startswith("/api/items"):
            self._send(200, b'{"items":[{"id":1,"name":"alpha"},{"id":2,"name":"beta"}]}')
        else:
            self._send(404, b'{"error":"not_found"}')

    def do_POST(self) -> None:  # noqa: N802
        length = int(self.headers.get("Content-Length", "0") or "0")
        body = self.rfile.read(length) if length > 0 else b""
        if self.path == "/login":
            if b'"password":"valid"' in body:
                self._send(200, b'{"token":"ok"}')
            else:
                self._send(401, b'{"error":"invalid_credentials"}')
        elif self.path == "/api/echo":
            self._send(200, body or b"{}")
        else:
            self._send(404, b'{"error":"not_found"}')


class _OriginServer(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True


def _raw_http_request(
    host: str,
    port: int,
    method: str,
    path: str,
    *,
    headers: Optional[Dict[str, str]] = None,
    body: bytes = b"",
    timeout: float = 10.0,
) -> Tuple[int, Dict[str, str], bytes, float]:
    """Send one real HTTP/1.1 request over a raw TCP socket and measure latency in ms."""
    hdrs = {
        "Host": f"{host}:{port}",
        "Connection": "close",
    }
    if body:
        hdrs["Content-Length"] = str(len(body))
        hdrs.setdefault("Content-Type", "application/json")
    if headers:
        hdrs.update(headers)

    lines = [f"{method} {path} HTTP/1.1"]
    for k, v in hdrs.items():
        lines.append(f"{k}: {v}")
    raw_req = ("\r\n".join(lines) + "\r\n\r\n").encode("latin-1") + body

    t0 = time.perf_counter_ns()
    with socket.create_connection((host, port), timeout=timeout) as sock:
        sock.settimeout(timeout)
        sock.sendall(raw_req)
        chunks: List[bytes] = []
        while True:
            data = sock.recv(65536)
            if not data:
                break
            chunks.append(data)
    elapsed_ms = (time.perf_counter_ns() - t0) / 1_000_000.0

    raw_resp = b"".join(chunks)
    sep = raw_resp.find(b"\r\n\r\n")
    if sep < 0:
        raise RuntimeError(f"Malformed HTTP response ({len(raw_resp)} bytes) for {method} {path}")
    head_lines = raw_resp[:sep].decode("latin-1").split("\r\n")
    resp_body = raw_resp[sep + 4 :]
    parts = head_lines[0].split(" ", 2)
    status = int(parts[1])
    resp_headers: Dict[str, str] = {}
    for line in head_lines[1:]:
        if ":" in line:
            k, v = line.split(":", 1)
            resp_headers[k.strip().lower()] = v.strip()
    return status, resp_headers, resp_body, elapsed_ms


def _percentile(sorted_vals: List[float], pct: float) -> float:
    if not sorted_vals:
        return 0.0
    if len(sorted_vals) == 1:
        return sorted_vals[0]
    idx = (pct / 100.0) * (len(sorted_vals) - 1)
    lo = int(idx)
    hi = min(lo + 1, len(sorted_vals) - 1)
    frac = idx - lo
    return sorted_vals[lo] + (sorted_vals[hi] - sorted_vals[lo]) * frac


def _latency_summary(samples_ms: List[float]) -> dict:
    if not samples_ms:
        return {"count": 0, "avg_ms": 0.0, "p50_ms": 0.0, "p95_ms": 0.0, "p99_ms": 0.0, "max_ms": 0.0}
    s = sorted(samples_ms)
    return {
        "count": len(s),
        "avg_ms": round(sum(s) / len(s), 3),
        "p50_ms": round(_percentile(s, 50), 3),
        "p95_ms": round(_percentile(s, 95), 3),
        "p99_ms": round(_percentile(s, 99), 3),
        "max_ms": round(s[-1], 3),
    }


def run_mode(
    *,
    monitor_only: bool,
    origin_port: int,
    normal_clients: int,
    normal_reqs_per_client: int,
    login_attempts: int,
    probe_attempts: int,
    burst_requests: int,
    workers: int,
    max_rate: int,
) -> dict:
    mode_name = "monitor-only" if monitor_only else "enforce"
    cfg = DitShieldConfig(warn_thresh=35, block_thresh=85, max_rate_per_window=max_rate)
    state = GuardState(
        origin_host="127.0.0.1",
        origin_port=origin_port,
        monitor_only=monitor_only,
        window_sec=10.0,
        burst_window_sec=1.0,
        burst_thresh=20,
        max_tarpit_ms=0,
        config=cfg,
        quiet=True,
    )
    proxy = DitShieldProxyServer(("127.0.0.1", 0), state)
    proxy_host, proxy_port = proxy.server_address
    proxy_thread = threading.Thread(target=proxy.serve_forever, daemon=True)
    proxy_thread.start()

    try:
        # Warm-up request is excluded from timed metrics? Actually create a dedicated
        # fresh workload on distinct client IPs so metrics remain exact.
        all_latencies: List[float] = []
        class_latencies: Dict[str, List[float]] = {
            "normal": [],
            "login_brute": [],
            "probe": [],
            "burst": [],
        }
        class_verdicts: Dict[str, Dict[str, int]] = {
            "normal": {},
            "login_brute": {},
            "probe": {},
            "burst": {},
        }
        class_statuses: Dict[str, Dict[int, int]] = {
            "normal": {},
            "login_brute": {},
            "probe": {},
            "burst": {},
        }
        lock = threading.Lock()

        def record(cls: str, status: int, verdict: str, ms: float) -> None:
            with lock:
                all_latencies.append(ms)
                class_latencies[cls].append(ms)
                class_verdicts[cls][verdict] = class_verdicts[cls].get(verdict, 0) + 1
                class_statuses[cls][status] = class_statuses[cls].get(status, 0) + 1

        def run_normal_client(cid: int) -> None:
            ip = f"10.0.{cid // 250}.{(cid % 250) + 1}"
            hdrs = {"X-Forwarded-For": ip}
            for i in range(normal_reqs_per_client):
                if i % 3 == 0:
                    st, rh, _b, ms = _raw_http_request(proxy_host, proxy_port, "GET", "/health", headers=hdrs)
                elif i % 3 == 1:
                    st, rh, _b, ms = _raw_http_request(proxy_host, proxy_port, "GET", "/api/items?page=1", headers=hdrs)
                else:
                    st, rh, _b, ms = _raw_http_request(
                        proxy_host, proxy_port, "POST", "/api/echo", headers=hdrs, body=b'{"ok":true}'
                    )
                record("normal", st, rh.get("x-ditshield-verdict", ""), ms)

        def run_login_brute() -> None:
            # Sequential per attacker so auth failure window accumulates deterministically.
            hdrs = {"X-Forwarded-For": "10.9.0.1"}
            for i in range(login_attempts):
                body = f'{{"user":"admin","password":"wrong{i}"}}'.encode("utf-8")
                st, rh, _b, ms = _raw_http_request(proxy_host, proxy_port, "POST", "/login", headers=hdrs, body=body)
                record("login_brute", st, rh.get("x-ditshield-verdict", ""), ms)

        def run_probes() -> None:
            # Sequential per attacker for /.env, /admin, and /../etc/passwd escalation.
            hdrs = {"X-Forwarded-For": "10.9.0.2"}
            targets = ["/.env", "/admin", "/.git/config", "/wp-admin", "/../etc/passwd"]
            for i in range(probe_attempts):
                path = targets[i % len(targets)]
                st, rh, _b, ms = _raw_http_request(proxy_host, proxy_port, "GET", path, headers=hdrs)
                record("probe", st, rh.get("x-ditshield-verdict", ""), ms)

        def run_burst() -> None:
            hdrs = {"X-Forwarded-For": "10.9.0.3"}
            with ThreadPoolExecutor(max_workers=min(8, max(2, workers))) as bpool:
                futs = [
                    bpool.submit(_raw_http_request, proxy_host, proxy_port, "GET", "/api/items", headers=hdrs)
                    for _ in range(burst_requests)
                ]
                for f in as_completed(futs):
                    st, rh, _b, ms = f.result()
                    record("burst", st, rh.get("x-ditshield-verdict", ""), ms)

        t_start = time.perf_counter()
        with ThreadPoolExecutor(max_workers=workers) as pool:
            futs = [pool.submit(run_normal_client, cid) for cid in range(normal_clients)]
            futs.append(pool.submit(run_login_brute))
            futs.append(pool.submit(run_probes))
            futs.append(pool.submit(run_burst))
            for f in as_completed(futs):
                f.result()
        wall_sec = time.perf_counter() - t_start

        st_m, _rh_m, body_m, _ms_m = _raw_http_request(proxy_host, proxy_port, "GET", METRICS_PATH)
        assert st_m == 200, f"metrics endpoint returned HTTP {st_m}"
        metrics = json.loads(body_m.decode("utf-8"))

        expected_total = (
            normal_clients * normal_reqs_per_client + login_attempts + probe_attempts + burst_requests
        )
        assert metrics["total_requests"] == expected_total, (
            f"[{mode_name}] total_requests={metrics['total_requests']} != expected={expected_total}"
        )
        assert metrics["total_requests"] == metrics["allow"] + metrics["honeypot"] + metrics["drop"]
        assert metrics["origin_errors"] == 0, f"[{mode_name}] origin_errors={metrics['origin_errors']}"

        # Verify normal users are never blocked in either mode.
        assert class_statuses["normal"].get(200, 0) == normal_clients * normal_reqs_per_client, (
            f"[{mode_name}] normal user requests did not all return 200: {class_statuses['normal']}"
        )
        assert class_statuses["normal"].get(403, 0) == 0

        if monitor_only:
            assert metrics["mode"] == "monitor-only"
            assert metrics["drop_enforced"] == 0
            assert metrics["honeypot_enforced"] == 0
            assert metrics["forwarded"] == expected_total
            assert metrics["shadow_would_honeypot"] > 0, f"expected shadow_would_honeypot > 0, got {metrics}"
            assert metrics["shadow_would_drop"] > 0, f"expected shadow_would_drop > 0, got {metrics}"
        else:
            assert metrics["mode"] == "enforce"
            assert metrics["forwarded"] == metrics["allow"]
            assert metrics["honeypot_enforced"] > 0, f"expected honeypot_enforced > 0, got {metrics}"
            assert metrics["drop_enforced"] > 0, f"expected drop_enforced > 0, got {metrics}"
            assert metrics["honeypot_diverted_sdk"] > 0
            assert class_verdicts["login_brute"].get("HONEYPOT", 0) > 0
            assert class_verdicts["login_brute"].get("DROP", 0) > 0
            assert class_verdicts["probe"].get("HONEYPOT", 0) > 0
            assert class_verdicts["probe"].get("DROP", 0) > 0
            assert class_statuses["burst"].get(403, 0) > 0

        return {
            "mode": mode_name,
            "wall_sec": round(wall_sec, 4),
            "throughput_rps": round(expected_total / wall_sec, 2) if wall_sec > 0 else 0.0,
            "latency_all": _latency_summary(all_latencies),
            "latency_normal": _latency_summary(class_latencies["normal"]),
            "class_verdicts": class_verdicts,
            "class_statuses": {k: {str(sk): sv for sk, sv in sorted(v.items())} for k, v in class_statuses.items()},
            "metrics": metrics,
        }
    finally:
        proxy.shutdown()
        proxy.server_close()
        proxy_thread.join(timeout=5)


def parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser(description="Concurrent HTTP/1.1 load test for DitShield proxy guard")
    p.add_argument("--normal-clients", type=int, default=40)
    p.add_argument("--normal-reqs-per-client", type=int, default=15)
    p.add_argument("--login-attempts", type=int, default=12)
    p.add_argument("--probe-attempts", type=int, default=15)
    p.add_argument("--burst-requests", type=int, default=150)
    p.add_argument("--workers", type=int, default=16)
    p.add_argument("--max-rate", type=int, default=100)
    p.add_argument("--json-out", default=None, help="Optional path to save full JSON results")
    return p.parse_args()


def _print_report(res: dict) -> None:
    m = res["metrics"]
    lat = res["latency_all"]
    nlat = res["latency_normal"]
    print(f"=== Mode: {res['mode']} ===")
    print(f"  Total requests : {m['total_requests']}")
    print(f"  Wall time      : {res['wall_sec']:.4f} s")
    print(f"  Throughput     : {res['throughput_rps']:.2f} req/s")
    print(
        f"  Latency (all)  : avg={lat['avg_ms']}ms p50={lat['p50_ms']}ms "
        f"p95={lat['p95_ms']}ms p99={lat['p99_ms']}ms max={lat['max_ms']}ms"
    )
    print(
        f"  Latency (norm) : avg={nlat['avg_ms']}ms p50={nlat['p50_ms']}ms "
        f"p95={nlat['p95_ms']}ms p99={nlat['p99_ms']}ms max={nlat['max_ms']}ms"
    )
    print(
        f"  SDK inspect    : avg={m['avg_inspect_us']} us/req | "
        f"max_score={m['max_score_seen']} | hp_diverted_sdk={m['honeypot_diverted_sdk']}"
    )
    print(
        f"  Verdicts       : allow={m['allow']} honeypot={m['honeypot']} drop={m['drop']} "
        f"forwarded={m['forwarded']}"
    )
    print(
        f"  Enforced/Shadow: hp_enforced={m['honeypot_enforced']} drop_enforced={m['drop_enforced']} "
        f"shadow_hp={m['shadow_would_honeypot']} shadow_drop={m['shadow_would_drop']}"
    )
    for cls in ("normal", "login_brute", "probe", "burst"):
        print(f"  Class {cls:11s}: verdicts={res['class_verdicts'][cls]} statuses={res['class_statuses'][cls]}")


def main() -> int:
    args = parse_args()
    origin = _OriginServer(("127.0.0.1", 0), _OriginHandler)
    origin_port = origin.server_address[1]
    origin_thread = threading.Thread(target=origin.serve_forever, daemon=True)
    origin_thread.start()

    try:
        shadow_res = run_mode(
            monitor_only=True,
            origin_port=origin_port,
            normal_clients=args.normal_clients,
            normal_reqs_per_client=args.normal_reqs_per_client,
            login_attempts=args.login_attempts,
            probe_attempts=args.probe_attempts,
            burst_requests=args.burst_requests,
            workers=args.workers,
            max_rate=args.max_rate,
        )
        enforce_res = run_mode(
            monitor_only=False,
            origin_port=origin_port,
            normal_clients=args.normal_clients,
            normal_reqs_per_client=args.normal_reqs_per_client,
            login_attempts=args.login_attempts,
            probe_attempts=args.probe_attempts,
            burst_requests=args.burst_requests,
            workers=args.workers,
            max_rate=args.max_rate,
        )
    finally:
        origin.shutdown()
        origin.server_close()
        origin_thread.join(timeout=5)

    _print_report(shadow_res)
    print()
    _print_report(enforce_res)

    if args.json_out:
        out_path = Path(args.json_out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(
            json.dumps({"shadow": shadow_res, "enforce": enforce_res}, indent=2) + "\n",
            encoding="utf-8",
        )

    print("\nPASS: all shadow-mode and enforce-mode HTTP/1.1 proxy assertions succeeded.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
