# DitShield Local HTTP/1.1 Reverse-Proxy Guard Benchmark

> **Scope Disclaimer:** All measurements below come from an **end-to-end loopback (`127.0.0.1`) HTTP/1.1 test on the host x86_64 Linux VM** using Python's stdlib `http.server.ThreadingHTTPServer` and `ctypes` loaded against `build/sdk/libditshield.so` (zero external pip dependencies). This is **not** internet-facing traffic over a physical NIC, TLS termination stack, HTTP/2/3 multiplexer, or production ingress proxy. Latency and throughput here are dominated by Python GIL scheduling, per-request thread creation, and loopback `Connection: close` TCP handshakes — not the underlying pure-Dit decision core (`build/sdk/libditshield.a` benchmarks in `docs/REAL_TRAFFIC_BENCH.md`).

## Reproduce

```bash
python3 tools/http_load_test.py
```

Standalone reverse-proxy usage:

```bash
# Shadow mode (counts verdicts without blocking)
python3 tools/http_proxy_guard.py --listen-port 8080 --origin-port 9000 --monitor-only

# Enforce mode (decoy on HONEYPOT, 403 on DROP)
python3 tools/http_proxy_guard.py --listen-port 8080 --origin-port 9000
```

Live metrics JSON endpoint: `GET /__ditshield/metrics`

---

## Test Setup

- **Proxy:** `tools/http_proxy_guard.py` (`DitShieldProxyServer`, `request_queue_size=128`, `ThreadingHTTPServer`)
- **Origin:** ephemeral mock HTTP/1.1 server on `127.0.0.1:0` (`request_queue_size=128`)
- **Client driver:** `tools/http_load_test.py` sending raw TCP `socket.create_connection` HTTP/1.1 requests with `Connection: close`
- **Config:** `warn_thresh=35`, `block_thresh=85`, `max_rate_per_window=100`, `window_sec=10.0`, `burst_window_sec=1.0`, `burst_thresh=20`, `max_tarpit_ms=0`
- **Concurrency:** `16` worker threads (burst client uses up to `8` sub-workers)
- **Workload (`777` total requests per mode):**
  - `normal`: 40 clients × 15 requests (`GET /health`, `GET /api/items?page=1`, `POST /api/echo`) = `600`
  - `login_brute`: 1 client × 12 failed `POST /login` attempts = `12`
  - `probe`: 1 client × 15 requests cycling `/.env`, `/admin`, `/.git/config`, `/wp-admin`, `/../etc/passwd` = `15`
  - `burst`: 1 client × 150 concurrent `GET /api/items` requests = `150`

Note on `X-Forwarded-For`: the proxy uses the first `X-Forwarded-For` address so the loopback load test can exercise multiple distinct client windows from `127.0.0.1`. In production deployments, `X-Forwarded-For` should only be trusted behind a controlled reverse proxy or ingress.

Note on login brute-force escalation: in enforce mode, once a client's `/login` failures cross `warn_thresh` and trigger `HONEYPOT`, subsequent `/login` requests served by the decoy also record an auth failure so persistent brute-forcers escalate to `DROP` (`403`) rather than stalling indefinitely at the honeypot threshold.

---

## Measured Results (`python3 tools/http_load_test.py`)

### Summary Comparison

| Metric | Shadow (`--monitor-only`) | Enforce |
|---|---:|---:|
| Total requests | 777 | 777 |
| Wall time | 3.4767 s | 3.1937 s |
| Throughput | **223.49 req/s** | **243.29 req/s** |
| Latency `avg` (all requests) | 71.748 ms | 66.319 ms |
| Latency `p50` (all requests) | 69.546 ms | 68.913 ms |
| Latency `p95` (all requests) | 100.522 ms | 91.709 ms |
| Latency `p99` (all requests) | 123.716 ms | 103.524 ms |
| Latency `max` (all requests) | 148.838 ms | 118.727 ms |
| Latency `avg` (normal users) | 71.283 ms | 71.637 ms |
| Latency `p50` (normal users) | 68.387 ms | 71.267 ms |
| Latency `p95` (normal users) | 95.219 ms | 91.601 ms |
| Latency `p99` (normal users) | 116.966 ms | 98.565 ms |
| Latency `max` (normal users) | 148.838 ms | 111.721 ms |
| SDK `inspect` avg (incl. GIL under load) | 2,109.339 µs/req | 2,026.560 µs/req |
| `max_score_seen` | 100 | 100 |
| `origin_errors` | 0 | 0 |

### Verdicts & `/__ditshield/metrics` Counters

| Counter | Shadow (`--monitor-only`) | Enforce |
|---|---:|---:|
| `allow` | 632 | 632 |
| `honeypot` | 15 | 15 |
| `drop` | 130 | 130 |
| `forwarded` | 777 | 632 |
| `honeypot_enforced` | 0 | 15 |
| `drop_enforced` | 0 | 130 |
| `shadow_would_honeypot` | 15 | 0 |
| `shadow_would_drop` | 130 | 0 |
| `honeypot_diverted_sdk` | 15 | 15 |

### Per-Class Breakdown

| Traffic Class | Shadow Verdicts | Shadow HTTP Statuses | Enforce Verdicts | Enforce HTTP Statuses |
|---|---|---|---|---|
| `normal` (600) | `SHADOW-ALLOW`: 600 | `200`: 600 | `ALLOW`: 600 | `200`: 600 |
| `login_brute` (12) | `SHADOW-ALLOW`: 3, `SHADOW-HONEYPOT`: 3, `SHADOW-DROP`: 6 | `401`: 12 | `ALLOW`: 3, `HONEYPOT`: 3, `DROP`: 6 | `200`: 3, `401`: 3, `403`: 6 |
| `probe` (15) | `SHADOW-ALLOW`: 3, `SHADOW-HONEYPOT`: 2, `SHADOW-DROP`: 10 | `404`: 15 | `ALLOW`: 3, `HONEYPOT`: 2, `DROP`: 10 | `401`: 2, `403`: 10, `404`: 3 |
| `burst` (150) | `SHADOW-ALLOW`: 26, `SHADOW-HONEYPOT`: 10, `SHADOW-DROP`: 114 | `200`: 150 | `ALLOW`: 26, `HONEYPOT`: 10, `DROP`: 114 | `200`: 36, `403`: 114 |

## Verified Assertions

- **Shadow mode (`--monitor-only`):** 0 enforced blocks (`honeypot_enforced=0`, `drop_enforced=0`), all `777` requests forwarded to origin, `600/600` normal user requests returned `200`, while `shadow_would_honeypot=15` and `shadow_would_drop=130` accurately flagged abusive traffic.
- **Enforce mode:** `600/600` normal user requests returned `200` (0 false-positive blocks), `login_brute` and `probe` escalated through `ALLOW -> HONEYPOT -> DROP`, `burst` returned `403` once exceeding `max_rate`, `forwarded == allow == 632`, and `origin_errors == 0`.
- **Parity:** both modes produced identical verdict distributions (`allow=632`, `honeypot=15`, `drop=130`) across the exact same workload.
- **Backlog note:** raising `ThreadingHTTPServer.request_queue_size` from the Python default `5` to `128` eliminated loopback `SYN` retransmit tail spikes (observed `max` fell from `>1,000 ms` to `118.7–148.8 ms`).
