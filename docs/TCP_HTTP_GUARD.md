# TCP & HTTP/1.1 L4/L7 Guard (`ds_tcp_http.dt`)

Pure-Dit, `no_std`-compatible stateful TCP and HTTP/1.1/TLS header validation module using disjoint function IDs `f70..f74`. Added as a standalone guard module without modifying existing RV32 images or policy modules.

## Function Table

| ID | Signature | Description |
|----|-----------|-------------|
| `f70` | `f70(state, tcp_flags) -> i32` | TCP state transition validator. Returns next valid state (`0..3`) or `9` (`INVALID`) for illegal flag combos or transitions. |
| `f71` | `f71(syn_count, ack_count, window_sec) -> i32` | SYN-flood detector. Returns `1` if `syn_count / window_sec >= 100`, or if `syn_count >= 50`, `syn_count / window_sec >= 20`, and `ack_count < syn_count / 4`. Guards against `window_sec <= 0`, negative counts, and `i32` overflow (uses integer division only). |
| `f72` | `f72(method_id, path_len, max_path_len) -> i32` | HTTP/1.1 request-line guard. Allows methods `1=GET`, `2=POST`, `3=HEAD`, `4=PUT`, `5=DELETE`, `6=OPTIONS` with `1 <= path_len <= max_path_len` and `max_path_len > 0`. |
| `f73` | `f73(content_type, content_len, max_body_len) -> i32` | HTTP body & framing guard. Rejects negative lengths, negative `content_type`, `content_len > max_body_len`, and unknown `content_type == 0` when `content_len > 0`. |
| `f74` | `f74(record_type, major_ver, minor_ver, record_len) -> i32` | TLS ClientHello record header validator. Requires `record_type == 22` (Handshake), version `3.1..3.4`, and `1 <= record_len <= 16384`. |

## TCP State Machine (`f70`)

Flags bitmask: `1=FIN`, `2=SYN`, `4=RST`, `8=PSH`, `16=ACK` (valid mask: `1..31`).

States: `0=CLOSED`, `1=SYN_RCVD`, `2=ESTABLISHED`, `3=CLOSING`, `9=INVALID`.

Global rejections (any state):
- `tcp_flags < 1` (NULL scan) or `tcp_flags > 31` (reserved/unknown flags, e.g. `URG=32`)
- `SYN+FIN`, `SYN+RST`, `RST+FIN`, and `FIN+PSH` (Xmas-style) combinations

| Current State | Valid Transitions | Everything Else |
|---------------|-------------------|-----------------|
| `CLOSED (0)` | `SYN` → `SYN_RCVD (1)`; `RST` → `CLOSED (0)` | `INVALID (9)` |
| `SYN_RCVD (1)` | `ACK` → `ESTABLISHED (2)`; `SYN` / `SYN+ACK` → `SYN_RCVD (1)`; `FIN` / `FIN+ACK` → `CLOSING (3)`; `RST` → `CLOSED (0)` | `INVALID (9)` |
| `ESTABLISHED (2)` | `ACK` / `PSH+ACK` → `ESTABLISHED (2)`; `FIN` / `FIN+ACK` → `CLOSING (3)`; `RST` → `CLOSED (0)` | `INVALID (9)` (incl. unexpected `SYN` or bare `PSH`) |
| `CLOSING (3)` | `ACK` / `FIN+ACK` / `RST` → `CLOSED (0)`; `FIN` → `CLOSING (3)` | `INVALID (9)` |
| `INVALID (9)` / other | *(none)* | `INVALID (9)` |

## Verification

```bash
chmod +x tools/test_tcp_http.sh
./tools/test_tcp_http.sh
```

Compiles `src/shield/ds_tcp_http.dt` with `ditc` and runs 48 assertions covering valid TCP transitions, illegal flag scans (NULL, SYN+FIN, SYN+RST, RST+FIN, Xmas), SYN-flood rate/imbalance and overflow/zero-window guards, HTTP method/path/body framing checks, and TLS ClientHello record header validation.

## Current Scope & Future Work

This module provides pure-Dit, stateless-function-interface validators for L4/L7 headers and per-connection state transitions. It does **not** yet integrate into a full network stack:

- Full QEMU `virtio-net` TCP socket reassembly (sequence/ACK number tracking, windowing, out-of-order buffering, and retransmission handling) is future work.
- Full TLS handshake parsing and TLS termination (cipher negotiation, X.509 validation, record decryption) are future work.
