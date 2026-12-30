# Offline AI Threat Hunter (Pillar 4)

`tools/ditshield_hunter.py` is a **zero-dependency, read-only Python 3** telemetry analyzer that runs strictly **offline** — never inside ring-0 and never auto-deploying policy changes.

## Safe Offline Loop

```text
telemetry (JSONL / plain-text)
    -> sanitized summary (redacted IPs, hashed attacker signatures)
    -> human-reviewed policy proposal (requires_human_approval: true)
    -> manual update to src/shield/*.dt
    -> CI test & build (./ditshield test && ./ditshield build)
    -> staged rollout
```

### Core Safety Guarantees

- **No ring-0 bloat:** DitShield's bare-metal kernel stays deterministic and tiny (`ds_anomaly.dt` uses fixed-point INT8 scoring only).
- **No self-modifying kernel:** `ditshield_hunter.py` never writes to or mutates `src/shield/*.dt`.
- **Mandatory human approval:** Every generated JSON proposal explicitly sets `"requires_human_approval": true`, `"auto_deploy": false`, and `"mutates_kernel_source": false`.
- **Sanitized output:** Source IPv4 addresses are masked to `/24` (`10.0.2.x`), IPv6 addresses to their first two groups, and attacker fingerprints use short SHA-256 signature IDs (`sig_...`).

## Usage

Analyze a JSONL or plain-text telemetry log file and write a reviewable proposal:

```bash
python3 tools/ditshield_hunter.py telemetry.jsonl --out proposal.json
```

Read from `stdin` and print the proposal to `stdout`:

```bash
cat telemetry.log | ./tools/ditshield_hunter.py
```

Optional flags:

- `--current-warn <int>` — current `warn_thresh` baseline (default: `40`)
- `--current-block <int>` — current `block_thresh` baseline (default: `80`)
- `--top <int>` — max entries in each summary list (default: `10`)
- `--out <file.json>` — write JSON output to a file instead of `stdout`

## Input Format

JSONL events (one JSON object per line):

```json
{"src":"10.0.2.99","kind":"port_scan","port":23,"syscall":120,"score":65}
```

Plain-text log lines with `key=value` tokens or standard DitShield keywords (`PORT_SCAN`, `HONEYPOT_DIVERT`, `ARP_SPOOF`, `ATTACK_BLOCKED`, `ECALL`) are also supported. Blank lines and `#` comments are skipped.

## Proposal Output

Each JSON proposal includes:

- `requires_human_approval`: always `true`
- `summary`: event counts, top attacker signatures, repeated blocked syscalls, suspicious non-allowlisted ports (outside `53`, `80`, `443`), and anomaly score percentiles
- `recommendations`:
  - `warn_thresh` and `block_thresh` (for manual review against `src/shield/ds_anomaly.dt`)
  - `blocked_ports` (for manual review against `src/shield/ds_policy.dt`)
  - `recommended_decoy_template` (for manual review against `src/shield/ds_honeypot.dt`)
  - `rationale`: human-readable explanation for every adjustment
- `next_steps`: checklist for human review, `.dt` edit, `./ditshield test && ./ditshield build`, and staged rollout
