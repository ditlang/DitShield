# Polymorphic Pre-Compiled Decoys

DitShield Pillar 1 replaces runtime LLM auto-coding inside the honeypot path with **pre-compiled, deterministic polymorphic decoys** (`src/shield/ds_decoy.dt`, `f40..f44`).

## Why Pre-Compiled Beats Real-Time LLM Auto-Coding

| Property | Real-Time LLM Honeypot | DitShield Polymorphic Decoys |
| --- | --- | --- |
| Rotation / response latency | Hundreds of ms to seconds | Microseconds (pure integer math) |
| Hallucination risk | Can invent invalid headers, real secrets, or broken responses | Zero (bounded `template_id`, `tarpit_ms`, `fake_status`) |
| Prompt-injection surface | Attacker payloads enter model context | Zero (no model, no parser, no eval) |
| GPU / memory footprint | GBs of VRAM and external inference stack | Zero GPU, 5-slot `no_std` heap record |
| Auditability | Non-deterministic black box | Fully deterministic from `(seed, session_id)` |

## State Layout & Functions

`ds_decoy.dt` stores a compact 5-slot `no_std` record:

- `[0]` `seed` — deployment entropy seed
- `[1]` `template_id` — active pre-compiled decoy persona (`0..7`)
- `[2]` `tarpit_ms` — artificial response delay (`50..400` ms)
- `[3]` `fake_status` — HTTP-style reply code (`200`, `401`, or `404`)
- `[4]` `served_count` — total decoy replies issued

Exported pure-Dit functions:

- `f40` `ds_decoy_new(seed)` — allocates and initializes the 5-slot decoy state.
- `f41` `ds_decoy_rotate(decoy, session_id)` — deterministically mixes `seed` and `session_id` (masked to non-negative 31-bit integer) to rotate `template_id` (`0..7`), `tarpit_ms` (`50..400`), and `fake_status` (`200`/`401`/`404`).
- `f42` `ds_decoy_serve(decoy)` — increments `served_count` and returns `fake_status`.
- `f43` `ds_decoy_tarpit(decoy)` — returns the current `tarpit_ms`.
- `f44` `ds_decoy_template(decoy)` — returns the current `template_id`.

## Security Properties

- **Bounded outputs**: Every rotation guarantees `template_id ∈ [0, 7]`, `tarpit_ms ∈ [50, 400]`, and `fake_status ∈ {200, 401, 404}`.
- **Signed-overflow safe**: The mixer masks with `0x7fffffff` (`#2147483647`) before `%`, preventing negative modulo results on large seeds or session IDs.
- **Per-session diversity**: Attackers probing multiple sessions see shifting personas, response codes, and tarpit timings without exposing any dynamic code generator.
