# Proof-Carrying DITP & Effect-Lock Gate

`src/shield/ds_ditp_gate.dt` (`f60..f64`) defines DitShield's pure-Dit, `no_std` load-time admission gate for `.ditp` packages. Every check runs **before a single instruction of the guest package executes**—if any check fails, the loader denies admission (`0`).

## Static Effect Contract (`ditc`)

The `ditc` compiler enforces effect annotations at compile time (`@i`, `@f`, `@t`, `@n`, plus `@m` for internal state) and emits an error on any undeclared side effect (`ERROR: missing required effect @...`). The DITP package header carries that static effect declaration as a bitmask:

| Bit | Value | Effect | Capability |
| --- | ----- | ------ | ---------- |
| 0 | `1` | `@i` | Console / stdio |
| 1 | `2` | `@f` | Filesystem |
| 2 | `4` | `@t` | Clock / time |
| 3 | `8` | `@n` | Network |

At load time, the host policy provides `allowed_eff`, and `f61` verifies that `declared_eff >= 0` and `(declared_eff & allowed_eff) == declared_eff`. Any bit outside `allowed_eff` (including unknown or negative masks) is rejected immediately.

## `'DITP'` Header & Gate Functions (`f60..f64`)

| ID | Signature | Check |
| -- | --------- | ----- |
| `f60` | `ds_gate_magic(magic)` | Exact big-endian `'DITP'` magic `0x44495450` (`1145656400`) |
| `f61` | `ds_gate_effect_ok(declared_eff, allowed_eff)` | Declared effect mask is non-negative and a subset of `allowed_eff` |
| `f62` | `ds_gate_mem_ok(code_kb, ram_kb, limit_kb)` | Non-negative sizes and `code_kb + ram_kb <= limit_kb` (overflow-safe) |
| `f63` | `ds_gate_checksum_ok(crc_actual, crc_expected)` | Actual header/payload checksum matches expected checksum |
| `f64` | `ds_gate_admit(magic, eff_ok, mem_ok, crc_ok)` | Returns `1` only if `magic == 1145656400` and all 3 prior checks returned `1` |

## Load-Time Flow

1. Parse the `'DITP'` header magic, declared effect bitmask, `code_kb`/`ram_kb`, and checksum from the candidate package.
2. Evaluate `f60`, `f61`, `f62`, and `f63` against the deployment's `allowed_eff` and `limit_kb` policy.
3. Call `f64(magic, eff_ok, mem_ok, crc_ok)`.
4. Map/execute the package only when `f64` returns `1`; otherwise refuse the load without transferring control.
