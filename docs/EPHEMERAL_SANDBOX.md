# Ephemeral-by-Default Sandbox (Pillar 2)

`src/shield/ds_ephemeral.dt` (`f50..f54`) implements a pure-Dit `no_std` state machine enforcing **single-use, ephemeral-by-default isolation** for untrusted requests and AI actions.

## Threat Model & Design Goal

Persistent execution contexts allow an attacker or compromised AI action to leave behind residual state (cached credentials, poisoned buffers, or staged payloads) that survives into subsequent requests. Ephemeral-by-default execution removes cross-request persistence as a structural invariant:

- Every untrusted request or AI action executes inside a bounded sandbox descriptor.
- By default, `max_reqs` is clamped to at least `1` (single-use when initialized with `max_reqs = 1`).
- Once `req_count == max_reqs`, further execution is refused (`ds_eph_exec` returns `0`) until the sandbox is explicitly wiped.
- Wiping clears `active`, `req_count`, and `dirty_bytes` back to `0` and increments the monotonic `wipe_count` audit counter.

## Descriptor Layout (5 Slots)

| Slot | Field | Initial Value | Description |
| :--- | :--- | :--- | :--- |
| `[0]` | `active` | `0` | `1` while the sandbox holds un-wiped execution state, `0` when clean. |
| `[1]` | `req_count` | `0` | Number of requests executed since the last wipe. |
| `[2]` | `max_reqs` | `max(1, max_reqs)` | Maximum permitted requests before a mandatory wipe. |
| `[3]` | `dirty_bytes` | `0` | Cumulative bytes written since the last wipe. |
| `[4]` | `wipe_count` | `0` | Monotonic count of completed wipes for audit/telemetry. |

## API (`f50..f54`)

| ID | Name | Behavior |
| :--- | :--- | :--- |
| `f50` | `ds_eph_new(max_reqs)` | Allocates a 5-slot descriptor; clamps `max_reqs < 1` to `1`. |
| `f51` | `ds_eph_exec(sb, bytes_written)` | If `req_count < max_reqs`, sets `active=1`, increments `req_count`, adds `bytes_written` to `dirty_bytes`, returns `1`; else returns `0`. |
| `f52` | `ds_eph_wipe(sb)` | Zeros `active`, `req_count`, and `dirty_bytes`, increments `wipe_count`, and returns the new `wipe_count`. |
| `f53` | `ds_eph_clean(sb)` | Returns `1` iff `active == 0`, `req_count == 0`, and `dirty_bytes == 0`; else `0`. |
| `f54` | `ds_eph_wipes(sb)` | Returns the total `wipe_count`. |

## Typical Lifecycle

1. Allocate: `sb = ds_eph_new(1)` (clean: `ds_eph_clean(sb) == 1`).
2. Execute: `ds_eph_exec(sb, n)` returns `1`; sandbox is now dirty (`ds_eph_clean(sb) == 0`).
3. Re-execute without wipe: `ds_eph_exec(sb, n)` returns `0` (fail-closed).
4. Wipe: `ds_eph_wipe(sb)` resets state and returns incremented `wipe_count` (`ds_eph_clean(sb) == 1`).
5. Audit: `ds_eph_wipes(sb)` confirms the reset occurred before admitting the next request.
