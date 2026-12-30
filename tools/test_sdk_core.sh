#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
DIT_DIR="${DIT_DIR:-$ROOT/../Dit}"
BUILD="$ROOT/build"
mkdir -p "$BUILD"

DITC="$DIT_DIR/build/ditc"
if [[ ! -x "$DITC" ]]; then
  mkdir -p "$DIT_DIR/build"
  clang -O3 -Wno-override-module -x ir "$DIT_DIR/compiler/ditc.ll" -o "$DITC"
fi

SRC="$ROOT/src/shield/ds_sdk_core.dt"
LL="$BUILD/ds_sdk_core.ll"
OBJ="$BUILD/ds_sdk_core.o"
TEST_C="$BUILD/test_sdk_core.c"
BIN="$BUILD/test_sdk_core"

# Compile pure-Dit SDK core module to LLVM IR and object file
grep -vE '^\s*(#|$)' "$SRC" | "$DITC" > "$LL"
clang -O1 -Wno-override-module -c -x ir "$LL" -o "$OBJ"

cat > "$TEST_C" <<'EOF'
#include <assert.h>
#include <limits.h>
#include <stdint.h>
#include <stdio.h>

extern int32_t dit_f100(int32_t val, int32_t max_val);
extern int32_t dit_f101(int32_t monitor_only, int32_t fail_open, int32_t window_max);
extern int32_t dit_f102(int32_t handle, int32_t sc_ok, int32_t port_ok, int32_t rate_ok);
extern int32_t dit_f103(int32_t handle, int32_t raw_verdict);
extern int32_t dit_f104(int32_t handle, int32_t metric_id);
extern int32_t dit_f105(int32_t handle);
extern int32_t dit_f106(int32_t handle);

static int g_passed = 0;

#define CHECK_EQ(got, exp, msg)                                                \
    do {                                                                       \
        int32_t _g = (got);                                                    \
        int32_t _e = (exp);                                                    \
        if (_g != _e) {                                                        \
            fprintf(stderr, "FAIL: %s (got=%d exp=%d)\n", (msg), _g, _e);      \
            return 1;                                                          \
        }                                                                      \
        g_passed++;                                                            \
    } while (0)

int main(void) {
    /* 1. Clamping: f100(val, max_val) */
    CHECK_EQ(dit_f100(-5, 1000), 0, "clamp negative to 0");
    CHECK_EQ(dit_f100(INT32_MIN, 1000), 0, "clamp INT32_MIN to 0");
    CHECK_EQ(dit_f100(0, 1000), 0, "clamp 0 stays 0");
    CHECK_EQ(dit_f100(42, 1000), 42, "clamp normal in-range");
    CHECK_EQ(dit_f100(1000, 1000), 1000, "clamp exact upper bound");
    CHECK_EQ(dit_f100(1001, 1000), 1000, "clamp above upper bound");
    CHECK_EQ(dit_f100(INT32_MAX, 1000), 1000, "clamp INT32_MAX to max_val");
    CHECK_EQ(dit_f100(INT32_MAX, INT32_MAX), INT32_MAX, "clamp INT32_MAX with INT32_MAX max");
    CHECK_EQ(dit_f100(5, 0), 0, "clamp positive with max_val=0");

    /* 2. Enforce mode handle: monitor_only=0, fail_open=1, window_max=3 */
    int32_t h_enf = dit_f101(0, 1, 3);
    CHECK_EQ(dit_f102(h_enf, 1, 1, 1), 1, "gate allow when all ok");
    CHECK_EQ(dit_f102(h_enf, 0, 1, 1), 0, "gate drop when sc_ok=0");
    CHECK_EQ(dit_f102(h_enf, 1, 0, 1), 0, "gate drop when port_ok=0");
    CHECK_EQ(dit_f102(h_enf, 1, 1, 0), 0, "gate drop when rate_ok=0");

    /* Record ALLOW, HONEYPOT, DROP */
    CHECK_EQ(dit_f103(h_enf, 0), 0, "enforce ALLOW returns 0");
    CHECK_EQ(dit_f103(h_enf, 1), 1, "enforce HONEYPOT returns 1");
    CHECK_EQ(dit_f103(h_enf, 2), 2, "enforce DROP returns 2");
    CHECK_EQ(dit_f104(h_enf, 5), 3, "window_reqs reaches window_max=3");

    /* 4th request triggers auto-reset (3 >= 3 -> 0 -> 1) and normalizes invalid verdict 99 -> DROP(2) */
    CHECK_EQ(dit_f103(h_enf, 99), 2, "enforce unknown verdict normalizes to DROP(2)");
    CHECK_EQ(dit_f104(h_enf, 5), 1, "window_reqs auto-reset to 0 then incremented to 1");

    int32_t total = dit_f104(h_enf, 0);
    int32_t allow = dit_f104(h_enf, 1);
    int32_t honeypot = dit_f104(h_enf, 2);
    int32_t drop = dit_f104(h_enf, 3);
    CHECK_EQ(total, 4, "enforce total == 4");
    CHECK_EQ(allow, 1, "enforce allow == 1");
    CHECK_EQ(honeypot, 1, "enforce honeypot == 1");
    CHECK_EQ(drop, 2, "enforce drop == 2");
    CHECK_EQ(allow + honeypot + drop, total, "enforce allow+honeypot+drop == total");
    CHECK_EQ(dit_f104(h_enf, 4), 0, "enforce shadow_flagged == 0");
    CHECK_EQ(dit_f104(h_enf, 6), 2, "enforce last_would_verdict == DROP(2)");

    /* Manual window reset preserves cumulative counters */
    CHECK_EQ(dit_f105(h_enf), 1, "manual reset returns 1");
    CHECK_EQ(dit_f104(h_enf, 5), 0, "window_reqs is 0 after manual reset");
    CHECK_EQ(dit_f104(h_enf, 0), 4, "total preserved after manual reset");

    /* Out-of-range metric IDs return 0 */
    CHECK_EQ(dit_f104(h_enf, -1), 0, "negative metric_id returns 0");
    CHECK_EQ(dit_f104(h_enf, 7), 0, "metric_id 7 returns 0");

    /* Fail-open fallback */
    CHECK_EQ(dit_f106(h_enf), 0, "fail_open=1 fallback returns ALLOW(0)");

    /* 3. Shadow mode handle: monitor_only=1, fail_open=0, window_max=0 (no auto-reset) */
    int32_t h_shd = dit_f101(1, 0, 0);
    CHECK_EQ(dit_f103(h_shd, 0), 0, "shadow ALLOW returns 0");
    CHECK_EQ(dit_f104(h_shd, 4), 0, "shadow ALLOW does not increment shadow_flagged");
    CHECK_EQ(dit_f103(h_shd, 1), 0, "shadow HONEYPOT returns ALLOW(0)");
    CHECK_EQ(dit_f104(h_shd, 6), 1, "shadow records last_would_verdict=HONEYPOT(1)");
    CHECK_EQ(dit_f103(h_shd, 2), 0, "shadow DROP returns ALLOW(0)");
    CHECK_EQ(dit_f104(h_shd, 6), 2, "shadow records last_would_verdict=DROP(2)");
    CHECK_EQ(dit_f104(h_shd, 0), 3, "shadow total == 3");
    CHECK_EQ(dit_f104(h_shd, 1), 3, "shadow allow == 3");
    CHECK_EQ(dit_f104(h_shd, 2), 0, "shadow honeypot == 0");
    CHECK_EQ(dit_f104(h_shd, 3), 0, "shadow drop == 0");
    CHECK_EQ(dit_f104(h_shd, 4), 2, "shadow_flagged == 2");
    CHECK_EQ(dit_f104(h_shd, 5), 3, "shadow window_reqs == 3 (auto-reset disabled)");

    /* Fail-closed fallback */
    CHECK_EQ(dit_f106(h_shd), 2, "fail_open=0 fallback returns DROP(2)");

    /* Handle isolation check */
    CHECK_EQ(dit_f104(h_enf, 0), 4, "enforce handle isolated from shadow handle");

    printf("ok: %d/%d ds_sdk_core assertions passed\n", g_passed, g_passed);
    return 0;
}
EOF

clang -O1 "$TEST_C" "$OBJ" -o "$BIN"
"$BIN"
