#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
DIT_DIR="${DIT_DIR:-$ROOT/../Dit}"
OUT="$ROOT/build/sdk"
mkdir -p "$OUT"

DITC="$DIT_DIR/build/ditc"
if [[ ! -x "$DITC" ]]; then
  mkdir -p "$DIT_DIR/build"
  clang -O3 -Wno-override-module -x ir "$DIT_DIR/compiler/ditc.ll" -o "$DITC"
fi

COMBINED="$OUT/ditshield_sdk.dt"
RAW_LL="$OUT/ditshield_sdk_raw.ll"
OBJ="$OUT/ditshield_core.o"
STATIC_LIB="$OUT/libditshield.a"
SHARED_LIB="$OUT/libditshield.so"

cat "$ROOT/src/shield/ds_policy.dt" \
    "$ROOT/src/shield/ds_anomaly.dt" \
    "$ROOT/src/shield/ds_honeypot.dt" \
    "$ROOT/src/shield/ds_net_guard.dt" \
    "$ROOT/src/shield/ds_decoy.dt" \
    "$ROOT/src/shield/ds_ephemeral.dt" \
    "$ROOT/src/shield/ds_ditp_gate.dt" \
    "$ROOT/src/shield/ds_tcp_http.dt" \
    "$ROOT/src/shield/ds_crypto.dt" \
    "$ROOT/src/shield/ds_sdk_core.dt" \
  | grep -vE '^\s*(#|$)' > "$COMBINED"

"$DITC" < "$COMBINED" > "$RAW_LL"

# Compile pure-Dit core + zero-dep native C99 crypto engine
CRYPTO_OBJ="$OUT/ditshield_crypto.o"
clang -O2 -fPIC -Wno-override-module -c -x ir "$RAW_LL" -o "$OBJ"
clang -std=c99 -O2 -fPIC -Wall -Wextra -Werror -c "$ROOT/src/crypto/ditshield_crypto.c" -o "$CRYPTO_OBJ"
rm -f "$STATIC_LIB"
ar rcs "$STATIC_LIB" "$OBJ" "$CRYPTO_OBJ"
clang -shared -o "$SHARED_LIB" "$OBJ" "$CRYPTO_OBJ"
cp "$ROOT/sdk/c/ditshield_sdk.h" "$OUT/ditshield_sdk.h"
cp "$ROOT/src/crypto/ditshield_crypto.h" "$OUT/ditshield_crypto.h"

# Compile & run C SDK example against libditshield.a
clang -O2 -pthread -I"$OUT" "$ROOT/sdk/c/example.c" "$STATIC_LIB" -o "$OUT/example_c"
"$OUT/example_c"

# Compile & run C SDK hardening + thread-safety tests against libditshield.a
clang -O2 -pthread -I"$OUT" "$ROOT/sdk/c/test_thread_safety.c" "$STATIC_LIB" -o "$OUT/test_thread_safety"
"$OUT/test_thread_safety"

echo "[ok] SDK built in $OUT:"
ls -lh "$OUT/ditshield_sdk.h" "$STATIC_LIB" "$SHARED_LIB"
