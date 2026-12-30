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

HARNESS="$BUILD/shield_test.dt"
LL="$BUILD/shield_test.ll"
BIN="$BUILD/shield_test"

{
  cat "$ROOT/src/shield/ds_policy.dt" \
      "$ROOT/src/shield/ds_anomaly.dt" \
      "$ROOT/src/shield/ds_honeypot.dt" \
      "$ROOT/src/shield/ds_net_guard.dt" \
      "$ROOT/src/shield/ds_decoy.dt" \
      "$ROOT/src/shield/ds_ephemeral.dt" \
      "$ROOT/src/shield/ds_ditp_gate.dt" | grep -vE '^\s*(#|$)'
  printf 'f99 ii>i@i ~ = 0 1 #1 S P"FAIL\\n" #0\n'
  printf 'f0 >v@i S L0 #0 S L0 + 0 c99 c1 #10 #0 #1 #1 S L0 + 0 c99 c1 #120 #0 #1 #0 S L0 + 0 c99 c1 #120 #1 #0 #1 S L0 + 0 c99 c2 #443 #1 #1 S L0 + 0 c99 c2 #23 #1 #0 S L0 + 0 c99 c3 #5 #10 #1 S L0 + 0 c99 c3 #11 #10 #0 S L0 + 0 c99 c4 #0 #0 #0 S L0 + 0 c99 c4 #5 #2 #2 S L0 + 0 c99 c5 #1 #1 #1 S L0 + 0 c99 c5 #0 #0 #2 S L0 + 0 c99 c10 #150 #100 S L0 + 0 c99 c11 #1 #3 #2 #0 #65 S L0 + 0 c99 c11 #4 #2 #5 #1 #100 S L0 + 0 c99 c12 #20 #40 #85 #0 S L0 + 0 c99 c12 #65 #40 #85 #1 S L0 + 0 c99 c12 #90 #40 #85 #2 S L0 + 0 c99 c13 #200 #500 #1 S L0 + 0 c99 c14 #60 #100 #70 S L7 c20 #2 S L0 + 0 c99 c21 7 #101 #1 S L0 + 0 c99 c21 7 #102 #1 S L0 + 0 c99 c21 7 #103 #0 S L0 + 0 c99 c22 7 #1 #200 S L0 + 0 c99 c23 7 #1 S L0 + 0 c99 c24 7 #2 S L0 + 0 c99 c30 #65536 #65534 S L0 + 0 c99 c31 #69 #40 #1 S L0 + 0 c99 c32 #8 #500 #1 S L0 + 0 c99 c32 #2 #500 #0 S L0 + 0 c99 c33 #111 #222 #1 #1 S L0 + 0 c99 c33 #111 #111 #1 #0 S L0 + 0 c99 c34 #64 #1500 #1 S L7 c40 #42 S L1 c41 7 #7 S L0 + 0 c99 c44 7 1 S L0 + 0 c99 c42 7 c42 7 S L0 + 0 c99 c43 7 c43 7 S L7 c50 #1 S L0 + 0 c99 c53 7 #1 S L0 + 0 c99 c51 7 #64 #1 S L0 + 0 c99 c53 7 #0 S L0 + 0 c99 c51 7 #32 #0 S L0 + 0 c99 c52 7 #1 S L0 + 0 c99 c53 7 #1 S L0 + 0 c99 c54 7 #1 S L0 + 0 c99 c60 #1145656400 #1 S L0 + 0 c99 c60 #1145656144 #0 S L0 + 0 c99 c61 #1 #3 #1 S L0 + 0 c99 c61 #2 #1 #0 S L0 + 0 c99 c62 #16 #32 #64 #1 S L0 + 0 c99 c63 #99 #99 #1 S L0 + 0 c99 c64 #1145656400 #1 #1 #1 #1 S L0 + 0 c99 c64 #1145656400 #0 #1 #1 #0 ~ = 0 #50 P"ok: 50/50 DitShield v0.2 assertions passed\\n" P"FAIL\\n"\n'
} > "$HARNESS"

"$DITC" < "$HARNESS" > "$LL"
clang -O1 -Wno-override-module -x ir "$LL" -o "$BIN"
"$BIN"
