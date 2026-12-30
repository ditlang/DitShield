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

COMBINED="$BUILD/ditshield_all.dt"
RAW_LL="$BUILD/ditshield_raw.ll"
NOSTD_LL="$BUILD/ditshield_nostd.ll"
OBJ="$BUILD/ditshield_core.o"
START_OBJ="$BUILD/shield_start.o"
ELF="$BUILD/ditshield-rv32.elf"

cat "$ROOT/src/shield/ds_policy.dt" \
    "$ROOT/src/shield/ds_anomaly.dt" \
    "$ROOT/src/shield/ds_honeypot.dt" \
    "$ROOT/src/shield/ds_net_guard.dt" \
    "$ROOT/src/shield/ds_decoy.dt" \
    "$ROOT/src/shield/ds_ephemeral.dt" \
    "$ROOT/src/shield/ds_ditp_gate.dt" \
  | grep -vE '^\s*(#|$)' > "$COMBINED"

"$DITC" < "$COMBINED" > "$RAW_LL"
sed -e "s/4096/256/g" "$DIT_DIR/compiler/dit_nostd.ll" > "$NOSTD_LL"
awk '
  /^define i32 @dit_f[0-9]+/ { keep=1 }
  keep { gsub(/, !tbaa ![0-9]+/, ""); print }
  keep && /^\}/ { keep=0; print "" }
' "$RAW_LL" >> "$NOSTD_LL"

clang --target=riscv32-unknown-elf -march=rv32im -mabi=ilp32 -ffreestanding -nostdlib -Oz \
  -Wno-override-module -c -x ir "$NOSTD_LL" -o "$OBJ"
clang --target=riscv32-unknown-elf -march=rv32im -mabi=ilp32 -ffreestanding -nostdlib -c \
  "$ROOT/boot/riscv/shield_start.S" -o "$START_OBJ"
ld.lld -T "$ROOT/boot/linker/riscv.ld" -o "$ELF" "$START_OBJ" "$OBJ"

echo "Built bare-metal DitShield RV32 image: $ELF"
ls -lh "$ELF"
