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

POLICY_CLEAN="$BUILD/sv32_policy.dt"
RAW_LL="$BUILD/sv32_raw.ll"
NOSTD_LL="$BUILD/sv32_nostd.ll"
OBJ="$BUILD/sv32_policy.o"
START_OBJ="$BUILD/shield_sv32_start.o"
ELF="$BUILD/ditshield-sv32-rv32.elf"

grep -vE '^\s*(#|$)' "$ROOT/src/shield/ds_policy.dt" > "$POLICY_CLEAN"

"$DITC" < "$POLICY_CLEAN" > "$RAW_LL"
sed -e "s/4096/256/g" "$DIT_DIR/compiler/dit_nostd.ll" > "$NOSTD_LL"
awk '
  /^define i32 @dit_f[0-9]+/ { keep=1 }
  keep { gsub(/, !tbaa ![0-9]+/, ""); print }
  keep && /^\}/ { keep=0; print "" }
' "$RAW_LL" >> "$NOSTD_LL"

clang --target=riscv32-unknown-elf -march=rv32im_zicsr_zifencei -mabi=ilp32 -ffreestanding -nostdlib -Oz \
  -Wno-override-module -c -x ir "$NOSTD_LL" -o "$OBJ"
clang --target=riscv32-unknown-elf -march=rv32im_zicsr_zifencei -mabi=ilp32 -ffreestanding -nostdlib -c \
  "$ROOT/boot/riscv/shield_sv32_start.S" -o "$START_OBJ"
ld.lld -T "$ROOT/boot/linker/riscv.ld" -o "$ELF" "$START_OBJ" "$OBJ"

echo "Built bare-metal DitShield Sv32 RV32 image: $ELF"
ls -lh "$ELF"
