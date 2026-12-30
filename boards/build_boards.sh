#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
OUT_DIR="${REPO_ROOT}/build/boards"

mkdir -p "${OUT_DIR}"

if ! command -v clang >/dev/null 2>&1; then
    echo "error: clang not found in PATH" >&2
    exit 1
fi
if ! command -v ld.lld >/dev/null 2>&1; then
    echo "error: ld.lld not found in PATH" >&2
    exit 1
fi

SIZE_TOOL="size"
if command -v llvm-size >/dev/null 2>&1; then
    SIZE_TOOL="llvm-size"
fi

echo "==> Building ESP32-C3 (RV32IMC) bare-metal image..."
clang \
    -target riscv32-unknown-elf \
    -march=rv32imc \
    -mabi=ilp32 \
    -ffreestanding \
    -nostdlib \
    -fno-pic \
    -c "${SCRIPT_DIR}/esp32c3/start.S" \
    -o "${OUT_DIR}/esp32c3-start.o"

ld.lld \
    -T "${SCRIPT_DIR}/esp32c3/link.ld" \
    --gc-sections \
    -o "${OUT_DIR}/ditshield-esp32c3.elf" \
    "${OUT_DIR}/esp32c3-start.o"

echo "==> Building VisionFive 2 (RV64GC / JH7110) bare-metal image..."
clang \
    -target riscv64-unknown-elf \
    -march=rv64gc \
    -mabi=lp64d \
    -ffreestanding \
    -nostdlib \
    -fno-pic \
    -c "${SCRIPT_DIR}/visionfive2/start.S" \
    -o "${OUT_DIR}/vf2-start.o"

ld.lld \
    -T "${SCRIPT_DIR}/visionfive2/link.ld" \
    --gc-sections \
    -o "${OUT_DIR}/ditshield-vf2.elf" \
    "${OUT_DIR}/vf2-start.o"

echo ""
echo "==> Artifact summary"
ls -lh "${OUT_DIR}/ditshield-esp32c3.elf" "${OUT_DIR}/ditshield-vf2.elf"
echo ""
file "${OUT_DIR}/ditshield-esp32c3.elf" "${OUT_DIR}/ditshield-vf2.elf"
echo ""
"${SIZE_TOOL}" "${OUT_DIR}/ditshield-esp32c3.elf" "${OUT_DIR}/ditshield-vf2.elf"
