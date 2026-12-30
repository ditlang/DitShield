#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
VERSION="${VERSION:-v0.3.0}"
ARCH="linux-x86_64"
PKG_NAME="ditshield-${VERSION}-${ARCH}"
RELEASE_DIR="${ROOT}/build/release"
STAGE_DIR="${RELEASE_DIR}/stage/${PKG_NAME}"
TARBALL="${RELEASE_DIR}/${PKG_NAME}.tar.gz"
SUMS_FILE="${RELEASE_DIR}/SHA256SUMS.txt"

SDK_DIR="${ROOT}/build/sdk"
REQUIRED_SDK_FILES=(
  "ditshield_sdk.h"
  "libditshield.a"
  "libditshield.so"
)

for f in "${REQUIRED_SDK_FILES[@]}"; do
  if [[ ! -f "${SDK_DIR}/${f}" ]]; then
    echo "ERROR: missing required SDK artifact: ${SDK_DIR}/${f}" >&2
    echo "Build the SDK first (e.g. ./ditshield sdk) before running tools/build_release.sh." >&2
    exit 1
  fi
done

for f in LICENSE-MIT LICENSE-APACHE README.md; do
  if [[ ! -f "${ROOT}/${f}" ]]; then
    echo "ERROR: missing required repository file: ${ROOT}/${f}" >&2
    exit 1
  fi
done

rm -rf "${STAGE_DIR}"
mkdir -p "${STAGE_DIR}/sdk" "${RELEASE_DIR}"

for f in "${REQUIRED_SDK_FILES[@]}"; do
  cp -a "${SDK_DIR}/${f}" "${STAGE_DIR}/sdk/${f}"
done

ELFS=(
  "ditshield-rv32.elf"
  "ditshield-net-rv32.elf"
  "ditshield-sv32-rv32.elf"
)
COPIED_ELFS=0
for elf in "${ELFS[@]}"; do
  if [[ -f "${ROOT}/build/${elf}" ]]; then
    mkdir -p "${STAGE_DIR}/firmware"
    cp -a "${ROOT}/build/${elf}" "${STAGE_DIR}/firmware/${elf}"
    COPIED_ELFS=$((COPIED_ELFS + 1))
  fi
done

cp -a "${ROOT}/LICENSE-MIT" "${ROOT}/LICENSE-APACHE" "${ROOT}/README.md" "${STAGE_DIR}/"

rm -f "${TARBALL}" "${SUMS_FILE}"
tar -C "${RELEASE_DIR}/stage" -czf "${TARBALL}" "${PKG_NAME}"
rm -rf "${RELEASE_DIR}/stage"

(
  cd "${RELEASE_DIR}"
  sha256sum "$(basename "${TARBALL}")" > "$(basename "${SUMS_FILE}")"
  sha256sum -c "$(basename "${SUMS_FILE}")"
)

echo "Packaged ${TARBALL} (${COPIED_ELFS} bare-metal ELF(s) included)"
cat "${SUMS_FILE}"
