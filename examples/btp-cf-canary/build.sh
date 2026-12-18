#!/usr/bin/env bash
set -euo pipefail

# Build or stage a release binary from the sap-btp-rs workspace.
# Usage: bash build.sh <cargo-package> <bin-name> <dest-path>
PKG="${1:-btp-cf-canary}"
BIN="${2:-btp-cf-canary}"
DEST="${3:-dist/btp-cf-canary}"

mkdir -p "$(dirname "${DEST}")"

if [ -n "${PREBUILT_DIR:-}" ] && [ -f "${PREBUILT_DIR}/${BIN}" ]; then
  if [ "${PREBUILT_DIR}/${BIN}" != "${DEST}" ]; then
    cp "${PREBUILT_DIR}/${BIN}" "${DEST}"
  fi
elif [ -n "${PREBUILT_BIN:-}" ] && [ -f "${PREBUILT_BIN}" ] && [ "${BIN}" = "btp-cf-canary" ]; then
  if [ "${PREBUILT_BIN}" != "${DEST}" ]; then
    cp "${PREBUILT_BIN}" "${DEST}"
  fi
elif command -v cargo-zigbuild >/dev/null 2>&1; then
  cargo zigbuild --release --target x86_64-unknown-linux-musl -p "${PKG}"
  cp "${CARGO_TARGET_DIR:-../../target}/x86_64-unknown-linux-musl/release/${BIN}" "${DEST}"
elif command -v musl-gcc >/dev/null 2>&1; then
  cargo build --release --target x86_64-unknown-linux-musl -p "${PKG}"
  cp "${CARGO_TARGET_DIR:-../../target}/x86_64-unknown-linux-musl/release/${BIN}" "${DEST}"
else
  cargo build --release --target x86_64-unknown-linux-gnu -p "${PKG}"
  cp "${CARGO_TARGET_DIR:-../../target}/x86_64-unknown-linux-gnu/release/${BIN}" "${DEST}"
fi

chmod +x "${DEST}"

if [ "${BIN}" = "btp-cf-canary" ]; then
  cp Procfile dist/Procfile
fi
