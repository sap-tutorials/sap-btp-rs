#!/usr/bin/env bash
set -euo pipefail

mkdir -p dist

if [ -n "${PREBUILT_BIN:-}" ] && [ -f "${PREBUILT_BIN}" ]; then
  if [ "${PREBUILT_BIN}" != "dist/btp-cf-canary" ]; then
    cp "${PREBUILT_BIN}" dist/btp-cf-canary
  fi
elif command -v cargo-zigbuild >/dev/null 2>&1; then
  cargo zigbuild --release --target x86_64-unknown-linux-musl -p btp-cf-canary
  cp "${CARGO_TARGET_DIR:-../../target}/x86_64-unknown-linux-musl/release/btp-cf-canary" dist/btp-cf-canary
elif command -v musl-gcc >/dev/null 2>&1; then
  cargo build --release --target x86_64-unknown-linux-musl -p btp-cf-canary
  cp "${CARGO_TARGET_DIR:-../../target}/x86_64-unknown-linux-musl/release/btp-cf-canary" dist/btp-cf-canary
else
  cargo build --release --target x86_64-unknown-linux-gnu -p btp-cf-canary
  cp "${CARGO_TARGET_DIR:-../../target}/x86_64-unknown-linux-gnu/release/btp-cf-canary" dist/btp-cf-canary
fi

cp Procfile dist/Procfile
chmod +x dist/btp-cf-canary
