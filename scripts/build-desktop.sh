#!/usr/bin/env bash
# Build the desktop libraries: JNI (libtgapir) and C ABI (libtgapir_c + include/).
#   scripts/build-desktop.sh [--size speed|small] [target...]
# Without targets, builds for the host. Cross targets need their linker/SDK
# (cargo-zigbuild or cargo-xwin work well from Linux):
#   x86_64-unknown-linux-gnu x86_64-pc-windows-gnu x86_64-pc-windows-msvc x86_64-apple-darwin
set -euo pipefail
export PATH="$HOME/.cargo/bin:$PATH"
root=$(cd "$(dirname "$0")/.." && pwd)
cd "$root"
profile=release
if [[ "${1:-}" == --size ]]; then
  case "${2:-}" in speed) profile=release ;; small) profile=release-size ;; *) echo "--size: speed or small" >&2; exit 2 ;; esac
  shift 2
fi
if [[ $# -eq 0 ]]; then
  cargo build --profile "$profile" -p tgapir-jni -p tgapir-capi
  exit
fi
for t in "$@"; do
  rustup target add "$t" >/dev/null
  if command -v cargo-zigbuild >/dev/null && [[ "$t" != *msvc ]]; then
    cargo zigbuild --profile "$profile" -p tgapir-jni -p tgapir-capi --target "$t"
  elif command -v cargo-xwin >/dev/null && [[ "$t" == *msvc ]]; then
    cargo xwin build --profile "$profile" -p tgapir-jni -p tgapir-capi --target "$t"
  else
    cargo build --profile "$profile" -p tgapir-jni -p tgapir-capi --target "$t"
  fi
done
