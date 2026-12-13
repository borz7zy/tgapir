#!/usr/bin/env bash
# Build libtgapir.so for Android into android/src/main/jniLibs.
#
#   scripts/build-android.sh [--preset NAME] [options]
#
# Presets (a starting point; options given after it override it):
#   default   speed-optimized, all four ABIs, armv7: table AES tuned for Cortex-A9
#             (runs on every armeabi-v7a device)
#   small     like default, optimized for size (opt-level "s")
#   krait     armv7 tuned for Krait / Cortex-A15 and newer: assumes hardware divide and
#             VFPv4, so it does NOT run on Cortex-A8/A9 phones
#   neon      armv7 CTR keystream with bitsliced NEON AES (nightly toolchain); measured
#             ~20% slower than tables on a Cortex-A77, measure on your devices first
#             (crates/mt-crypto/examples/device_check.rs)
#
# Options:
#   --size speed|small         cargo profile: release | release-size
#   --armv7-cpu CPU            cortex-a9 (default) | krait | cortex-a15 | generic
#   --armv7-aes table|neon     AES backend for the CTR keystream on armeabi-v7a
#   --abi LIST                 comma-separated: arm64-v8a,armeabi-v7a,x86,x86_64 (default: all)
#   --api N                    minimum Android API level (default 21)
#   --out DIR                  output directory (default android/src/main/jniLibs)
#   -h, --help
set -euo pipefail
export PATH="$HOME/.cargo/bin:$PATH"
root=$(cd "$(dirname "$0")/.." && pwd)

size=speed cpu=cortex-a9 aes=table abis=arm64-v8a,armeabi-v7a,x86,x86_64 api=21
out="$root/android/src/main/jniLibs"

preset() {
  case "$1" in
    default) size=speed cpu=cortex-a9 aes=table ;;
    small) size=small cpu=cortex-a9 aes=table ;;
    krait) size=speed cpu=krait aes=table ;;
    neon) size=speed cpu=cortex-a9 aes=neon ;;
    *) echo "unknown preset: $1" >&2; exit 2 ;;
  esac
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --preset) preset "$2"; shift 2 ;;
    --size) size=$2; shift 2 ;;
    --armv7-cpu) cpu=$2; shift 2 ;;
    --armv7-aes) aes=$2; shift 2 ;;
    --abi) abis=$2; shift 2 ;;
    --api) api=$2; shift 2 ;;
    --out) out=$2; shift 2 ;;
    -h|--help) sed -n '2,/^set -e/p' "$0" | sed '$d; s/^# \{0,1\}//'; exit 0 ;;
    *) echo "unknown option: $1 (see --help)" >&2; exit 2 ;;
  esac
done

case "$size" in
  speed) profile=release ;;
  small) profile=release-size ;;
  *) echo "--size: speed or small" >&2; exit 2 ;;
esac
case "$cpu" in cortex-a9|krait|cortex-a15|generic) ;; *) echo "--armv7-cpu: cortex-a9, krait, cortex-a15 or generic" >&2; exit 2 ;; esac
toolchain=() features=()
case "$aes" in
  table) ;;
  neon) toolchain=(+nightly); features=(--features neon-armv7) ;;
  *) echo "--armv7-aes: table or neon" >&2; exit 2 ;;
esac

if [[ -z "${ANDROID_NDK_HOME:-}" ]]; then
  sdk=${ANDROID_HOME:-${ANDROID_SDK_ROOT:-$HOME/Android/Sdk}}
  ANDROID_NDK_HOME=$(ls -d "$sdk"/ndk/* 2>/dev/null | sort -V | tail -1)
  export ANDROID_NDK_HOME
fi
[[ -d "$ANDROID_NDK_HOME" ]] || { echo "NDK not found; set ANDROID_NDK_HOME" >&2; exit 1; }
command -v cargo-ndk >/dev/null || { echo "install cargo-ndk: cargo install cargo-ndk" >&2; exit 1; }

targets=() rust_targets=()
IFS=, read -ra list <<< "$abis"
for a in "${list[@]}"; do
  case "$a" in
    arm64-v8a) rust_targets+=(aarch64-linux-android) ;;
    armeabi-v7a) rust_targets+=(armv7-linux-androideabi) ;;
    x86) rust_targets+=(i686-linux-android) ;;
    x86_64) rust_targets+=(x86_64-linux-android) ;;
    *) echo "unknown ABI: $a" >&2; exit 2 ;;
  esac
  targets+=(-t "$a")
done
rustup "${toolchain[@]}" target add "${rust_targets[@]}" >/dev/null

# The armv7 CPU replaces the default from .cargo/config.toml.
export CARGO_TARGET_ARMV7_LINUX_ANDROIDEABI_RUSTFLAGS="-C target-cpu=$cpu"

echo "tgapir: profile=$profile armv7-cpu=$cpu armv7-aes=$aes abis=$abis api=$api"
cd "$root"
cargo "${toolchain[@]}" ndk --platform "$api" "${targets[@]}" -o "$out" \
  build --profile "$profile" -p tgapir-jni "${features[@]}"
for a in "${list[@]}"; do ls -l "$out/$a/libtgapir.so"; done
