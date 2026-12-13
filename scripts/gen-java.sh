#!/usr/bin/env bash
# Generate android/src/main/java/org/tgapir/tl/Api.java from schema/telegram_api.tl.
# The file is not checked in: gradle runs this before building, CI and check-java.sh too.
set -euo pipefail
export PATH="$HOME/.cargo/bin:$PATH"
root=$(cd "$(dirname "$0")/.." && pwd)
out="$root/android/src/main/java/org/tgapir/tl/Api.java"
cd "$root"
cargo run -q --release -p tl-gen --bin tl-gen-java -- schema/telegram_api.tl schema/LAYER "$out"
echo "wrote $out ($(wc -l < "$out") lines)"
