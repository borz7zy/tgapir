#!/usr/bin/env bash
# Compile the Java API and round-trip a random corpus of every TL definition through it.
#   scripts/check-java.sh [rounds] [seed]     (needs a JDK 8+ on PATH)
set -euo pipefail
export PATH="$HOME/.cargo/bin:$PATH"
root=$(cd "$(dirname "$0")/.." && pwd)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
cd "$root"
"$root/scripts/gen-java.sh" >/dev/null
javac --release 8 -nowarn -d "$tmp/classes" android/src/main/java/org/tgapir/*.java \
  android/src/main/java/org/tgapir/tl/*.java android/src/test/java/org/tgapir/tl/CorpusCheck.java
cargo run -q --release -p tl-gen --bin tl-corpus -- schema/telegram_api.tl "$tmp/corpus.bin" "${1:-20}" "${2:-$RANDOM}"
java -cp "$tmp/classes" org.tgapir.tl.CorpusCheck "$tmp/corpus.bin"
