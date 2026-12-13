#!/usr/bin/env bash
# Fetch the latest TL schema from tdlib (or use local files), set the layer,
# regenerate the per-namespace features of crates/tl-types and the Java API.
#   scripts/update-schema.sh            # download tdlib master
#   scripts/update-schema.sh DIR LAYER  # use DIR/{telegram_api,mtproto_api}.tl
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
if [[ $# -ge 2 ]]; then
  cp "$1/telegram_api.tl" "$1/mtproto_api.tl" "$tmp/"
  layer=$2
else
  base=https://raw.githubusercontent.com/tdlib/td/master
  curl -sfL "$base/td/generate/scheme/telegram_api.tl" -o "$tmp/telegram_api.tl"
  curl -sfL "$base/td/generate/scheme/mtproto_api.tl" -o "$tmp/mtproto_api.tl"
  layer=$(curl -sfL "$base/td/telegram/Version.h" | sed -n 's/.*MTPROTO_LAYER = \([0-9]*\);.*/\1/p')
fi
[[ -n "$layer" ]] || { echo "layer not found" >&2; exit 1; }
cp "$tmp/telegram_api.tl" "$tmp/mtproto_api.tl" "$root/schema/"
echo "$layer" > "$root/schema/LAYER"

# function namespaces -> features
ns=$(awk '/^---functions---/{f++} f>=2' "$root/schema/telegram_api.tl" \
  | grep -oE '^[a-z]+\.[a-zA-Z]' | cut -d. -f1 | sort -u)
manifest="$root/crates/tl-types/Cargo.toml"
sed -i '/^full = \[/,$d' "$manifest"
{
  printf 'full = ['
  first=1
  for n in $ns; do [[ $first == 1 ]] || printf ', '; printf '"ns-%s"' "$n"; first=0; done
  printf ']\n'
  for n in $ns; do echo "ns-$n = []"; done
} >> "$manifest"
echo "schema layer $layer, namespaces: $(echo $ns | tr '\n' ' ')"
"$root/scripts/gen-java.sh"
