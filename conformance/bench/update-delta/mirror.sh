#!/usr/bin/env bash
# Mirror the narinfos and NARs of the given store paths from cache.nixos.org
# into a local directory, byte for byte (same compression, same FileSize),
# so the benchmark can substitute from `file://` without the network.
#
#   mirror.sh DIR < paths.txt
#
# Idempotent: existing files are kept. Needs curl.
set -euo pipefail
dir=$1
upstream=${UPSTREAM_CACHE:-https://cache.nixos.org}
mkdir -p "$dir/nar"
[ -e "$dir/nix-cache-info" ] || curl -fsS "$upstream/nix-cache-info" -o "$dir/nix-cache-info"
fetch_one() {
  local p=$1 dir=$2 upstream=$3
  local hp=${p#/nix/store/}; hp=${hp%%-*}
  local ni=$dir/$hp.narinfo
  if [ ! -s "$ni" ]; then
    curl -fsS --retry 5 "$upstream/$hp.narinfo" -o "$ni.tmp" && mv "$ni.tmp" "$ni"
  fi
  local url; url=$(sed -n 's/^URL: //p' "$ni")
  if [ ! -s "$dir/$url" ]; then
    curl -fsS --retry 5 "$upstream/$url" -o "$dir/$url.tmp" && mv "$dir/$url.tmp" "$dir/$url"
  fi
}
export -f fetch_one
grep -v '^$' | sort -u | xargs -P "${JOBS:-16}" -I{} bash -c 'fetch_one "$@"' _ {} "$dir" "$upstream"
