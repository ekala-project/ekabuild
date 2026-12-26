#!/usr/bin/env bash
# Unpacks store paths from the bench's NAR mirror (conformance/bench/
# update-delta/mirror.sh) into DIR/<hash-name>, offline.
#   unpack.sh MIRROR DIR < paths.txt
set -euo pipefail
mirror=$1 dir=$2
mkdir -p "$dir"
one() {
  local mirror=$1 dir=$2 p=$3 b h url
  b=${p##*/}; h=${b%%-*}
  [ -e "$dir/$b" ] && return
  url=$(sed -n 's/^URL: //p' "$mirror/$h.narinfo")
  case $url in
    *.zst) zstd -dcq "$mirror/$url" ;;
    *.xz) xz -dc "$mirror/$url" ;;
    *) cat "$mirror/$url" ;;
  esac | nix-store --restore "$dir/$b.tmp" && mv "$dir/$b.tmp" "$dir/$b"
}
export -f one
tr '\n' '\0' | xargs -0 -P "${JOBS:-12}" -I{} bash -c 'one "$1" "$2" "$3"' _ "$mirror" "$dir" {}
