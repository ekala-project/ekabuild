#!/usr/bin/env bash
# Interop with ekapkgs-serve (docs/m4-design.md §9 item 6, WP7).
#
# A real closure from this machine's /nix/store (default: the closure of
# the `zstd` on PATH) is uploaded to an ekapkgs-serve built from the WP8
# branch (`ekacas-backend`), then read back by every client:
#
#   1. castore backend (today's ekapkgs-serve): stock `nix copy --from`;
#      ekabuildd substitutes it as a stock cache (NARs);
#   2. `ekapkgs-serve migrate-castore` of that cache, restarted on the
#      ekacas backend: ekabuildd substitutes the closure **object by
#      object** (CAS counters > 0, no NAR fallback), with
#      `cas-substitution = false` as NARs, and stock `nix copy --from`
#      still works against the same server;
#   3. `ekabuild push` to it is expected to fail: the ekacas backend has no
#      push endpoints yet (concern 114 (a)).
#
# Not covered: the old ekapkgs client's chunked pull falling back to NARs
# (needs an ekapkgs client build from before WP8; the WP8 integration test
# `test_ekacas_deprecates_chunk_rpcs` covers the server side).
#
# Usage: ekapkgs.sh [--keep] [--work DIR] [SEED_PATH]
# Environment: EKAPKGS_SERVE (binary; else built offline from $EKAPKGS_SRC,
# default /tmp/ekapkgs-wp8, with cargo), EKABUILDD, EKABUILD, NIX_BIN.
# Needs curl, jq.
set -euo pipefail

: "${EKABUILDD:?}" "${EKABUILD:?}" "${NIX_BIN:?}"
keep=
work=
seed=
while [ $# -gt 0 ]; do
  case $1 in
    --keep) keep=1; shift ;;
    --work) work=$2; shift 2 ;;
    -*) echo "usage: ekapkgs.sh [--keep] [--work DIR] [SEED_PATH]" >&2; exit 2 ;;
    *) seed=$1; shift ;;
  esac
done
if [ -z "${EKAPKGS_SERVE:-}" ]; then
  src=${EKAPKGS_SRC:-/tmp/ekapkgs-wp8}
  [ -d "$src" ] || { echo "no ekapkgs-cli checkout at $src (set EKAPKGS_SRC or EKAPKGS_SERVE)" >&2; exit 1; }
  (cd "$src" && cargo build --offline -q -p ekapkgs-serve)
  EKAPKGS_SERVE=$src/target/debug/ekapkgs-serve
fi
[ -n "$seed" ] || seed=$(dirname "$(dirname "$(readlink -f "$(command -v zstd)")")")
seed=$(readlink -f "$seed")

[ -n "$work" ] || work=$(mktemp -d /tmp/ekb-interop.XXXXXX)
mkdir -p "$work"
work=$(cd "$work" && pwd)
pids=()
cleanup() {
  for p in "${pids[@]}"; do kill "$p" 2>/dev/null || true; done
  wait 2>/dev/null || true
  if [ -z "$keep" ]; then chmod -R u+w "$work" 2>/dev/null || true; rm -rf "$work"; fi
}
trap cleanup EXIT
pass=0
fail=0
ok() { echo "PASS: $*"; pass=$((pass + 1)); }
bad() { echo "FAIL: $*"; fail=$((fail + 1)); }
nixc() { "$NIX_BIN/nix" --extra-experimental-features nix-command "$@"; }

# --- the seed closure -----------------------------------------------------
mapfile -t closure < <("$NIX_BIN/nix-store" -qR "$seed")
echo "seed: $seed (${#closure[@]} paths)"
nixc key generate-secret --key-name interop-1 > "$work/key.sec"
pub=$(nixc key convert-secret-to-public < "$work/key.sec")
token=interop-token-$$

# start_serve BACKEND DIR
start_serve() {
  local backend=$1 dir=$2
  mkdir -p "$dir"
  cat > "$work/serve-$backend.toml" <<EOF
[server]
bind = "127.0.0.1:0"

[storage]
backend = "$backend"
path = "$dir"

[signing]
secret_key_file = "$work/key.sec"

[auth]
write_tokens = ["$token"]
EOF
  rm -f "$work/port"
  EKAPKGS_PORT_FILE=$work/port "$EKAPKGS_SERVE" --config "$work/serve-$backend.toml" \
    --bind 127.0.0.1:0 > "$work/serve-$backend.log" 2>&1 &
  serve_pid=$!
  pids+=("$serve_pid")
  local t=0
  while [ ! -s "$work/port" ]; do
    t=$((t + 1)); [ $t -lt 600 ] || { cat "$work/serve-$backend.log" >&2; exit 1; }
    sleep 0.05
  done
  url=http://127.0.0.1:$(cat "$work/port")
}
stop_serve() { kill "$serve_pid" 2>/dev/null || true; wait "$serve_pid" 2>/dev/null || true; }

upload() {
  local p hp nar refs
  for p in "${closure[@]}"; do
    hp=${p#/nix/store/}; hp=${hp%%-*}
    nar=$work/upload.nar
    "$NIX_BIN/nix-store" --dump "$p" > "$nar"
    refs=$("$NIX_BIN/nix-store" -q --references "$p" | sed 's|^/nix/store/||' | tr '\n' ' ' | sed 's/ $//')
    {
      echo "StorePath: $p"
      echo "URL: nar/$hp.nar"
      echo "Compression: none"
      echo "NarHash: $("$NIX_BIN/nix-store" -q --hash "$p")"
      echo "NarSize: $(stat -c %s "$nar")"
      [ -z "$refs" ] || echo "References: $refs"
    } > "$work/upload.narinfo"
    curl -fsS -X PUT -H "Authorization: Bearer $token" --data-binary "@$nar" "$url/nar/$hp.nar" > /dev/null
    curl -fsS -X PUT -H "Authorization: Bearer $token" --data-binary "@$work/upload.narinfo" \
      "$url/$hp.narinfo" > /dev/null
  done
  rm -f "$work/upload.nar"
}

# stock_copy NAME: `nix copy --from` the server into a fresh chroot store
# and compare narHashes with this machine's.
stock_copy() {
  local s=$work/stock-$1
  if nixc copy --no-check-sigs --from "$url" --to "local?root=$s" "$seed" 2> "$work/copy-$1.log" \
    && nixc copy --from "$url" --to "local?root=$s-signed" \
      --option trusted-public-keys "$pub" "$seed" 2>> "$work/copy-$1.log"; then
    local h1 h2
    h1=$("$NIX_BIN/nix-store" --store "local?root=$s-signed" -q --hash "$seed")
    h2=$("$NIX_BIN/nix-store" -q --hash "$seed")
    if [ "$h1" = "$h2" ]; then ok "$1: stock nix copy --from (signed by the server)"; else bad "$1: narHash $h1 != $h2"; fi
  else
    bad "$1: stock nix copy --from"; tail -5 "$work/copy-$1.log"
  fi
  chmod -R u+w "$s" "$s-signed" 2>/dev/null || true
  rm -rf "$s" "$s-signed"
}

# ekabuildd NAME EXTRA_CONF: a relocated ekabuildd realises the seed from
# the server; echoes its CAS counters.
ekabuildd_realise() {
  local name=$1 extra=$2 d=$work/daemon-$1
  mkdir -p "$d/var/nix" "$d/var/log/nix" "$d/etc" "$d/chroot"
  printf 'substituters = %s\ntrusted-public-keys = %s\ncas-min-free = 0\n%s\n' "$url" "$pub" "$extra" \
    > "$d/etc/nix.conf"
  env -i PATH=/usr/bin:/bin HOME="$d" NIX_STORE_DIR=/nix/store NIX_STATE_DIR="$d/var/nix" \
    NIX_LOG_DIR="$d/var/log/nix" NIX_CONF_DIR="$d/etc" NIX_USER_CONF_FILES= \
    NIX_DAEMON_SOCKET_PATH="$d/socket" \
    "$EKABUILDD" --coexistence isolated --force-trusted --store "local?root=$d/chroot" \
    > "$d/daemon.log" 2>&1 &
  local pid=$!
  pids+=("$pid")
  while [ ! -S "$d/socket" ]; do sleep 0.05; done
  mkdir -p "$work/client-etc"
  echo "experimental-features = nix-command" > "$work/client-etc/nix.conf"
  local rc=0
  env NIX_CONF_DIR="$work/client-etc" NIX_USER_CONF_FILES= HOME="$work" NIX_REMOTE="unix://$d/socket" \
    "$NIX_BIN/nix-store" -r "$seed" > /dev/null 2> "$d/client.log" || rc=$?
  local verify=1
  if [ $rc -eq 0 ]; then
    local p
    for p in "${closure[@]}"; do
      local a b
      a=$(env NIX_CONF_DIR="$work/client-etc" NIX_USER_CONF_FILES= HOME="$work" NIX_REMOTE="unix://$d/socket" \
        "$NIX_BIN/nix-store" -q --hash "$p")
      b=$("$NIX_BIN/nix-store" -q --hash "$p")
      [ "$a" = "$b" ] || verify=0
    done
    [ "$(diff -r "$d/chroot$seed" "$seed" > /dev/null 2>&1; echo $?)" = 0 ] || verify=0
  fi
  sleep 1.1
  kill "$pid"; wait "$pid" 2>/dev/null || true
  counters=$(cat "$d/chroot/nix/var/nix/ekabuild/cas/substitution" 2>/dev/null || echo none)
  realise_rc=$rc
  realise_verified=$verify
  chmod -R u+w "$d" 2>/dev/null || true
  [ -n "$keep" ] || rm -rf "$d"
}

# --- 1. castore backend ---------------------------------------------------
start_serve castore "$work/cache"
upload
ok "castore: uploaded ${#closure[@]} paths"
stock_copy castore
ekabuildd_realise castore-nar ""
if [ "$realise_rc" = 0 ] && [ "$realise_verified" = 1 ]; then
  ok "castore: ekabuildd substitutes (stock cache; counters: $counters)"
else
  bad "castore: ekabuildd realise rc=$realise_rc verified=$realise_verified"
fi
stop_serve

# --- 2. migrate, then the ekacas backend ----------------------------------
if out=$("$EKAPKGS_SERVE" migrate-castore --from "$work/cache" --to "$work/cache" -j 4 2>&1); then
  ok "migrate-castore: $(grep -i migrated <<< "$out" | head -1)"
else
  bad "migrate-castore: $out"
fi
start_serve ekacas "$work/cache"
if curl -fsS "$url/nix-cache-info" | grep -q '^CASLayout: v1'; then
  ok "ekacas: nix-cache-info advertises CASLayout: v1"
else
  bad "ekacas: no CASLayout in nix-cache-info"
fi
stock_copy ekacas
ekabuildd_realise ekacas-cas ""
echo "  counters: $counters"
if [ "$realise_rc" = 0 ] && [ "$realise_verified" = 1 ]; then
  ok "ekacas: ekabuildd substitutes the closure from it"
else
  bad "ekacas: ekabuildd realise rc=$realise_rc verified=$realise_verified"
fi
if grep -Eq 'fetched [1-9][0-9]* records' <<< "$counters"; then
  ok "ekacas: substituted object by object"
else
  bad "ekacas: no CAS-substituted paths in the counters"
fi
ekabuildd_realise ekacas-nar "cas-substitution = false"
if [ "$realise_rc" = 0 ] && [ "$realise_verified" = 1 ]; then
  ok "ekacas: ekabuildd with cas-substitution = false substitutes NARs"
else
  bad "ekacas: cas-substitution = false realise rc=$realise_rc"
fi

stop_serve

# --- 3. push to an empty ekacas server (expected unsupported) -------------
start_serve ekacas "$work/cache-push"
echo "$token" > "$work/token"
if env XDG_CACHE_HOME="$work/push-home" NIX_DAEMON_SOCKET_PATH=/nix/var/nix/daemon-socket/socket \
  "$EKABUILD" push --to "$url" --token-file "$work/token" "$seed" > "$work/push.log" 2>&1; then
  ok "ekabuild push to ekapkgs-serve works (concern 114 (a) can be closed)"
else
  echo "XFAIL: ekabuild push to ekapkgs-serve: no push endpoints yet (concern 114 (a)): $(tail -1 "$work/push.log")"
fi
stop_serve

echo "interop: $pass passed, $fail failed"
[ "$fail" = 0 ]
