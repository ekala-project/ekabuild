#!/usr/bin/env bash
# The update-delta benchmark (docs/m4-design.md §1, §6.3, WP7 and WP9; the
# M4a and M4b gates of research/README.md Decision 30).
#
# For each scenario (generation A -> generation B):
#
#   1. a fresh client ekabuildd (relocated store, logical /nix/store) with
#      one substituter: a CAS cache served by `ekabuild-bench-serve`, which
#      counts the HTTP body bytes and requests it sends per class
#      (narinfo, manifest, listing, pack, NAR, info);
#   2. realise A's roots from the cache (a cold closure, measured too);
#   3. reset the counters, realise B's roots: **the bytes of the update**;
#   4. rollback (Decision 31, §6.3): root B, `nix-store --gc` (A \ B goes
#      to the cold tier), realise A again with the substituter still
#      configured: bytes (must be 0) and wall time.
#
# compared with stock Nix (the narinfo `FileSize` of B \ A as served by
# cache.nixos.org, i.e. what `nix-daemon` downloads today) and with the
# `dedup-measure` cdc16 prediction (research/experiments/dedup-results.md).
#
# Scenarios (research/experiments/results/bump-channel/, revisions.txt):
#   daily    R-1d -> R0    nixos-unstable, 6 new paths
#   daily-b  R-2d -> R-1d  23 new paths
#   weekly   R-7d -> R0    764 new paths (a glibc mass rebuild)
#   e1       system-32 -> system-33 of the author's machine (results/g32.txt,
#            new33.txt): a real NixOS system update, 96 new paths
#
# Fixtures (built once, then reused offline; under $BENCH_FIXTURE, default
# ~/.cache/ekabuild-bench):
#   nixos-mirror/   the channel closures' narinfos and NARs from
#                   cache.nixos.org, byte for byte (network, ~3.8 GiB)
#   channel/        a CAS cache: a fixture ekabuildd substitutes R-7d,
#                   R-2d, R-1d, R0 from the mirror and `ekabuild push
#                   --no-nar` publishes each in turn (in date order)
#   channel-delta/  the same, with byte deltas (M4b): each revision is
#                   pushed with `--delta-base` naming the roots of every
#                   earlier one, so a client on any earlier revision finds
#                   deltas from the files it has
#   e1/             the same for system-32 then system-33, pushed straight
#                   from this machine's /nix/store (its nix-daemon answers
#                   the metadata); e1/stock.tsv holds the stock size of each
#                   new path (cache.nixos.org FileSize, or the NAR at zstd -19
#                   for paths built locally)
#   e1-delta/       the same, system-33 pushed with `--delta-base` system-32
#   channel-v2/, e1-v2/   M7c: as channel-delta/ and e1-delta/, pushed with
#                   `--manifest-version 2` (ekm.v1 and ekm.v2 manifests,
#                   ekm.v2 also relative to each base generation's package)
#                   and delta packs grouped per base generation (one
#                   `--delta-base R1,R2,...` per earlier revision)
#   key.sec/.pub    the publisher key (Sig + CASSig)
#
# Usage:
#   bench.sh [--scenarios daily,daily-b,weekly,e1] [--work DIR] [--keep]
#            [--no-rollback] [--rollback-runs N] [--json FILE] [--no-deltas]
#            [--profile DIR] [--nar-baseline] [--no-update] [--manifest-v1]
#
# --profile DIR   `perf record` the client daemon (needs `perf`, or $PERF)
#                 while it realises A (the cold closure) and during the first
#                 rollback round; flat reports per symbol and per thread name
#                 go to DIR/<scenario>-{cold,rollback}.txt (docs/m7-design.md
#                 §4, WP11).
# --nar-baseline  throughput mode: before the CAS run, a fresh daemon
#                 realises A as NARs from the mirror (served over loopback
#                 by the same server), the stock path on the same fixture;
#                 reported as `nar_a_time_s` beside the CAS `a_time_s`.
# --no-update     skip realising B (cold closure and rollback only).
# --manifest-v1   the M4b caches (ekm.v1 only, delta packs not grouped per
#                 generation) instead of the M7c ones.
#
# By default the caches carry byte deltas and the M4b targets apply
# (docs/m4-design.md §1, D1: weekly and E1 >= 5x, daily >= 2x); with
# --no-deltas, the M4a caches and targets.
#
# Tools (environment): EKABUILDD, EKABUILD (the `ekabuild` CLI),
# BENCH_SERVE (`ekabuild-bench-serve`), NIX_BIN (a nix client's bin dir),
# BENCH_DATA (research/experiments/results), BENCH_SCRIPTS (this dir).
# Needs curl, jq, zstd. Disk: ~25 GiB peak for the fixture daemon and the
# weekly client (both removed), plus ~10 GiB of fixtures kept.
set -euo pipefail

here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
: "${EKABUILDD:?}" "${EKABUILD:?}" "${BENCH_SERVE:?}" "${NIX_BIN:?}"
data=${BENCH_DATA:-$here/../../../research/experiments/results}
scripts=${BENCH_SCRIPTS:-$here}
fixture=${BENCH_FIXTURE:-${XDG_CACHE_HOME:-$HOME/.cache}/ekabuild-bench}
cache_nixos_key='cache.nixos.org-1:6NCHdD59X431o0gWypbMrAURkbJ16ZPMQFGspcDShjY='

scenarios=daily,daily-b,weekly,e1
work=
keep=
rollback=1
rollback_runs=3
json_out=
deltas=1
profile_dir=
nar_baseline=
update=1
manifest_v2=1
while [ $# -gt 0 ]; do
  case $1 in
    --scenarios) scenarios=$2; shift 2 ;;
    --work) work=$2; shift 2 ;;
    --keep) keep=1; shift ;;
    --no-rollback) rollback=; shift ;;
    --rollback-runs) rollback_runs=$2; shift 2 ;;
    --json) json_out=$2; shift 2 ;;
    --no-deltas) deltas=; shift ;;
    --profile) profile_dir=$2; shift 2 ;;
    --nar-baseline) nar_baseline=1; shift ;;
    --no-update) update=; shift ;;
    --manifest-v1) manifest_v2=; shift ;;
    *) echo "usage: bench.sh [--scenarios LIST] [--work DIR] [--keep] [--no-rollback] [--rollback-runs N] [--json FILE] [--no-deltas] [--profile DIR] [--nar-baseline] [--no-update] [--manifest-v1]" >&2; exit 2 ;;
  esac
done

[ -n "$work" ] || work=$(mktemp -d /tmp/ekb-update-delta.XXXXXX)
mkdir -p "$work" "$fixture"
work=$(cd "$work" && pwd)
pids=()
cleanup() {
  for p in "${pids[@]}"; do kill "$p" 2>/dev/null || true; done
  wait 2>/dev/null || true
  if [ -z "$keep" ]; then
    chmod -R u+w "$work" 2>/dev/null || true
    rm -rf "$work"
  fi
}
trap cleanup EXIT

if [ -n "$profile_dir" ]; then
  mkdir -p "$profile_dir"
  profile_dir=$(cd "$profile_dir" && pwd)
  : "${PERF:=$(command -v perf || true)}"
  [ -n "$PERF" ] || { echo "--profile needs perf (or \$PERF)" >&2; exit 2; }
fi
# perf_start NAME PID / perf_stop NAME: a flat profile of the daemon.
perf_pid=
perf_start() {
  [ -n "$profile_dir" ] || return 0
  "$PERF" record -q -F "${PERF_FREQ:-499}" ${PERF_CALLERS:+--call-graph dwarf,16384} -p "$2" -o "$work/perf-$1.data" 2> "$work/perf-$1.log" &
  perf_pid=$!
  sleep 0.5
}
perf_stop() {
  [ -n "$profile_dir" ] && [ -n "$perf_pid" ] || return 0
  kill -INT "$perf_pid" 2>/dev/null || true
  wait "$perf_pid" 2>/dev/null || true
  perf_pid=
  # (head closes the pipes early: no pipefail here.)
  (
    set +o pipefail
    echo "## by thread name"
    "$PERF" report -i "$work/perf-$1.data" --stdio --sort comm 2>/dev/null | grep -v '^#' | grep -v '^$' | head -20
    echo "## by symbol"
    "$PERF" report -i "$work/perf-$1.data" --stdio --sort sym 2>/dev/null | grep -v '^#' | grep -v '^$' | head -60
    echo "## by thread name, symbol"
    "$PERF" report -i "$work/perf-$1.data" --stdio --sort comm,sym 2>/dev/null | grep -v '^#' | grep -v '^$' | head -60
    if [ -n "${PERF_CALLERS:-}" ]; then
      echo "## callers of the top symbols"
      "$PERF" report -i "$work/perf-$1.data" --stdio --no-children -G --percent-limit 3 2>/dev/null | grep -v '^$' | head -400
    fi
  ) > "$profile_dir/$1.txt" || true
  rm -f "$work/perf-$1.data"
}

log() { echo "[$(date +%T)] $*" >&2; }
now() { date +%s.%N; }
# CPU seconds (user + system) used so far by process $1.
cpu_s() { awk -v hz="$(getconf CLK_TCK)" '{ printf "%.2f", ($14 + $15) / hz }' "/proc/$1/stat"; }
mib() { awk -v b="$1" 'BEGIN { printf "%.1f", b / 1048576 }'; }

# The client configuration (C++ nix): nothing set, so the daemon's own
# settings apply.
mkdir -p "$work/client-etc" "$work/home"
echo "experimental-features = nix-command" > "$work/client-etc/nix.conf"
client() {
  local sock=$1; shift
  env NIX_CONF_DIR="$work/client-etc" NIX_USER_CONF_FILES= HOME="$work/home" \
    XDG_CACHE_HOME="$work/home/.cache" NIX_REMOTE="unix://$sock" \
    "$NIX_BIN/$@"
}

# start_daemon DIR CONF: a relocated ekabuildd (logical /nix/store, store
# and state under DIR/chroot), as crates/ekabuild-cli/tests/common does.
start_daemon() {
  local d=$1 conf=$2
  mkdir -p "$d/var/nix" "$d/var/log/nix/drvs" "$d/etc" "$d/chroot"
  printf '%s\n' "$conf" > "$d/etc/nix.conf"
  env -i PATH=/usr/bin:/bin HOME="$d" NIX_STORE_DIR=/nix/store \
    NIX_STATE_DIR="$d/var/nix" NIX_LOG_DIR="$d/var/log/nix" NIX_CONF_DIR="$d/etc" \
    NIX_USER_CONF_FILES= NIX_DAEMON_SOCKET_PATH="$d/socket" \
    EKABUILD_LOG="${BENCH_LOG:-warn}" \
    "$EKABUILDD" --coexistence isolated --force-trusted --store "local?root=$d/chroot" \
    > "$d/daemon.log" 2>&1 &
  echo $! > "$d/pid"
  pids+=("$!")
  local t=0
  while [ ! -S "$d/socket" ]; do
    kill -0 "$(cat "$d/pid")" 2>/dev/null || { cat "$d/daemon.log" >&2; echo "daemon died" >&2; exit 1; }
    t=$((t + 1)); [ $t -lt 600 ] || { echo "no socket" >&2; exit 1; }
    sleep 0.05
  done
}
stop_daemon() {
  local d=$1
  kill "$(cat "$d/pid")" 2>/dev/null || true
  while kill -0 "$(cat "$d/pid")" 2>/dev/null; do sleep 0.1; done
}
remove_dir() {
  chmod -R u+w "$1" 2>/dev/null || true
  rm -rf "$1"
}

# --- fixtures -------------------------------------------------------------

publisher_key() {
  if [ ! -s "$fixture/key.sec" ]; then
    "$NIX_BIN/nix" --extra-experimental-features nix-command key generate-secret \
      --key-name ekabuild-bench-1 > "$fixture/key.sec.tmp"
    mv "$fixture/key.sec.tmp" "$fixture/key.sec"
  fi
  "$NIX_BIN/nix" --extra-experimental-features nix-command key convert-secret-to-public \
    < "$fixture/key.sec"
}

# The fixture caches of this run (M4b: with deltas; M7c: and ekm.v2).
channel_name=channel e1_name=e1 manifest_args=(--manifest-version 1)
[ -z "$deltas" ] || { channel_name=channel-delta e1_name=e1-delta; }
if [ -n "$deltas" ] && [ -n "$manifest_v2" ]; then
  channel_name=channel-v2 e1_name=e1-v2 manifest_args=(--manifest-version 2)
fi

channel_fixture() {
  local cache=$fixture/$channel_name
  [ -e "$cache/.complete" ] && return 0
  log "channel fixture: mirroring the closures from cache.nixos.org"
  cat "$data"/bump-channel/paths-{r7d,r2d,r1d,r0}.txt | "$scripts/mirror.sh" "$fixture/nixos-mirror"
  publisher_key > /dev/null
  local d=$work/fixture-daemon
  start_daemon "$d" "substituters = file://$fixture/nixos-mirror
trusted-public-keys = $cache_nixos_key
cas-min-free = 0"
  mkdir -p "$fixture/push-home"
  local delta_args=() r
  for rev in r7d r2d r1d r0; do
    log "channel fixture: realising $rev"
    # shellcheck disable=SC2046
    client "$d/socket" nix-store -r $(cat "$data/bump-channel/roots-$rev.txt") > /dev/null
    log "channel fixture: pushing $rev${delta_args[*]:+ with deltas from the earlier revisions}"
    # shellcheck disable=SC2046
    env XDG_CACHE_HOME="$fixture/push-home" NIX_STORE_DIR=/nix/store \
      NIX_DAEMON_SOCKET_PATH="$d/socket" TMPDIR="$work" \
      "$EKABUILD" push --to "file://$cache" --key "$fixture/key.sec" --no-nar \
      --store-root "$d/chroot" "${manifest_args[@]}" "${delta_args[@]}" \
      $(cat "$data/bump-channel/roots-$rev.txt") 2>&1 | tail -2 >&2
    if [ -n "$deltas" ] && [ -n "$manifest_v2" ]; then
      # One generation per revision (M7c: delta packs per generation).
      delta_args+=(--delta-base "$(paste -sd, "$data/bump-channel/roots-$rev.txt")")
    elif [ -n "$deltas" ]; then
      while read -r r; do delta_args+=(--delta-base "$r"); done < "$data/bump-channel/roots-$rev.txt"
    fi
  done
  stop_daemon "$d"
  remove_dir "$d"
  touch "$cache/.complete"
}

# E1: system-32 -> system-33 of this machine.
e1_roots() {
  local gen=$1
  if [ -n "${BENCH_E1_PROFILES:-}" ]; then
    readlink -f "$BENCH_E1_PROFILES/system-$gen-link"
  else
    readlink -f "/nix/var/nix/profiles/system-$gen-link"
  fi
}

e1_fixture() {
  local cache=$fixture/$e1_name
  [ -e "$cache/.complete" ] && return 0
  local a b
  a=$(e1_roots 32) b=$(e1_roots 33)
  if [ ! -e "$a" ] || [ ! -e "$b" ]; then
    echo "e1: needs the system-32/33 generations of this machine (results/g32.txt); skip it with --scenarios" >&2
    exit 1
  fi
  publisher_key > /dev/null
  mkdir -p "$cache" "$fixture/push-home"
  # A path modified on disk since it was registered cannot be published
  # (push re-checks every narHash; this machine has one, see
  # docs/m1-results.md). B is then B's closure without the modified new
  # paths and their referrers (for system-33: system-units, etc and the
  # toplevel); the tops of the rest are B's roots.
  "$NIX_BIN/nix-store" -qR "$a" | sort > "$cache/closure-a.txt"
  "$NIX_BIN/nix-store" -qR "$b" | sort > "$cache/closure-b.txt"
  : > "$cache/excluded.txt"
  local p
  while read -r p; do
    if ! "$NIX_BIN/nix-store" --verify-path "$p" 2> /dev/null; then
      log "e1 fixture: $p was modified on disk; excluding it and its referrers"
      "$NIX_BIN/nix-store" -q --referrers-closure "$p" >> "$cache/excluded.txt"
    fi
  done < <(comm -13 "$cache/closure-a.txt" "$cache/closure-b.txt")
  sort -u -o "$cache/excluded.txt" "$cache/excluded.txt"
  echo "$a" > "$cache/roots-a.txt"
  if [ -s "$cache/excluded.txt" ]; then
    # The tops of what remains: paths no other remaining path refers to.
    comm -23 "$cache/closure-b.txt" "$cache/excluded.txt" > "$cache/set-b.txt"
    xargs -d '\n' "$NIX_BIN/nix-store" -q --references < "$cache/set-b.txt" | sort -u \
      | comm -23 "$cache/set-b.txt" - > "$cache/roots-b.txt"
  else
    echo "$b" > "$cache/roots-b.txt"
  fi
  log "e1 fixture: pushing system-32 ($a) from /nix/store"
  env XDG_CACHE_HOME="$fixture/push-home" NIX_STORE_DIR=/nix/store \
    NIX_DAEMON_SOCKET_PATH=/nix/var/nix/daemon-socket/socket TMPDIR="$work" \
    "$EKABUILD" push --to "file://$cache" --key "$fixture/key.sec" --no-nar \
    "${manifest_args[@]}" "$a" 2>&1 | tail -1 >&2
  log "e1 fixture: pushing system-33 ($b, $(wc -l < "$cache/excluded.txt") paths excluded)"
  local delta_args=()
  [ -z "$deltas" ] || delta_args=(--delta-base "$a")
  # shellcheck disable=SC2046
  env XDG_CACHE_HOME="$fixture/push-home" NIX_STORE_DIR=/nix/store \
    NIX_DAEMON_SOCKET_PATH=/nix/var/nix/daemon-socket/socket TMPDIR="$work" \
    "$EKABUILD" push --to "file://$cache" --key "$fixture/key.sec" --no-nar \
    "${manifest_args[@]}" "${delta_args[@]}" $(cat "$cache/roots-b.txt") 2>&1 | tail -2 >&2
  # Stock: what nix-daemon would download for B \ A.
  log "e1 fixture: stock sizes of the new paths"
  "$NIX_BIN/nix-store" -qR $(cat "$cache/roots-b.txt") | sort \
    | comm -13 "$cache/closure-a.txt" - > "$cache/new.txt"
  : > "$cache/stock.tsv.tmp"
  # The same new paths as the M4a fixture's: reuse its stock sizes.
  local prev
  for prev in e1 e1-delta; do
    if [ "$cache" != "$fixture/$prev" ] && [ -s "$fixture/$prev/stock.tsv" ] \
      && [ ! -s "$cache/stock.tsv.tmp" ] \
      && cmp -s <(cut -f1 "$fixture/$prev/stock.tsv") "$cache/new.txt"; then
      cp "$fixture/$prev/stock.tsv" "$cache/stock.tsv.tmp"
    fi
  done
  [ -s "$cache/stock.tsv.tmp" ] || while read -r p; do
    local hp=${p#/nix/store/}; hp=${hp%%-*}
    local size src
    if size=$(curl -fsS "https://cache.nixos.org/$hp.narinfo" 2>/dev/null | sed -n 's/^FileSize: //p') \
      && [ -n "$size" ]; then
      src=cache.nixos.org
    else
      size=$("$NIX_BIN/nix-store" --dump "$p" | zstd -19 -T0 -q -c | wc -c)
      src=zstd-19
    fi
    printf '%s\t%s\t%s\n' "$p" "$size" "$src" >> "$cache/stock.tsv.tmp"
  done < "$cache/new.txt"
  mv "$cache/stock.tsv.tmp" "$cache/stock.tsv"
  touch "$cache/.complete"
}

# --- scenarios ------------------------------------------------------------

# name cache A-roots-file B-roots-file prediction-MiB min-ratio rollback-budget-s
# (min-ratio: the M4a target; with deltas, the M4b one of D1 replaces it).
scenario_def() {
  if [ -n "$deltas" ]; then
    scenario_def_m4a "$1" | awk -v r="$(m4b_ratio "$1")" -v ch="$channel_name" -v e1="$e1_name" \
      '{ $1 = ($1 == "channel" ? ch : e1); $5 = r; print }'
  else
    scenario_def_m4a "$1"
  fi
}
m4b_ratio() {
  case $1 in daily|daily-b) echo 2.0 ;; *) echo 5.0 ;; esac
}
scenario_def_m4a() {
  local c=$data/bump-channel
  case $1 in
    # Predictions: dedup-results.md "Channel bumps", cdc16 per-object zstd
    # delta (results/bump-channel/deltas.txt) and "Update deltas" E1
    # (results/delta.txt: unique(g32 ∪ new33) − unique(g32), cdc16 zstd).
    daily) echo "channel $c/roots-r1d.txt $c/roots-r0.txt 90.9 1.3 2" ;;
    daily-b) echo "channel $c/roots-r2d.txt $c/roots-r1d.txt 110.5 1.3 2" ;;
    weekly) echo "channel $c/roots-r7d.txt $c/roots-r0.txt 855.0 2.0 35" ;;
    e1) echo "e1 $fixture/$e1_name/roots-a.txt $fixture/$e1_name/roots-b.txt 31.0 5.0 2" ;;
    *) echo "unknown scenario $1" >&2; exit 2 ;;
  esac
}

# Stock bytes of B \ A for a channel pair: the mirrored narinfos' FileSize.
channel_stock() {
  local a=$1 b=$2 sum=0 n=0
  while read -r p; do
    local hp=${p#/nix/store/}; hp=${hp%%-*}
    local s; s=$(sed -n 's/^FileSize: //p' "$fixture/nixos-mirror/$hp.narinfo")
    sum=$((sum + s)); n=$((n + 1))
  done < <(comm -13 <(sort "$a") <(sort "$b"))
  echo "$n $sum"
}

# serve NAME: start (once) a counting server for the cache $fixture/NAME;
# sets $url. Not to be called in a subshell (it records the server).
declare -A servers
serve() {
  local name=$1
  if [ -z "${servers[$name]:-}" ]; then
    rm -f "$work/serve-$name.url"
    "$BENCH_SERVE" --root "$fixture/$name" --addr-file "$work/serve-$name.url.tmp" \
      > "$work/serve-$name.log" 2>&1 &
    pids+=("$!")
    while ! grep -q '^http' "$work/serve-$name.url.tmp" 2>/dev/null; do sleep 0.05; done
    servers[$name]=$(cat "$work/serve-$name.url.tmp")
  fi
  url=${servers[$name]}
}
reset_stats() { curl -fsS -X POST "$1/_reset" > /dev/null; }
stats() { curl -fsS "$1/_stats"; }

results=()

run_scenario() {
  local name=$1 cachename aroots broots pred minratio budget
  read -r cachename aroots broots pred minratio budget < <(scenario_def "$name")
  local url
  serve "$cachename"
  local pub; pub=$(publisher_key)
  local d=$work/client-$name
  log "$name: client daemon (substituters = $url)"
  start_daemon "$d" "substituters = $url
trusted-public-keys = $pub $cache_nixos_key
cas-min-free = 0"

  # Stock bytes and the new paths.
  local stock_n stock_bytes
  if [ "$cachename" = "$channel_name" ]; then
    local ca cb
    case $name in
      daily) ca=r1d cb=r0 ;; daily-b) ca=r2d cb=r1d ;; weekly) ca=r7d cb=r0 ;;
    esac
    read -r stock_n stock_bytes < <(channel_stock "$data/bump-channel/paths-$ca.txt" "$data/bump-channel/paths-$cb.txt")
  else
    stock_n=$(wc -l < "$fixture/$e1_name/stock.tsv")
    stock_bytes=$(awk -F'\t' '{ s += $2 } END { print s + 0 }' "$fixture/$e1_name/stock.tsv")
  fi

  local t0 t1
  local nar_a_time=null nar_a_cpu=null
  if [ -n "$nar_baseline" ] && [ "$cachename" = "$channel_name" ]; then
    # The stock path on the same fixture: NARs from the mirror, over the
    # same loopback server.
    local nurl
    serve nixos-mirror; nurl=$url
    serve "$cachename"
    local nd=$work/nar-$name
    log "$name: NAR baseline: realising A from the mirror"
    start_daemon "$nd" "substituters = $nurl
trusted-public-keys = $cache_nixos_key
cas-min-free = 0"
    t0=$(now)
    # shellcheck disable=SC2046
    client "$nd/socket" nix-store -r $(cat "$aroots") > /dev/null
    t1=$(now)
    nar_a_cpu=$(cpu_s "$(cat "$nd/pid")")
    nar_a_time=$(awk -v a="$t0" -v b="$t1" 'BEGIN { printf "%.2f", b - a }')
    stop_daemon "$nd"
    remove_dir "$nd"
    sync
  fi

  reset_stats "$url"
  log "$name: realising A (cold closure)"
  local dpid0; dpid0=$(cat "$d/pid")
  perf_start "$name-cold" "$dpid0"
  t0=$(now)
  # shellcheck disable=SC2046
  client "$d/socket" nix-store -r $(cat "$aroots") > /dev/null
  t1=$(now)
  perf_stop "$name-cold"
  local a_cpu; a_cpu=$(cpu_s "$dpid0")
  local sa; sa=$(stats "$url")
  local a_time; a_time=$(awk -v a="$t0" -v b="$t1" 'BEGIN { printf "%.2f", b - a }')

  local sb='{"total":{"bytes":0,"requests":0,"not_found":0},"pack":{"bytes":0,"ranges":0},"nar":{"bytes":0,"requests":0},"manifest":{"bytes":0,"requests":0},"narinfo":{"bytes":0},"listing":{"bytes":0}}' b_time=null
  if [ -n "$update" ]; then
  reset_stats "$url"
  log "$name: realising B (the update)"
  t0=$(now)
  # shellcheck disable=SC2046
  client "$d/socket" nix-store -r $(cat "$broots") > /dev/null
  t1=$(now)
  sb=$(stats "$url")
  b_time=$(awk -v a="$t0" -v b="$t1" 'BEGIN { printf "%.2f", b - a }')
  fi
  local counters_b
  counters_b=$(cat "$d/chroot/nix/var/nix/ekabuild/cas/substitution" 2>/dev/null || echo)

  local sr='null' r_time='null' r_times='null' r_cpus='null' gc_out=''
  if [ -n "$rollback" ]; then
    log "$name: rollback: root B, GC, realise A again"
    local roots=$d/chroot/nix/var/nix/gcroots/bench
    mkdir -p "$roots"
    local i=0
    while read -r p; do
      i=$((i + 1)); ln -sfn "$p" "$roots/b-$i"
    done < "$broots"
    # Each round: collect A \ B into the cold tier, flush unrelated dirty
    # data (the restore's own syncfs pair, one durable commit, would
    # otherwise also wait for whatever the machine wrote before, e.g. the
    # generations just realised), then realise A again. The median of the
    # rounds is reported; the bytes are those of every round together.
    local times=() cpus=() k c0 c1 dpid
    dpid=$(cat "$d/pid")
    reset_stats "$url"
    for ((k = 0; k < rollback_runs; k++)); do
      gc_out=$(client "$d/socket" nix-store --gc 2>&1 | tail -1)
      sync
      c0=$(cpu_s "$dpid")
      [ "$k" != 0 ] || perf_start "$name-rollback" "$dpid"
      t0=$(now)
      # shellcheck disable=SC2046
      client "$d/socket" nix-store -r $(cat "$aroots") > /dev/null
      t1=$(now)
      [ "$k" != 0 ] || perf_stop "$name-rollback"
      c1=$(cpu_s "$dpid")
      times+=("$(awk -v a="$t0" -v b="$t1" 'BEGIN { printf "%.2f", b - a }')")
      cpus+=("$(awk -v a="$c0" -v b="$c1" 'BEGIN { printf "%.2f", b - a }')")
    done
    sr=$(stats "$url")
    r_times=$(printf '%s\n' "${times[@]}" | jq -s -c .)
    r_cpus=$(printf '%s\n' "${cpus[@]}" | jq -s -c .)
    r_time=$(jq 'sort | .[length / 2 | floor]' <<< "$r_times")
  fi
  sleep 1.1 # the daemon writes its counters at most once per second
  local counters_end
  counters_end=$(cat "$d/chroot/nix/var/nix/ekabuild/cas/substitution" 2>/dev/null || echo)
  stop_daemon "$d"
  local fallback_lines
  fallback_lines=$(grep -ci 'fall.*back\|falling back' "$d/daemon.log" || true)
  [ -n "$keep" ] || remove_dir "$d"

  local r
  r=$(jq -n \
    --arg name "$name" --argjson deltas "$([ -n "$deltas" ] && echo true || echo false)" --argjson pred "$pred" --argjson minratio "$minratio" \
    --argjson budget "$budget" --argjson stock_n "$stock_n" --argjson stock "$stock_bytes" \
    --argjson a "$sa" --argjson b "$sb" --argjson r "$sr" \
    --argjson a_time "$a_time" --argjson b_time "$b_time" --argjson r_time "$r_time" \
    --argjson a_cpu "$a_cpu" --argjson nar_a_time "$nar_a_time" --argjson nar_a_cpu "$nar_a_cpu" \
    --argjson r_times "$r_times" --argjson r_cpus "$r_cpus" \
    --arg counters_b "$counters_b" --arg counters_end "$counters_end" --arg gc "$gc_out" \
    --argjson fallback_lines "$fallback_lines" \
    '{name: $name, deltas: $deltas, prediction_mib: $pred, min_ratio: $minratio, rollback_budget_s: $budget,
      stock_paths: $stock_n, stock_bytes: $stock,
      a: $a, a_time_s: $a_time, a_daemon_cpu_s: $a_cpu,
      nar_a_time_s: $nar_a_time, nar_a_daemon_cpu_s: $nar_a_cpu, b: $b, b_time_s: $b_time,
      rollback: $r, rollback_time_s: $r_time, rollback_times_s: $r_times,
      rollback_daemon_cpu_s: $r_cpus, gc: $gc,
      counters_after_b: $counters_b, counters_end: $counters_end,
      fallback_log_lines: $fallback_lines}
     | .cas_bytes = .b.total.bytes
     | .data_bytes = (.b.pack.bytes + .b.nar.bytes)
     | .meta_bytes = (.b.total.bytes - .data_bytes)
     | .ratio = (if .cas_bytes > 0 then .stock_bytes / .cas_bytes else null end)
     | .vs_prediction = (.data_bytes / (.prediction_mib * 1048576))
     | .meta_share = (if .cas_bytes > 0 then .meta_bytes / .cas_bytes else 0 end)
     | .gate = {
         ratio: (.ratio != null and .ratio >= .min_ratio),
         prediction: (.vs_prediction <= 1.10),
         metadata: (.meta_share <= 0.03),
         no_nar_fallback: (.b.nar.requests == 0),
         rollback_bytes: (if .rollback == null then null else .rollback.total.bytes == 0 end),
         rollback_time: (if .rollback == null then null else .rollback_time_s <= .rollback_budget_s end)
       }')
  results+=("$r")
  echo "$r" > "$work/result-$name.json"
  [ -z "$json_out" ] || printf '%s\n' "${results[@]}" | jq -s . > "$json_out"
  summarise "$r"
}

summarise() {
  jq -r '
    def mib: . / 1048576 | . * 10 | round / 10;
    "== \(.name)\(if .deltas then " (deltas)" else "" end): \(.stock_paths) new paths\n" +
    "  stock (FileSize)      \(.stock_bytes | mib) MiB\n" +
    "  cas transfer          \(.cas_bytes | mib) MiB  (pack \(.b.pack.bytes | mib), manifest \(.b.manifest.bytes | mib), narinfo \(.b.narinfo.bytes | mib), listing \(.b.listing.bytes | mib), nar \(.b.nar.bytes | mib))\n" +
    "  requests              \(.b.total.requests) (pack ranges \(.b.pack.ranges), manifests \(.b.manifest.requests), 404s \(.b.total.not_found))\n" +
    "  stock / cas           \((.ratio // 0) * 100 | round / 100)x  (gate >= \(.min_ratio)x: \(if .gate.ratio then "PASS" else "FAIL" end))\n" +
    "  data / prediction     \(.vs_prediction * 1000 | round / 1000)  (\(.prediction_mib) MiB; gate <= 1.10: \(if .gate.prediction then "PASS" else "FAIL" end))\n" +
    "  metadata share        \(.meta_share * 1000 | round / 10)%  (gate <= 3%: \(if .gate.metadata then "PASS" else "FAIL" end))\n" +
    "  wall time: A \(.a_time_s) s (\(.a.total.bytes | mib) MiB, daemon CPU \(.a_daemon_cpu_s) s), B \(.b_time_s) s\n" +
    (if .nar_a_time_s == null then "" else
    "  NAR baseline (A)      \(.nar_a_time_s) s (daemon CPU \(.nar_a_daemon_cpu_s) s); CAS / NAR \(.a_time_s / .nar_a_time_s * 100 | round / 100)x\n" end) +
    (if .rollback == null then "" else
    "  rollback              \(.rollback.total.bytes) bytes, \(.rollback.total.requests) requests, \(.rollback_time_s) s median of \(.rollback_times_s) (budget \(.rollback_budget_s) s: \(if .gate.rollback_bytes and .gate.rollback_time then "PASS" else "FAIL" end))\n" +
    "  rollback daemon CPU   \(.rollback_daemon_cpu_s) s\n" +
    "  gc                    \(.gc)\n" end) +
    "  daemon counters       \(.counters_end)"' <<< "$1"
}

IFS=, read -r -a list <<< "$scenarios"
for s in "${list[@]}"; do
  case $s in
    daily|daily-b|weekly) channel_fixture ;;
    e1) e1_fixture ;;
  esac
done
for s in "${list[@]}"; do
  run_scenario "$s"
done
log "done"
