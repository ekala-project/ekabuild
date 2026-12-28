#!/usr/bin/env bash
# M7a `bench-uid` (docs/m7-design.md §2.4): what per-build subuids cost.
#
# The local benchmark's workload (conformance/bench/bench.nix: a closure of
# `n` substituted paths, then `k` tiny sandboxed builds on it), with k = 200
# by default, through ekabuildd only, alternating per round between
# `build-uid-broker = single` and `subuid` (with `build-userns-spawn`: the
# daemon runs `newuidmap` itself at startup, as in rootless mode C). Prints
# every time, the medians and the median per-build overhead
# ((subuid - single) / k); the exit bar is ≤ 5 ms and ≤ 2 % of `bench`.
#
#   nix run .#bench-uid -- [--rounds N] [--work DIR] [--ekabuildd PATH] [--keep] [-n PATHS] [-k BUILDS]
#
# Needs `newuidmap`/`newgidmap`, a subordinate range for the current user in
# /etc/subuid and /etc/subgid, and no NoNewPrivileges (it refuses otherwise;
# it never edits /etc/subuid). Tools (environment) as bench.sh: NIX_BIN,
# EKABUILDD (ekabuild-sandbox must be next to it), BUSYBOX, SANDBOX_SHELL,
# BENCH_NIX.
set -euo pipefail

rounds=5
work=
keep=
n=4
k=200
while [ $# -gt 0 ]; do
  case $1 in
    --rounds) rounds=$2; shift 2 ;;
    --work) work=$2; shift 2 ;;
    --ekabuildd) EKABUILDD=$2; shift 2 ;;
    --keep) keep=1; shift ;;
    -n) n=$2; shift 2 ;;
    -k) k=$2; shift 2 ;;
    *) echo "usage: bench.sh [--rounds N] [--work DIR] [--ekabuildd PATH] [--keep] [-n PATHS] [-k BUILDS]" >&2; exit 2 ;;
  esac
done
: "${NIX_BIN:?}" "${EKABUILDD:?}" "${BUSYBOX:?}" "${SANDBOX_SHELL:?}" "${BENCH_NIX:?}"
if grep -q '^NoNewPrivs:[[:space:]]*1' /proc/self/status; then
  echo "bench-uid: this process has NoNewPrivileges; newuidmap cannot work" >&2
  exit 1
fi
me=$(id -un)
for f in /etc/subuid /etc/subgid; do
  grep -qE "^($me|$(id -u)):" "$f" || { echo "bench-uid: no range for $me in $f" >&2; exit 1; }
done
if [ -z "$work" ]; then
  work=$(mktemp -d /tmp/ekb-bench-uid.XXXXXX)
fi
mkdir -p "$work/etc" "$work/home"
work=$(cd "$work" && pwd)
cleanup() {
  if [ -z "$keep" ]; then
    chmod -R u+w "$work" 2>/dev/null || true
    rm -rf "$work"
  fi
}
trap cleanup EXIT

common="experimental-features = nix-command
substituters = file://$work/cache
require-sigs = false
build-users-group =
sandbox = true
sandbox-fallback = false
sandbox-paths = /bin/sh=$SANDBOX_SHELL
max-jobs = 4
cores = 1"
echo "$common" > "$work/etc/nix.conf"
for mode in single subuid; do
  mkdir -p "$work/etc-$mode"
  {
    echo "$common"
    echo "build-uid-broker = $mode"
    [ "$mode" = subuid ] && echo "build-userns-spawn = true"
  } > "$work/etc-$mode/nix.conf"
  # The ssh-ng localhost bypass runs this with the client's environment.
  cat > "$work/ekabuildd-$mode" <<SH
#!/bin/sh
NIX_CONF_DIR=$work/etc-$mode exec $EKABUILDD "\$@"
SH
  chmod +x "$work/ekabuildd-$mode"
done
export NIX_CONF_DIR=$work/etc NIX_USER_CONF_FILES= HOME=$work/home \
  XDG_CACHE_HOME=$work/home/.cache XDG_CONFIG_HOME=$work/home/.config \
  XDG_DATA_HOME=$work/home/.local/share XDG_STATE_HOME=$work/home/.local/state \
  NIX_REMOTE=$work/eval NIX_STATE_DIR=$work/state
export PATH=$NIX_BIN:$PATH
eargs=(--arg busybox "$BUSYBOX" --arg n "$n" --arg k "$k")
args=(-f "$BENCH_NIX" "${eargs[@]}")

if [ ! -e "$work/cache/nix-cache-info" ]; then
  echo "seeding the cache ($n paths)..." >&2
  closure=$(nix build --store "$work/seed" --substituters '' "${args[@]}" closure \
    --no-link --print-out-paths)
  nix copy --from "$work/seed" --to "file://$work/cache?compression=zstd" "$closure"
fi
nix-instantiate "$BENCH_NIX" "${eargs[@]}" -A closure -A smalls > /dev/null

time_one() {
  local mode=$1 root=$2 t0 t1
  [ -e "$root" ] && chmod -R u+w "$root" && rm -rf "$root"
  sync -f "$work"
  t0=$EPOCHREALTIME
  nix build --eval-store "$work/eval" \
    --store "ssh-ng://localhost?remote-program=$work/ekabuildd-$mode&remote-store=$root" \
    "${args[@]}" closure smalls --no-link > /dev/null
  t1=$EPOCHREALTIME
  awk -v a="$t0" -v b="$t1" 'BEGIN {printf "%.3f\n", b - a}'
}

declare -A times
for r in $(seq 1 "$rounds"); do
  # Alternate the order, so neither mode always runs on a warmer cache.
  if [ $((r % 2)) = 1 ]; then order="single subuid"; else order="subuid single"; fi
  for mode in $order; do
    t=$(time_one "$mode" "$work/r-$mode")
    echo "round $r $mode: $t s"
    times[$mode]="${times[$mode]:-} $t"
  done
done
median() { tr ' ' '\n' | grep . | sort -g | awk '{a[NR] = $1} END {print (NR % 2) ? a[(NR + 1) / 2] : (a[NR / 2] + a[NR / 2 + 1]) / 2}'; }
s=$(echo "${times[single]}" | median)
u=$(echo "${times[subuid]}" | median)
awk -v s="$s" -v u="$u" -v k="$k" -v n="$n" 'BEGIN {
  printf "median: single %.3f s, subuid %.3f s (%+.1f%%); per build %s (%d builds, %d substituted paths)\n",
    s, u, (u - s) * 100 / s, k ? sprintf("%+.2f ms", (u - s) * 1000 / k) : "n/a", k, n
}'
