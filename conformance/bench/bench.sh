#!/usr/bin/env bash
# Local benchmark (no VM, no network): the dogfood test's shape, offline.
#
# Each round times, for the C++ daemon of the pin and for ekabuildd in turn
# (each the ssh-ng `--stdio` remote side, localhost bypass, on a fresh
# relocated store with the logical store dir /nix/store):
#
#   nix build --eval-store <eval> --store 'ssh-ng://localhost?…' \
#     -f bench.nix closure smalls
#
# that is: copying the .drv closure, substituting `closure` (n paths, from a
# `file://` cache with zstd NARs, built once into a seed store first) and
# building `smalls` (k tiny sandboxed builds). Prints every time and the
# medians. The flake app `bench` fills in the tools:
#
#   nix run .#bench -- [--rounds N] [--work DIR] [--ekabuildd PATH] [--keep]
#
# Tools (environment): NIX_BIN (the pinned nix's bin), EKABUILDD, BUSYBOX (a
# busybox package with a static bin/busybox), SANDBOX_SHELL (static /bin/sh
# for both sandboxes), BENCH_NIX (bench.nix).
set -euo pipefail

rounds=3
work=
keep=
n=24
k=8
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
if [ -z "$work" ]; then
  work=$(mktemp -d /tmp/ekb-bench.XXXXXX)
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

# One configuration for the client and both remote daemons (the localhost
# bypass runs them with this environment). Nothing outside $work is used.
cat > "$work/etc/nix.conf" <<CONF
experimental-features = nix-command
substituters = file://$work/cache
require-sigs = false
build-users-group =
sandbox = true
sandbox-fallback = false
sandbox-paths = /bin/sh=$SANDBOX_SHELL
max-jobs = 4
cores = 1
CONF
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
  nix path-info --store "$work/seed" -rs "$closure" | awk '{s += $2} END {print NR " paths, " s / 1048576 " MiB" > "/dev/stderr"}'
fi
# Evaluate once, so that every timed run starts from the same eval store.
nix-instantiate "$BENCH_NIX" "${eargs[@]}" -A closure -A smalls > /dev/null

time_one() {
  local name=$1 root=$2 prog t0 t1
  case $name in
    cpp) prog=$NIX_BIN/nix-daemon ;;
    ekabuild) prog=$EKABUILDD ;;
  esac
  [ -e "$root" ] && chmod -R u+w "$root" && rm -rf "$root"
  # Start every run with nothing dirty on the file system: ekabuildd's
  # syncfs would otherwise also flush what the previous run (and the rm)
  # left unwritten, which the C++ daemon never syncs.
  sync -f "$work"
  t0=$EPOCHREALTIME
  nix build --eval-store "$work/eval" \
    --store "ssh-ng://localhost?remote-program=$prog&remote-store=$root" \
    "${args[@]}" closure smalls --no-link > /dev/null
  t1=$EPOCHREALTIME
  awk -v a="$t0" -v b="$t1" 'BEGIN {printf "%.2f\n", b - a}'
}

declare -A times
for r in $(seq 1 "$rounds"); do
  for name in cpp ekabuild; do
    t=$(time_one "$name" "$work/r-$name")
    echo "round $r $name: $t s"
    times[$name]="${times[$name]:-} $t"
  done
done
median() { tr ' ' '\n' | grep . | sort -g | awk '{a[NR] = $1} END {print (NR % 2) ? a[(NR + 1) / 2] : (a[NR / 2] + a[NR / 2 + 1]) / 2}'; }
echo "median: ekabuild $(echo "${times[ekabuild]}" | median) s, C++ $(echo "${times[cpp]}" | median) s ($n substituted paths, $k builds)"
