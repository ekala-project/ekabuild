#!/usr/bin/env bash
# M7e `bench-hedge` (docs/m7-design.md §6): speculative execution against
# `speculative = off`, in the placement simulator (offline, no VMs).
#
# Workloads (crates/ekabuild-bench/src/hedge.rs):
#   - W1 (2 chains x 6 stages) with builder b2 throttled to 10% mid-run
#     (as `cpu.max` at 10%);
#   - W1 and a W3 fan-out (200 jobs) on a heterogeneous fleet with one
#     machine slower than its speed factor says, and an occasional 5x
#     slowdown per run;
#   - the same without stragglers (the "no regression, <= 10% extra CPU"
#     half of the exit).
# Prints makespan p50/p95 over the seeds, the speed-up against `off`, the
# slot-seconds spent (hedges included) and the extra CPU against `off`.
#
#   conformance/bench/hedge/bench.sh [OUT_DIR] [-- placesim hedge flags]
#   nix run .#bench-hedge -- [OUT_DIR] [-- placesim hedge flags]
#
# PLACESIM: the `ekabuild-placesim` binary (default: built with cargo from
# this checkout; `nix run .#bench-hedge` passes the flake package's).
# OUT_DIR is relative to the caller's directory (default
# ./bench-hedge-results).
set -euo pipefail

out=${1:-bench-hedge-results}
[ $# -gt 0 ] && shift
[ "${1:-}" = -- ] && shift
mkdir -p "$out"
out=$(cd "$out" && pwd)

if [ -z "${PLACESIM:-}" ]; then
  cd "$(dirname "$0")/../../.."
  cargo build --offline --release -p ekabuild-bench --bin ekabuild-placesim >&2
  PLACESIM=$PWD/${CARGO_TARGET_DIR:-target}/release/ekabuild-placesim
  [ -x "$PLACESIM" ] || PLACESIM=${CARGO_TARGET_DIR:-target}/release/ekabuild-placesim
fi

"$PLACESIM" hedge "$@" | tee "$out/hedge.md"
# Short builds: the 30 s straggler slack dominates 20 s stages.
"$PLACESIM" hedge --stage 20 "$@" | tee "$out/hedge-stage20.md"
