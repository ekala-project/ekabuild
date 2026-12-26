#!/usr/bin/env bash
# The M6c peer-delta experiment (docs/m6-design.md §7, D3, gate E5):
# on-demand `delta.v1` between peers for the weekly bump's rebuild subset.
#
#   peer-delta.sh MIRROR WORK [LEVELS...]
#
# MIRROR is the bench's NAR mirror (conformance/bench/update-delta/
# mirror.sh, default ~/.cache/ekabuild-bench/nixos-mirror). Unpacks R-7d
# (the receiver's closure, A) and R0's 672 rebuilt paths (B) under WORK,
# then runs `peer_delta_measure` (crates/ekacas/examples) per zstd level:
# the receiver holds A, the holder holds A and B; per file of B, the
# missing chunks' local-store records (zstd 3) against an on-demand delta
# from the same file of the A path of the same name, and the holder's CPU
# per delta. Writes WORK/l<level>.{tsv,out,err}; results/peer-delta/ has
# the summaries.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
repo=$(cd "$here/../../.." && pwd)
data=$here/../results/bump-channel
mirror=${1:-$HOME/.cache/ekabuild-bench/nixos-mirror} work=${2:?WORK}
shift 2 || true
levels=${*:-1 3 6 9 19}
"$here/unpack.sh" "$mirror" "$work/a" < "$data/paths-r7d.txt"
"$here/unpack.sh" "$mirror" "$work/b" < "$data/new-r7d-r0-rebuilds.txt"
(cd "$repo" && cargo build --offline --release -p ekacas --example peer_delta_measure)
for l in $levels; do
  /usr/bin/env time -v "$repo/target/release/examples/peer_delta_measure" \
    "$work/a" "$work/b" "$l" "${THREADS:-12}" "$work/l$l.tsv" > "$work/l$l.out" 2> "$work/l$l.err"
  cat "$work/l$l.out"
done
# The deployed rule (ekabuildd/src/peer_delta.rs): targets >= 2 KiB, budget
# = half the raw bytes of the missing chunks, delta used if within it.
for l in $levels; do
  awk -F'\t' -v L="$l" 'NR > 1 {
      c = $4; d = ($7 == "-") ? -1 : $7; ok = (d >= 0 && $2 >= 2048); tot += c
      cost += (ok && d <= $3 / 2 && d < c) ? d : c
      if (ok) { cpu += $8; n++; if ($8 > mx) mx = $8 }
    } END { m = 1048576
      printf "level %s: chunks %.1f MiB, with deltas %.1f MiB; %d deltas, sender CPU %.1f s (largest %.2f s)\n",
        L, tot / m, cost / m, n, cpu / 1e9, mx / 1e9 }' "$work/l$l.tsv"
done
