#!/usr/bin/env bash
# 3 repetitions of the headline rollback cases (gens, cold, durable via syncfs).
set -euo pipefail
W=/tmp/ekabuild-mat; B=$W/target/release/materialise-bench; R=/home/jon/projects/ekabuild/research/experiments/results
cd $W; L=$R/gens.txt; C=cas-gens
clean_out() { [ -d out ] && { chmod -R u+w out; rm -rf out; }; true; }
m() { clean_out; sync -f $W; $B evict $C ${O:-$C} >/dev/null; echo "### $*"; $B materialise --cas $C --out out --list $L "$@" | grep wall; }
for t in 1 24; do for rep in 1 2 3; do
  m --mode full --threads $t --fsync syncfs
  rm -rf objects; O=; m --mode link --objects objects --threads $t --fsync syncfs  # empty object dir
  O=objects m --mode link --objects objects --threads $t --fsync syncfs            # populated
  O=objects m --mode copy --objects objects --threads $t --fsync syncfs
  clean_out; sync -f $W; $B evict-list $L >/dev/null; mkdir out; echo "### cp -a t=$t syncfs"
  s=$(date +%s.%N); if [ $t = 1 ]; then xargs -a $L cp -a -t out; else xargs -a $L -n 8 -P 24 cp -a -t out; fi; sync -f out
  e=$(date +%s.%N); awk "BEGIN{printf \"  wall %.2f s\n\", $e-$s}"
done; done
clean_out; rm -rf objects
