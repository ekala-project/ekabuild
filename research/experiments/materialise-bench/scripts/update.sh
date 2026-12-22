#!/usr/bin/env bash
# Update case: CAS holds gens (system-32 ∪ system-33); system-32 is already materialised, i.e.
# its object dir exists. Materialise the 96 new paths of system-33 and count what had to be
# decompressed.
set -euo pipefail
W=/tmp/ekabuild-mat; B=$W/target/release/materialise-bench; R=/home/jon/projects/ekabuild/research/experiments/results
cd $W
clean_out() { [ -d out ] && { chmod -R u+w out; rm -rf out; }; true; }
for t in 1 24; do for fs in none syncfs file; do
  for mode in link copy; do
    rm -rf objects
    $B objects --cas cas --objects objects --list $R/g32.txt --threads 24 --fsync syncfs >/dev/null
    clean_out; $B evict cas objects >/dev/null
    echo "### update: new33 mode=$mode t=$t fsync=$fs, g32 objects present, cold"
    $B materialise --cas cas --out out --objects objects --list $R/new33.txt --mode $mode --threads $t --fsync $fs
  done
  clean_out; $B evict cas >/dev/null
  echo "### update: new33 mode=full t=$t fsync=$fs, cold"
  $B materialise --cas cas --out out --list $R/new33.txt --mode full --threads $t --fsync $fs
done; done
clean_out
# One-off cost of building an object dir for a whole generation (g32) from the CAS.
for spec in "1 none" "1 syncfs" "24 none" "24 syncfs" "24 file"; do set -- $spec
  rm -rf objects; $B evict cas >/dev/null
  echo "### object dir for g32 from cold CAS t=$1 fsync=$2"
  $B objects --cas cas --objects objects --list $R/g32.txt --threads $1 --fsync $2
done
