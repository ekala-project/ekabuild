#!/usr/bin/env bash
# Benchmark driver for materialise-bench. All scratch under /tmp/ekabuild-mat.
set -euo pipefail
W=/tmp/ekabuild-mat; B=$W/target/release/materialise-bench
R=/home/jon/projects/ekabuild/research/experiments/results
cd $W
log() { echo "### $*"; }
clean_out() { [ -d $W/out ] && { chmod -R u+w $W/out 2>/dev/null || true; rm -rf $W/out; }; true; }
cold() { $B evict "$@" >/dev/null; }   # syncfs + FADV_DONTNEED; dentry/inode caches stay warm

ingest_runs() {   # $1 = dataset name
  local L=$R/$1.txt
  for cdc in "" "--cdc"; do for t in 1 24; do
    rm -rf cas; log "ingest $1 threads=$t $cdc (source warm)"; $B ingest --cas cas --list $L --threads $t $cdc
  done; done
  rm -rf cas; $B evict-list $L >/dev/null
  log "ingest $1 threads=24 --cdc (source evicted)"; $B ingest --cas cas --list $L --threads 24 --cdc
  rm -rf cas; $B evict-list $L >/dev/null
  log "ingest $1 threads=24 (source evicted)"; $B ingest --cas cas --list $L --threads 24
  sync
}

mat() {  # $1 label, rest: materialise args
  local label=$1; shift
  clean_out; sync -f $W; log "$label"; $B materialise --cas cas --out out --list $L "$@"
}

mat_runs() {   # $1 dataset; expects ./cas (whole-file) to exist
  L=$R/$1.txt
  for t in 1 24; do
    for fs in none syncfs; do
      cold cas;        mat "$1 (a) full  t=$t fsync=$fs cold" --mode full --threads $t --fsync $fs
      mat "$1 (a) full  t=$t fsync=$fs warm" --mode full --threads $t --fsync $fs
      rm -rf objects; cold cas
      mat "$1 (b) link  t=$t fsync=$fs cold, empty object dir (decompress+link)" --mode link --objects objects --threads $t --fsync $fs
      cold cas objects
      mat "$1 (b) link  t=$t fsync=$fs object dir populated, cold" --mode link --objects objects --threads $t --fsync $fs
      cold objects
      mat "$1 (c) copy  t=$t fsync=$fs object dir populated, cold" --mode copy --objects objects --threads $t --fsync $fs
      mat "$1 (c) copy  t=$t fsync=$fs object dir populated, warm" --mode copy --objects objects --threads $t --fsync $fs
      clean_out; sync -f $W; $B evict-list $L >/dev/null; log "$1 (d) cp -a t=$t fsync=$fs source cold"
      mkdir -p out; s=$(date +%s.%N)
      if [ $t = 1 ]; then xargs -a $L cp -a -t out; else xargs -a $L -n 8 -P 24 cp -a -t out; fi
      m=$(date +%s.%N); [ $fs = syncfs ] && sync -f out
      e=$(date +%s.%N); echo "  wall $(awk "BEGIN{printf \"%.2f\", $e-$s}") s (syncfs $(awk "BEGIN{printf \"%.2f\", $e-$m}"))"
    done
  done
  # per-file fsync (parallel only for the big set; it is very slow single-threaded)
  for t in 1 24; do
    [ $1 = gens ] && [ $t = 1 ] && continue
    cold cas; mat "$1 (a) full  t=$t fsync=file cold" --mode full --threads $t --fsync file
    cold objects; mat "$1 (c) copy  t=$t fsync=file cold" --mode copy --objects objects --threads $t --fsync file
    rm -rf objects; cold cas
    mat "$1 (b) link  t=$t fsync=file cold, empty object dir (objects fsynced)" --mode link --objects objects --threads $t --fsync file
    sync -f $W
  done
}

case "$1" in
  ingest) ingest_runs "$2" ;;
  mat) mat_runs "$2" ;;
esac
