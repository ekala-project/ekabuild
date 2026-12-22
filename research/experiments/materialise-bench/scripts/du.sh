#!/usr/bin/env bash
# Disk usage of each representation for gens (and g32/new33 object dirs).
set -euo pipefail
W=/tmp/ekabuild-mat; B=$W/target/release/materialise-bench; R=/home/jon/projects/ekabuild/research/experiments/results
cd $W
clean_out() { [ -d out ] && { chmod -R u+w out; rm -rf out; }; true; }
sz() { printf '%-55s apparent %8.0f MiB   allocated %8.0f MiB   inodes %s\n' "$1" \
  $(du -sb "$2" | awk '{print $1/1048576}') $(du -s --block-size=1 "$2" | awk '{print $1/1048576}') $(find "$2" | wc -l); }
echo "### originals (du of the listed /nix/store paths; hardlinks from auto-optimise counted once)"
printf '%-55s apparent %8.0f MiB   allocated %8.0f MiB\n' "gens originals" \
  $(xargs -a $R/gens.txt du -scb | tail -1 | awk '{print $1/1048576}') $(xargs -a $R/gens.txt du -sc --block-size=1 | tail -1 | awk '{print $1/1048576}')
sz "CAS whole-file zstd-3 (gens)" cas-gens
rm -rf cas-cdc; $B ingest --cas cas-cdc --list $R/gens.txt --threads 24 --cdc >/dev/null
sz "CAS whole-file + FastCDC 64K zstd-3 (gens)" cas-cdc; rm -rf cas-cdc
rm -rf objects; $B objects --cas cas-gens --objects objects --list $R/g32.txt --threads 24 >/dev/null
sz "object dir, uncompressed (g32 only)" objects
$B objects --cas cas-gens --objects objects --list $R/gens.txt --threads 24 >/dev/null
sz "object dir, uncompressed (gens)" objects
clean_out; $B materialise --cas cas-gens --out out --list $R/gens.txt --mode full --threads 24 >/dev/null
sz "materialised tree, full copies (gens)" out
clean_out; $B materialise --cas cas-gens --out out --objects objects --list $R/gens.txt --mode link --threads 24 > link.txt
sz "materialised tree, hardlinked (gens) [du counts objects once]" out
printf '%-55s allocated %8.0f MiB\n' "objects + hardlinked tree together" $(du -sc --block-size=1 objects out | tail -1 | awk '{print $1/1048576}')
grep 'max refs' link.txt; rm link.txt
echo "### max st_nlink in object dir after hardlinking gens"
find objects -type f -printf '%n\n' | sort -n | tail -1
clean_out; rm -rf objects
