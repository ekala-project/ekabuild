#!/usr/bin/env bash
# Second pass over patch-from-quick.sh's OUT/files.tsv:
#   - a "full" file whose name carries a 16-hex-digit hash (rustc's
#     librustc_driver-<hash>.so, *.rmeta, *.rlib) gets as base the file of
#     the base path whose relative path is equal once such hashes are
#     masked;
#   - a file whose content occurs earlier in B \ A counts once (in-update
#     dedup, which the CAS has anyway).
#   patch-from-refine.sh ROOT OUT
# Writes OUT/files2.tsv and prints totals as patch-from-quick.sh does.
set -euo pipefail
root=$1 out=$2
s=$root/nix/store
jobs=${JOBS:-12}
norm() { sed -E 's/-[0-9a-f]{16}(\.|$)/-HASH\1/g'; }
# files.tsv with "@" for an empty file field (a single-file path), so that
# `read` with a tab IFS (whitespace: runs collapse) keeps the columns.
awk -F'\t' -v OFS='\t' '{ if ($3 == "") $3 = "@"; print }' "$out/files.tsv" > "$out/files.at"

# Base candidates for the "full" rows of rebuilt/upgraded paths.
: > "$out/refine-tasks"
while IFS=$'\t' read -r cls p f size cost how; do
  [ "$how" = full ] && [ "$cls" != other ] || continue
  echo "$p"
done < "$out/files.at" | sort -u > "$out/refine-paths"
declare -A basefor
while IFS=$'\t' read -r p b; do
  basefor[$p]=$b
done < <(awk -F'\t' '$3 != "" && $3 != "-" { print $2 "\t" $3 }' "$out/tasks" | sort -u)
while read -r p; do
  b=${basefor[$p]:-}; [ -n "$b" ] || continue
  (cd "$s/${b#/nix/store/}" && find . -type f -printf '%P\n') \
    | while read -r bf; do printf '%s\t%s\n' "$(norm <<< "$bf")" "$bf"; done > "$out/base.$$"
  awk -F'\t' -v p="$p" '$2 == p && $6 == "full" && $3 != "@"' "$out/files.at" | while IFS=$'\t' read -r cls _ f size cost how; do
    n=$(norm <<< "$f")
    m=$(awk -F'\t' -v n="$n" '$1 == n { print $2; exit }' "$out/base.$$")
    [ -z "$m" ] || printf '%s\t%s\t%s\t%s\n' "$p" "$f" "$b" "$m"
  done >> "$out/refine-tasks"
done < "$out/refine-paths"
rm -f "$out/base.$$"

patch() {
  local s=$1 p=$2 f=$3 b=$4 m=$5
  printf '%s\t%s\t%s\n' "$p" "$f" \
    "$(zstd -q -19 --long=31 --patch-from="$s/${b#/nix/store/}/$m" -c "$s/${p#/nix/store/}/$f" | wc -c)"
}
export -f patch
tr '\n' '\0' < "$out/refine-tasks" | xargs -0 -P "$jobs" -I{} bash -c \
  'IFS=$'"'"'\t'"'"' read -r p f b m <<< "$1"; patch "$2" "$p" "$f" "$b" "$m"' _ {} "$s" > "$out/refined"

# Merge, then count each content once.
awk -F'\t' -v s="$s" '
  FNR == NR { r[$1 "\t" $2] = $3; next }
  { k = $2 "\t" $3; if (k in r && r[k] < $5) { $5 = r[k]; $6 = "patch-masked" } print }
' OFS='\t' "$out/refined" "$out/files.at" > "$out/files2.tsv.tmp"
while IFS=$'\t' read -r cls p f size cost how; do
  [ "$f" = @ ] && f=
  t=$s/${p#/nix/store/}${f:+/$f}
  if [ -f "$t" ]; then h=$(sha256sum < "$t" | cut -c1-64); else h="missing:$t"; fi
  printf '%s\t%s\n' "$h" "$cls"
done < "$out/files2.tsv.tmp" > "$out/b-hashes"
paste "$out/files2.tsv.tmp" "$out/b-hashes" | awk -F'\t' '
  { if (seen[$7]++) { $5 = 0; $6 = "dup-in-B" } print $1, $2, $3, $4, $5, $6 }' OFS='\t' > "$out/files2.tsv"
rm -f "$out/files2.tsv.tmp" "$out/files.at"
awk -F'\t' '
  { n[$1]++; raw[$1] += $4; c[$1] += $5; tot += $5; traw += $4 }
  END {
    for (k in n) printf "%-8s files=%7d raw=%9.1f MiB  patch-from=%8.1f MiB\n", k, n[k], raw[k] / 1048576, c[k] / 1048576
    printf "total    raw=%9.1f MiB  patch-from=%8.1f MiB\n", traw / 1048576, tot / 1048576
  }' "$out/files2.tsv" | tee "$out/summary2.txt"
