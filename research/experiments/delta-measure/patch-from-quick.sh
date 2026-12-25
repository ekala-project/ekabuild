#!/usr/bin/env bash
# Quick `zstd --patch-from` estimate for a channel bump (docs/m4-design.md
# §7 step 1, the M4b go/no-go; a first cut, not the WP9 experiment).
#
#   patch-from-quick.sh ROOT paths-A.txt paths-B.txt OUT
#
# ROOT is a chroot store holding both closures (ROOT/nix/store/...). For
# every regular file of B \ A:
#   - its content occurs anywhere in A               -> 0 bytes
#   - else the same relative path exists in the base -> zstd -19 --long=31
#     --patch-from=<base file>
#   - else                                           -> zstd -19 --long=31
# The base of a new path is the A path with the same name-version
# (rebuild), else the same pname (version change; the name up to the first
# "-<digit>"). Writes OUT/files.tsv (class, path, file, size, cost, how)
# and prints totals per class (rebuild / version / other).
set -euo pipefail
root=$1 pa=$2 pb=$3 out=$4
mkdir -p "$out"
s=$root/nix/store
jobs=${JOBS:-12}

name() { local b=${1##*/}; echo "${b:33}"; }
pname() { sed -E 's/-[0-9].*//' <<< "$1"; }

# Content hashes of every regular file of A.
if [ ! -s "$out/a-hashes" ]; then
  sed "s|^/nix/store|$s|" "$pa" | xargs -d '\n' -I{} find {} -type f -print0 \
    | xargs -0 -P "$jobs" -n 64 sha256sum | awk '{print $1}' | sort -u > "$out/a-hashes"
fi

declare -A byname bypname
while read -r p; do
  n=$(name "$p"); byname[$n]=$p; bypname[$(pname "$n")]=$p
done < "$pa"

comm -13 <(sort "$pa") <(sort "$pb") > "$out/new.txt"
: > "$out/tasks"
while read -r p; do
  n=$(name "$p")
  if [ -n "${byname[$n]:-}" ]; then cls=rebuild; base=${byname[$n]}
  elif [ -n "${bypname[$(pname "$n")]:-}" ]; then cls=version; base=${bypname[$(pname "$n")]}
  else cls=other; base=-; fi # "-": a tab IFS collapses empty fields
  if [ -f "$s/${p#/nix/store/}" ]; then
    printf '%s\t%s\t%s\t\n' "$cls" "$p" "$base" # a single-file path
  elif [ -d "$s/${p#/nix/store/}" ]; then
    (cd "$s/${p#/nix/store/}" && find . -type f -printf '%P\n') | while read -r f; do
      printf '%s\t%s\t%s\t%s\n' "$cls" "$p" "$base" "$f"
    done
  fi >> "$out/tasks"
done < "$out/new.txt"

cost() {
  local cls=$1 p=$2 base=$3 f=$4 s=$5 hashes=$6
  local tf=$s/${p#/nix/store/}${f:+/$f} size h
  size=$(stat -c %s "$tf")
  h=$(sha256sum < "$tf" | awk '{print $1}')
  if grep -qxF "$h" "$hashes"; then
    printf '%s\t%s\t%s\t%s\t0\tdup\n' "$cls" "$p" "$f" "$size"; return
  fi
  local bf=
  [ "$base" = - ] || bf=$s/${base#/nix/store/}${f:+/$f}
  if [ -n "$bf" ] && [ -f "$bf" ]; then
    printf '%s\t%s\t%s\t%s\t%s\tpatch\n' "$cls" "$p" "$f" "$size" \
      "$(zstd -q -19 --long=31 --patch-from="$bf" -c "$tf" | wc -c)"
  else
    printf '%s\t%s\t%s\t%s\t%s\tfull\n' "$cls" "$p" "$f" "$size" \
      "$(zstd -q -19 --long=31 -c "$tf" | wc -c)"
  fi
}
export -f cost
tr '\n' '\0' < "$out/tasks" | xargs -0 -P "$jobs" -I{} bash -c \
  'IFS=$'"'"'\t'"'"' read -r c p b f <<< "$1"; cost "$c" "$p" "$b" "$f" "$2" "$3"' _ {} "$s" "$out/a-hashes" \
  > "$out/files.tsv"

awk -F'\t' '
  { n[$1]++; raw[$1] += $4; c[$1] += $5; how[$1 "/" $6] += $5; tot += $5; traw += $4 }
  END {
    for (k in n) printf "%-8s files=%7d raw=%9.1f MiB  patch-from=%8.1f MiB  (patch %.1f, full %.1f)\n",
      k, n[k], raw[k] / 1048576, c[k] / 1048576, how[k "/patch"] / 1048576, how[k "/full"] / 1048576
    printf "total    raw=%9.1f MiB  patch-from=%8.1f MiB\n", traw / 1048576, tot / 1048576
  }' "$out/files.tsv" | tee "$out/summary.txt"
