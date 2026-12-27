#!/usr/bin/env bash
# bench-eval-upload, internal part (docs/m7-design.md §7, WP15): what
# evaluation costs the store today, C++ daemon vs ekabuildd, offline.
#
# Every daemon is the `ssh-ng://localhost` remote side (localhost bypass,
# `--stdio`) on a fresh relocated store with the logical store dir
# /nix/store; the client is the pinned nix (NIX_BIN). Workloads:
#
#   src     builtins.path of a nixpkgs checkout (a local flake's source
#           upload, `nix:src/libfetchers/fetch-to-store.cc`):
#             src-cold   tree A into an empty store
#             src-same   tree A again (an unchanged re-eval)
#             src-bump   tree B (a nixpkgs bump: A -> B)
#   git     `nix store add --mode git --hash-algo sha1` (git-hashing):
#             git-cold   tree A
#             git-rename tree A again under another name: a new path whose
#                        root the daemon has already hashed (the
#                        `(root -> hash)` cache of WP15)
#   nixos   nix-instantiate of a minimal NixOS system (nixos.nix) from
#           tree C: thousands of .drv writes and hundreds of path imports
#             nixos-cold, nixos-warm (the same eval again)
#
# Round 0 runs each workload through wireproxy.py, which counts the ops and
# the client bytes per op (counts/<daemon>.jsonl); rounds 1..N are timed
# without it (times.tsv). report.py summarises both. The client's own NAR
# walk is timed too (`nix-store --dump`, `nix-hash`), to show which side
# dominates.
#
# The tree upload of WP17 (`ekabuild add-tree`, the experimental
# `ekabuild-trees-1` feature) against the NAR path is trees.sh beside this.
#
# Usage:
#   bench.sh [--rounds N] [--work DIR] [--keep] [--only cpp,ekabuild,base]
#            [--groups src,git,nixos]
#
# Environment: NIX_BIN (bin of the pinned nix), EKABUILDD, optionally
# EKABUILDD_BASE (an ekabuildd without the WP15 cache, as daemon "base"),
# TREE_A, TREE_B, TREE_C (nixpkgs source trees; defaults below are the
# three nixpkgs sources of this machine's /nix/store, copied into the work
# dir so the client cannot see them as store paths), PYTHON (python3).
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)

rounds=3
work=
keep=
only=cpp,ekabuild,base
groups_opt=src,git,nixos
while [ $# -gt 0 ]; do
  case $1 in
    --rounds) rounds=$2; shift 2 ;;
    --work) work=$2; shift 2 ;;
    --keep) keep=1; shift ;;
    --only) only=$2; shift 2 ;;
    --groups) groups_opt=$2; shift 2 ;;
    *) echo "usage: bench.sh [--rounds N] [--work DIR] [--keep] [--only cpp,ekabuild,base] [--groups src,git,nixos]" >&2; exit 2 ;;
  esac
done
: "${NIX_BIN:?}" "${EKABUILDD:?}"
PYTHON=${PYTHON:-python3}
# nixpkgs sources in this machine's store (all offline): A, an unpinned
# 26.11 source (narHash sha256-FBJR..., registered 2026-08-17); B,
# c8f90650 (lastModified 2026-08-22, the nixpkgs_2 lock entry); C, ff8c1669
# (2026-12, this flake's nixpkgs pin).
TREE_A=${TREE_A:-/nix/store/rd49sb5is1wap50ifnlm5amjpabwbdk1-source}
TREE_B=${TREE_B:-/nix/store/n9vyi4yygxdfdmjimmfzqsg802m16s0a-source}
TREE_C=${TREE_C:-/nix/store/8dnrjwmmxbrh2a8n6q5wi8kqsmg4bakl-source}

if [ -z "$work" ]; then
  work=$(mktemp -d /tmp/ekb-eval-upload.XXXXXX)
fi
mkdir -p "$work/etc" "$work/home" "$work/src" "$work/counts"
work=$(cd "$work" && pwd)
cleanup() {
  if [ -z "$keep" ]; then
    chmod -R u+w "$work" 2>/dev/null || true
    rm -rf "${work:?}"
  fi
}
trap cleanup EXIT

cat > "$work/etc/nix.conf" <<CONF
experimental-features = nix-command git-hashing
substituters =
require-sigs = false
build-users-group =
CONF
export NIX_CONF_DIR=$work/etc NIX_USER_CONF_FILES= HOME=$work/home \
  XDG_CACHE_HOME=$work/home/.cache XDG_CONFIG_HOME=$work/home/.config \
  XDG_DATA_HOME=$work/home/.local/share XDG_STATE_HOME=$work/home/.local/state \
  NIX_STATE_DIR=$work/state
export PATH=$NIX_BIN:$PATH

# Writable copies outside /nix/store (an evaluator would otherwise treat a
# store path as already present).
for t in A B C; do
  src=TREE_$t
  if [ ! -e "$work/src/$t" ]; then
    cp -r "${!src}" "$work/src/$t"
    chmod -R u+w "$work/src/$t"
  fi
done

declare -A prog
prog[cpp]=$NIX_BIN/nix-daemon
prog[ekabuild]=$EKABUILDD
[ -n "${EKABUILDD_BASE:-}" ] && prog[base]=$EKABUILDD_BASE
daemons=()
for d in ${only//,/ }; do
  [ -n "${prog[$d]:-}" ] && daemons+=("$d")
done

for d in "${daemons[@]}"; do
  printf '#!/bin/sh\nexec %s %s %s %s "$@"\n' "$PYTHON" "$here/wireproxy.py" \
    "$work/counts/$d.jsonl" "${prog[$d]}" > "$work/wrap-$d"
  chmod +x "$work/wrap-$d"
done

src_expr() { # path name
  echo "derivation { name = \"x\"; system = \"x86_64-linux\"; builder = \"/bin/sh\";
    src = builtins.path { path = $1; name = \"$2\"; }; }"
}

# run DAEMON STOREROOT COUNTED SCENARIO: runs one workload step.
run() {
  local d=$1 root=$2 counted=$3 sc=$4 p store
  p=${prog[$d]}
  [ "$counted" = 1 ] && p=$work/wrap-$d
  store="ssh-ng://localhost?remote-program=$p&remote-store=$root"
  case $sc in
    src-cold|src-same) nix-instantiate --store "$store" -E "$(src_expr "$work/src/A" source)" ;;
    src-bump) nix-instantiate --store "$store" -E "$(src_expr "$work/src/B" source)" ;;
    git-cold) nix store add --store "$store" --mode git --hash-algo sha1 --name A "$work/src/A" ;;
    git-rename) nix store add --store "$store" --mode git --hash-algo sha1 --name A2 "$work/src/A" ;;
    nixos-cold|nixos-warm) nix-instantiate --store "$store" "$here/nixos.nix" --arg nixpkgs "$work/src/C" ;;
  esac > /dev/null 2> "$work/last.err" || { cat "$work/last.err" >&2; return 1; }
}

fresh() {
  [ -e "$1" ] && chmod -R u+w "$1" && rm -rf "${1:?}"
  sync -f "$work"
}

# Waits until the counting proxy has appended its record.
wait_log() {
  local f=$1 n=$2 i
  for i in $(seq 1 300); do
    [ -e "$f" ] && [ "$(wc -l < "$f")" -ge "$n" ] && return 0
    sleep 0.1
  done
  echo "no proxy record in $f" >&2
  return 1
}

declare -A group_steps=([src]="src-cold src-same src-bump" [git]="git-cold git-rename"
  [nixos]="nixos-cold nixos-warm")
groups=()
for g in ${groups_opt//,/ }; do
  groups+=("${group_steps[$g]}")
done
echo -e "daemon\tscenario\tround\tseconds" > "$work/times.tsv"
echo -n > "$work/counts/order.tsv"
for r in $(seq 0 "$rounds"); do
  for d in "${daemons[@]}"; do
    for g in "${groups[@]}"; do
      root=$work/store-$d
      fresh "$root"
      for sc in $g; do
        counted=0
        [ "$r" = 0 ] && counted=1
        t0=$EPOCHREALTIME
        run "$d" "$root" "$counted" "$sc"
        t1=$EPOCHREALTIME
        if [ "$counted" = 1 ]; then
          echo -e "$d\t$sc" >> "$work/counts/order.tsv"
          wait_log "$work/counts/$d.jsonl" "$(grep -c "^$d	" "$work/counts/order.tsv")"
        else
          t=$(awk -v a="$t0" -v b="$t1" 'BEGIN {printf "%.3f", b - a}')
          echo -e "$d\t$sc\t$r\t$t" >> "$work/times.tsv"
          echo "round $r $d $sc: $t s" >&2
        fi
      done
    done
  done
done

# The client's side alone: serialising and hashing the trees.
for t in A B; do
  for tool in dump hash; do
    t0=$EPOCHREALTIME
    case $tool in
      dump) nix-store --dump "$work/src/$t" > /dev/null ;;
      hash) nix-hash --type sha256 "$work/src/$t" > /dev/null ;;
    esac
    t1=$EPOCHREALTIME
    echo -e "client\t$tool-$t\t1\t$(awk -v a="$t0" -v b="$t1" 'BEGIN {printf "%.3f", b - a}')" >> "$work/times.tsv"
  done
done

"$PYTHON" "$here/trees.py" "$work/src/A" "$work/src/B" > "$work/trees.json"
# The last workload of every daemon was the NixOS eval: its store holds the
# eval's source paths.
if [[ ,$groups_opt, == *,nixos,* ]]; then
  "$PYTHON" "$here/subtrees.py" "$work/store-${daemons[0]}/nix/store" "$work/src/C" > "$work/subtrees.json"
fi
"$PYTHON" "$here/report.py" "$work"
