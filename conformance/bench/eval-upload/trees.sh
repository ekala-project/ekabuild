#!/usr/bin/env bash
# bench-eval-upload, tree part (docs/m7-design.md §7 item 5, M7f WP17):
# the nixpkgs source re-upload through the experimental `ekabuild-trees-1`
# worker feature (`ekabuild add-tree`) against today's NAR upload
# (`builtins.path`, as bench.sh's `src` group), on the same ekabuildd, offline.
#
# The daemon runs in socket mode on a fresh relocated store with
# `experimental-features = nix-command ekabuild-trees`; the clients connect
# as a trusted user (the feature is offered to trusted clients only, Decision
# 42 (f); an untrusted `add-tree` falls back to `AddToStore`). Steps, in
# order, on one store per method and round:
#
#   cold     tree A into an empty store
#   same     tree A again (an unchanged re-eval)
#   bump     tree B (a nixpkgs bump: A -> B)
#   rename   tree A under another name (`add-tree` only: a new path, no
#            object sent; the NAR path would send all of A again)
#   restart  the daemon restarted (its `(root -> narHash)` cache is empty),
#            then tree A again (`add-tree` only)
#
# For `add-tree`, bytes are the request bodies the client sent (keys asked,
# records pushed, `TreesAdd`; `request_bytes` of its --json line). For the
# NAR path they are the NAR size (`nix-store --dump | wc -c`), which is what
# `builtins.path` sends whether or not the daemon has it (bench.sh's proxy
# counts confirm: src-same moves the whole NAR). Times are the client
# command's wall clock, daemon already running.
#
# Usage: trees.sh [--rounds N] [--work DIR] [--keep]
# Environment: EKABUILDD, EKABUILD (the `ekabuild` CLI), NIX_BIN, TREE_A,
# TREE_B (defaults as bench.sh), PYTHON.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)

rounds=3
work=
keep=
while [ $# -gt 0 ]; do
  case $1 in
    --rounds) rounds=$2; shift 2 ;;
    --work) work=$2; shift 2 ;;
    --keep) keep=1; shift ;;
    *) echo "usage: trees.sh [--rounds N] [--work DIR] [--keep]" >&2; exit 2 ;;
  esac
done
: "${NIX_BIN:?}" "${EKABUILDD:?}" "${EKABUILD:?}"
PYTHON=${PYTHON:-python3}
TREE_A=${TREE_A:-/nix/store/rd49sb5is1wap50ifnlm5amjpabwbdk1-source}
TREE_B=${TREE_B:-/nix/store/n9vyi4yygxdfdmjimmfzqsg802m16s0a-source}

if [ -z "$work" ]; then
  work=$(mktemp -d /tmp/ekb-eval-trees.XXXXXX)
fi
mkdir -p "$work/etc" "$work/home" "$work/src"
work=$(cd "$work" && pwd)
daemon_pid=
stop_daemon() {
  if [ -n "$daemon_pid" ]; then
    kill "$daemon_pid" 2>/dev/null || true
    wait "$daemon_pid" 2>/dev/null || true
    daemon_pid=
  fi
}
cleanup() {
  stop_daemon
  if [ -z "$keep" ]; then
    chmod -R u+w "$work" 2>/dev/null || true
    rm -rf "${work:?}"
  fi
}
trap cleanup EXIT

cat > "$work/etc/nix.conf" <<CONF
experimental-features = nix-command ekabuild-trees
substituters =
require-sigs = false
build-users-group =
trusted-users = $(id -un)
CONF
sock=$work/socket
export NIX_CONF_DIR=$work/etc NIX_USER_CONF_FILES= HOME=$work/home \
  XDG_CACHE_HOME=$work/home/.cache NIX_STATE_DIR=$work/state \
  NIX_DAEMON_SOCKET_PATH=$sock NIX_REMOTE=unix://$sock
export PATH=$NIX_BIN:$PATH

for t in A B; do
  src=TREE_$t
  if [ ! -e "$work/src/$t" ]; then
    cp -r "${!src}" "$work/src/$t"
    chmod -R u+w "$work/src/$t"
  fi
done
nar_a=$(nix-store --dump "$work/src/A" | wc -c)
nar_b=$(nix-store --dump "$work/src/B" | wc -c)

start_daemon() { # STOREROOT
  rm -f "$sock"
  "$EKABUILDD" --store "$1" --socket-path "$sock" 2>> "$work/daemon.log" &
  daemon_pid=$!
  for _ in $(seq 1 300); do
    [ -S "$sock" ] && return 0
    sleep 0.05
  done
  echo "ekabuildd did not start; see $work/daemon.log" >&2
  tail -20 "$work/daemon.log" >&2
  return 1
}

fresh() {
  [ -e "$1" ] && chmod -R u+w "$1" && rm -rf "${1:?}"
  mkdir -p "$1"
}

src_expr() { # path
  echo "derivation { name = \"x\"; system = \"x86_64-linux\"; builder = \"/bin/sh\";
    src = builtins.path { path = $1; name = \"source\"; }; }"
}

out=$work/results.tsv
echo -e "method\tstep\tround\tseconds\tbytes\tobjects\tdirs\trounds" > "$out"
now() { echo "$EPOCHREALTIME"; }
dt() { awk -v a="$1" -v b="$2" 'BEGIN {printf "%.3f", b - a}'; }

tree_step() { # STEP ROUND TREE NAME
  local t0 t1 j
  t0=$(now)
  "$EKABUILD" add-tree --json --name "$4" "$work/src/$3" > /dev/null 2> "$work/last.json" \
    || { cat "$work/last.json" >&2; return 1; }
  t1=$(now)
  j=$(tail -1 "$work/last.json")
  "$PYTHON" -c 'import json,sys; j=json.loads(sys.argv[1]); print("\t".join(str(j[k]) for k in ("request_bytes","objects_sent","dirs_sent","rounds")))' "$j" \
    | { IFS=$'\t' read -r b o d r; echo -e "add-tree\t$1\t$2\t$(dt "$t0" "$t1")\t$b\t$o\t$d\t$r"; } >> "$out"
  echo "round $2 add-tree $1: $(dt "$t0" "$t1") s" >&2
}

nar_step() { # STEP ROUND TREE NARSIZE
  local t0 t1
  t0=$(now)
  nix-instantiate -E "$(src_expr "$work/src/$3")" > /dev/null 2> "$work/last.err" \
    || { cat "$work/last.err" >&2; return 1; }
  t1=$(now)
  echo -e "nar\t$1\t$2\t$(dt "$t0" "$t1")\t$4\t\t\t" >> "$out"
  echo "round $2 nar $1: $(dt "$t0" "$t1") s" >&2
}

for r in $(seq 1 "$rounds"); do
  root=$work/store-nar
  fresh "$root"
  start_daemon "$root"
  nar_step cold "$r" A "$nar_a"
  nar_step same "$r" A "$nar_a"
  nar_step bump "$r" B "$nar_b"
  stop_daemon

  root=$work/store-trees
  fresh "$root"
  start_daemon "$root"
  tree_step cold "$r" A source
  tree_step same "$r" A source
  tree_step bump "$r" B source
  tree_step rename "$r" A source-renamed
  stop_daemon
  start_daemon "$root"
  tree_step restart "$r" A source
  stop_daemon
done

"$PYTHON" - "$out" "$nar_a" "$nar_b" <<'PY'
import csv, statistics, sys
rows = list(csv.DictReader(open(sys.argv[1]), delimiter="\t"))
nar = {"A": int(sys.argv[2]), "B": int(sys.argv[3])}
steps = ["cold", "same", "bump", "rename", "restart"]
print(f"NAR sizes: A {nar['A']:,} B {nar['B']:,} bytes\n")
print("| step | NAR bytes | NAR s (median / min) | add-tree bytes | % of NAR | objects (dirs) | add-tree s (median / min) |")
print("|---|---:|---:|---:|---:|---:|---:|")
for s in steps:
    n = [r for r in rows if r["method"] == "nar" and r["step"] == s]
    t = [r for r in rows if r["method"] == "add-tree" and r["step"] == s]
    def tm(rs):
        if not rs:
            return "—"
        v = [float(r["seconds"]) for r in rs]
        return f"{statistics.median(v):.2f} / {min(v):.2f}"
    nb = n[0]["bytes"] if n else str(nar["B"] if s == "bump" else nar["A"])
    tb = int(t[0]["bytes"]) if t else 0
    pct = 100.0 * tb / int(nb)
    objs = f"{t[0]['objects']} ({t[0]['dirs']})" if t else "—"
    print(f"| {s} | {int(nb):,} | {tm(n)} | {tb:,} | {pct:.2f}% | {objs} | {tm(t)} |")
PY
cp "$out" "${RESULTS:-/dev/null}" 2>/dev/null || true
