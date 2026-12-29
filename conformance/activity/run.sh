#!/usr/bin/env bash
# The activity-stream comparison (concerns 66, 235): runs the same client
# requests against the pinned C++ `nix-daemon` and against ekabuildd, each
# on a fresh isolated store at the same path, captures what
# `nix build --log-format internal-json -v` prints (the stream
# nix-output-monitor parses and the progress bar renders), and compares
# the activity trees structurally with `ekabuild-conformance activities`.
#
#   conformance/activity/run.sh [--keep] [--out DIR] [--candidate cpp|ekabuild]
#
# Scenario (conformance/activity/scenario.nix):
#   1. `top`: a closure of two paths substituted from an HTTP binary cache
#      (python's http.server over a signed file:// cache), two builds with
#      log lines and phases, a `post-build-hook` with output;
#   2. `fail`: a failing build.
#
# Environment (defaults: found on PATH):
#   NIX_BIN        directory with the pinned C++ nix, nix-daemon, nix-build
#   EKABUILDD      ekabuildd binary
#   CONFORMANCE    ekabuild-conformance binary
#   SHELL_BIN      bash for the builders and the hook
#   COREUTILS      coreutils prefix for the builders
#   PYTHON         python3 (the HTTP cache)
#
# Exit status: 0 when every request's activity tree matches, 1 on a
# difference, 2 on a harness error. `--candidate cpp` is the self-check.
set -euo pipefail

here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
keep=
out=
candidate=ekabuild
while (($#)); do
  case $1 in
    --keep) keep=1 ;;
    --out)
      out=$2
      shift
      ;;
    --candidate)
      candidate=$2
      shift
      ;;
    -h | --help)
      sed -n '2,27p' "$0" | sed 's/^# \{0,1\}//'
      exit 0
      ;;
    *)
      echo "run.sh: unknown argument '$1'" >&2
      exit 2
      ;;
  esac
  shift
done

need() { command -v "$1" 2>/dev/null || { echo "run.sh: '$1' not found; set $2" >&2; exit 2; }; }
NIX_BIN=${NIX_BIN:-$(dirname "$(need nix-daemon NIX_BIN)")}
EKABUILDD=${EKABUILDD:-$(need ekabuildd EKABUILDD)}
CONFORMANCE=${CONFORMANCE:-$(need ekabuild-conformance CONFORMANCE)}
SHELL_BIN=${SHELL_BIN:-$(need bash SHELL_BIN)}
COREUTILS=${COREUTILS:-$(dirname "$(dirname "$(need cat COREUTILS)")")}
PYTHON=${PYTHON:-$(need python3 PYTHON)}

# A short path: the socket lives below it.
work=$(mktemp -d /tmp/ekb-act.XXXXXX)
root=$work/root
cache=$work/cache
out=${out:-$work/out}
mkdir -p "$out"
daemon_pid=
http_pid=
cleanup() {
  local rc=$?
  [[ -z $daemon_pid ]] || { kill "$daemon_pid" 2>/dev/null; wait "$daemon_pid" 2>/dev/null; } || true
  [[ -z $http_pid ]] || { kill "$http_pid" 2>/dev/null; wait "$http_pid" 2>/dev/null; } || true
  if [[ -z $keep ]]; then
    chmod -R u+w "$work" 2>/dev/null || true
    # Keep the results when they are inside the work directory.
    if [[ $out == "$work"/* ]]; then
      rm -rf "$root" "$cache" "$work/home"
    else
      rm -rf "$work"
    fi
  fi
  exit "$rc"
}
trap cleanup EXIT

envs=(
  PATH="$NIX_BIN:$COREUTILS/bin"
  HOME="$root/home"
  XDG_CACHE_HOME="$root/home/.cache"
  XDG_CONFIG_HOME="$root/home/.config"
  XDG_DATA_HOME="$root/home/.local/share"
  XDG_STATE_HOME="$root/home/.local/state"
  TMPDIR="$root/tmp"
  NIX_STORE_DIR="$root/store"
  NIX_STATE_DIR="$root/var/nix"
  NIX_LOG_DIR="$root/var/log/nix"
  NIX_CONF_DIR="$root/etc"
  NIX_USER_CONF_FILES=
  NIX_DAEMON_SOCKET_PATH="$root/socket"
  EKABUILD_STATE_DIR="$root/ekabuild"
)
[[ -n ${EKABUILD_LOG:-} ]] && envs+=(EKABUILD_LOG="$EKABUILD_LOG")

# A fresh root with nix.conf (extra lines from $1).
fresh() {
  if [[ -e $root ]]; then
    chmod -R u+w "$root"
    rm -rf "$root"
  fi
  mkdir -p "$root"/{store,var/nix,var/log/nix,etc,home,tmp}
  cat >"$root/etc/nix.conf" <<EOF
build-users-group =
sandbox = false
trusted-users = *
experimental-features = nix-command
max-jobs = 1
cores = 1
fsync-metadata = false
$1
EOF
}

start_daemon() {
  local backend=$1 log=$2 cmd
  case $backend in
    cpp) cmd=("$NIX_BIN/nix-daemon") ;;
    ekabuild) cmd=("$EKABUILDD" --coexistence isolated) ;;
    *)
      echo "run.sh: unknown backend '$backend'" >&2
      exit 2
      ;;
  esac
  (cd "$root" && exec env -i "${envs[@]}" "${cmd[@]}") >"$out/$log-daemon.log" 2>&1 &
  daemon_pid=$!
  for _ in $(seq 600); do
    [[ -S $root/socket ]] && return 0
    if ! kill -0 "$daemon_pid" 2>/dev/null; then
      echo "run.sh: the $backend daemon exited; log:" >&2
      tail -n 30 "$out/$log-daemon.log" >&2
      exit 2
    fi
    sleep 0.05
  done
  echo "run.sh: the $backend daemon made no socket" >&2
  exit 2
}

stop_daemon() {
  kill "$daemon_pid" 2>/dev/null || true
  wait "$daemon_pid" 2>/dev/null || true
  daemon_pid=
}

client() {
  env -i "${envs[@]}" NIX_REMOTE="unix://$root/socket" "$@"
}

# Without Internet access (the build sandbox) the C++ client turns
# substitution off unless it is set explicitly (`nix:src/nix/main.cc`).
build_args=(--no-link --log-format internal-json -v --option substitute true)
eval_args=(-f "$here/scenario.nix" --argstr shell "$SHELL_BIN" --argstr coreutils "$COREUTILS")

# 1. The binary cache: `cache` built by the C++ daemon, copied signed.
fresh ""
start_daemon cpp prepare
client "$NIX_BIN/nix" key generate-secret --key-name act-test >"$work/sk"
client "$NIX_BIN/nix" key convert-secret-to-public <"$work/sk" >"$work/pk"
client "$NIX_BIN/nix" build --no-link "${eval_args[@]}" cache >"$out/prepare.log" 2>&1 ||
  { cat "$out/prepare.log" >&2; exit 2; }
client "$NIX_BIN/nix" copy --to "file://$cache?secret-key=$work/sk" "${eval_args[@]}" cache \
  >>"$out/prepare.log" 2>&1 || { cat "$out/prepare.log" >&2; exit 2; }
stop_daemon

"$PYTHON" -u -m http.server --bind 127.0.0.1 --directory "$cache" 0 >"$work/http.log" 2>&1 &
http_pid=$!
port=
for _ in $(seq 200); do
  port=$(sed -n 's/.* port \([0-9]*\).*/\1/p' "$work/http.log" | head -n 1)
  [[ -n $port ]] && break
  sleep 0.05
done
[[ -n $port ]] || { echo "run.sh: the HTTP cache did not start" >&2; cat "$work/http.log" >&2; exit 2; }

cat >"$work/hook.sh" <<EOF
#!$SHELL_BIN
echo "hook for \$DRV_PATH"
echo "outputs: \$OUT_PATHS"
EOF
chmod +x "$work/hook.sh"

# 2. The requests, on each backend.
run_backend() {
  local backend=$1 side=$2
  fresh "substituters = http://127.0.0.1:$port
trusted-public-keys = $(cat "$work/pk")
post-build-hook = $work/hook.sh"
  start_daemon "$backend" "$side"
  client "$NIX_BIN/nix" build "${build_args[@]}" "${eval_args[@]}" top \
    2>"$out/$side-top.log" || { echo "run.sh: $backend: building 'top' failed" >&2; tail -n 20 "$out/$side-top.log" >&2; exit 2; }
  if client "$NIX_BIN/nix" build "${build_args[@]}" "${eval_args[@]}" fail \
    2>"$out/$side-fail.log"; then
    echo "run.sh: $backend: 'fail' did not fail" >&2
    exit 2
  fi
  stop_daemon
}
run_backend cpp reference
# The scenario must exercise substitution (actSubstitute, type 108).
grep -q '"type":108' "$out/reference-top.log" ||
  { echo "run.sh: the reference substituted nothing" >&2; exit 2; }
run_backend "$candidate" candidate

status=0
for req in top fail; do
  echo "== $req: cpp vs $candidate"
  "$CONFORMANCE" activities --root "$root" "$out/reference-$req.log" "$out/candidate-$req.log" ||
    status=$?
done
echo "logs: $out"
exit "$status"
