#!/usr/bin/env bash
# Run a subset of upstream Nix's functional tests against ekabuildd (or the
# C++ control daemon) behind the shim, gated on expectations.toml for the
# tests that ran.
#
#   conformance/run.sh [--control] [--print-log] TEST...
#   nix run .#conformance -- [--control] [--print-log] TEST...
#
# TEST is `suite/name` or `name` (meson globs allowed): `main/simple`,
# `ca/build`, `gc`, `'ca/*'`. See nix/conformance.nix for how a selection
# maps to meson (it may run a small superset).
#
# Exit status: that of `ekabuild-conformance compare` (0: as expected,
# 1: mismatches), or nix's on a build error. The result links are
# `result-conformance` (report and testlog) and `result-conformance-testlog`.
#
# Environment: EKABUILD_FLAKE (default: this checkout), NIX_BUILD_ARGS (extra
# `nix build` arguments, e.g. `--rebuild` to rerun an unchanged selection).
set -euo pipefail

backend=ekabuild
print_log=
tests=()
while (($#)); do
  case $1 in
    --control) backend=control ;;
    --print-log) print_log=1 ;;
    -h | --help)
      sed -n '2,19p' "$0" | sed 's/^# \{0,1\}//'
      exit 0
      ;;
    -*)
      echo "conformance/run.sh: unknown flag '$1'" >&2
      exit 2
      ;;
    *) tests+=("$1") ;;
  esac
  shift
done
if ((${#tests[@]} == 0)); then
  echo "conformance/run.sh: name at least one test (suite/name or name)" >&2
  exit 2
fi

flake=${EKABUILD_FLAKE:-$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)}
list=
for t in "${tests[@]}"; do
  if [[ $t == *'"'* || $t == *'\'* || $t == *'$'* ]]; then
    echo "conformance/run.sh: bad test name '$t'" >&2
    exit 2
  fi
  list+=" \"$t\""
done

expr="
  let
    f = builtins.getFlake \"$flake\";
  in
  f.lib.conformance {
    system = builtins.currentSystem;
    backend = \"$backend\";
    tests = [$list ];
  }
"

# The testlog build keeps going on test failures, so build it first and
# report the gate separately.
# shellcheck disable=SC2086
nix build --builders '' -L --impure ${NIX_BUILD_ARGS-} \
  -o result-conformance-testlog --expr "($expr).testlog"
status=0
# shellcheck disable=SC2086
nix build --builders '' -L --impure ${NIX_BUILD_ARGS-} \
  -o result-conformance --expr "($expr).check" || status=$?
if [[ -n $print_log ]]; then
  cat result-conformance-testlog/testlog.txt
fi
if [[ -e result-conformance/report.txt ]]; then
  cat result-conformance/report.txt
else
  echo "conformance/run.sh: outcomes differ from expectations.toml; see" \
    "result-conformance-testlog/testlog.txt and the build log above" >&2
fi
exit "$status"
