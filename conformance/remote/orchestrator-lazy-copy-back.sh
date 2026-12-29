#!/usr/bin/env bash
# SPDX-License-Identifier: LGPL-2.1-or-later
# Derived from upstream Nix's tests/functional/build-remote.sh (NixOS/nix
# 2.37.0, 2984107c). See LICENSES/LGPL-2.1-or-later.txt.
# Copyright the Nix contributors; modifications for ekabuild.

# Lazy copy-back (Decision 8, docs/m5-design.md §4.2), with the daemon as
# the orchestrator: after a `--max-jobs 0` build of build-hook.nix, only
# the requested output is valid at home under ekabuildd; the intermediates
# (input1..3) stay on the builders. With `keep-intermediates = all` they
# are copied home in the background. Upstream's hook copies every output
# home, so for the C++ daemon they are valid in both cases.

source common.sh

source ekabuild-remote-common.sh

builders="ssh-ng://localhost?remote-program=$cxxDaemon&remote-store=$TEST_ROOT/machine1%3Fsystem-features=foo%20bar%20baz - - 1 1 foo,bar,baz"

makeBuilderKey

intermediates() {
  local i
  for i in input1 input2 input3; do
    nix-instantiate --eval --raw build-hook.nix --arg busybox "$busybox" -A "passthru.$i.outPath"
    echo
  done
}

build() {
  nix build -L -f build-hook.nix -o "$TEST_ROOT/result" --max-jobs 0 \
    --arg busybox "$busybox" --builders "$builders"
  grep 'FOO BAR BAZ' "$TEST_ROOT/machine0/$(readlink -f "$TEST_ROOT/result")"
}

startOrchestrator "$(signedConfig)"
build
for p in $(intermediates); do
  if isEkabuildDaemon; then
    ! validAtHome "$p" || fail "intermediate $p was copied home"
  else
    validAtHome "$p"
  fi
done
# Asking for an intermediate copies it home (reported as substituted).
nix build -L -f build-hook.nix --no-link --max-jobs 0 \
  --arg busybox "$busybox" --builders "$builders" passthru.input1
validAtHome "$(intermediates | head -n1)"

startOrchestrator "$(signedConfig)
keep-intermediates = all"
build
for p in $(intermediates); do
  for ((i = 0; i < 300; i++)); do
    validAtHome "$p" && break
    sleep 0.1
  done
  validAtHome "$p" || fail "intermediate $p was not copied home"
done
