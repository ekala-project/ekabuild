#!/usr/bin/env bash
# SPDX-License-Identifier: LGPL-2.1-or-later
# Derived from upstream Nix's tests/functional/build-remote.sh (NixOS/nix
# 2.37.0, 2984107c). See LICENSES/LGPL-2.1-or-later.txt.
# Copyright the Nix contributors; modifications for ekabuild.

# Decision 33's strict default, with the daemon as the orchestrator: an
# input-addressed output built remotely is imported only with a signature
# by a key the orchestrator trusts for that machine (`builder-keys`, else
# `trusted-public-keys`), or from a machine opted out daemon-side with
# `builder-trust = <machine>=trusted-unsigned`. Otherwise ekabuildd refuses
# it ("… lacks a valid signature by a key trusted for that machine").
# Upstream's hook copies outputs back with `NoCheckSigs`, so the C++
# daemon builds in every case.

source common.sh

source ekabuild-remote-common.sh

# A stock builder that signs with its own key (not the daemon's).
nix key generate-secret --key-name builder-2 > "$TEST_ROOT/builder2.sec"
builder2Pub=$(nix key convert-secret-to-public < "$TEST_ROOT/builder2.sec")
cat > "$TEST_ROOT/bin/signing-daemon" <<EOF2
#!/bin/sh
NIX_CONFIG="secret-key-files = $TEST_ROOT/builder2.sec" exec $(type -P nix-daemon) "\$@"
EOF2
chmod +x "$TEST_ROOT/bin/signing-daemon"
makeBuilderKey

machine() {
  echo "ssh-ng://localhost?remote-program=$1&remote-store=$TEST_ROOT/machine1%3Fsystem-features=foo%20bar%20baz - - 1 1 foo,bar,baz"
}

nixBuild() {
  rm -f "$TEST_ROOT/result"
  nix build -L -f build-hook.nix -o "$TEST_ROOT/result" --max-jobs 0 \
    --arg busybox "$busybox" --builders "$1"
}

build() {
  nixBuild "$1"
  grep 'FOO BAR BAZ' "$TEST_ROOT/machine0/$(readlink -f "$TEST_ROOT/result")"
}

refused() {
  if isEkabuildDaemon; then
    expectStderr 1 nixBuild "$1" \
      | grepQuiet "lacks a valid signature by a key trusted for that machine"
    [[ ! -e "$TEST_ROOT/result" ]]
  else
    build "$1"
  fi
}

# Unsigned.
startOrchestrator ""
refused "$(machine "$cxxDaemon")"

# Signed with a key the orchestrator does not trust.
startOrchestrator "trusted-public-keys = $builderPub"
refused "$(machine signing-daemon)"

# Signed with a key in `trusted-public-keys`.
startOrchestrator "trusted-public-keys = $builder2Pub"
build "$(machine signing-daemon)"

# Signed with the machine's own key (`builder-keys` replaces
# `trusted-public-keys` for that machine).
startOrchestrator "trusted-public-keys = $builderPub
builder-keys = localhost=$builder2Pub"
build "$(machine signing-daemon)"
startOrchestrator "trusted-public-keys = $builder2Pub
builder-keys = localhost=$builderPub"
refused "$(machine signing-daemon)"

# Unsigned, with the explicit per-machine opt-out.
startOrchestrator "builder-trust = localhost=trusted-unsigned"
build "$(machine "$cxxDaemon")"
