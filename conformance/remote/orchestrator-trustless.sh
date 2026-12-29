#!/usr/bin/env bash
# SPDX-License-Identifier: LGPL-2.1-or-later
# Derived from upstream Nix's tests/functional/build-remote-trustless.sh,
# tests/functional/build-remote-trustless-should-pass-{0,1,2,3}.sh,
# tests/functional/build-remote-trustless-after.sh (NixOS/nix 2.37.0,
# 2984107c). See LICENSES/LGPL-2.1-or-later.txt.
# Copyright the Nix contributors; modifications for ekabuild.

# Ports of build-remote-trustless-should-pass-{0,1,2,3}.sh with the daemon
# as the orchestrator, against the stock C++ remote of the pin and against
# the daemon under test as the remote: `ssh://` + `nix-store` and
# `ssh-ng://` + `nix-daemon` (the remote trusts us), and `ssh-ng://` +
# `nix-daemon --force-untrusted` (it does not; fine, since every
# input-addressed input is built there, or the derivations are
# fixed-output). The builders sign their outputs (Decision 33).

source common.sh

enableFeatures "daemon-trust-override"

source ekabuild-remote-common.sh

remoteDir=$TEST_ROOT/remote

cat > "$TEST_ROOT/bin/untrusting-cxx" <<EOF2
#!/bin/sh
exec $(type -P nix-daemon) --force-untrusted "\$@"
EOF2
cat > "$TEST_ROOT/bin/untrusting-test" <<EOF2
#!/bin/sh
exec $(type -P test-daemon) --force-untrusted "\$@"
EOF2
chmod +x "$TEST_ROOT"/bin/untrusting-*

makeBuilderKey

# build-remote-trustless.sh and build-remote-trustless-after.sh.
trustless() {
  local file=$1 proto=$2 prog=$3
  startOrchestrator "$(signedConfig)"
  chmod -R +w "$remoteDir" 2> /dev/null || true
  rm -rf "$remoteDir"
  nix-build "$file" -o "$TEST_ROOT/result" --max-jobs 0 \
    --arg busybox "$busybox" \
    --builders "$proto://localhost?remote-program=$prog&remote-store=${remoteDir}%3Fsystem-features=foo%20bar%20baz - - 1 1 foo,bar,baz"
  outPath=$(readlink -f "$TEST_ROOT/result")
  grep 'FOO BAR BAZ' "${remoteDir}/${outPath}"
  grep 'FOO BAR BAZ' "$TEST_ROOT/machine0/${outPath}"
}

# should-pass-0: remote trusts us (legacy serve protocol).
trustless build-hook.nix ssh "$cxxStore"
# should-pass-1: remote trusts us.
trustless build-hook.nix ssh-ng "$cxxDaemon"
trustless build-hook.nix ssh-ng "$testDaemon"
# should-pass-2: remote doesn't trust us.
trustless build-hook.nix ssh-ng untrusting-cxx
trustless build-hook.nix ssh-ng untrusting-test
# should-pass-3: remote doesn't trust us, but only fixed CA derivations.
trustless build-hook-ca-fixed.nix ssh-ng untrusting-cxx
trustless build-hook-ca-fixed.nix ssh-ng untrusting-test
