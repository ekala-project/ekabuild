#!/usr/bin/env bash
# SPDX-License-Identifier: LGPL-2.1-or-later
# Derived from upstream Nix's
# tests/functional/build-remote-trustless-should-fail-0.sh,
# tests/functional/build-remote-trustless.sh (NixOS/nix 2.37.0, 2984107c). See
# LICENSES/LGPL-2.1-or-later.txt.
# Copyright the Nix contributors; modifications for ekabuild.

# Port of build-remote-trustless-should-fail-0.sh with the daemon as the
# orchestrator: input2 is built at home (unsigned: no keys anywhere); the
# remote does not trust us, so uploading that input-addressed input for
# input3 must fail with the remote's message.

source common.sh

enableFeatures "daemon-trust-override"

source ekabuild-remote-common.sh

remoteDir=$TEST_ROOT/remote

cat > "$TEST_ROOT/bin/untrusting-cxx" <<EOF2
#!/bin/sh
exec $(type -P nix-daemon) --force-untrusted "\$@"
EOF2
chmod +x "$TEST_ROOT/bin/untrusting-cxx"

startOrchestrator "system-features = bar"

# We first build a dependency of the derivation we eventually want to
# build, at home.
nix-build build-hook.nix -A passthru.input2 \
  -o "$TEST_ROOT/input2" \
  --arg busybox "$busybox"

# Now when we go to build that downstream derivation, the input-addressed
# `input2` has to be copied to the remote store, which refuses it.
expectStderr 1 nix-build build-hook.nix -o "$TEST_ROOT/result" --max-jobs 0 \
  --arg busybox "$busybox" \
  --builders "ssh-ng://localhost?remote-program=untrusting-cxx&remote-store=${remoteDir}%3Fsystem-features=foo%20bar%20baz - - 1 1 foo,bar,baz" \
    | grepQuiet "cannot add path '[^ ]*' because it lacks a signature by a trusted key"
