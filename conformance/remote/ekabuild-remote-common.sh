# shellcheck shell=bash
# SPDX-License-Identifier: LGPL-2.1-or-later
# Derived from upstream Nix's tests/functional/build-remote.sh,
# tests/functional/build-remote-trustless.sh (NixOS/nix 2.37.0, 2984107c). See
# LICENSES/LGPL-2.1-or-later.txt.
# Copyright the Nix contributors; modifications for ekabuild.
#
# Orchestrator-side ports of upstream's remote-build tests
# (docs/m5-design.md §1.4 gate 2, WP8). Sourced by conformance/remote/*.sh,
# which nix/conformance.nix copies into upstream's tests/functional and runs
# as the meson suite `ekabuild-remote`, for both backends.
#
# Upstream's build-remote*.sh run the *client* as a C++ chroot store
# (`--store $TEST_ROOT/machine0`), so the build hook runs in the client and
# the daemon under test is only ever a remote. Here the test daemon itself
# serves that chroot store (`nix daemon --store $TEST_ROOT/machine0`, i.e.
# `ekabuildd --store …` behind the shim) and the client talks to it, so the
# daemon is the orchestrator: client -> daemon -> remote builders. With the
# C++ daemon (control) the daemon's build hook does the same job, so every
# assertion must hold for both backends; where the two legitimately differ
# (upstream's hook imports unsigned outputs and copies every output home),
# the test says so with `isEkabuildDaemon`.
#
# Remote builds need signatures under Decision 33 (strict by default): the
# stock builders get `secret-key-files` and the orchestrator the matching
# `trusted-public-keys`, through `NIX_CONFIG`, which every remote the
# daemon spawns (`ssh://localhost` and `ssh-ng://localhost` run their
# program directly; local-path machines are a child process) inherits.
# Tests that check the strict default itself leave the keys out.

source common.sh

requireSandboxSupport
requiresUnprivilegedUserNamespaces
[[ "${busybox-}" =~ busybox ]] || skipTest "no busybox"

# Whether the daemon under test is ekabuildd (the shim execs it).
isEkabuildDaemon() {
  grep -q ekabuildd "${NIX_DAEMON_PACKAGE:-/nonexistent}/bin/nix-daemon" 2> /dev/null
}

# Stock C++ programs of the pin (the test's PATH), and the daemon under test
# as a `--stdio` remote (ekabuildd for the ekabuild backend), as short names
# on the PATH of the daemon and the client: the C++ hook names a lock file
# after the whole machine URI, which must stay under NAME_MAX.
# (Wrappers, not symlinks: `nix` is a multi-call binary.)
mkdir -p "$TEST_ROOT/bin"
wrap() {
  printf '#!%s\nexec %s "$@"\n' "$(type -P bash)" "$2" > "$TEST_ROOT/bin/$1"
  chmod +x "$TEST_ROOT/bin/$1"
}
wrap cxx-daemon "$(type -P nix-daemon)"
wrap cxx-store "$(type -P nix-store)"
wrap test-daemon "$(type -P "${NIX_DAEMON_PACKAGE:+$NIX_DAEMON_PACKAGE/bin/}nix-daemon")"
export PATH="$TEST_ROOT/bin:$PATH"
DAEMON_PATH="$TEST_ROOT/bin:$DAEMON_PATH"
cxxDaemon=cxx-daemon
cxxStore=cxx-store
testDaemon=test-daemon

# A store reference whose `nix path-info --all` lists what machine `$1` (a
# root directory) holds: its chroot store for C++ Nix, or over ssh-ng
# through the daemon under test, which owns local-path machines' stores
# for the ekabuild backend.
machineStore() {
  if [[ ${2-} == ekabuild ]] || { [[ ${2-} == local ]] && isEkabuildDaemon; }; then
    echo "ssh-ng://localhost?remote-store=$1&remote-program=$testDaemon"
  else
    echo "$1"
  fi
}

function join_by { local d=$1; shift; echo -n "$1"; shift; printf "%s" "${@/#/$d}"; }

# A builder key pair: $TEST_ROOT/builder.sec, its public key in $builderPub.
makeBuilderKey() {
  nix key generate-secret --key-name builder-1 > "$TEST_ROOT/builder.sec"
  builderPub=$(nix key convert-secret-to-public < "$TEST_ROOT/builder.sec")
}

# The configuration with which builders sign and the orchestrator trusts
# their key.
signedConfig() {
  printf 'secret-key-files = %s\ntrusted-public-keys = %s\n' \
    "$TEST_ROOT/builder.sec" "$builderPub"
}

# Restart the daemon as the orchestrator over the chroot store
# $TEST_ROOT/machine0 (wiped, as are the machines), with daemon-side
# configuration "$1", and point the client at it.
startOrchestrator() {
  killDaemon
  # Avoid the store dir being inside the sandbox build dir, as upstream.
  unset NIX_STORE_DIR
  chmod -R +w "$TEST_ROOT/machine"* 2> /dev/null || true
  rm -rf "$TEST_ROOT/machine"*
  mkdir -p "$TEST_ROOT/machine0/nix/store" "$TEST_ROOT/machine0/nix/var/log/nix/drvs"
  _EKABUILD_DAEMON_FLAGS="--store $TEST_ROOT/machine0" \
    _EKABUILD_DAEMON_EXTRA_CONFIG="${1-}" startDaemon
  # The client's view of that store: its log dir and real paths are under
  # the root, as the daemon's are.
  export NIX_REMOTE="unix://$NIX_DAEMON_SOCKET_PATH?root=$TEST_ROOT/machine0"
}

# Whether `$1` (a store path) is valid at home.
validAtHome() {
  nix-store -q --hash "$1" > /dev/null 2>&1
}
