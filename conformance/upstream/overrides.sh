# shellcheck shell=bash
# SPDX-License-Identifier: LGPL-2.1-or-later
# Derived from upstream Nix's tests/functional/common/functions.sh (NixOS/nix
# 2.37.0, 2984107c). See LICENSES/LGPL-2.1-or-later.txt.
# Copyright the Nix contributors; modifications for ekabuild.
#
# ekabuild overrides for upstream Nix's functional test harness.
#
# Sourced at the end of nix:tests/functional/common/functions.sh (appended by
# the `postPatch` in nix/conformance.nix), so these definitions replace
# upstream's. They apply to both backends; for the control run (the C++
# daemon behind the shim) they must not change any outcome.
#
# - `startDaemon`: upstream's, plus `$_EKABUILD_DAEMON_FLAGS`, a configurable
#   start timeout, and killing a daemon that never created its socket (upstream
#   leaves it running, holding the test's stdout open).
# - `doClearStore`: upstream wipes the store and state dirs under a live
#   daemon, which works for the C++ daemon (it reopens `db.sqlite` per
#   connection) but not for a long-lived ekabuildd holding a DB, a CAS index
#   and caches. So: stop the daemon, wipe store, state and ekabuild state,
#   start it again (research/conformance-testing.md §1.3 item 1).

if [[ -z "${EKABUILD_OVERRIDES_SH_SOURCED-}" ]]; then

EKABUILD_OVERRIDES_SH_SOURCED=1

# nix:tests/functional/common/functions.sh `startDaemon`.
startDaemon() {
    if isTestOnNixOS; then
      die "startDaemon: not supported when testing on NixOS. Is it really needed? If so add conditionals; e.g. if ! isTestOnNixOS; then ..."
    fi

    # Don't start the daemon twice, as this would just make it loop indefinitely.
    if [[ "${_NIX_TEST_DAEMON_PID-}" != '' ]]; then
        return
    fi
    # Start the daemon, wait for the socket to appear.
    rm -f "$NIX_DAEMON_SOCKET_PATH"
    # shellcheck disable=SC2086
    # `_EKABUILD_DAEMON_EXTRA_CONFIG` (ekabuild backend only) is daemon-side
    # nix.conf text, e.g. `max-jobs`: a client's `--max-jobs N` is only a
    # share of the daemon-wide limit (Decisions 22, 40 (c)) and cannot raise
    # it, so the daemon gets the admin-set value a real deployment would have.
    NIX_CONFIG="${NIX_CONFIG-}${_EKABUILD_DAEMON_EXTRA_CONFIG:+
$_EKABUILD_DAEMON_EXTRA_CONFIG}" \
    PATH=$DAEMON_PATH nix --log-format raw daemon ${_EKABUILD_DAEMON_FLAGS-} 2>> "$TEST_ROOT/daemon-log" &
    _NIX_TEST_DAEMON_PID=$!
    export _NIX_TEST_DAEMON_PID
    local i daemonStarted=
    for ((i = 0; i < ${_EKABUILD_DAEMON_START_TIMEOUT:-60}; i++)); do
        if [[ -S $NIX_DAEMON_SOCKET_PATH ]]; then
          daemonStarted=1
          break;
        fi
        if ! kill -0 "$_NIX_TEST_DAEMON_PID" 2> /dev/null; then
          wait "$_NIX_TEST_DAEMON_PID" || echo "daemon exited with status $?" >&2
          unset _NIX_TEST_DAEMON_PID
          echo "daemon died unexpectedly; tail of $TEST_ROOT/daemon-log:" >&2
          tail -n 20 "$TEST_ROOT/daemon-log" >&2 || true
          exit 1
        fi
        sleep 0.1
    done
    if [[ -z $daemonStarted ]]; then
      kill -9 "$_NIX_TEST_DAEMON_PID" 2> /dev/null || true
      wait "$_NIX_TEST_DAEMON_PID" 2> /dev/null || true
      unset _NIX_TEST_DAEMON_PID
      fail "Didn't manage to start the daemon"
    fi
    trap "killDaemon" EXIT
    # Save for if daemon is killed
    NIX_REMOTE_OLD=$NIX_REMOTE
    export NIX_REMOTE=daemon
}

# nix:tests/functional/common/functions.sh `doClearStore`, restarting a
# running daemon around the wipe.
doClearStore() {
    echo "clearing store..."
    local restart= savedRemote savedTrap
    if [[ -n "${_NIX_TEST_DAEMON_PID-}" ]]; then
        restart=1
        # Restore exactly what the test had, not what startDaemon would set.
        savedRemote=$NIX_REMOTE
        savedTrap=$(trap -p EXIT)
        killDaemon
    fi
    chmod -R +w "$NIX_STORE_DIR"
    rm -rf "$NIX_STORE_DIR"
    mkdir "$NIX_STORE_DIR"
    rm -rf "$NIX_STATE_DIR"
    mkdir "$NIX_STATE_DIR"
    if [[ -n "${EKABUILD_STATE_DIR-}" ]]; then
        chmod -R +w "$EKABUILD_STATE_DIR" 2> /dev/null || true
        rm -rf "$EKABUILD_STATE_DIR"
    fi
    clearProfiles
    if [[ -n $restart ]]; then
        startDaemon
        export NIX_REMOTE=$savedRemote
        eval "${savedTrap:-trap - EXIT}"
    fi
}

fi # EKABUILD_OVERRIDES_SH_SOURCED
