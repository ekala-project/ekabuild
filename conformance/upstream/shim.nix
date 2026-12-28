# The daemon shim handed to upstream's functional tests as `test-daemon`
# (`NIX_DAEMON_PACKAGE`).
#
# Upstream uses the daemon package in three ways
# (nix:tests/functional/common/{paths.sh,functions.sh}):
#
# - `startDaemon` runs `PATH=$NIX_DAEMON_PACKAGE/bin:$PATH nix --log-format
#   raw daemon`;
# - `isDaemonNewer` runs `$NIX_DAEMON_PACKAGE/bin/nix daemon --version`;
# - a few tests run the daemon package's `nix` as a *client*
#   (`fetchTree-file.sh`: `$NIX_DAEMON_PACKAGE/bin/nix eval`; `db-migration.sh`
#   and `user-envs-migration.sh` put its `bin` first on `PATH`).
#
# `overrides.sh` additionally routes `common/nix2-daemon-stdio.sh` (the
# ssh-ng `remote-program`) to the shim's `nix-daemon`.
#
# Backends:
#
# - control (`ekabuild = null`): both binaries forward verbatim to the C++
#   `nix-cli` of the pin, which must stay green for ekabuild's results to mean
#   anything;
# - ekabuild: `nix daemon …` and `nix-daemon …` exec `ekabuildd
#   --coexistence isolated …` (remaining daemon flags such as `--stdio`,
#   `--force-untrusted`, `--process-ops` pass through; `nix`'s global flags
#   before `daemon`, e.g. `--log-format raw`, are dropped), `--version`
#   prints the pinned version, and every other `nix …` execs the C++ `nix`.
#
# The scripts run bash in POSIX mode so it ignores `BASH_ENV`: the git, repl
# and plugins suites set it to a script sourcing `common.sh`, which would
# re-run `startDaemon` inside the shim.
{
  lib,
  runCommand,
  runtimeShell,
  nix-cli,
  ekabuild ? null,
  # What `nix daemon --version` reports for the ekabuild backend. Upstream
  # gates tests on it (`requireDaemonNewerThan`), up to 2.36pre today.
  daemonVersion ? "2.37.0",
  # Extra daemon-side nix.conf text for every ekabuildd the shim starts
  # (appended to `NIX_CONFIG`), e.g. `build-uid-broker = subuid` for the
  # suite in a VM (nix/tests/conformance-vm.nix). Empty: the shim is
  # unchanged.
  daemonConfig ? "",
}:

let
  nixExe = lib.getExe' nix-cli "nix";
  nixDaemonExe = lib.getExe' nix-cli "nix-daemon";

  control = ''
    cat > $out/bin/nix <<'SH'
    #!${runtimeShell} --posix
    exec ${nixExe} "$@"
    SH
    cat > $out/bin/nix-daemon <<'SH'
    #!${runtimeShell} --posix
    exec ${nixDaemonExe} "$@"
    SH
  '';

  # `daemonConfig` for the daemon only (clients would warn about ekabuild
  # settings); empty: nothing, so the default shim's text is unchanged.
  daemonEnv = lib.optionalString (daemonConfig != "") (
    "NIX_CONFIG=\"\${NIX_CONFIG-}\"${lib.escapeShellArg ("\n" + daemonConfig)} "
  );

  # Shared by both entry points: run ekabuildd with the daemon's arguments.
  daemonFn = ''
    ekabuild_daemon() {
      for a in "$@"; do
        if [[ $a == --version ]]; then
          echo "nix (Nix) ${daemonVersion}"
          exit 0
        fi
      done
      ${daemonEnv}exec ${lib.getExe' ekabuild "ekabuildd"} --coexistence isolated "$@"
    }
  '';

  ekabuildBackend = ''
    cat > $out/bin/nix <<'SH'
    #!${runtimeShell} --posix
    ${daemonFn}
    # Find the subcommand, skipping nix's global flags (those the test
    # suite passes before `daemon`: `--log-format raw`, `--option k v`, …).
    i=1
    while (( i <= $# )); do
      a=''${!i}
      case $a in
        --option) (( i += 3 )) ;;
        --log-format | --store | --eval-store | --experimental-features | \
        --extra-experimental-features) (( i += 2 )) ;;
        -*) (( i += 1 )) ;;
        daemon) ekabuild_daemon "''${@:i+1}" ;;
        *) break ;;
      esac
    done
    exec ${nixExe} "$@"
    SH
    cat > $out/bin/nix-daemon <<'SH'
    #!${runtimeShell} --posix
    ${daemonFn}
    ekabuild_daemon "$@"
    SH
  '';
in
runCommand "ekabuild-test-daemon-shim-${if ekabuild == null then "control" else "ekabuild"}"
  {
    inherit (nix-cli) version;
    passthru = { inherit nix-cli ekabuild; };
    meta.description = "Daemon shim for upstream Nix functional tests";
  }
  ''
    mkdir -p $out/bin
    ${if ekabuild == null then control else ekabuildBackend}
    chmod +x $out/bin/nix $out/bin/nix-daemon
  ''
