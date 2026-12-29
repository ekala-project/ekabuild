# The activity-stream comparison (conformance/activity/run.sh, concerns 66
# and 235): what `nix build --log-format internal-json -v` shows of the
# same requests against the pinned C++ daemon and against ekabuildd,
# compared structurally by `ekabuild-conformance activities`.
#
# Returns:
#
# - `wrapper`: run.sh with the pinned C++ nix, ekabuildd, a bash, a
#   coreutils and a python (the HTTP cache) filled in; arguments pass
#   through (`--candidate cpp`, `--keep`, `--out DIR`). The flake app
#   `activity`. `EKABUILDD=…` overrides the daemon.
# - `check { candidate }`: runs it in the build sandbox (loopback only)
#   and keeps the captured streams in `$out`. `cpp` is the harness
#   self-check.
{
  lib,
  runCommand,
  writeShellApplication,
  bash,
  coreutils,
  python3,
  # nix-upstream.packages.${system}
  upstream,
  # The ekabuild package (nix/package.nix).
  ekabuild,
  scenarioDir ? ../conformance/activity,
}:

let
  env = ''
    export NIX_BIN=${upstream.nix-cli}/bin
    export CONFORMANCE=${lib.getExe' ekabuild "ekabuild-conformance"}
    export SHELL_BIN=${lib.getExe bash}
    export COREUTILS=${coreutils}
    export PYTHON=${lib.getExe python3}
  '';

  wrapper = writeShellApplication {
    name = "ekabuild-activity";
    text = ''
      ${env}
      export EKABUILDD="''${EKABUILDD:-${lib.getExe' ekabuild "ekabuildd"}}"
      exec ${bash}/bin/bash ${scenarioDir}/run.sh "$@"
    '';
  };

  check =
    {
      candidate ? "cpp",
    }:
    runCommand "ekabuild-activity-cpp-vs-${candidate}"
      {
        meta.description = "ekabuild activity-stream comparison, cpp vs ${candidate}";
      }
      ''
        export HOME=$TMPDIR
        ${env}
        export EKABUILDD=${lib.getExe' ekabuild "ekabuildd"}
        mkdir -p $out
        status=0
        ${bash}/bin/bash ${scenarioDir}/run.sh --candidate ${candidate} --out $out > $out/report.txt 2>&1 || status=$?
        cat $out/report.txt
        exit "$status"
      '';
in
{
  inherit wrapper check;
}
