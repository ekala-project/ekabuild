# `ekabuild-difftest` wiring (docs/m3-design.md §8 item 5).
#
# Returns:
#
# - `wrapper`: `ekabuild-difftest` with the pinned C++ `nix-daemon` and
#   `nix-instantiate`, the corpus, a bash, a coreutils and a util-linux
#   (the nested-namespace probe) filled in. Extra
#   arguments pass through (`--candidate cpp`, `--probe NAME`, `--json F`,
#   `--ekabuildd PATH`, …). The flake app `difftest`.
# - `check { reference, candidate }`: runs the corpus in the build sandbox
#   and keeps the report (`$out/report.txt`, `$out/report.json`).
#   `cpp`/`cpp` is the harness self-check (flake check `difftest-control`);
#   `cpp`/`ekabuild` passes while ekabuildd reports every probe as
#   unsupported, and becomes the M3 gate once builds land.
{
  lib,
  runCommand,
  writeShellApplication,
  bash,
  coreutils,
  util-linux,
  # nix-upstream.packages.${system}
  upstream,
  # The ekabuild package (nix/package.nix): `ekabuild-difftest`, `ekabuildd`.
  ekabuild,
  corpus ? ../conformance/difftest,
}:

let
  nixBin = "${upstream.nix-cli}/bin";
  fixedArgs = [
    "--nix-bin"
    nixBin
    "--corpus"
    "${corpus}/default.nix"
    "--shell"
    (lib.getExe bash)
    "--coreutils"
    "${coreutils}"
    "--util-linux"
    "${lib.getBin util-linux}"
  ];

  wrapper = writeShellApplication {
    name = "ekabuild-difftest";
    text = ''
      exec ${lib.getExe' ekabuild "ekabuild-difftest"} \
        --ekabuildd "''${EKABUILDD:-${lib.getExe' ekabuild "ekabuildd"}}" \
        ${lib.escapeShellArgs fixedArgs} "$@"
    '';
  };

  check =
    {
      reference ? "cpp",
      candidate ? "cpp",
      # `sandbox = true` in both daemons plus the sandbox probes: needs
      # unprivileged user namespaces in the build sandbox (Nix's own
      # sandbox allows them; the C++ daemon then sandboxes too).
      sandbox ? false,
    }:
    runCommand "ekabuild-difftest-${reference}-vs-${candidate}${lib.optionalString sandbox "-sandbox"}"
      {
        # Builds run in nested unsandboxed daemons; time-based probes
        # (timeout, max-silent-time) need a few seconds each.
        meta.description = "ekabuild differential build test, ${reference} vs ${candidate}";
      }
      ''
        mkdir -p $out
        export HOME=$TMPDIR
        # Keep the socket path short: $TMPDIR may be long.
        work=$(mktemp -d /tmp/ekb-difftest.XXXXXX 2>/dev/null || mktemp -d)
        status=0
        ${lib.getExe' ekabuild "ekabuild-difftest"} \
          --reference ${reference} --candidate ${candidate} \
          --ekabuildd ${lib.getExe' ekabuild "ekabuildd"} \
          ${lib.escapeShellArgs fixedArgs} \
          --work "$work" --json $out/report.json \
          ${lib.optionalString sandbox "--sandbox"} \
          > $out/report.txt || status=$?
        cat $out/report.txt
        exit "$status"
      '';
in
{
  inherit wrapper check;
}
