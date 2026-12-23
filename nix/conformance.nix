# Upstream Nix's functional test suite against a daemon behind the shim
# (research/conformance-testing.md §1.8).
#
# Returns `{ testlog, check }`:
#
# - `testlog`: upstream's `nix-functional-tests` with the shim as
#   `test-daemon` and `conformance/upstream/overrides.sh` applied. Test
#   failures don't fail the build; `$out/testlog.json` (and `testlog.txt`)
#   hold meson's results.
# - `check`: compares `testlog.json` with `expectations.toml` using
#   `ekabuild-conformance compare`; fails on any mismatch (unexpected
#   failures, passes or skips, new or missing tests). `$out` holds the log
#   and the report. For the control backend `xfail` entries (ekabuildd
#   gaps) must pass (`compare --control`).
{
  lib,
  runCommand,
  callPackage,
  # nix-upstream.packages.${system}
  upstream,
  # The ekabuild package (nix/package.nix), for `ekabuild-conformance`.
  ekabuild,
  # "control" (C++ daemon of the pin) or "ekabuild" (`ekabuildd`).
  backend,
  expectations ? ../conformance/upstream/expectations.toml,
}:

assert lib.elem backend [
  "control"
  "ekabuild"
];

let
  shim = callPackage ../conformance/upstream/shim.nix {
    inherit (upstream) nix-cli;
    ekabuild = if backend == "ekabuild" then ekabuild else null;
  };

  testlog =
    (upstream.nix-functional-tests.override {
      pname = "ekabuild-conformance-${backend}";
      test-daemon = shim;
    }).overrideAttrs
      (prev: {
        postPatch = (prev.postPatch or "") + ''
          # Overrides win over upstream's definitions (startDaemon,
          # doClearStore); see the file for what and why.
          echo 'source ${../conformance/upstream/overrides.sh}' >> common/functions.sh

          # The ssh-ng remote side goes through the shim's nix-daemon too.
          for f in common/nix2-daemon-stdio.sh common/nix2-daemon-untrusting.sh; do
            substituteInPlace "$f" --replace-fail 'exec nix-daemon ' \
              'exec "''${NIX_DAEMON_PACKAGE:+$NIX_DAEMON_PACKAGE/bin/}nix-daemon" '
          done
        '';

        # nixpkgs' meson hook passes --timeout-multiplier=0 (no timeouts);
        # restore upstream's 300 s per test, doubled for loaded builders, so a
        # hung daemon can't hang the run.
        dontAddTimeoutMultiplier = true;
        mesonCheckFlags = (prev.mesonCheckFlags or [ ]) ++ [ "--timeout-multiplier=2" ];

        # Keep going on test failures: outcomes are gated by `check` below.
        # Calling the phase in an `||` list disables `set -e` inside it, so
        # `meson test` failing still reaches postCheck.
        checkPhase = ''
          mesonCheckPhase || true
        '';

        installPhase = ''
          runHook preInstall
          mkdir -p $out
          cp meson-logs/testlog.json meson-logs/testlog.txt $out/
          runHook postInstall
        '';

        passthru = (prev.passthru or { }) // {
          inherit shim backend;
        };
      });

  check =
    runCommand "ekabuild-conformance-${backend}-check"
      {
        nativeBuildInputs = [ ekabuild ];
        passthru = { inherit testlog; };
      }
      ''
        mkdir -p $out
        ln -s ${testlog}/testlog.json ${testlog}/testlog.txt $out/
        status=0
        ekabuild-conformance compare ${lib.optionalString (backend == "control") "--control "}${testlog}/testlog.json ${expectations} \
          > $out/report.txt || status=$?
        cat $out/report.txt
        if [ "$status" != 0 ]; then
          echo "conformance-${backend}: outcomes differ from expectations.toml" \
            "(log: ${testlog}/testlog.json)" >&2
          exit "$status"
        fi
      '';
in
{
  inherit testlog check shim;
}
