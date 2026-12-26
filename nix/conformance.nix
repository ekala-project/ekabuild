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
#
# `tests` restricts the run to a subset (`conformance/run.sh`): entries are
# `suite/name` or `name` (meson globs allowed, e.g. `ca/*`). Meson selects
# by name and, when every entry names a suite, by suite too, so the run can
# be a superset (`ca/build main/simple` also runs `main/build`). `check`
# then compares only the tests that ran.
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
  # The pin's `SANDBOX_SHELL` (its nixpkgs' busybox-sandbox-shell), which
  # the tests also use as `$busybox`: ekabuildd's default `/bin/sh` in the
  # sandbox must be the same file (build-remote-trustless binds it by path).
  sandboxShell ? null,
  expectations ? ../conformance/upstream/expectations.toml,
  tests ? [ ],
  jq,
  gawk,
}:

assert lib.elem backend [
  "control"
  "ekabuild"
];

let
  parsed = map (
    t:
    let
      parts = lib.splitString "/" t;
    in
    if lib.length parts == 2 then
      {
        suite = lib.elemAt parts 0;
        name = lib.elemAt parts 1;
      }
    else if lib.length parts == 1 then
      {
        suite = null;
        name = t;
      }
    else
      throw "conformance: bad test selector '${t}' (want suite/name or name)"
  ) tests;
  allQualified = tests != [ ] && lib.all (p: p.suite != null) parsed;
  # `meson test [--suite S]... NAME...`.
  selectFlags =
    lib.optionals allQualified (
      lib.concatMap (s: [
        "--suite"
        s
      ]) (lib.unique (map (p: p.suite) parsed))
    )
    ++ lib.unique (map (p: p.name) parsed);
  subset = tests != [ ];
  suffix = lib.optionalString subset "-subset";

  # Orchestrator-side remote-build ports (docs/m5-design.md §1.4 gate 2):
  # conformance/remote/orchestrator-*.sh, run as the meson suite
  # `ekabuild-remote` next to upstream's tests (they source its common.sh
  # and use its .nix files); the other files there are sourced helpers.
  remoteDir = ../conformance/remote;
  remoteTests = lib.sort lib.lessThan (
    lib.filter (n: lib.hasPrefix "orchestrator-" n && lib.hasSuffix ".sh" n) (
      lib.attrNames (builtins.readDir remoteDir)
    )
  );
  remoteSuite = ''
    suites += {
      'name' : 'ekabuild-remote',
      'deps' : [],
      'tests' : [
    ${lib.concatMapStrings (t: "    '${t}',\n") remoteTests}  ],
      'workdir' : meson.current_source_dir(),
    }
  '';

  shim = callPackage ../conformance/upstream/shim.nix {
    inherit (upstream) nix-cli;
    ekabuild = if backend == "ekabuild" then ekabuild else null;
  };

  testlog =
    (upstream.nix-functional-tests.override {
      pname = "ekabuild-conformance-${backend}${suffix}";
      test-daemon = shim;
    }).overrideAttrs
      (prev: {
        postPatch = (prev.postPatch or "") + ''
          # Overrides win over upstream's definitions (startDaemon,
          # doClearStore); see the file for what and why.
          echo 'source ${../conformance/upstream/overrides.sh}' >> common/functions.sh

          # optimise-store.sh optimises with `NIX_REMOTE=""`, i.e. the C++
          # local store behind the daemon (upstream: "XXX: This should work
          # through the daemon too"). ekabuild never writes `db.sqlite`, so
          # that store is empty; send the same operation (`OptimiseStore`)
          # through the daemon instead, for both backends (docs/concerns.md).
          substituteInPlace optimise-store.sh \
            --replace-fail 'NIX_REMOTE="" nix-store --optimise' 'nix-store --optimise' \
            --replace-fail 'NIX_REMOTE="" nix store optimise' 'nix store optimise' \
            --replace-fail 'NIX_REMOTE="" nix store optimize' 'nix store optimize'

          # build.sh's "--keep-going and FOD" block passes `-j1` so that only
          # x1 runs (and fails) first. Under Decision 22 a client's job count
          # is not a per-request limit, so map it to the admin-set daemon-wide
          # value, as the harness does for `--max-jobs 2` (max-jobs = 4
          # below): restart the daemon with max-jobs = 1 around the block.
          # Harmless for the C++ daemon (its client-side -j1 already applies).
          substituteInPlace build.sh \
            --replace-fail '# --keep-going and FOD' \
              '_ekabuildSavedConfig=''${_EKABUILD_DAEMON_EXTRA_CONFIG-}; _EKABUILD_DAEMON_EXTRA_CONFIG="max-jobs = 1" restartDaemon
          # --keep-going and FOD' \
            --replace-fail '# Regression test: cancelled builds should not be reported as failures' \
              '_EKABUILD_DAEMON_EXTRA_CONFIG=$_ekabuildSavedConfig restartDaemon
          # Regression test: cancelled builds should not be reported as failures'

          # The `ekabuild-remote` suite (see `remoteSuite`).
          cp ${remoteDir}/*.sh .
          substituteInPlace meson.build --replace-fail 'foreach suite : suites' \
            ${lib.escapeShellArg remoteSuite}'foreach suite : suites'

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
        mesonCheckFlags = (prev.mesonCheckFlags or [ ]) ++ [ "--timeout-multiplier=2" ] ++ selectFlags;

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
      }
      // lib.optionalAttrs (backend == "ekabuild") {
        # Daemon-wide limits (Decision 22): tests like fixed-slow-vs-bad pass
        # `--max-jobs 2`, which only lowers a client's share under ekabuild.
        # Under `env`: the test derivation uses structured attrs, which
        # export only `env.*` to the build environment.
        env =
          (prev.env or { })
          // {
            _EKABUILD_DAEMON_EXTRA_CONFIG = "max-jobs = 4";
          }
          // lib.optionalAttrs (sandboxShell != null) {
            EKABUILD_SANDBOX_SHELL = "${sandboxShell}/bin/busybox";
          };
      });

  check =
    runCommand "ekabuild-conformance-${backend}${suffix}-check"
      {
        nativeBuildInputs = [
          ekabuild
        ]
        ++ lib.optionals subset [
          jq
          gawk
        ];
        passthru = { inherit testlog; };
      }
      ''
        mkdir -p $out
        ln -s ${testlog}/testlog.json ${testlog}/testlog.txt $out/
        expectations=${expectations}
        ${lib.optionalString subset ''
          # Keep only the expectations of tests that ran, as (suite, name)
          # pairs split like `ekabuild-conformance` does.
          jq -r '.name
            | if contains(" - ") then
                (split(" - ") | [(.[0] | split("+")[0]), (.[1:] | join(" - ") | split(":") | last)])
              else
                (split(":") | [.[0], (.[1:] | join(":"))])
              end
            | @tsv' ${testlog}/testlog.json > ran.tsv
          echo "conformance subset: $(wc -l < ran.tsv) tests ran"
          awk -F'\t' '
            NR == FNR { keep[$1 "\t" $2] = 1; next }
            /^\[/ { suite = substr($0, 2, length($0) - 2); print; next }
            /^"/ {
              match($0, /^"[^"]*"/)
              if ((suite "\t" substr($0, 2, RLENGTH - 2)) in keep) print
              next
            }
            { print }
          ' ran.tsv ${expectations} > $out/expectations-subset.toml
          expectations=$out/expectations-subset.toml
        ''}
        status=0
        ekabuild-conformance compare ${
          lib.optionalString (backend == "control") "--control "
        }${testlog}/testlog.json "$expectations" \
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
