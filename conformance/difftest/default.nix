# Probe derivations for `ekabuild-difftest` (docs/m3-design.md §8 item 5).
#
# Evaluated with the pinned C++ `nix-instantiate` against each daemon's
# isolated store, so every path here is relative to that store. Plain
# `derivation`s only: no nixpkgs, no stdenv. Builders run a host `bash` with
# a host coreutils on `PATH`, outside the test store, which works only with
# `sandbox = false` (M3a). Sandboxed runs (M3b) will need those tools in the
# store or in `sandbox-paths`.
#
# Returns:
#
# - `probes.<name>`: `{ drv, deterministic, expect, settings, compareLog }`:
#   - `drv`: the derivation built with `BuildPathsWithResults [drv^*]`;
#   - `deterministic`: compare output NAR hashes and sizes (otherwise only
#     paths, references and content addresses);
#   - `expect`: the `BuildResult` status the C++ daemon must give (a harness
#     self-check: a mismatch on the reference backend is a corpus bug);
#   - `settings`: `SetOptions` overrides for this probe (e.g. `timeout`);
#   - `compareLog`: compare the build log lines too.
# - `manifest`: `probes` without `drv`, for `nix-instantiate --eval --json`.
{
  # Absolute path of a bash; probe builders run `bash -c <script>`.
  shell,
  # Prefix of a coreutils (its `bin` goes on `PATH`).
  coreutils,
  system ? builtins.currentSystem,
}:

let
  mk =
    {
      name,
      script,
      ...
    }@args:
    derivation (
      removeAttrs args [ "script" ]
      // {
        inherit name system;
        builder = shell;
        args = [
          "-euc"
          script
        ];
        PATH = "${coreutils}/bin";
      }
    );

  probe =
    {
      drv,
      deterministic ? true,
      expect ? "Built",
      settings ? { },
      compareLog ? false,
    }:
    {
      inherit
        drv
        deterministic
        expect
        settings
        compareLog
        ;
    };

  dep = mk {
    name = "difftest-dep";
    script = ''echo dependency > "$out"'';
  };

  fixedContents = "fixed output\n";

  probes = {
    # One output, no references.
    trivial = probe {
      drv = mk {
        name = "difftest-trivial";
        script = ''echo hello > "$out"'';
      };
      compareLog = true;
    };

    # Three outputs; `dev` refers to `lib`, `out` to both.
    multiple-outputs = probe {
      drv = mk {
        name = "difftest-multiple-outputs";
        outputs = [
          "out"
          "dev"
          "lib"
        ];
        script = ''
          echo lib > "$lib"
          mkdir "$dev"
          echo "$lib" > "$dev/lib-path"
          mkdir "$out"
          echo "$dev $lib" > "$out/paths"
        '';
      };
    };

    # A reference to another derivation's output, which is built first.
    references = probe {
      drv = mk {
        name = "difftest-references";
        script = ''
          mkdir "$out"
          echo ${dep} > "$out/dep-path"
          cat ${dep} > "$out/dep-contents"
        '';
      };
    };

    # The output refers to itself.
    self-reference = probe {
      drv = mk {
        name = "difftest-self-reference";
        script = ''
          mkdir "$out"
          echo "$out" > "$out/self"
          ln -s "$out/self" "$out/link"
        '';
      };
    };

    # `__structuredAttrs`: only NIX_ATTRS_{JSON,SH}_FILE in the env; the
    # output holds the rendered `.attrs.json`, which must be byte-identical.
    structured-attrs = probe {
      drv = mk {
        name = "difftest-structured-attrs";
        __structuredAttrs = true;
        nested = {
          a = 1;
          b = [
            "x"
            true
            null
          ];
          c."with space" = "\"quoted\"\n\ttab";
        };
        float = 1.5;
        script = ''
          source "$NIX_ATTRS_SH_FILE"
          mkdir "''${outputs[out]}"
          cp "$NIX_ATTRS_JSON_FILE" "''${outputs[out]}/attrs.json"
          # `.attrs.sh` declares only strings, ints and bools (not `float`).
          echo "''${outputs[out]} ''${float-unset}" > "''${outputs[out]}/sh-view"
        '';
      };
    };

    # Fixed-output, flat SHA-256.
    fod = probe {
      drv = mk {
        name = "difftest-fod";
        outputHashMode = "flat";
        outputHashAlgo = "sha256";
        outputHash = builtins.hashString "sha256" fixedContents;
        script = ''echo "fixed output" > "$out"'';
      };
    };

    # Fixed-output with the wrong hash: `OutputRejected` (a `HashMismatch`
    # on the wire) with the SRI "hash mismatch" message.
    fod-mismatch = probe {
      drv = mk {
        name = "difftest-fod-mismatch";
        outputHashMode = "recursive";
        outputHashAlgo = "sha256";
        outputHash = builtins.hashString "sha256" "something else";
        script = ''echo not what was promised > "$out"'';
      };
      expect = "OutputRejected";
    };

    # Floating content-addressed, with a self-reference (masked hashing)
    # and a reference to an input-addressed dependency.
    ca-floating = probe {
      drv = mk {
        name = "difftest-ca-floating";
        __contentAddressed = true;
        outputHashMode = "recursive";
        outputHashAlgo = "sha256";
        script = ''
          mkdir "$out"
          echo "$out" > "$out/self"
          echo ${dep} > "$out/dep"
        '';
      };
    };

    # The builder exits 1 after logging: `PermanentFailure`, with the
    # "Last n log lines" tail in the message.
    failing = probe {
      drv = mk {
        name = "difftest-failing";
        script = ''
          echo "about to fail"
          echo "on stderr" >&2
          exit 1
        '';
      };
      expect = "PermanentFailure";
      compareLog = true;
    };

    # `timeout = 2`: killed, `TimedOut`, "timed out after 2 seconds".
    timeout = probe {
      drv = mk {
        name = "difftest-timeout";
        script = ''
          echo started
          sleep 60
          touch "$out"
        '';
      };
      deterministic = false;
      expect = "TimedOut";
      settings.timeout = "2";
    };

    # `max-silent-time = 2`: `TimedOut` with the silence message.
    max-silent-time = probe {
      drv = mk {
        name = "difftest-max-silent-time";
        script = ''
          echo started
          sleep 60
          touch "$out"
        '';
      };
      deterministic = false;
      expect = "TimedOut";
      settings.max-silent-time = "2";
    };

    # `allowedReferences = []`, but the output refers to `dep`.
    allowed-references = probe {
      drv = mk {
        name = "difftest-allowed-references";
        allowedReferences = [ ];
        script = ''echo ${dep} > "$out"'';
      };
      expect = "OutputRejected";
    };

    # `allowedReferences` naming the dependency: passes.
    allowed-references-ok = probe {
      drv = mk {
        name = "difftest-allowed-references-ok";
        allowedReferences = [ dep ];
        script = ''echo ${dep} > "$out"'';
      };
    };
  };
in
{
  inherit probes;
  manifest = builtins.mapAttrs (_: p: removeAttrs p [ "drv" ]) probes;
}
