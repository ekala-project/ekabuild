{
  description = "ekabuild: a Rust nix-daemon with a block content-addressed store";

  inputs = {
    nixpkgs.url = "github:nixos/nixpkgs/c8f90650c15282fa8656a041bfbbd2403997a9a7";
    # Upstream Nix, pinned to the release ekabuild conforms to. Supplies the
    # golden protocol vectors and the functional test suite (LGPL-2.1, used
    # only as test inputs). Keep in sync with EKABUILD_NIX_SRC.
    nix-upstream.url = "github:NixOS/nix/2984107c252701cd23103cdc6b8ac2b229ebe7a9";
  };

  outputs =
    {
      self,
      nixpkgs,
      nix-upstream,
    }:
    let
      systems = [
        "x86_64-linux"
        "aarch64-linux"
      ];
      forAllSystems = f: nixpkgs.lib.genAttrs systems (system: f nixpkgs.legacyPackages.${system});

      # The static `/bin/sh` of the sandboxes (the pinned Nix's).
      sandboxShellFor = system: nix-upstream.inputs.nixpkgs.legacyPackages.${system}.busybox-sandbox-shell;

      difftestFor =
        pkgs:
        let
          system = pkgs.stdenv.hostPlatform.system;
        in
        pkgs.callPackage ./nix/difftest.nix {
          upstream = nix-upstream.packages.${system};
          ekabuild = self.packages.${system}.ekabuild;
        };

      vmTestsFor =
        pkgs:
        let
          system = pkgs.stdenv.hostPlatform.system;
          args = {
            inherit (nix-upstream.packages.${system}) nix-cli;
            module = self.nixosModules.ekabuild;
          };
        in
        {
          module = pkgs.callPackage ./nix/tests/module.nix args;
          m3-builds = pkgs.callPackage ./nix/tests/m3-builds.nix args;
          # Needs the network: run its driver outside the build sandbox.
          dogfood = pkgs.callPackage ./nix/tests/dogfood.nix args;
        };

      # The generated units of an owner-mode system with nix.enable.
      moduleOwnerUnits =
        pkgs:
        let
          system = pkgs.stdenv.hostPlatform.system;
          eval = nixpkgs.lib.nixosSystem {
            inherit system;
            modules = [
              self.nixosModules.ekabuild
              {
                services.ekabuild = {
                  enable = true;
                  coexistence = "owner";
                };
                fileSystems."/" = {
                  device = "none";
                  fsType = "tmpfs";
                };
                boot.loader.grub.enable = false;
                system.stateVersion = "26.11";
              }
            ];
          };
          inherit (eval.config.systemd) units;
          failed = map (a: a.message) (builtins.filter (a: !a.assertion) eval.config.assertions);
        in
        assert nixpkgs.lib.assertMsg (failed == [ ]) (nixpkgs.lib.concatLines failed);
        pkgs.runCommand "ekabuild-module-owner-units" { } ''
          mkdir $out
          cp ${units."ekabuild.service".unit}/ekabuild.service \
             ${units."ekabuild.socket".unit}/ekabuild.socket $out/
          # nix-daemon is masked (a /dev/null unit).
          test "$(readlink ${units."nix-daemon.service".unit}/nix-daemon.service)" = /dev/null
          test "$(readlink ${units."nix-daemon.socket".unit}/nix-daemon.socket)" = /dev/null
          grep -q '^FileDescriptorStorePreserve=yes' $out/ekabuild.service
          grep -q '^DelegateSubgroup=supervisor' $out/ekabuild.service
          grep -q 'ekabuildd --coexistence owner' $out/ekabuild.service
          grep -q '^ListenStream=/nix/var/nix/daemon-socket/socket' $out/ekabuild.socket
        '';
    in
    {
      devShells = forAllSystems (pkgs: {
        default = pkgs.mkShell {
          packages = with pkgs; [
            cargo
            rustc
            clippy
            rustfmt
            rust-analyzer
            pkg-config
          ];
          # Upstream Nix source used for golden protocol vectors and the
          # functional test suite (LGPL-2.1 data, read at test time only).
          # Defaults to a sibling checkout; override to point elsewhere.
          shellHook = ''
            export EKABUILD_NIX_SRC="''${EKABUILD_NIX_SRC:-$PWD/../nix}"
          '';
        };
      });

      formatter = forAllSystems (pkgs: pkgs.nixfmt-rfc-style);

      packages = forAllSystems (pkgs: rec {
        ekabuild = pkgs.callPackage ./nix/package.nix { };
        default = ekabuild;
        # `ekabuild-difftest` with the pinned C++ daemon, the corpus and
        # builder tools filled in (see nix/difftest.nix).
        difftest = (difftestFor pkgs).wrapper;
      });

      apps = forAllSystems (pkgs: {
        # nix run .#difftest -- [--candidate cpp] [--probe NAME] …
        difftest = {
          type = "app";
          program = pkgs.lib.getExe self.packages.${pkgs.stdenv.hostPlatform.system}.difftest;
          meta.description = "Differential builds: the C++ daemon vs ekabuildd";
        };
        # nix run .#difftest-nixpkgs -- [--attr NAME]… [--check-mismatches]
        #   [--cache-hashes] [--keep] [--work DIR] [--json FILE]
        # The nixpkgs differential sample (M3b exit; needs the network for
        # cache.nixos.org): conformance/difftest/nixpkgs-sample.nix of this
        # flake's nixpkgs, built by both daemons on temporary stores.
        difftest-nixpkgs = {
          type = "app";
          program =
            let
              system = pkgs.stdenv.hostPlatform.system;
              ekabuild = self.packages.${system}.ekabuild;
            in
            pkgs.lib.getExe (
              pkgs.writeShellApplication {
                name = "ekabuild-difftest-nixpkgs";
                text = ''
                  exec ${pkgs.lib.getExe' ekabuild "ekabuild-difftest"} \
                    --nixpkgs-sample ${./conformance/difftest/nixpkgs-sample.nix} \
                    --nixpkgs ${nixpkgs} \
                    --sandbox-shell ${sandboxShellFor system}/bin/busybox \
                    --nix-bin ${nix-upstream.packages.${system}.nix-cli}/bin \
                    --ekabuildd "''${EKABUILDD:-${pkgs.lib.getExe' ekabuild "ekabuildd"}}" \
                    "$@"
                '';
              }
            );
          meta.description = "The nixpkgs differential sample: the C++ daemon vs ekabuildd";
        };
        # nix run .#bench -- [--rounds N] [--work DIR] [--ekabuildd PATH] [--keep]
        # Local benchmark (no VM, no network): substitution from a file://
        # cache and small sandboxed builds, C++ daemon vs ekabuildd.
        bench = {
          type = "app";
          program =
            let
              system = pkgs.stdenv.hostPlatform.system;
            in
            pkgs.lib.getExe (
              pkgs.writeShellApplication {
                name = "ekabuild-bench";
                runtimeInputs = [
                  pkgs.coreutils
                  pkgs.gawk
                  pkgs.gnugrep
                ];
                runtimeEnv = {
                  NIX_BIN = "${nix-upstream.packages.${system}.nix-cli}/bin";
                  EKABUILDD = pkgs.lib.getExe' self.packages.${system}.ekabuild "ekabuildd";
                  BUSYBOX = "${pkgs.pkgsStatic.busybox}";
                  SANDBOX_SHELL = "${sandboxShellFor system}/bin/busybox";
                  BENCH_NIX = "${./conformance/bench/bench.nix}";
                };
                text = ''exec ${pkgs.bash}/bin/bash ${./conformance/bench/bench.sh} "$@"'';
              }
            );
          meta.description = "Local benchmark: substitution and small builds, C++ daemon vs ekabuildd";
        };
        # nix run .#bench-update-delta -- [--scenarios daily,daily-b,weekly,e1]
        #   [--work DIR] [--keep] [--no-rollback] [--json FILE]
        # The M4a update-delta benchmark (docs/m4-design.md §1, WP7): bytes
        # an update transfers from a CAS cache vs stock NARs, and rollback
        # from the cold tier. Needs the network once (cache.nixos.org, the
        # fixtures go to ~/.cache/ekabuild-bench); not a check.
        bench-update-delta = {
          type = "app";
          program =
            let
              system = pkgs.stdenv.hostPlatform.system;
              ekabuild = self.packages.${system}.ekabuild;
            in
            pkgs.lib.getExe (
              pkgs.writeShellApplication {
                name = "ekabuild-bench-update-delta";
                runtimeInputs = [
                  pkgs.coreutils
                  pkgs.gawk
                  pkgs.gnugrep
                  pkgs.gnused
                  pkgs.findutils
                  pkgs.curl
                  pkgs.jq
                  pkgs.zstd
                ];
                runtimeEnv = {
                  NIX_BIN = "${nix-upstream.packages.${system}.nix-cli}/bin";
                  EKABUILDD = pkgs.lib.getExe' ekabuild "ekabuildd";
                  EKABUILD = pkgs.lib.getExe' ekabuild "ekabuild";
                  BENCH_SERVE = pkgs.lib.getExe' ekabuild "ekabuild-bench-serve";
                  BENCH_DATA = "${./research/experiments/results}";
                  BENCH_SCRIPTS = "${./conformance/bench/update-delta}";
                };
                text = ''exec ${pkgs.bash}/bin/bash ${./conformance/bench/update-delta/bench.sh} "$@"'';
              }
            );
          meta.description = "M4a update-delta benchmark: CAS vs NAR transfer for channel bumps, and rollback";
        };
        # nix run .#conformance -- [--control] TEST…
        conformance = {
          type = "app";
          program = pkgs.lib.getExe (
            pkgs.writeShellApplication {
              name = "ekabuild-conformance-run";
              runtimeEnv.EKABUILD_FLAKE = "${self}";
              text = ''exec ${pkgs.bash}/bin/bash ${./conformance/run.sh} "$@"'';
            }
          );
          meta.description = "Run selected upstream functional tests against ekabuildd";
        };
      });

      # `services.ekabuild`, with the package defaulting to this flake's.
      nixosModules = rec {
        ekabuild =
          { lib, pkgs, ... }:
          {
            imports = [ ./nix/module.nix ];
            services.ekabuild.package = lib.mkDefault self.packages.${pkgs.stdenv.hostPlatform.system}.ekabuild;
          };
        default = ekabuild;
      };

      lib = {
        # A conformance run, optionally of a subset of tests (used by
        # conformance/run.sh): `{ system, backend, tests ? [ ] }` ->
        # `{ testlog, check, shim }`.
        conformance =
          {
            system,
            backend,
            tests ? [ ],
          }:
          let
            pkgs = nixpkgs.legacyPackages.${system};
          in
          pkgs.callPackage ./nix/conformance.nix {
            inherit backend tests;
            upstream = nix-upstream.packages.${system};
            ekabuild = self.packages.${system}.ekabuild;
            sandboxShell = sandboxShellFor system;
          };
      };

      # NixOS VM tests: `nix build .#vmTests.x86_64-linux.<name> -L`.
      vmTests = forAllSystems (pkgs: vmTestsFor pkgs);

      checks = forAllSystems (
        pkgs:
        let
          system = pkgs.stdenv.hostPlatform.system;
          conformance =
            backend:
            self.lib.conformance {
              inherit system backend;
            };
          vm = vmTestsFor pkgs;
        in
        {
          # Upstream's functional tests against the C++ daemon of the same
          # pin behind the shim, with overrides.sh applied. Must stay green
          # (match expectations.toml exactly); it validates the harness.
          # The raw meson log is `conformance-control.testlog`.
          conformance-control = (conformance "control").check;

          # The same suite against ekabuildd, gated on expectations.toml.
          # The raw meson log is `conformance-ekabuild.testlog`.
          conformance-ekabuild = (conformance "ekabuild").check;

          # The difftest harness self-check: the probe corpus through two
          # C++ daemons must agree and meet the corpus expectations.
          difftest-control = (difftestFor pkgs).check { };

          # The C++ daemon vs ekabuildd, unsandboxed.
          difftest-ekabuild = (difftestFor pkgs).check { candidate = "ekabuild"; };

          # The same with `sandbox = true` in both daemons (no fallback) and
          # the sandbox probes (M3b gate: every probe the same).
          difftest-control-sandbox = (difftestFor pkgs).check { sandbox = true; };
          difftest-ekabuild-sandbox = (difftestFor pkgs).check {
            candidate = "ekabuild";
            sandbox = true;
          };

          # Boots services.ekabuild (isolated) and drives it with the C++
          # client: add, path-info, gc. Needs KVM.
          vm-module = vm.module;

          # Owner mode next to nix.enable: evaluates the units (nix-daemon
          # masked, socket taken over, fd store) without booting.
          module-owner-units = moduleOwnerUnits pkgs;

          # Builds through the socket with the namespace sandbox on (no
          # fallback): sandboxed, fixed-output and failing derivations, then
          # `nix-store --verify --check-contents`. Needs KVM.
          vm-m3-builds = vm.m3-builds;
        }
      );
    };
}
