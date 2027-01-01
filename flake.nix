{
  description = "ekabuild: a Rust nix-daemon with a block content-addressed store";

  inputs = {
    # The package set of `packages.<system>.ekabuild`, the dev shell and
    # `nix fmt` (via `ekapkgs.lib.mkFlake`).
    ekapkgs.url = "github:ekala-project/ekapkgs";
    # The test infrastructure: the NixOS test framework and modules, the
    # conformance harness and `packages.<system>.ekabuild-nixpkgs`, the
    # build every test and app uses.
    nixpkgs.url = "github:nixos/nixpkgs/c8f90650c15282fa8656a041bfbbd2403997a9a7";
    # Upstream Nix, pinned to the release ekabuild conforms to. Supplies the
    # golden protocol vectors and the functional test suite (LGPL-2.1, used
    # only as test inputs). Keep in sync with EKABUILD_NIX_SRC.
    nix-upstream.url = "github:NixOS/nix/2984107c252701cd23103cdc6b8ac2b229ebe7a9";
    # nixos-24.11 (final), for the M5 client matrix only (docs/m5-design.md
    # §8.2, D4, Decision 33): `nixVersions.nix_2_18` (2.18.9) and
    # `nix_2_24` (2.24.14), substituted once from cache.nixos.org. The
    # main nixpkgs pin no longer has them. Also harmonia 1.0.2 for
    # `vm-owner-tooling` (a daemon client). Never used by anything else.
    nixpkgs-old-nix.url = "github:NixOS/nixpkgs/50ab793786d9de88ee30ec4e4c24fb4236fc2674";
  };

  outputs =
    {
      self,
      ekapkgs,
      nixpkgs,
      nix-upstream,
      nixpkgs-old-nix,
    }:
    let
      systems = [
        "x86_64-linux"
        "aarch64-linux"
      ];
      # The test outputs (apps, checks, vmTests, lib) are nixpkgs-based.
      forAllSystems = f: nixpkgs.lib.genAttrs systems (system: f nixpkgs.legacyPackages.${system});

      # The ekabuild the tests, apps and test tooling use: nix/package.nix
      # built with nixpkgs, as before the move to ekapkgs, so results stay
      # comparable (the ekapkgs build, `packages.<system>.ekabuild`, has a
      # different toolchain and closure).
      ekabuildFor = system: self.packages.${system}.ekabuild-nixpkgs;

      # `services.ekabuild` for the tests: the package defaults to
      # `ekabuildFor`.
      testModule =
        { lib, pkgs, ... }:
        {
          imports = [ ./nix/module.nix ];
          services.ekabuild.package = lib.mkDefault (ekabuildFor pkgs.stdenv.hostPlatform.system);
        };

      # nixpkgs-built packages: the tests' ekabuild and the test tooling.
      testPackagesFor =
        system:
        let
          pkgs = nixpkgs.legacyPackages.${system};
          ekabuild = pkgs.callPackage ./nix/package.nix { };
        in
        {
          ekabuild-nixpkgs = ekabuild;
          # A local iroh relay for `vm-peer-relay` (concern 166): ekabuild-bench
          # with its `test-relay` feature, that binary only. Test tooling.
          ekabuild-test-relay = ekabuild.overrideAttrs (o: {
            pname = "ekabuild-test-relay";
            cargoBuildFlags = [
              "-p"
              "ekabuild-bench"
              "--bin"
              "ekabuild-test-relay"
              "--features"
              "ekabuild-bench/test-relay"
            ];
            meta = o.meta // {
              mainProgram = "ekabuild-test-relay";
            };
          });
          # `ekabuild-difftest` with the pinned C++ daemon, the corpus and
          # builder tools filled in (see nix/difftest.nix).
          difftest = (difftestFor pkgs).wrapper;
          # Rootless mode C: `systemd --user` units (nix/user-unit.nix);
          # override storeDir, buildUsers, … with `.override`.
          ekabuild-user-units = pkgs.callPackage ./nix/user-unit.nix { inherit ekabuild; };
        };

      # The static `/bin/sh` of the sandboxes (the pinned Nix's).
      sandboxShellFor =
        system: nix-upstream.inputs.nixpkgs.legacyPackages.${system}.busybox-sandbox-shell;

      difftestFor =
        pkgs:
        let
          system = pkgs.stdenv.hostPlatform.system;
        in
        pkgs.callPackage ./nix/difftest.nix {
          upstream = nix-upstream.packages.${system};
          ekabuild = ekabuildFor system;
        };

      # The activity-stream comparison (nix/activity.nix, concerns 66, 235).
      activityFor =
        pkgs:
        pkgs.callPackage ./nix/activity.nix {
          upstream = nix-upstream.packages.${pkgs.stdenv.hostPlatform.system};
          ekabuild = ekabuildFor pkgs.stdenv.hostPlatform.system;
        };

      vmTestsFor =
        pkgs:
        let
          system = pkgs.stdenv.hostPlatform.system;
          args = {
            inherit (nix-upstream.packages.${system}) nix-cli;
            module = testModule;
          };
        in
        {
          module = pkgs.callPackage ./nix/tests/module.nix args;
          m3-builds = pkgs.callPackage ./nix/tests/m3-builds.nix args;
          # M7a WP5 (docs/m7-design.md §2.4): per-build subuids.
          uid-isolation = pkgs.callPackage ./nix/tests/uid-isolation.nix args;
          # docs/m3-design.md §8 item 4: the CVE regression derivations.
          cve = pkgs.callPackage ./nix/tests/cve.nix args;
          # M7a exit (concern 195): the upstream suite in a VM, `single`
          # then `subuid` (the build sandbox cannot run newuidmap).
          conformance-subuid = pkgs.callPackage ./nix/tests/conformance-vm.nix {
            conformance = self.lib.conformance {
              inherit system;
              backend = "ekabuild";
            };
            inherit (args) nix-cli;
            ekabuild = ekabuildFor system;
          };
          # M7a mode C (concern 194): the rootless `systemd --user` units.
          user-unit = pkgs.callPackage ./nix/tests/user-unit.nix {
            inherit (args) nix-cli;
            ekabuild = ekabuildFor system;
          };
          # Needs the network: run its driver outside the build sandbox.
          dogfood = pkgs.callPackage ./nix/tests/dogfood.nix args;
          # M7b WP8 (docs/m7-design.md §3.2, concern 170): owner mode on the
          # VM's real /nix/store; takeover from, rollback to and forward
          # again from the C++ nix-daemon; remote builds from the owner.
          owner = pkgs.callPackage ./nix/tests/owner.nix { inherit (args) module; };
          # Roadmap §7 open item 5: harmonia, nix-serve, `nix copy` over
          # ssh, profiles, Hydra-style roots and a reboot on an owner-mode
          # store (research/privilege-model.md §6.1).
          owner-tooling = pkgs.callPackage ./nix/tests/owner-tooling.nix {
            inherit (args) module;
            # harmonia 1.0.2 (a daemon client), the workaround for 3.x.
            harmoniaDaemonClient = nixpkgs-old-nix.legacyPackages.${system}.harmonia;
          };
          # The soak (docs/m7-design.md §3.3): long-running, driven outside
          # the build sandbox (`nix run .#soak`); `soak` shares the host's
          # channel fixture, `soak-smoke` uses only the VM's own closure.
          soak = pkgs.callPackage ./nix/tests/soak.nix (args // { ekabuild = ekabuildFor system; });
          soak-smoke = pkgs.callPackage ./nix/tests/soak.nix (
            args
            // {
              ekabuild = ekabuildFor system;
              fixture = false;
              hours = 0.25;
              faultIntervalMin = 4;
              deepCheckIntervalMin = 10;
            }
          );

          # M5 WP9 (docs/m5-design.md §8.1): ekabuildd orchestrating remote
          # builders. Upstream's remote-builds{,-ssh-ng} with the client on
          # services.ekabuild; a stock + ekabuildd fleet; builder loss;
          # ekabuildd builders with CAS staging; the client matrix.
          remote-builds = pkgs.callPackage ./nix/tests/remote-builds.nix { inherit (args) module; };
          remote-builds-mixed = pkgs.callPackage ./nix/tests/remote-builds.nix {
            inherit (args) module;
            builder2 = "ekabuild";
          };
          remote-builds-ssh-ng = pkgs.callPackage ./nix/tests/remote-builds-ssh-ng.nix {
            inherit (args) module;
          };
          remote-faults = pkgs.callPackage ./nix/tests/remote-faults.nix { inherit (args) module; };
          remote-ekabuild = pkgs.callPackage ./nix/tests/remote-ekabuild.nix { inherit (args) module; };
          # Stock clients 2.18, 2.24, 2.34 and 2.37 against the ekabuildd
          # orchestrator, with 2.37 (pin) and 2.34 builders.
          remote-client-matrix = pkgs.callPackage ./nix/tests/remote-client-matrix.nix {
            inherit (args) module;
            clients =
              let
                old = nixpkgs-old-nix.legacyPackages.${system}.nixVersions;
              in
              {
                "2.18" = old.nix_2_18;
                "2.24" = old.nix_2_24;
                "2.34" = pkgs.nix;
                "2.37" = args.nix-cli;
              };
            builderNix = nix-upstream.packages.${system}.nix;
          };

          # M6 WP9 (docs/m6-design.md §9.3): ekabuildd peers over iroh.
          # E1 (intermediates never over home's links) and E5 (a peer
          # delta) on home + 2 peers;
          peers = pkgs.callPackage ./nix/tests/peers.nix { inherit (args) module; };
          # E2/E3: a peer fetch cut three times (link drop, receiver and
          # sender killed), a peer lost mid-build;
          peer-faults = pkgs.callPackage ./nix/tests/peer-faults.nix { inherit (args) module; };
          # research/cas/single-round-trip-sync.md §8 (concern 300): peer
          # fetch and staging under netem latency and rate, with and
          # without `ekabuild-cas-sync-1`. The full grid (about 30 min) is
          # not a check; `peer-latency-smoke` (one point) is.
          peer-latency = pkgs.callPackage ./nix/tests/peer-latency.nix { inherit (args) module; };
          peer-latency-smoke = pkgs.callPackage ./nix/tests/peer-latency.nix {
            inherit (args) module;
            netemRtts = [ 80 ];
            netemRates = [ "20mbit" ];
            name = "ekabuild-peer-latency-smoke";
          };
          # Concern 166 (D4): peers reachable only through a local iroh
          # relay (UDP between the VMs dropped).
          peer-relay = pkgs.callPackage ./nix/tests/peer-relay.nix {
            inherit (args) module;
            relay = self.packages.${system}.ekabuild-test-relay;
          };
          # M6b: lease issue/accept/build/drain/revoke between VMs, and an
          # ekapkgs `ekalease1` lender (the pin's nix daemon behind the
          # test lender).
          # Dial-in builders (docs/m8-dialin-design.md): join, drain on
          # `systemctl stop`, rejoin, revoke.
          dialin = pkgs.callPackage ./nix/tests/dialin.nix { inherit (args) module; };
          lease = pkgs.callPackage ./nix/tests/lease.nix {
            inherit (args) module;
            nixPin = nix-upstream.packages.${system}.nix;
            ekabuild = ekabuildFor system;
          };

          # W5 "bump" (docs/m6-design.md §9.4, E4 with Decision 35): chunk-
          # vs path-level placement on 4 VMs over the M4 channel fixture
          # (shared from the host: `nix run .#bench-peers`, not a check).
          bench-peers-path = pkgs.callPackage ./conformance/bench/peers/bench.nix {
            inherit (args) module;
            mode = "path";
          };
          bench-peers-sample = pkgs.callPackage ./conformance/bench/peers/bench.nix {
            inherit (args) module;
            mode = "sample";
          };

          # The M5 exit benchmark (docs/m5-design.md §8.3, D1): 3 VMs, shaped
          # links, ekabuildd vs `nix build --builders` of the pin. Long (about
          # an hour); not a check. `bench-remote-smoke` is one small round.
          bench-remote = pkgs.callPackage ./conformance/bench/remote/bench.nix {
            inherit (args) module;
            nixPin = nix-upstream.packages.${system}.nix;
          };
          # The same with `placement-estimates = history` (M7d).
          bench-remote-history = pkgs.callPackage ./conformance/bench/remote/bench.nix {
            inherit (args) module;
            nixPin = nix-upstream.packages.${system}.nix;
            estimates = "history";
          };
          # M7d `bench-fairshare`, VM part (docs/m7-design.md §5.2): two
          # orchestrators share one ekabuildd builder (3 VMs), or two
          # (`-late`, 4 VMs: late binding), reservations off vs on. Not a
          # check (about an hour each). `-smoke`: one short round.
          bench-fairshare = pkgs.callPackage ./conformance/bench/fairshare/bench.nix {
            inherit (args) module;
          };
          bench-fairshare-late = pkgs.callPackage ./conformance/bench/fairshare/bench.nix {
            inherit (args) module;
            builders = 2;
            rounds = 3;
          };
          bench-fairshare-smoke = pkgs.callPackage ./conformance/bench/fairshare/bench.nix {
            inherit (args) module;
            rounds = 1;
            jobs = 12;
          };
          bench-remote-smoke = pkgs.callPackage ./conformance/bench/remote/bench.nix {
            inherit (args) module;
            nixPin = nix-upstream.packages.${system}.nix;
            rounds = 1;
            shape = {
              mib = 20;
              fan = 20;
              stageSleep = 2;
            };
            bigMiB = 64;
            toolchainMiB = 10;
          };
        };

      # The generated units of an owner-mode system with nix.enable.
      moduleOwnerUnits =
        pkgs:
        let
          system = pkgs.stdenv.hostPlatform.system;
          eval = nixpkgs.lib.nixosSystem {
            inherit system;
            modules = [
              testModule
              {
                services.ekabuild = {
                  enable = true;
                  coexistence = "owner";
                  # Concern 25 (c): AWS credentials for `s3://`.
                  extraCredentials.aws-credentials = "/root/.aws/credentials";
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
             ${units."ekabuild.socket".unit}/ekabuild.socket \
             ${units."ekabuild-roots.service".unit}/ekabuild-roots.service \
             ${units."ekabuild-roots.socket".unit}/ekabuild-roots.socket $out/
          cp ${eval.config.environment.etc."ekabuild/nix.conf".source} $out/nix.conf
          # Decision 37 (a): by default `ekabuild-roots` serves runtime and
          # permanent roots, as a dynamic user with two capabilities, on a
          # read-only file system without network.
          grep -q '^use-roots-daemon = true' $out/nix.conf
          grep -q '^roots-daemon-permanent-roots = true' $out/nix.conf
          grep -q '^ExecStart=.*/bin/ekabuild-roots --store-dir /nix/store --state-dir /nix/var/nix$' $out/ekabuild-roots.service
          grep -q '^DynamicUser=true' $out/ekabuild-roots.service
          for l in AmbientCapabilities=CAP_SYS_PTRACE AmbientCapabilities=CAP_DAC_READ_SEARCH \
                   CapabilityBoundingSet=CAP_SYS_PTRACE CapabilityBoundingSet=CAP_DAC_READ_SEARCH \
                   NoNewPrivileges=true ProtectSystem=strict ProtectHome=read-only PrivateNetwork=true \
                   RestrictAddressFamilies=AF_UNIX IPAddressDeny=any; do
            grep -qx "$l" $out/ekabuild-roots.service || { echo "ekabuild-roots.service lacks $l"; exit 1; }
          done
          ! grep -q '^ReadWritePaths' $out/ekabuild-roots.service
          grep -q '^ListenStream=/nix/var/nix/gc-roots-socket/socket' $out/ekabuild-roots.socket
          # nix-daemon is masked (a /dev/null unit).
          test "$(readlink ${units."nix-daemon.service".unit}/nix-daemon.service)" = /dev/null
          test "$(readlink ${units."nix-daemon.socket".unit}/nix-daemon.socket)" = /dev/null
          grep -q '^FileDescriptorStorePreserve=restart' $out/ekabuild.service
          grep -q '^DelegateSubgroup=supervisor' $out/ekabuild.service
          grep -q 'ekabuildd --coexistence owner' $out/ekabuild.service
          grep -q '^ListenStream=/nix/var/nix/daemon-socket/socket' $out/ekabuild.socket
          # Concern 247: root-only secrets through LoadCredential=, with
          # nix-daemon's default netrc; concern 246: nix-daemon's environment.
          grep -qx 'LoadCredential=netrc:/etc/nix/netrc' $out/ekabuild.service
          grep -qx 'SetCredential=netrc:#missing' $out/ekabuild.service
          grep -qx 'netrc-file = /run/credentials/ekabuild.service/netrc' $out/nix.conf
          grep -q '^Environment="CURL_CA_BUNDLE=/nix/store/.*/ca-bundle.crt"' $out/ekabuild.service
          # Concern 470: two malloc arenas (glibc's per-thread arenas kept RSS
          # growing without bound in the soak).
          grep -qx 'Environment="MALLOC_ARENA_MAX=2"' $out/ekabuild.service
          grep -qx 'LoadCredential=aws-credentials:/root/.aws/credentials' $out/ekabuild.service
          grep -qx 'Environment="AWS_SHARED_CREDENTIALS_FILE=/run/credentials/ekabuild.service/aws-credentials"' $out/ekabuild.service
          ! grep -q AWS_CONFIG_FILE $out/ekabuild.service
          # NixOS's read-only /nix/store: a writable view bound over it in
          # the unit's namespace only.
          grep -q '^ReadWritePaths=/nix/store$' $out/ekabuild.service
          grep -q '^BindPaths=/run/ekabuild-store-rw:/nix/store$' $out/ekabuild.service
          rw=${units."ekabuild-store-rw.service".unit}/ekabuild-store-rw.service
          grep -q 'remount,bind,rw /run/ekabuild-store-rw' $rw
          # Concern 256: the idmapped root-owned view (`ownerStoreView`,
          # the default here), before sysinit.target, never bounced by a
          # switch, required by the daemon; no tmpfiles rule on the store.
          view=${units."ekabuild-store-view.service".unit}/ekabuild-store-view.service
          cp $view $out/
          for l in DefaultDependencies=false Requires=ekabuild-store-rw.service X-RestartIfChanged=false \
                   Type=oneshot RemainAfterExit=true Conflicts=shutdown.target; do
            grep -qx "$l" $view || { echo "ekabuild-store-view.service lacks $l"; exit 1; }
          done
          grep -q '^Before=.*sysinit.target' $view
          grep -q '^After=.*ekabuild-store-rw.service' $view
          grep -q '^ExecStart=.*ekabuild-store-view start$' $view
          grep -q '^ExecStop=.*ekabuild-store-view stop$' $view
          grep -qx 'DefaultDependencies=false' $rw
          grep -qx 'X-RestartIfChanged=false' $rw
          grep -q '^Requires=.*ekabuild-store-view.service' $out/ekabuild.service
          grep -q '^After=.*ekabuild-store-view.service' $out/ekabuild.service
          script=$(sed -n 's/^ExecStart=\(.*\) start$/\1/p' $view)
          grep -q 'X-mount.idmap=' $script
          grep -q 'make-private' $script
          ${pkgs.bash}/bin/bash -n $script
          test "${toString units."ekabuild-store-view.service".wantedBy}" = sysinit.target
          ! grep -q '^d /nix/store ' ${pkgs.writeText "tmpfiles-rules" (nixpkgs.lib.concatLines eval.config.systemd.tmpfiles.rules)}
        '';

      # M7a WP4: `buildUsers = "subuid"` with AppArmor and the roots daemon
      # renders the subordinate ranges, the NNP-free sibling unit, a daemon
      # that keeps NoNewPrivileges and its fd store, the AppArmor policy
      # (parsed by apparmor_parser) and upstream's roots daemon.
      moduleSubuidUnits =
        pkgs:
        let
          system = pkgs.stdenv.hostPlatform.system;
          stub = pkgs.runCommand "ekabuild-stub" { meta.mainProgram = "ekabuildd"; } ''
            mkdir -p $out/bin
            touch $out/bin/ekabuildd $out/bin/ekabuild-sandbox
          '';
          eval = nixpkgs.lib.nixosSystem {
            inherit system;
            modules = [
              testModule
              {
                services.ekabuild = {
                  enable = true;
                  storeDir = "/ekabuild/nix/store";
                  stateDir = "/ekabuild/nix/var/nix";
                  logDir = "/ekabuild/nix/var/log/nix";
                  socketPath = "/run/ekabuild/socket";
                  buildUsers = "subuid";
                  rootsDaemon.enable = true;
                  # Only the unit texts matter here, not the Rust build.
                  package = nixpkgs.lib.mkForce stub;
                };
                security.apparmor.enable = true;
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
          user = eval.config.users.users.ekabuild;
          failed = map (a: a.message) (builtins.filter (a: !a.assertion) eval.config.assertions);
          profile = pkgs.writeText "ekabuildd" eval.config.security.apparmor.policies.ekabuildd.profile;
          userUnits = self.packages.${system}.ekabuild-user-units.override { ekabuild = stub; };
        in
        assert nixpkgs.lib.assertMsg (failed == [ ]) (nixpkgs.lib.concatLines failed);
        assert
          user.subUidRanges == [
            {
              startUid = 805306368;
              count = 8388608;
            }
          ];
        assert user.subGidRanges != [ ];
        pkgs.runCommand "ekabuild-module-subuid-units" { nativeBuildInputs = [ pkgs.apparmor-parser ]; } ''
          mkdir $out
          cp ${units."ekabuild.service".unit}/ekabuild.service \
             ${units."ekabuild-userns.service".unit}/ekabuild-userns.service \
             ${units."ekabuild-roots.service".unit}/ekabuild-roots.service \
             ${units."ekabuild-roots.socket".unit}/ekabuild-roots.socket $out/
          cp ${eval.config.environment.etc."ekabuild/nix.conf".source} $out/nix.conf
          cp ${profile} $out/apparmor-ekabuildd
          # The daemon keeps NNP and an fd store; the sibling has no NNP.
          grep -q '^NoNewPrivileges=true' $out/ekabuild.service
          grep -q '^FileDescriptorStoreMax=8' $out/ekabuild.service
          grep -q '^Wants=.*ekabuild-userns.service' $out/ekabuild.service
          grep -q '^NoNewPrivileges=false' $out/ekabuild-userns.service
          grep -q 'ekabuild-sandbox --userns-serve /run/ekabuild-userns/socket 805306368:8388608 805306368:8388608' \
            $out/ekabuild-userns.service
          grep -q '^RuntimeDirectory=ekabuild-userns' $out/ekabuild-userns.service
          grep -q '^build-uid-broker = subuid' $out/nix.conf
          grep -q '^build-userns-socket = /run/ekabuild-userns/socket' $out/nix.conf
          grep -q '^use-roots-daemon = true' $out/nix.conf
          grep -q 'ekabuild-roots --store-dir /ekabuild/nix/store --state-dir /ekabuild/nix/var/nix' $out/ekabuild-roots.service
          grep -q '^ListenStream=/ekabuild/nix/var/nix/gc-roots-socket/socket' $out/ekabuild-roots.socket
          grep -q '^FileDescriptorName=nix-roots-daemon.socket' $out/ekabuild-roots.socket
          # The policy names the package's binaries and parses.
          grep -qF '@{ekabuild_bin} = ${stub}/bin' $out/apparmor-ekabuildd
          apparmor_parser --skip-kernel-load --skip-cache --base ${pkgs.apparmor-profiles}/etc/apparmor.d \
            -I ${pkgs.apparmor-profiles}/etc/apparmor.d $out/apparmor-ekabuildd
          # The generic profile too (default attachment paths).
          apparmor_parser --skip-kernel-load --skip-cache \
            -I ${pkgs.apparmor-profiles}/etc/apparmor.d ${./nix/apparmor/ekabuildd}
          # The rootless units render.
          u=${userUnits}/share/systemd/user
          grep -q '^ExecStart=.*ekabuildd --coexistence isolated' $u/ekabuild.service
          grep -q '^Delegate=yes' $u/ekabuild.service
          grep -qx 'Environment=MALLOC_ARENA_MAX=2' $u/ekabuild.service
          ! grep -q '^NoNewPrivileges' $u/ekabuild.service
          grep -q '^build-userns-spawn = true' ${userUnits}/share/ekabuild/nix.conf
        '';

      # The peer options (M6 WP9): a peer with a node key, roles, relays,
      # an upload key and lending renders the settings, the key install
      # and the firewall; bad values fail their assertions.
      modulePeerUnits =
        pkgs:
        let
          system = pkgs.stdenv.hostPlatform.system;
          evalWith =
            peer:
            nixpkgs.lib.nixosSystem {
              inherit system;
              modules = [
                testModule
                {
                  services.ekabuild = {
                    enable = true;
                    storeDir = "/ekabuild/nix/store";
                    stateDir = "/ekabuild/nix/var/nix";
                    logDir = "/ekabuild/nix/var/log/nix";
                    socketPath = "/run/ekabuild/socket";
                    inherit peer;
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
          id = nixpkgs.lib.fixedWidthString 64 "a" "";
          failed =
            peer: map (a: a.message) (builtins.filter (a: !a.assertion) (evalWith peer).config.assertions);
          good = evalWith {
            listen = [
              "0.0.0.0:7461"
              "[::]:7461"
            ];
            allow.${id} = [
              "build"
              "orchestrate"
            ];
            relays = [ "https://relay.example.org" ];
            nodeKeyFile = "/run/keys/node.key";
            uploadKeyFile = "/run/keys/upload.sec";
            openFirewall = true;
            lease.lend = true;
          };
          inherit (good.config.systemd) units;
          bad = {
            hostName = failed { listen = [ "localhost:7461" ]; };
            nodeId = failed {
              listen = [ "0.0.0.0:7461" ];
              allow.short = [ "build" ];
            };
            noListen = failed { allow.${id} = [ "serve" ]; };
            storeKey = failed { nodeKeyFile = "${builtins.storeDir}/x-node.key"; };
            relay = failed { relays = [ "relay.example.org" ]; };
          };
          lib = nixpkgs.lib;
          goodFailed = failed {
            listen = [ "0.0.0.0:7461" ];
            lease.lend = true;
          };
        in
        assert lib.assertMsg (goodFailed == [ ]) (lib.concatLines goodFailed);
        assert lib.all (v: v != [ ]) (lib.attrValues bad);
        assert good.config.networking.firewall.allowedUDPPorts == [ 7461 ];
        pkgs.runCommand "ekabuild-module-peer-units" { } ''
          mkdir $out
          cp ${units."ekabuild.service".unit}/ekabuild.service $out/
          cp ${good.config.environment.etc."ekabuild/nix.conf".source} $out/nix.conf
          grep -q '^peer-listen = 0.0.0.0:7461 \[::\]:7461$' $out/nix.conf
          grep -q '^peer-allow = ${id}=build,orchestrate$' $out/nix.conf
          grep -q '^peer-relays = https://relay.example.org$' $out/nix.conf
          grep -q '^remote-upload-secret-key-file = /run/keys/upload.sec$' $out/nix.conf
          grep -q '^remote-pin-lease = 15m$' $out/nix.conf
          grep -q '^sandbox-fallback = false$' $out/nix.conf
          grep -q 'install -D -m 0600 -o ekabuild -g ekabuild /run/keys/node.key /ekabuild/nix/var/nix/ekabuild/peer/node.key' $out/ekabuild.service
        '';

      # Dial-in builders (docs/m8-dialin-design.md): an orchestrator's and a
      # builder's settings and unit; `dialin.enable` without a listener
      # fails its assertion.
      moduleDialinUnits =
        pkgs:
        let
          system = pkgs.stdenv.hostPlatform.system;
          evalWith =
            extra:
            nixpkgs.lib.nixosSystem {
              inherit system;
              modules = [
                testModule
                {
                  services.ekabuild = {
                    enable = true;
                    storeDir = "/ekabuild/nix/store";
                    stateDir = "/ekabuild/nix/var/nix";
                    logDir = "/ekabuild/nix/var/log/nix";
                    socketPath = "/run/ekabuild/socket";
                  }
                  // extra;
                  fileSystems."/" = {
                    device = "none";
                    fsType = "tmpfs";
                  };
                  boot.loader.grub.enable = false;
                  system.stateVersion = "26.11";
                }
              ];
            };
          failed =
            extra: map (a: a.message) (builtins.filter (a: !a.assertion) (evalWith extra).config.assertions);
          orchestrator = evalWith {
            peer.listen = [ "0.0.0.0:7461" ];
            dialin = {
              enable = true;
              heartbeat = "5s";
              heartbeatMisses = 4;
            };
          };
          builder = evalWith {
            dialin = {
              tokenFile = "/run/keys/dialin";
              maxJobs = 3;
              speedFactor = 2;
              drainTimeout = "30m";
            };
          };
          lib = nixpkgs.lib;
          builderFailed = failed { dialin.tokenFile = "/run/keys/dialin"; };
          noListen = failed { dialin.enable = true; };
        in
        assert lib.assertMsg (builderFailed == [ ]) (lib.concatLines builderFailed);
        assert noListen != [ ];
        pkgs.runCommand "ekabuild-module-dialin-units" { } ''
          mkdir $out
          cp ${orchestrator.config.environment.etc."ekabuild/nix.conf".source} $out/orchestrator.conf
          cp ${builder.config.environment.etc."ekabuild/nix.conf".source} $out/builder.conf
          cp ${builder.config.systemd.units."ekabuild.service".unit}/ekabuild.service $out/builder.service
          grep -q '^dialin = true$' $out/orchestrator.conf
          grep -q '^dialin-heartbeat = 5s$' $out/orchestrator.conf
          grep -q '^dialin-heartbeat-misses = 4$' $out/orchestrator.conf
          ! grep -q '^dialin-token-file' $out/orchestrator.conf
          grep -q '^dialin-token-file = /run/credentials/ekabuild.service/dialin-token$' $out/builder.conf
          grep -q '^dialin-max-jobs = 3$' $out/builder.conf
          grep -q '^dialin-speed-factor = 2$' $out/builder.conf
          grep -q '^dialin-drain-timeout = 30m$' $out/builder.conf
          grep -q 'LoadCredential=dialin-token:/run/keys/dialin' $out/builder.service
          grep -q 'TimeoutStopSec=30m 60s' $out/builder.service
        '';

      # Decision 42 (b): `grpcListen` renders `grpc-listen` and accepts
      # only loopback addresses (or a Unix socket).
      moduleGrpc =
        pkgs:
        let
          lib = nixpkgs.lib;
          evalWith =
            ekabuild:
            lib.nixosSystem {
              system = pkgs.stdenv.hostPlatform.system;
              modules = [
                testModule
                {
                  services.ekabuild = {
                    enable = true;
                    storeDir = "/ekabuild/nix/store";
                    stateDir = "/ekabuild/nix/var/nix";
                    logDir = "/ekabuild/nix/var/log/nix";
                    socketPath = "/run/ekabuild/socket";
                  }
                  // ekabuild;
                  fileSystems."/" = {
                    device = "none";
                    fsType = "tmpfs";
                  };
                  boot.loader.grub.enable = false;
                  system.stateVersion = "26.11";
                }
              ];
            };
          failed =
            e: map (a: a.message) (builtins.filter (a: !a.assertion) (evalWith e).config.assertions);
          conf = e: (evalWith e).config.environment.etc."ekabuild/nix.conf".source;
          good = map (a: { grpcListen = a; }) [
            "127.0.0.1:50051"
            "127.1.2.3:1"
            "[::1]:50051"
            "unix:/run/ekabuild/grpc.sock"
            "/run/ekabuild/grpc.sock"
          ];
          bad = [
            { grpcListen = "0.0.0.0:50051"; }
            { grpcListen = "[::]:50051"; }
            { grpcListen = "192.168.1.2:50051"; }
            { grpcListen = "localhost:50051"; }
            # The setting itself, bypassing the option, is checked too.
            { settings.grpc-listen = "10.0.0.1:50051"; }
          ];
          goodFailed = lib.concatMap failed good;
        in
        assert lib.assertMsg (goodFailed == [ ]) (lib.concatLines goodFailed);
        assert lib.all (e: failed e != [ ]) bad;
        pkgs.runCommand "ekabuild-module-grpc" { } ''
          grep -qx 'grpc-listen = 127.0.0.1:50051' ${conf { grpcListen = "127.0.0.1:50051"; }}
          ! grep -q '^grpc-listen' ${conf { }}
          touch $out
        '';
    in
    ekapkgs.lib.mkFlake {
      inherit systems;

      overlays.default = import ./nix/overlay.nix;

      # `pkgs` is ekapkgs with the overlay. `ekabuild` (and `default`) is
      # the ekapkgs build; the rest are nixpkgs-built test tooling
      # (`testPackagesFor`), as are the apps and checks.
      packages =
        pkgs:
        {
          default = pkgs.ekabuild;
          inherit (pkgs) ekabuild;
        }
        // testPackagesFor pkgs.stdenv.hostPlatform.system;

      devShells = pkgs: {
        default = pkgs.mkDevShell {
          nativeBuildInputs = with pkgs; [
            cargo
            clippy
            rust-analyzer
            rustc
            rustfmt
            pkg-config
            gcc
            passt
          ];
          buildInputs = with pkgs; [
            openssl
            sqlite
          ];
          # What the package build bakes in (nix/package.nix): the sandbox's
          # `/bin/sh` and `pasta`.
          env = {
            EKABUILD_SANDBOX_SHELL = "${pkgs.busybox-sandbox-shell}/bin/busybox";
            EKABUILD_PASTA = "${pkgs.passt}/bin/pasta";
          };
          # Upstream Nix source used for golden protocol vectors and the
          # functional test suite (LGPL-2.1 data, read at test time only).
          # Defaults to a sibling checkout; override to point elsewhere.
          shellHook = ''
            export EKABUILD_NIX_SRC="''${EKABUILD_NIX_SRC:-$PWD/../nix}"
          '';
        };
      };

      treefmt = {
        programs.rustfmt.enable = true;
        programs.nixfmt.enable = true;
      };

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

      # The nixpkgs-based test outputs, unchanged: `apps`, `lib`
      # (conformance, upgrade test), `vmTests` and `checks`.
      extra = {
        apps = forAllSystems (pkgs: {
          # nix run .#activity -- [--candidate cpp] [--keep] [--out DIR]
          # `nix build --log-format internal-json` activity streams of the
          # same requests, C++ daemon vs ekabuildd (conformance/activity).
          activity = {
            type = "app";
            program = pkgs.lib.getExe (activityFor pkgs).wrapper;
            meta.description = "Activity streams: the C++ daemon vs ekabuildd";
          };
          # nix run .#difftest -- [--candidate cpp] [--probe NAME] …
          difftest = {
            type = "app";
            program = pkgs.lib.getExe self.packages.${pkgs.stdenv.hostPlatform.system}.difftest;
            meta.description = "Differential builds: the C++ daemon vs ekabuildd";
          };
          # nix run .#difftest-ops -- [--cases N] [--seed S] [--candidate cpp]
          #   [--replay FILE] [--exact-errors] [--json FILE]
          # Random worker-operation sequences (adds, queries, roots, GC,
          # optimise, verify, signatures, small builds) on both daemons,
          # shrunk to a minimal sequence on divergence
          # (research/conformance-testing.md §2.4 item 5(b)).
          difftest-ops = {
            type = "app";
            program = pkgs.lib.getExe (
              pkgs.writeShellApplication {
                name = "ekabuild-difftest-ops";
                text = ''
                  exec ${
                    pkgs.lib.getExe self.packages.${pkgs.stdenv.hostPlatform.system}.difftest
                  } ops "$@"
                '';
              }
            );
            meta.description = "Random operation sequences: the C++ daemon vs ekabuildd";
          };
          # nix run .#fuzz -- TARGET [-- LIBFUZZER_ARGS] | list | build |
          #   gen-corpus | replay TARGET FILE… | all SECONDS
          # Coverage-guided fuzzing of the decoders (cargo-fuzz, the `fuzz/`
          # workspace; Decision 42 (a), docs/fuzzing.md). Runs in the
          # checkout it is started from; needs the network the first time
          # (libfuzzer-sys, arbitrary).
          fuzz = {
            type = "app";
            program = pkgs.lib.getExe (pkgs.callPackage ./nix/fuzz.nix { });
            meta.description = "Coverage-guided fuzzing of the decoders (cargo-fuzz)";
          };
          # nix run .#difftest-replay -- [--backend cpp|ekabuild] [FILE.ekwrec…]
          #   [--json FILE] [--keep]
          # Protocol replay (Decision 42 (a)): recorded stock-client sessions
          # (default: conformance/difftest/replay/recordings) replayed on a
          # fresh daemon, answers compared op by op, unknown divergences
          # (not in conformance/difftest/divergences.toml) fail.
          difftest-replay = {
            type = "app";
            program = pkgs.lib.getExe (difftestFor pkgs).replayWrapper;
            meta.description = "Recorded client sessions replayed on a fresh daemon and compared";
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
                ekabuild = ekabuildFor system;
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
          # nix run .#difftest-stdenv -- [--check-mismatches] [--cache-hashes]
          #   [--max-jobs N] [--cores N] [--keep] [--work DIR] [--json FILE]
          # The stdenv bootstrap chain (concern 99; network for the fixed
          # outputs, hours of CPU): conformance/difftest/nixpkgs-stdenv.nix
          # with --chain, every derivation from the bootstrap tools to
          # `stdenv` and `hello` built by both daemons in turn (only fixed
          # outputs substituted). Defaults: max-jobs 2, cores 6.
          difftest-stdenv = {
            type = "app";
            program =
              let
                system = pkgs.stdenv.hostPlatform.system;
                ekabuild = ekabuildFor system;
              in
              pkgs.lib.getExe (
                pkgs.writeShellApplication {
                  name = "ekabuild-difftest-stdenv";
                  text = ''
                    exec ${pkgs.lib.getExe' ekabuild "ekabuild-difftest"} \
                      --nixpkgs-sample ${./conformance/difftest/nixpkgs-stdenv.nix} \
                      --chain \
                      --max-jobs 2 \
                      --cores 6 \
                      --nixpkgs ${nixpkgs} \
                      --sandbox-shell ${sandboxShellFor system}/bin/busybox \
                      --nix-bin ${nix-upstream.packages.${system}.nix-cli}/bin \
                      --ekabuildd "''${EKABUILDD:-${pkgs.lib.getExe' ekabuild "ekabuildd"}}" \
                      "$@"
                  '';
                }
              );
            meta.description = "The stdenv bootstrap chain, built by the C++ daemon and by ekabuildd";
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
                    EKABUILDD = pkgs.lib.getExe' (ekabuildFor system) "ekabuildd";
                    BUSYBOX = "${pkgs.pkgsStatic.busybox}";
                    SANDBOX_SHELL = "${sandboxShellFor system}/bin/busybox";
                    BENCH_NIX = "${./conformance/bench/bench.nix}";
                  };
                  text = ''exec ${pkgs.bash}/bin/bash ${./conformance/bench/bench.sh} "$@"'';
                }
              );
            meta.description = "Local benchmark: substitution and small builds, C++ daemon vs ekabuildd";
          };
          # nix run .#bench-uid -- [--rounds N] [--work DIR] [--ekabuildd PATH] [--keep]
          # M7a (docs/m7-design.md §2.4): the bench workload with 200 tiny
          # sandboxed builds through ekabuildd, `build-uid-broker = single`
          # vs `subuid`. Needs this user's /etc/subuid range and newuidmap.
          bench-uid = {
            type = "app";
            program =
              let
                system = pkgs.stdenv.hostPlatform.system;
              in
              pkgs.lib.getExe (
                pkgs.writeShellApplication {
                  name = "ekabuild-bench-uid";
                  runtimeInputs = [
                    pkgs.coreutils
                    pkgs.gawk
                    pkgs.gnugrep
                  ];
                  runtimeEnv = {
                    NIX_BIN = "${nix-upstream.packages.${system}.nix-cli}/bin";
                    EKABUILDD = pkgs.lib.getExe' (ekabuildFor system) "ekabuildd";
                    BUSYBOX = "${pkgs.pkgsStatic.busybox}";
                    SANDBOX_SHELL = "${sandboxShellFor system}/bin/busybox";
                    BENCH_NIX = "${./conformance/bench/bench.nix}";
                  };
                  text = ''exec ${pkgs.bash}/bin/bash ${./conformance/bench/uid/bench.sh} "$@"'';
                }
              );
            meta.description = "M7a benchmark: ekabuildd with build-uid-broker = single vs subuid";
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
                ekabuild = ekabuildFor system;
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
          # nix run .#bench-remote -- [OUT_DIR]
          # The M5 exit benchmark (docs/m5-design.md §8.3) outside the build
          # sandbox: 3 VMs (needs KVM), 5 alternating rounds, about an hour.
          # Writes runs.jsonl, report.json, report.md and place.log to OUT_DIR
          # (default ./bench-remote-results). Offline. In the sandbox:
          # `nix build .#vmTests.<system>.bench-remote -L`.
          bench-remote = {
            type = "app";
            program = pkgs.lib.getExe (
              pkgs.writeShellApplication {
                name = "ekabuild-bench-remote";
                text = ''
                  out=$(realpath -m "''${1:-bench-remote-results}")
                  mkdir -p "$out"
                  export out
                  exec ${
                    self.vmTests.${pkgs.stdenv.hostPlatform.system}.bench-remote.driver
                  }/bin/nixos-test-driver -o "$out"
                '';
              }
            );
            meta.description = "M5 benchmark: ekabuildd vs nix build --builders on 3 VMs";
          };
          # nix run .#bench-fairshare -- [OUT_DIR] [late]
          # M7d's fair-share benchmark (docs/m7-design.md §5.2) outside the
          # build sandbox: two orchestrators sharing one builder (3 VMs), or
          # two builders with `late` (4 VMs); reservations off vs on. Writes
          # runs.jsonl, report.json and report.md to OUT_DIR.
          bench-fairshare = {
            type = "app";
            program = pkgs.lib.getExe (
              pkgs.writeShellApplication {
                name = "ekabuild-bench-fairshare";
                text = ''
                  out=$(realpath -m "''${1:-bench-fairshare-results}")
                  mkdir -p "$out"
                  export out
                  case "''${2:-}" in
                    late) driver=${self.vmTests.${pkgs.stdenv.hostPlatform.system}.bench-fairshare-late.driver} ;;
                    *) driver=${self.vmTests.${pkgs.stdenv.hostPlatform.system}.bench-fairshare.driver} ;;
                  esac
                  exec "$driver/bin/nixos-test-driver" -o "$out"
                '';
              }
            );
            meta.description = "M7d benchmark: fair share across two orchestrators, reservations off vs on";
          };
          # nix run .#bench-peers -- [OUT_DIR]
          # W5 (docs/m6-design.md §9.4): 4 VMs, the M4 channel fixture
          # (`$EKABUILD_BENCH_FIXTURE`, default ~/.cache/ekabuild-bench, from
          # `bench-update-delta`) shared into the VMs; path- vs chunk-level
          # placement. Writes w5.json, w5.md and the placement logs.
          bench-peers = {
            type = "app";
            program = pkgs.lib.getExe (
              pkgs.writeShellApplication {
                name = "ekabuild-bench-peers";
                text = ''
                  out=$(realpath -m "''${1:-bench-peers-results}")
                  mkdir -p "$out"
                  export out
                  export EKABUILD_BENCH_FIXTURE="''${EKABUILD_BENCH_FIXTURE:-$HOME/.cache/ekabuild-bench}"
                  test -e "$EKABUILD_BENCH_FIXTURE/channel/nix-cache-info" || {
                    echo "no channel fixture in $EKABUILD_BENCH_FIXTURE (run bench-update-delta once)" >&2
                    exit 1
                  }
                  for mode in path sample; do
                    rm -rf "$out/vm-$mode"; mkdir -p "$out/vm-$mode"
                    case $mode in
                      path) driver=${self.vmTests.${pkgs.stdenv.hostPlatform.system}.bench-peers-path.driver} ;;
                      sample) driver=${self.vmTests.${pkgs.stdenv.hostPlatform.system}.bench-peers-sample.driver} ;;
                    esac
                    # The VMs' disk images go to $XDG_RUNTIME_DIR, a small
                    # tmpfs: keep them on disk instead.
                    (cd "$out/vm-$mode" && XDG_RUNTIME_DIR="$out/vm-$mode" "$driver/bin/nixos-test-driver" -o "$out")
                    rm -rf "$out/vm-$mode"
                  done
                  ${pkgs.python3}/bin/python3 ${./conformance/bench/peers/report.py} "$out"
                '';
              }
            );
            meta.description = "W5: chunk- vs path-level placement over a channel bump on 4 VMs";
          };
          # nix run .#soak -- [--hours H] [--out DIR] [--fault-interval MIN]
          #   [--deep-check-interval MIN] [--seed N] [--smoke]
          # The M7b soak (docs/m7-design.md §3.3, docs/release-readiness.md):
          # 2 VMs (needs KVM), cycles of substitution, builds, evaluations,
          # GC and rollbacks with faults (restart, SIGKILL, power cut) and
          # invariant checks until the deadline. Writes cycles.jsonl,
          # metrics.jsonl, summary.json and report.md to OUT_DIR (default
          # ./soak-results). Offline; the channel fixture comes from
          # `$EKABUILD_BENCH_FIXTURE` (default ~/.cache/ekabuild-bench, from
          # `bench-update-delta`) unless --smoke. The 7-day run: --hours 168.
          soak = {
            type = "app";
            program = pkgs.lib.getExe (
              pkgs.writeShellApplication {
                name = "ekabuild-soak";
                text = ''
                  out=soak-results smoke=
                  while [ $# -gt 0 ]; do
                    case $1 in
                      --hours) export SOAK_HOURS=$2; shift ;;
                      --out) out=$2; shift ;;
                      --fault-interval) export SOAK_FAULT_INTERVAL_MIN=$2; shift ;;
                      --deep-check-interval) export SOAK_DEEP_CHECK_INTERVAL_MIN=$2; shift ;;
                      --seed) export SOAK_SEED=$2; shift ;;
                      --smoke) smoke=1 ;;
                      *) echo "usage: soak [--hours H] [--out DIR] [--fault-interval MIN] [--deep-check-interval MIN] [--seed N] [--smoke]" >&2; exit 2 ;;
                    esac
                    shift
                  done
                  out=$(realpath -m "$out")
                  mkdir -p "$out/vm"
                  export out
                  if [ -z "$smoke" ]; then
                    export EKABUILD_BENCH_FIXTURE="''${EKABUILD_BENCH_FIXTURE:-$HOME/.cache/ekabuild-bench}"
                    test -e "$EKABUILD_BENCH_FIXTURE/channel-v2/nix-cache-info" || {
                      echo "no channel fixture in $EKABUILD_BENCH_FIXTURE/channel-v2 (run bench-update-delta once, or use --smoke)" >&2
                      exit 1
                    }
                    driver=${self.vmTests.${pkgs.stdenv.hostPlatform.system}.soak.driver}
                  else
                    driver=${self.vmTests.${pkgs.stdenv.hostPlatform.system}.soak-smoke.driver}
                  fi
                  # VM disk images go to $out/vm, not a small tmpfs; removed
                  # at the end (the results stay).
                  trap 'rm -rf "$out/vm"' EXIT
                  cd "$out/vm"
                  XDG_RUNTIME_DIR="$out/vm" TMPDIR="$out/vm" "$driver/bin/nixos-test-driver" -o "$out"
                '';
              }
            );
            meta.description = "M7b soak: ekabuildd under looping work, faults and invariant checks in VMs";
          };
          # nix run .#bench-hedge -- [OUT_DIR] [-- placesim hedge flags]
          # M7e's `bench-hedge` (docs/m7-design.md §6, concern 230): the
          # placement-simulator part (offline, no VMs), speculative = off vs
          # stragglers vs critical-path. Writes hedge.md and
          # hedge-stage20.md to OUT_DIR (default ./bench-hedge-results).
          bench-hedge = {
            type = "app";
            program = pkgs.lib.getExe (
              pkgs.writeShellApplication {
                name = "ekabuild-bench-hedge";
                runtimeInputs = [ pkgs.coreutils ];
                runtimeEnv.PLACESIM = pkgs.lib.getExe' (ekabuildFor pkgs.stdenv.hostPlatform.system) "ekabuild-placesim";
                text = ''exec ${pkgs.bash}/bin/bash ${./conformance/bench/hedge/bench.sh} "$@"'';
              }
            );
            meta.description = "M7e benchmark (simulator): speculative execution against speculative = off";
          };
          # nix run .#placesim -- sweep|log …   (ekabuild-placesim, offline)
          placesim = {
            type = "app";
            program = pkgs.lib.getExe' (ekabuildFor pkgs.stdenv.hostPlatform.system) "ekabuild-placesim";
            meta.description = "Offline placement simulator: cost-model sweeps and decision-log summaries";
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
              ekabuild = ekabuildFor system;
              sandboxShell = sandboxShellFor system;
            };

          # The upgrade test (nix/tests/upgrade.nix): run it with
          # conformance/upgrade/run.sh, which builds the old releases from
          # their commits (`--impure`: `builtins.fetchGit` of this
          # repository). `old`: `[ { name; rev; builds; package; } ]`, oldest
          # first.
          upgradeTest =
            { system, old }:
            nixpkgs.legacyPackages.${system}.callPackage ./nix/tests/upgrade.nix {
              module = testModule;
              inherit (nix-upstream.packages.${system}) nix-cli;
              inherit old;
            };
          # An earlier commit's package, from that commit's own
          # nix/package.nix.
          oldEkabuild =
            { system, src }: nixpkgs.legacyPackages.${system}.callPackage "${src}/nix/package.nix" { };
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

            # Activity streams (progress bar, nix-output-monitor), C++ vs
            # C++ (harness self-check) and C++ vs ekabuildd (concerns 66, 235).
            activity-control = (activityFor pkgs).check { };
            activity-ekabuild = (activityFor pkgs).check { candidate = "ekabuild"; };

            # The C++ daemon vs ekabuildd, unsandboxed.
            difftest-ekabuild = (difftestFor pkgs).check { candidate = "ekabuild"; };

            # The same with `sandbox = true` in both daemons (no fallback) and
            # the sandbox probes (M3b gate: every probe the same).
            difftest-control-sandbox = (difftestFor pkgs).check { sandbox = true; };

            # Protocol replay of the sample recordings (Decision 42 (a)):
            # on the C++ daemon (harness self-check: no difference at all)
            # and on ekabuildd (only registered divergences).
            replay-control = (difftestFor pkgs).replay { };
            replay-ekabuild = (difftestFor pkgs).replay { backend = "ekabuild"; };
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

            # The peer and lease options render and assert (M6 WP9).
            module-peer-units = modulePeerUnits pkgs;
            module-dialin-units = moduleDialinUnits pkgs;

            # Decision 42 (b): `grpcListen` renders and is loopback-only.
            module-grpc = moduleGrpc pkgs;

            # M7a WP4: the subuid, AppArmor and roots-daemon options render;
            # the AppArmor profiles parse.
            module-subuid-units = moduleSubuidUnits pkgs;

            # Builds through the socket with the namespace sandbox on (no
            # fallback): sandboxed, fixed-output and failing derivations, then
            # `nix-store --verify --check-contents`. Needs KVM.
            vm-m3-builds = vm.m3-builds;

            # M7a WP5: `buildUsers = "subuid"` with the sibling unit, AppArmor
            # and the roots daemon: distinct slot uids, no cross access from a
            # slot uid on the host, uid-range, keep-failed, fd store restart.
            # Needs KVM.
            vm-uid-isolation = vm.uid-isolation;

            # docs/m3-design.md §8 item 4: hostile derivations for CVE-2024-27297,
            # 2024-38531, 2025-46415/6, 2025-52991/2/3 and 2026-39860 (nix/tests/cve.nix).
            # Needs KVM.
            vm-cve = vm.cve;

            # M7a mode C (concern 194): nix/user-unit.nix's `systemd --user`
            # units installed by a lingering user; builds in per-build subuids
            # (newuidmap run by the daemon), fd-store restart, `single`. KVM.
            vm-user-unit = vm.user-unit;

            # M7a exit (concern 195): upstream's functional suite in a VM with
            # `build-uid-broker = single`, then `subuid`; fails if a test
            # regresses with subuid. KVM, about 30 minutes.
            vm-conformance-subuid = vm.conformance-subuid;

            # M7a rootless CI on Ubuntu 24.04 (D3 (b), concern 195): the real
            # cloud image and kernel under qemu, AppArmor's userns
            # restriction on; ekabuild's sandbox fails without
            # nix/apparmor/ekabuildd and works with it (single, subuid). KVM.
            ubuntu-apparmor = pkgs.callPackage ./nix/tests/ubuntu-apparmor.nix {
              ekabuild = ekabuildFor system;
              inherit (nix-upstream.packages.${system}) nix-cli;
            };

            # M5 WP9 (docs/m5-design.md §8.1–8.2), ekabuildd as the
            # orchestrator; all need KVM:
            # upstream's remote-builds.nix with the client on services.ekabuild
            # (nix.buildMachines, two stock ssh:// builders, signed imports, an
            # unsigned machine refused, an unreachable builder skipped);
            vm-remote-builds = vm.remote-builds;
            # the same with builder2 an ekabuildd over ssh-ng://;
            vm-remote-builds-mixed = vm.remote-builds-mixed;
            # upstream's remote-builds-ssh-ng.nix (setPhase in the log file
            # only);
            vm-remote-builds-ssh-ng = vm.remote-builds-ssh-ng;
            # a builder's session, then the builder itself, lost mid-build;
            vm-remote-faults = vm.remote-faults;
            # two ekabuildd builders: CAS staging and deltas, lazy copy-back,
            # keep-intermediates;
            vm-remote-ekabuild = vm.remote-ekabuild;
            # stock clients 2.18, 2.24, 2.34, 2.37 (2.18/2.24 from the
            # nixpkgs-old-nix input, substituted once).
            vm-remote-client-matrix = vm.remote-client-matrix;

            # M6 WP9 (docs/m6-design.md §9.3), all need KVM: home + 2 peers
            # over iroh (E1 counters, a peer delta: E5);
            vm-peers = vm.peers;
            # fault injection: a cut peer fetch resumes (E2), builds survive
            # a lost peer (E3);
            vm-peer-faults = vm.peer-faults;
            # CasSync/CasStage vs the complete sequence at 80 ms, 20 Mbit/s
            # (the full grid: vmTests.<system>.peer-latency);
            vm-peer-latency = vm.peer-latency-smoke;
            # peers that reach each other only through a local relay;
            vm-peer-relay = vm.peer-relay;
            # leases between VMs and an ekalease1 lender.
            vm-lease = vm.lease;
            # a dial-in builder: join with a token, drain on stop, revoke.
            vm-dialin = vm.dialin;

            # M7b WP8 (docs/m7-design.md §3.2 item 3, concern 170), needs KVM:
            # owner mode on the VM's /nix/store; takeover from the C++
            # daemon, remote builds from the owner, rollback and forward again
            # (the procedure of docs/release-readiness.md).
            vm-owner = vm.owner;
            # common tooling on an owner-mode store: binary caches (harmonia
            # 3.x fails by design: it reads db.sqlite), `nix copy` over ssh,
            # optimise, profiles, Hydra-style roots, a reboot into owner mode.
            vm-owner-tooling = vm.owner-tooling;

            # The peer difftest (M6 gate): every probe built on two
            # ekabuildd peers over iroh vs the C++ daemon locally; outputs,
            # statuses and logs identical, no intermediate over home's link.
            difftest-ekabuild-peers = (difftestFor pkgs).check { candidate = "ekabuild-peers"; };
            difftest-ekabuild-peers-sandbox = (difftestFor pkgs).check {
              candidate = "ekabuild-peers";
              sandbox = true;
            };
          }
        );
      };
    };
}
