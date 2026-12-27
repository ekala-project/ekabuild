# W5 "bump" (docs/m6-design.md §1.2 E4, §9.4; Decision 35): chunk-level vs
# path-level placement after a channel bump, end to end on 4 VMs with
# ekabuildd everywhere.
#
# - Fleet: home (ekabuildd, `max-jobs = 0`, egress shaped to `mbit`) and
#   three ekabuildd peers A, B, C over iroh (`slots` jobs each, direct
#   addresses). Peer A holds the old generation (R-7d of the M4 channel
#   fixture, the glibc mass rebuild's base): the R-7d paths named as the
#   paths of the jobs' closures, with their closure (for 50 jobs and seed
#   0: 255 paths, 0.82 GiB of NAR; the whole R-7d, 7.8 GiB, overran the
#   VM disks), substituted from the fixture's CAS cache (served in the VM by
#   `ekabuild-bench-serve` as root: the host's packs are mode 0600); B and
#   C are empty.
# - Jobs (jobs.nix): `jobs` builds of `sleep jobSeconds`, each needing the closure
#   of a random R0 path that R-7d lacks (seeded), realised at home from
#   the same cache. Placement chooses among A, B and C; inputs are staged
#   from home by CAS (`CasPushStream`).
# - Modes: `path` (`remote-chunk-affinity = false`: M5's
#   `narSize × (1 − ρ)`) and `sample` (M6c's chunk samples), one per boot
#   (`mode`; the app runs both), with the same jobs. Measured: bytes staged
#   (home's `remote/machines.json` and its eth1 transmit counter), wall
#   clock, jobs per peer.
#
# The fixture is `~/.cache/ekabuild-bench` (`bench-update-delta`), shared
# into the VMs read-only from `$EKABUILD_BENCH_FIXTURE`, so this runs
# outside the build sandbox only:
#
#   nix run .#bench-peers -- [OUT_DIR]
#
# Results: `$out/w5-<mode>.json`, `$out/place-<mode>.log`, and the app's
# `w5.md`. About 15 min per mode; ~30 GiB of sparse VM disk images.
{
  lib,
  pkgs,
  testers,
  module,
  # `path` (M5's ρ) or `sample` (M6c): one mode per boot.
  mode ? "sample",
  jobs ? 50,
  # Seconds each job sleeps (not `run`: callPackage would pass `pkgs.run`).
  jobSeconds ? 5,
  slots ? 4,
  mbit ? 100,
  seed ? 0,
}:

let
  pl = import ../../../nix/tests/peer-lib.nix { inherit lib pkgs module; };
  data = ../../../research/experiments/results/bump-channel;

  fixture = {
    virtualisation.sharedDirectories.fixture = {
      source = ''"''${EKABUILD_BENCH_FIXTURE:-$HOME/.cache/ekabuild-bench}"'';
      target = "/fixture";
    };
  };

  vm = mem: {
    virtualisation = {
      cores = 2;
      memorySize = lib.mkForce mem;
      diskSize = 32768;
      writableStoreUseTmpfs = false;
    };
  };

  peerNode =
    name:
    { ... }:
    {
      imports = [
        (pl.peer {
          inherit name;
          extraSettings = {
            max-jobs = slots;
            extra-platforms = [ ];
            # Staged inputs are signed by the fixture's key, or
            # countersigned by home.
            require-sigs = false;
          };
        })
        fixture
        (vm 3072)
      ];
    };

  line =
    nodes: name:
    "ekabuild://${pl.nodeIds.${name}}?addr=${nodes.${name}.networking.primaryIPAddress}:${toString pl.port} x86_64-linux - ${toString slots} 1 - -";

  config = {
    inherit
      mode
      jobs
      jobSeconds
      seed
      mbit
      ;
    busybox = "${pl.rl.utils}";
    closureR0 = "${data}/closure-r0.json.gz";
    closureR7d = "${data}/closure-r7d.json.gz";
    newPaths = "${data}/new-r7d-r0.txt";
    root = pl.rl.root;
    nodeIds = pl.nodeIds;
  };
in
testers.runNixOSTest {
  name = "ekabuild-bench-peers-${mode}";
  globalTimeout = 6 * 3600;

  nodes = {
    a = peerNode "a";
    b = peerNode "b";
    c = peerNode "c";
    home =
      {
        config,
        nodes,
        lib,
        ...
      }:
      {
        imports = [
          (pl.home {
            peers = [ ];
            extraSettings.require-sigs = false;
          })
          fixture
          (vm 3072)
        ];
        services.ekabuild.machines = map (line nodes) [
          "a"
          "b"
          "c"
        ];
        environment.etc."bench/jobs.nix".source = ./jobs.nix;
        environment.etc."bench/r7d.txt".source = "${data}/paths-r7d.txt";
        environment.etc."bench/r0.txt".source = "${data}/paths-r0.txt";
        environment.etc."bench/new.txt".source = "${data}/new-r7d-r0.txt";
        environment.etc."bench/closure-r0.json.gz".source = "${data}/closure-r0.json.gz";
        environment.systemPackages = [
          pkgs.iproute2
          config.services.ekabuild.package
        ];
        # The placement log goes to a file (see the M5 benchmark).
        systemd.services.ekabuild.serviceConfig.StandardError = "append:/var/log/ekabuildd.log";
      };
  };

  testScript = ''
    ${pl.pythonHelpers}
    BENCH = json.loads(${builtins.toJSON (builtins.toJSON config)})
    ${builtins.readFile ./bench.py}
  '';
}
