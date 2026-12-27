# The M5 exit benchmark (docs/m5-design.md §1.3 D1, §8.3; Decision 33):
# ekabuildd orchestrating vs the C++ daemon of the pin running
# `nix build --builders @machines`, from the same home VM, to the same two
# stock builders (the pin's nix-daemon, `ssh-ng://`).
#
# - Fleet: home (2 vCPU, also builds, max-jobs 2) and two builders
#   (2 vCPU, maxJobs 2). Every VM's eth1 egress is shaped with `tc netem`
#   (100 Mbit/s, 5 ms), so the home link is 100 Mbit/s each way with a
#   10 ms RTT, as are builder links.
# - Workloads (workloads.nix): W1 pipeline, W2 second generation, W3
#   fan-out, W4 cold big inputs.
# - Method (bench.py): rounds alternate which system goes first; every run
#   uses fresh derivations (salted), and builders and the home store are
#   garbage-collected and ekabuildd restarted between runs. Wall clock of
#   each workload's `nix-build`, bytes over home's eth1 (rx + tx), and
#   ekabuildd's import counters (`remote/machines.json`).
#
# Results are written to `$out` (or the driver's `out` env): `runs.jsonl`,
# `report.json`, `report.md`, `place.log` (ekabuildd's placement decisions,
# for `ekabuild-placesim`).
#
#   nix build .#vmTests.x86_64-linux.bench-remote -L         # in the sandbox
#   nix run .#bench-remote -- [--rounds N] [--out DIR]       # outside it
#   nix build .#vmTests.x86_64-linux.bench-remote-history -L # `placement-estimates = history`
{
  lib,
  pkgs,
  testers,
  module,
  # The C++ baseline (home's nix-daemon) and the builders' Nix.
  nixPin,
  rounds ? 5,
  # Workload shape (workloads.nix), and which workloads and systems run.
  shape ? { },
  workloads ? [
    "w1"
    "w2"
    "w3"
    "w4"
  ],
  systems ? [
    "cpp"
    "eka"
  ],
  bigMiB ? 1024,
  toolchainMiB ? 100,
  # ekabuildd's `placement-estimates` (`off` | `history`, M7d).
  estimates ? "off",
}:

let
  rl = import ../../../nix/tests/remote-lib.nix { inherit lib pkgs module; };
  inherit (rl) sshKey;

  machines = pkgs.writeText "bench-machines" ''
    ssh-ng://root@builder1 x86_64-linux ${sshKey} 2 1
    ssh-ng://root@builder2 x86_64-linux ${sshKey} 2 1
  '';

  shaped =
    { pkgs, ... }:
    {
      environment.systemPackages = [ pkgs.iproute2 ];
      boot.kernelModules = [ "sch_netem" ];
      systemd.services.bench-shape = {
        wantedBy = [ "multi-user.target" ];
        after = [ "network-addresses-eth1.service" ];
        wants = [ "network-addresses-eth1.service" ];
        serviceConfig.Type = "oneshot";
        serviceConfig.RemainAfterExit = true;
        path = [ pkgs.iproute2 ];
        script = "tc qdisc replace dev eth1 root netem delay 5ms rate 100mbit limit 20000";
      };
    };

  vm = mem: disk: {
    virtualisation = {
      cores = 2;
      memorySize = mem;
      diskSize = disk;
      writableStore = true;
      # Store writes go to the disk image, not RAM.
      writableStoreUseTmpfs = false;
    };
  };

  builder =
    { ... }:
    {
      imports = [
        rl.stockBuilder
        shaped
        (vm 2048 16384)
      ];
      nix.package = nixPin;
      nix.settings.max-jobs = 2;
    };

  config = {
    inherit
      rounds
      workloads
      systems
      shape
      bigMiB
      toolchainMiB
      ;
    busybox = "${rl.utils}";
    ekaUri = rl.ekaUri;
    root = rl.root;
  };
in
testers.runNixOSTest {
  name = "ekabuild-bench-remote";
  globalTimeout = 6 * 3600;

  nodes = {
    builder1 = builder;
    builder2 = builder;
    home =
      { lib, ... }:
      {
        imports = [
          (rl.home {
            extraSettings = {
              max-jobs = 2;
              sandbox = true;
              placement-estimates = estimates;
            };
          })
          shaped
          (vm 3072 24576)
        ];
        nix.package = nixPin;
        environment.etc."bench/workloads.nix".source = ./workloads.nix;
        environment.etc."bench/machines".source = machines;
        nix.settings = {
          max-jobs = 2;
          sandbox = true;
          # The C++ hook imports outputs unchecked (as upstream does for
          # its builders); listed for symmetry with ekabuildd's builderKeys.
          trusted-public-keys = [ rl.keys.builderPub ];
        };
        # The placement log (debug) goes to a file, not the journal: the
        # test VM forwards the journal to its serial console, and a burst's
        # lines would throttle the daemon on console writes.
        systemd.services.ekabuild.serviceConfig.StandardError = "append:/var/log/ekabuildd.log";
        services.ekabuild.builderKeys = {
          builder1 = [ rl.keys.builderPub ];
          builder2 = [ rl.keys.builderPub ];
        };
      };
  };

  testScript = ''
    ${rl.pythonHelpers}
    BENCH = json.loads(${builtins.toJSON (builtins.toJSON config)})
    ${builtins.readFile ./bench.py}
  '';
}
