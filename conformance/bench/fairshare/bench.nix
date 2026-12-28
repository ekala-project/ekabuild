# `bench-fairshare`, VM part (docs/m7-design.md §5.2, M7d; concern 229):
# two homes (ekabuildd orchestrators, `max-jobs = 0`) share one ekabuildd
# builder over iroh (`builders = 1`, 3 VMs), or two builders (`builders =
# 2`, 4 VMs: late binding over two near-tied builders), with
# `peer-reservations = off` (the FIFO baseline: each builder runs peers'
# builds in arrival order, each orchestrator keeps at most its machine
# line's `max-jobs` outstanding) against `on` (weighted DRF grant table,
# and late binding when there are two builders).
#
# - Fleet: o1 and o2 (1 vCPU, 1.5 GiB), builders a (and b) (2 vCPU,
#   2 GiB, `max-jobs = 4`; builds are `sleep`, so slots, not CPUs, are
#   the resource). Every VM's eth1 egress is delayed 5 ms (10 ms RTT).
#   The node keys, upload key and builder key are peer-lib.nix's; o1 is
#   peer-lib's `home` key, o2 its `c` key.
# - Scenarios (bench.py `SCENARIOS`), each with both modes, alternating
#   which goes first, `rounds` times: S1 two fan-outs, weights 2:1; S2
#   two fan-outs, weights 1:1, but o1 keeps 8 builds outstanding per
#   builder and o2 2; S3 one orchestrator (two 3-stage pipelines and a
#   fan-out): no regression.
# - Every build records its start and end on the builder (jobs.nix); the
#   driver derives shares under saturation, idle slot-seconds, makespans,
#   per-job latency and throughput, and reads each builder's reservation
#   counters (cancels per bound job) from its log.
#
# Results go to `$out` (or the driver's `out`): `runs.jsonl`,
# `report.json`, `report.md`.
#
#   nix build .#vmTests.x86_64-linux.bench-fairshare -L        # 3 VMs
#   nix build .#vmTests.x86_64-linux.bench-fairshare-late -L   # 4 VMs
#   nix run .#bench-fairshare -- [OUT_DIR] [late]              # outside the sandbox
{
  lib,
  pkgs,
  testers,
  module,
  builders ? 1,
  rounds ? 5,
  # Fan-out jobs per orchestrator (scaled up with the builders).
  jobs ? 60 * builders,
  slots ? 4,
}:

let
  pl = import ../../../nix/tests/peer-lib.nix { inherit lib pkgs module; };
  inherit (pl) rl nodeIds;

  builderNames = lib.take builders [
    "a"
    "b"
  ];

  ids = {
    o1 = nodeIds.home;
    o2 = nodeIds.c;
    a = nodeIds.a;
    b = nodeIds.b;
  };
  keyOf = {
    o1 = "home";
    o2 = "c";
  };

  # Per-run settings (`peer-reservations`, `peer-share`, `builders`) are
  # written by the driver to /run/bench/extra.conf before each restart.
  benchConf = {
    services.ekabuild.extraConfig = ''
      !include /run/bench/extra.conf
    '';
    systemd.tmpfiles.rules = [
      "d /run/bench 0755 root root -"
      "f /run/bench/extra.conf 0644 root root -"
    ];
    # ekabuildd's log to a file: the reservation trace is chatty, and the
    # test VM forwards the journal to its serial console.
    systemd.services.ekabuild.serviceConfig.StandardError = "append:/var/log/ekabuildd.log";
  };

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
        script = "tc qdisc replace dev eth1 root netem delay 5ms limit 20000";
      };
    };

  builder =
    name:
    { lib, ... }:
    {
      imports = [
        (pl.peer {
          inherit name;
          extraSettings.max-jobs = slots;
          allow = {
            ${ids.o1} = [
              "build"
              "serve"
              "orchestrate"
            ];
            ${ids.o2} = [
              "build"
              "serve"
              "orchestrate"
            ];
          };
          logFilter = "warn,ekabuildd=info,ekabuildd::reserve=trace";
        })
        benchConf
        shaped
      ];
      virtualisation.cores = 2;
      virtualisation.memorySize = lib.mkForce 2048;
    };

  orchestrator =
    name:
    { lib, ... }:
    {
      imports = [
        (rl.home {
          extraSettings = {
            max-jobs = 0;
            trusted-public-keys = [ rl.keys.builderPub ];
          };
        })
        (pl.nodeKeyEtc keyOf.${name})
        benchConf
        shaped
      ];
      services.ekabuild.peer.uploadKeyFile = "/etc/ekabuild-upload.sec";
      environment.etc."ekabuild-upload.sec" = {
        text = pl.uploadSec;
        mode = "0400";
        user = "ekabuild";
        group = "ekabuild";
      };
      environment.etc."bench/jobs.nix".source = ./jobs.nix;
      systemd.services.ekabuild.environment.EKABUILD_LOG = lib.mkForce "warn,ekabuild::place=info,ekabuildd=info";
      virtualisation.cores = 1;
      virtualisation.memorySize = 1536;
    };

  config = {
    inherit
      rounds
      jobs
      slots
      ids
      ;
    builders = builderNames;
    busybox = "${rl.utils}";
    ekaUri = rl.ekaUri;
    root = rl.root;
  };
in
testers.runNixOSTest {
  name = "ekabuild-bench-fairshare${lib.optionalString (builders > 1) "-late"}";
  globalTimeout = 4 * 3600;
  # The driver mixes JSON values and tuples freely.
  skipTypeCheck = true;

  nodes = {
    o1 = orchestrator "o1";
    o2 = orchestrator "o2";
  }
  // lib.genAttrs builderNames builder;

  testScript = ''
    ${pl.pythonHelpers}
    BENCH = json.loads(${builtins.toJSON (builtins.toJSON config)})
    BUILDERS = [${lib.concatStringsSep ", " builderNames}]
    ORCHS = {"o1": o1, "o2": o2}
    ${builtins.readFile ./bench.py}
  '';
}
