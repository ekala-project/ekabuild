# The dogfood soak (docs/m7-design.md §3.3, M7b WP8; Decision 36: a passing
# 7-day VM soak comes before a dev machine). The driver is
# conformance/soak/driver.py; it loops realistic work, injects faults and
# checks invariants until a deadline, and logs metrics.
#
# Nodes:
# - `home`: `services.ekabuild` with production-like settings: per-build
#   subuids (`buildUsers = "subuid"`, the NoNewPrivileges-free sibling unit),
#   the namespace sandbox without fallback, `fod-network = pasta` (the
#   default), automatic GC with a tight `min-free` (set at run time),
#   write-behind durability (the default: `fsync-store-paths = false`), CAS
#   substitution from local caches. The store is relocated (logical
#   /nix/store, so real nixpkgs outputs substitute; physical
#   /ekabuild-root/nix/store) on its own disk, which survives the power
#   cuts (QEMU `system_reset`) the driver injects.
# - `cache`: the HTTP side: the M4 channel fixture (`ekabuild-bench-serve`
#   over `~/.cache/ekabuild-bench/channel-v2`, shared from the host, when
#   `fixture = true`) and the files the fixed-output builds fetch through
#   `pasta`. It is also home's default gateway (pasta needs a route).
#
# Generations: with the fixture, a slice of each of the four channel
# revisions (R-7d, R-2d, R-1d, R0: curl, openssh, python3, git, gcc-wrapper),
# about 1 GiB of NAR each; wrapping around from R0 to R-7d is a rollback
# through the cold tier. Without it (`soak-smoke`), slices of the VM's own
# closure pushed to a local `file://` CAS cache by `ekabuild push`.
#
# Run it outside the build sandbox (the fixture share, days of run time):
#   nix run .#soak -- --hours 168 [--out DIR] (see flake.nix and
#   docs/release-readiness.md). `vmTests.<system>.soak-smoke` is a short
#   variant without the fixture that also runs in the sandbox.
{
  lib,
  pkgs,
  testers,
  module,
  nix-cli,
  # The ekabuild package (for `ekabuild-bench-serve` on the cache node).
  ekabuild,
  # Share the host's channel fixture (needs the driver outside the sandbox).
  fixture ? true,
  # Defaults of the run-time knobs (the driver reads SOAK_HOURS, … first).
  hours ? 0.5,
  faultIntervalMin ? 60,
  deepCheckIntervalMin ? 360,
  seed ? 0,
  # Free space (MiB) the store may use before automatic GC runs.
  headroomMiB ? if fixture then 3072 else 400,
}:

let
  rl = import ./remote-lib.nix { inherit lib pkgs module; };
  data = ../../research/experiments/results/bump-channel;
  root = rl.root;
  socket = rl.socket;

  # The fixture slice: roots of each revision whose name matches.
  sliceNames = [
    "-curl-"
    "-openssh-"
    "-python3-3"
    "-git-2"
    "-gcc-wrapper-"
  ];
  fixtureGen =
    rev:
    let
      all = lib.filter (l: l != "") (lib.splitString "\n" (builtins.readFile "${data}/roots-${rev}.txt"));
    in
    {
      name = rev;
      roots = lib.filter (p: lib.any (n: lib.hasInfix n p) sliceNames) all;
    };

  # Without the fixture: slices of this VM's closure.
  localGens = [
    {
      name = "local-a";
      roots = [
        "${pkgs.perl}"
        "${pkgs.python3Minimal}"
      ];
    }
    {
      name = "local-b";
      roots = [
        "${pkgs.git}"
        "${pkgs.stdenv.cc}"
      ];
    }
    {
      name = "local-c";
      roots = [
        "${pkgs.gnumake}"
        "${pkgs.openssh}"
      ];
    }
  ];

  # Files the fixed-output builds fetch (served by `cache`).
  fodFiles = lib.genList (
    k:
    let
      text = lib.concatStrings (lib.genList (i: "soak fixed-output ${toString k} line ${toString i}\n") 8000);
    in
    {
      file = "fod-${toString k}.txt";
      inherit text;
      hash = builtins.hashString "sha256" text;
    }
  ) 8;

  cacheAddr = "192.168.1.1";

  config = {
    inherit
      hours
      faultIntervalMin
      deepCheckIntervalMin
      seed
      fixture
      headroomMiB
      root
      socket
      cacheAddr
      localGens
      ;
    fixtureGens = map fixtureGen [
      "r7d"
      "r2d"
      "r1d"
      "r0"
    ];
    busybox = "${rl.utils}";
    nixpkgs = "${pkgs.path}";
    evalAttrs = [
      "hello"
      "curl"
      "git"
      "python3"
      "openssh"
      "nix"
      "vim"
    ];
    fod = map (f: { inherit (f) file hash; }) fodFiles;
    report = "${../../conformance/soak/report.py}";
  };

  vmtool = ../../conformance/soak/vmtool.py;
in
testers.runNixOSTest {
  name = if fixture then "ekabuild-soak" else "ekabuild-soak-smoke";
  # The driver's own deadline governs; this only bounds a hung run.
  globalTimeout = 9 * 24 * 3600;

  nodes = {
    cache =
      { lib, ... }:
      {
        imports = lib.optional fixture {
          virtualisation.sharedDirectories.fixture = {
            source = ''"''${EKABUILD_BENCH_FIXTURE:-$HOME/.cache/ekabuild-bench}"'';
            target = "/fixture";
          };
        };
        networking.interfaces.eth1.ipv4.addresses = lib.mkForce [
          {
            address = cacheAddr;
            prefixLength = 24;
          }
        ];
        networking.firewall.enable = false;
        virtualisation.memorySize = 1024;
        environment.systemPackages = [
          nix-cli
          (lib.getBin pkgs.python3)
        ];
        environment.etc = lib.listToAttrs (
          map (f: lib.nameValuePair "soak-fod/${f.file}" { inherit (f) text; }) fodFiles
        );
        systemd.services.soak-fod-http = {
          wantedBy = [ "multi-user.target" ];
          serviceConfig.ExecStart = "${lib.getExe pkgs.python3} -m http.server 8091 --directory /etc/soak-fod";
        };
        # The fixture's packs are 0600 for the host user: root serves them
        # (as the update-delta and W5 benchmarks do).
        systemd.services.soak-fixture-http = lib.mkIf fixture {
          wantedBy = [ "multi-user.target" ];
          serviceConfig.ExecStart = "${lib.getExe' ekabuild "ekabuild-bench-serve"} --root /fixture/channel-v2 --listen 0.0.0.0:8090";
        };
      };

    home =
      {
        config,
        lib,
        nodes,
        ...
      }:
      {
        imports = [ module ];
        virtualisation = {
          memorySize = 4096;
          cores = 4;
          diskSize = 8192;
          # The store's own disk (/dev/vdb): it survives the power cuts.
          emptyDiskImages = [ (if fixture then 24576 else 12288) ];
          additionalPaths = [
            rl.utils
            pkgs.path
          ]
          ++ lib.concatMap (g: g.roots) localGens;
          writableStore = true;
        };
        virtualisation.fileSystems.${root} = {
          device = "/dev/vdb";
          fsType = "ext4";
          autoFormat = true;
        };
        # pasta (fod-network) copies the host's routes: give it one.
        networking.defaultGateway = {
          address = cacheAddr;
          interface = "eth1";
        };
        nix.settings = {
          substituters = lib.mkForce [ ];
          experimental-features = [ "nix-command" ];
        };
        users.users.alice.isNormalUser = true;
        environment.systemPackages = [
          config.services.ekabuild.package
          (lib.getBin pkgs.python3)
          pkgs.util-linux
        ];
        environment.etc."soak/vmtool.py".source = vmtool;
        environment.etc."soak/workload.nix".source = ../../conformance/soak/workload.nix;
        environment.variables = {
          SOAK_ROOT = root;
          SOAK_SOCKET = socket;
        };

        services.ekabuild = {
          enable = true;
          coexistence = "isolated";
          socketPath = socket;
          storeDir = "${root}/nix/store";
          stateDir = "${root}/nix/var/nix";
          logDir = "${root}/nix/var/log/nix";
          extraArgs = [
            "--store"
            "local?root=${root}&store=/nix/store"
          ];
          buildUsers = "subuid";
          settings = {
            trusted-users = [ "root" ];
            build-users-group = "";
            substituters = lib.mkForce [ ];
            sandbox = true;
            sandbox-fallback = false;
            max-jobs = 4;
            experimental-features = [ "nix-command" ];
            # The automatic GC's thresholds and the substituters are set
            # by the driver at run time (/var/lib/soak/nix.conf).
            min-free-check-interval = 5;
            # Keep the CAS's retention of deleted paths inside the disk.
            cas-retention-max-size = "2G";
          };
          extraConfig = ''
            !include /var/lib/soak/nix.conf
          '';
        };
        # Warnings, plus the automatic GC's runs (counted per cycle).
        systemd.services.ekabuild.environment.EKABUILD_LOG = "warn,ekabuildd::autogc=info";
        systemd.tmpfiles.rules = [ "d /var/lib/soak 0755 root root -" ];

        # One metrics line a minute (conformance/soak/vmtool.py sample).
        systemd.services.soak-metrics = {
          after = [ "ekabuild.socket" ];
          wantedBy = [ "multi-user.target" ];
          environment = {
            SOAK_ROOT = root;
            SOAK_SOCKET = socket;
          };
          path = [ config.systemd.package ];
          serviceConfig = {
            ExecStart = "${lib.getExe pkgs.python3} ${vmtool} sample --out /var/lib/soak/metrics.jsonl --interval 60";
            Restart = "always";
          };
        };
      };
  };

  testScript = ''
    import json
    SOAK = json.loads(${builtins.toJSON (builtins.toJSON config)})
    ${builtins.readFile ../../conformance/soak/driver.py}
  '';
}
