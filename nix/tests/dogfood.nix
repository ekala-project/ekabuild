# Dogfood dry run (M3b): in a VM, with the network (run the driver outside
# the Nix build sandbox, see below), build a small real nixpkgs closure
# through ekabuildd and through the C++ daemon of the pin, both as the
# ssh-ng remote side (`--stdio`, localhost bypass) on a fresh relocated
# "chroot" store each (logical /nix/store, so cache.nixos.org substitutes,
# and the VM's own /nix/store is never touched):
#
# - `curl.bin`: substituted with its closure (21 paths, ~68 MB);
# - `tiny`: a local build in the namespace sandbox (forced by the
#   relocated store) that runs the substituted curl;
# - `hello`: substituted.
#
# Then the results are verified (`nix store verify` through the daemon,
# which re-hashes every NAR) and the wall-clock times are printed.
#
#   nix build .#vmTests.x86_64-linux.dogfood.driver
#   ./result/bin/nixos-test-driver      # needs KVM and network
{
  lib,
  testers,
  nix-cli,
  module,
  pkgs,
  # Alternating C++/ekabuild rounds (each on a fresh remote root).
  rounds ? 3,
}:

let
  # Evaluated in the VM (the .drv files then live in its own store), from
  # the same nixpkgs as the VM.
  targetsNix = pkgs.writeText "dogfood-targets.nix" ''
    let
      pkgs = import ${pkgs.path} { system = "${pkgs.stdenv.hostPlatform.system}"; };
      tiny = derivation {
        name = "dogfood-tiny";
        system = pkgs.stdenv.hostPlatform.system;
        # The sandbox's default /bin/sh (each daemon's static busybox).
        builder = "/bin/sh";
        args = [
          "-c"
          "''${pkgs.curl.bin}/bin/curl --version | while read -r l; do echo \"$l\"; break; done > $out; read -r m < /proc/self/uid_map; echo \"uid=$m\" >> $out"
        ];
      };
    in
    { curl = pkgs.curl.bin; inherit tiny; inherit (pkgs) hello; }
  '';
in
testers.runNixOSTest {
  name = "ekabuild-dogfood";

  nodes.machine =
    { config, ... }:
    {
      imports = [ module ];
      virtualisation = {
        memorySize = 4096;
        diskSize = 8192;
        cores = 4;
        # Only QEMU's user-mode network (eth0), with DHCP: the internet when
        # the driver runs outside the build sandbox.
        vlans = [ ];
      };
      networking.useDHCP = lib.mkForce true;
      # The client keeps the .drv files below in the VM's own store (the
      # NixOS nix-daemon); both daemons under test are only the remote side,
      # run as the unprivileged `alice` (single-user sandbox for both).
      nix.settings.experimental-features = [ "nix-command" ];
      users.users.alice = {
        isNormalUser = true;
        uid = 1000;
      };
      environment.etc."dogfood/targets.nix".source = targetsNix;
      # `services.ekabuild` is not enabled: only its package is used, as
      # the remote program.
      environment.etc."dogfood/ekabuildd".source = lib.getExe' config.services.ekabuild.package "ekabuildd";
      environment.etc."dogfood/nix-daemon".source = lib.getExe' nix-cli "nix-daemon";
      environment.etc."dogfood/nix".source = lib.getExe' nix-cli "nix";
    };

  testScript = ''
    import json
    import time

    def alice(cmd):
        return f"su - alice -c {json.dumps(cmd)}"

    machine.wait_for_unit("multi-user.target")
    machine.wait_until_succeeds("getent hosts cache.nixos.org", timeout=60)
    targets = "-f /etc/dogfood/targets.nix curl tiny hello"
    nix = machine.succeed("readlink -f /etc/dogfood/nix").strip()

    # Warm the client side first (evaluation, .drv files in the VM's own
    # store), then alternate the daemons, each on a fresh remote root, so
    # neither profits from the other's caches more than once.
    machine.succeed(alice(f"{nix} eval --raw -f /etc/dogfood/targets.nix tiny.drvPath"))
    times = {}
    for run, name in enumerate(["cpp", "ekabuild"] * ${toString rounds}):
        # Not resolved: the C++ `nix` dispatches on argv[0] (`nix-daemon`).
        prog = f"/etc/dogfood/{'ekabuildd' if name == 'ekabuild' else 'nix-daemon'}"
        root = f"/home/alice/dogfood-{name}-{run}"
        store = f"ssh-ng://localhost?remote-program={prog}&remote-store={root}"
        with subtest(f"{name}: substitute and build through ssh-ng --stdio"):
            t0 = time.monotonic()
            out = machine.succeed(alice(
                f"{nix} build --eval-store auto --store '{store}' {targets} --no-link --print-out-paths "
                "--option substituters https://cache.nixos.org"))
            times.setdefault(name, []).append(time.monotonic() - t0)
            print(out)
            tiny = [l for l in out.splitlines() if l.endswith("-dogfood-tiny")][0]
            text = machine.succeed(f"cat {root}{tiny}")
            print(text)
            assert text.startswith("curl "), text
            assert text.splitlines()[1].split()[:1] == ["uid=1000"], text
        with subtest(f"{name}: the remote store verifies"):
            paths = machine.succeed(alice(
                f"{nix} path-info --store '{store}' -r {' '.join(out.split())}")).split()
            print(f"{len(paths)} paths")
            machine.succeed(alice(
                f"{nix} store verify --store '{store}' --no-trust {' '.join(paths)}"))
            print(machine.succeed(f"du -sh {root}/nix/store {root}/nix/var"))

    fmt = lambda v: ", ".join(f"{t:.1f} s" for t in v)
    print(f"dogfood wall-clock: ekabuild {fmt(times['ekabuild'])}; C++ {fmt(times['cpp'])}")
  '';
}
