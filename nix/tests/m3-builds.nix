# Skeleton of the M3 VM test (docs/m3-design.md §8 items 4-5): ekabuildd as
# the system daemon builds derivations through the C++ client, later with
# the unprivileged sandbox and the CVE regression drvs.
#
# Only the driver is built (`checks.*.vm-m3-builds-driver`) until ekabuildd
# builds (M3a): running it now fails at the first `nix-build`, with the M3
# build stub. Run it with `nix build .#vmTests.<system>.m3-builds -L`.
{
  testers,
  nix-cli,
  module,
  bash,
  coreutils,
}:

testers.runNixOSTest {
  name = "ekabuild-m3-builds";

  nodes.machine = {
    imports = [ module ];
    nix.enable = false;
    environment.systemPackages = [ nix-cli ];
    virtualisation.memorySize = 2048;

    services.ekabuild = {
      enable = true;
      coexistence = "isolated";
      storeDir = "/ekabuild/store";
      stateDir = "/ekabuild/var/nix";
      logDir = "/ekabuild/var/log/nix";
      settings = {
        trusted-users = [ "root" ];
        build-users-group = "";
        substituters = [ ];
        # M3a: unsandboxed; M3b flips this and adds the CVE drvs.
        sandbox = false;
        max-jobs = 2;
        experimental-features = [
          "nix-command"
          "ca-derivations"
        ];
      };
    };

    environment.etc."ekabuild-test/trivial.nix".text = ''
      derivation {
        name = "trivial";
        system = builtins.currentSystem;
        builder = "${bash}/bin/bash";
        args = [ "-c" "echo hello > $out" ];
        PATH = "${coreutils}/bin";
      }
    '';
  };

  testScript = ''
    env = ("NIX_STORE_DIR=/ekabuild/store NIX_STATE_DIR=/ekabuild/var/nix "
           "NIX_REMOTE=unix:///nix/var/nix/daemon-socket/socket "
           "NIX_CONFIG='experimental-features = nix-command ca-derivations'")
    machine.wait_for_unit("sockets.target")

    with subtest("a trivial build"):
        out = machine.succeed(f"{env} nix-build --no-out-link /etc/ekabuild-test/trivial.nix").strip()
        machine.succeed(f"test \"$(cat {out})\" = hello")

    # TODO(M3b): builder-contract probes and the CVE regression drvs
    # (CVE-2024-27297, 2024-38531, 2025-46415/6, 2025-52991/2/3,
    # 2026-39860), sandbox = true.
  '';
}
