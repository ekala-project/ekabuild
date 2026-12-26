# `vm-remote-builds-ssh-ng` (docs/m5-design.md §8.1 item 2): upstream's
# `tests/nixos/remote-builds-ssh-ng.nix` (Nix 2.37.0) with the client
# running `services.ekabuild` as the orchestrator. Upstream's assertions
# are kept: the build runs on the builder, its log reaches the client's
# stderr without `@nix` lines, and `nix-store --read-log` (here: the log
# ekabuildd wrote at home while relaying, §4.2) has the `setPhase` line.
# Added: the output was imported by signature (Decision 33).
{
  lib,
  pkgs,
  testers,
  module,
}:

let
  rl = import ./remote-lib.nix { inherit lib pkgs module; };
  inherit (rl) utils sshKey;

  # Trivial Nix expression to build remotely (upstream's).
  expr =
    nr:
    pkgs.writeText "expr.nix" ''
      let utils = builtins.storePath ${utils}; in
      derivation {
        name = "hello-${toString nr}";
        system = "i686-linux";
        PATH = "''${utils}/bin";
        builder = "''${utils}/bin/sh";
        args = [ "-c" "${
          lib.concatStringsSep "; " [
            "if [[ -n $NIX_LOG_FD ]]"
            ''then echo '@nix {\"action\":\"setPhase\",\"phase\":\"buildPhase\"}' >&''$NIX_LOG_FD''
            "fi"
            "echo Hello"
            "mkdir $out"
            "cat /proc/sys/kernel/hostname > $out/host"
          ]
        }" ];
        outputs = [ "out" ];
      }
    '';
in
testers.runNixOSTest {
  name = "ekabuild-remote-builds-ssh-ng";

  nodes = {
    builder = rl.stockBuilder;

    client =
      { lib, ... }:
      {
        imports = [ (rl.home { extraSettings.max-jobs = 0; }) ];
        nix.settings.max-jobs = 0; # force remote building
        nix.distributedBuilds = true;
        nix.buildMachines = [
          {
            hostName = "builder";
            sshUser = "root";
            inherit sshKey;
            system = "i686-linux";
            maxJobs = 1;
            protocol = "ssh-ng";
          }
        ];
        services.ekabuild.builderKeys.builder = [ rl.keys.builderPub ];
      };
  };

  testScript =
    { nodes }:
    ''
      # fmt: off
      ${rl.pythonHelpers}

      start_all()
      seed_home(client)
      client.wait_for_unit("network-addresses-eth1.service")
      builder.wait_for_unit("network-addresses-eth1.service")
      wait_for_ssh(client, [builder])

      # Perform a build
      out = client.succeed(eka("nix-build ${expr 1} 2> build-output")).strip()

      # Verify that the build was done on the builder
      builder.succeed(f"test -e {out}")

      # Print the build log, prefix the log lines to avoid nix intercepting lines starting with @nix
      buildOutput = client.succeed("sed -e 's/^/build-output:/' build-output")
      print(buildOutput)

      # Make sure that we get the expected build output
      client.succeed("grep -qF Hello build-output")

      # We don't want phase reporting in the build output
      client.fail("grep -qF '@nix' build-output")

      # Get the log file
      client.succeed(eka(f"nix-store --read-log {out} > log-output"))
      # Prefix the log lines to avoid nix intercepting lines starting with @nix
      logOutput = client.succeed("sed -e 's/^/log-file:/' log-output")
      print(logOutput)

      # Check that we get phase reporting in the log file
      client.succeed("grep -q '@nix {\"action\":\"setPhase\",\"phase\":\"buildPhase\"}' log-output")

      # Imported by signature, nothing unchecked (Decision 33)
      i = imports(client, 1)
      print(i)
      assert i["bySignature"] >= 1 and i["unchecked"] == 0 and i["rejected"] == 0, i
    '';
}
