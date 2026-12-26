# `vm-remote-builds` (docs/m5-design.md §8.1 item 1): upstream's
# `tests/nixos/remote-builds.nix` (Nix 2.37.0) with the client running
# `services.ekabuild` as the orchestrator, and its machines from
# `nix.buildMachines` (`useNixBuildMachines`). Upstream's assertions are
# kept:
#
# - a build runs on builder1 (here: builder1 has `speedFactor = 2`, so
#   placement prefers it deterministically; upstream relies on the hook
#   trying machines in file order);
# - two concurrent builds spread across both builders;
# - the failing build fails;
# - `builder1.block()`: the build still succeeds, on builder2
#   (`Lost(Connect)`, then re-placement).
#
# Added (Decision 33): builders sign with `secret-key-files`, the client
# trusts them through `builderKeys`, and every import is counted as
# signed; a machine without a key match (named by address, so no
# `builderKeys` entry applies, and not in `trusted-public-keys`) must fail
# with the §5.2 message. Not ported: upstream's binfmt regression (a C++
# builder concern), the `bad-shell` check (`SHELL` of the C++ hook) and
# the custom ssh port (newer clients only).
#
# `builder2 = "ekabuild"` (`vm-remote-builds-mixed`): builder1 is a stock
# `nix-daemon` over `ssh://`, builder2 an ekabuildd over `ssh-ng://`
# (`remote-program=ekabuildd`), both from `services.ekabuild.machines`.
{
  lib,
  pkgs,
  testers,
  module,
  builder2 ? "stock",
}:

let
  rl = import ./remote-lib.nix { inherit lib pkgs module; };
  inherit (rl) utils sshKey;
  mixed = builder2 == "ekabuild";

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
        args = [ "-c" "if [ ${toString nr} = 5 ]; then echo FAIL; exit 1; fi; echo Hello; mkdir $out $foo; cat /proc/sys/kernel/hostname > $out/host; ln -s $out $foo/bar; sleep 10" ];
        outputs = [ "out" "foo" ];
      }
    '';
in
testers.runNixOSTest {
  name = if mixed then "ekabuild-remote-builds-mixed" else "ekabuild-remote-builds";

  nodes = {
    builder1 = rl.stockBuilder;
    builder2 = if mixed then rl.ekabuildBuilder else rl.stockBuilder;

    client =
      { lib, ... }:
      {
        imports = [
          (rl.home {
            # The orchestrator never builds (upstream: max-jobs = 0).
            extraSettings.max-jobs = 0;
          })
        ];
        nix.settings.max-jobs = 0; # force remote building
        nix.distributedBuilds = !mixed;
        nix.buildMachines = lib.mkIf (!mixed) [
          {
            hostName = "builder1";
            sshUser = "root";
            inherit sshKey;
            system = "i686-linux";
            maxJobs = 1;
            speedFactor = 2;
          }
          {
            hostName = "builder2";
            sshUser = "root";
            inherit sshKey;
            system = "i686-linux";
            maxJobs = 1;
          }
        ];
        services.ekabuild.machines = lib.mkIf mixed [
          "ssh://root@builder1 i686-linux ${sshKey} 1 2"
          "${rl.ekabuildUri "builder2"} i686-linux ${sshKey} 1 1"
        ];
        services.ekabuild.builderKeys = {
          builder1 = [ rl.keys.builderPub ];
          builder2 = [ rl.keys.builderPub ];
        };
      };
  };

  testScript =
    { nodes }:
    ''
      # fmt: off
      import base64
      ${rl.pythonHelpers}

      start_all()
      seed_home(client)
      client.wait_for_unit("network-addresses-eth1.service")
      for b in [builder1, builder2]:
          b.wait_for_unit("network-addresses-eth1.service")
      wait_for_ssh(client, [builder1, builder2])
      ${lib.optionalString mixed ''builder2.wait_for_unit("sockets.target")''}

      # A stock builder's store is the VM's /nix/store; an ekabuildd
      # builder's is relocated.
      relocated = [${lib.optionalString mixed "builder2"}]

      def held(builder, path):
          prefix = "${rl.root}" if builder in relocated else ""
          return builder.execute(f"test -e {prefix}{path}")[0] == 0

      with subtest("a build runs on builder1"):
          out = must(client, eka("nix-build ${expr 1} 2> build-output || { cat build-output; false; }")).strip()
          client.succeed("grep -q Hello build-output")
          print(client.succeed("cat build-output"))
          assert held(builder1, out), out
          assert not held(builder2, out), out
          # Valid at home (the request's target), checked by signature.
          client.succeed(eka(f"nix path-info --json {out}"))
          client.succeed(f"test -e ${rl.root}{out}/host")

      with subtest("two concurrent builds spread across both builders"):
          paths = must(client, eka(r'nix-store -r $(nix-instantiate ${expr 2})\!out $(nix-instantiate ${expr 3})\!out'))
          out1, out2 = paths.split()
          assert held(builder1, out1) or held(builder1, out2), (out1, out2)
          assert held(builder2, out1) or held(builder2, out2), (out1, out2)

      with subtest("a failing build fails"):
          err = client.fail(eka("nix-build ${expr 5} 2>&1"))
          print(err)
          assert "FAIL" in err, err

      with subtest("every import was signed (Decision 33)"):
          i = imports(client, 3)
          print(i)
          assert i["unchecked"] == 0 and i["rejected"] == 0, i
          # At least the requested `out` of hello-1, -2 and -3.
          assert i["bySignature"] >= 3, i

      with subtest("a machine without a trusted key: the import is refused"):
          ip = builder2.succeed("ip -4 -o addr show eth1 | awk '{print $4}' | cut -d/ -f1").strip()
          hostkey = base64.b64encode(b"${rl.keys.hostSshPub}").decode()
          uri = ${
            if mixed then
              ''f"ssh-ng://root@{ip}?remote-program=ekabuildd&remote-store=unix://${rl.socket}"''
            else
              ''f"ssh://root@{ip}"''
          }
          err = client.fail(eka(
              f"nix-build ${expr 6} --builders '{uri} i686-linux ${sshKey} 1 1 - - {hostkey}' 2>&1"))
          print(err)
          assert "lacks a valid signature by a key trusted for that machine" in err, err
          time.sleep(3)
          i = imports(client)
          print(i)
          assert i["unchecked"] == 0 and i["rejected"] >= 1, i

      with subtest("an unreachable builder is skipped"):
          builder1.block()
          out = client.succeed(eka("nix-build ${expr 4}")).strip()
          assert held(builder2, out), out
          i = imports(client)
          print(i)
          assert i["unchecked"] == 0, i

      with subtest("the home store verifies"):
          out = client.succeed(eka("nix-store --verify --check-contents 2>&1"))
          assert "error" not in out.lower(), out
    '';
}
