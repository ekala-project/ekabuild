# `vm-remote-faults` (docs/m5-design.md §6 and §8.1 item 4, the peer-loss
# part): ekabuildd orchestrating two stock builders over `ssh://`, and a
# builder lost while it runs a build.
#
# 1. The remote session dies mid-build (its `nix-store --serve` is
#    SIGKILLed): `Lost(Running)`, the job is placed again and the request
#    succeeds.
# 2. The whole builder dies mid-build (`builder1.crash()`, the VM is
#    killed): the ssh keepalives (`ServerAliveInterval=15`,
#    `ServerAliveCountMax=3`) end the session, the job is placed again on
#    builder2, and the request succeeds.
#
# Every import is signed, nothing partial becomes valid at home, and the
# home store verifies. builder1 has `speedFactor = 2`, so placement puts
# the first attempt there.
{
  lib,
  pkgs,
  testers,
  module,
}:

let
  rl = import ./remote-lib.nix { inherit lib pkgs module; };
  inherit (rl) utils sshKey;

  slow =
    tag:
    pkgs.writeText "slow-${tag}.nix" ''
      let utils = builtins.storePath ${utils}; in
      derivation {
        name = "slow-${tag}";
        system = "i686-linux";
        PATH = "''${utils}/bin";
        builder = "''${utils}/bin/sh";
        args = [ "-c" "echo start-${tag}; sleep 30; mkdir $out; echo ${tag} > $out/host" ];
      }
    '';
in
testers.runNixOSTest {
  name = "ekabuild-remote-faults";

  nodes = {
    builder1 = rl.stockBuilder;
    builder2 = rl.stockBuilder;
    client = {
      imports = [ (rl.home { extraSettings.max-jobs = 0; }) ];
      services.ekabuild.machines = [
        "ssh://root@builder1 i686-linux ${sshKey} 1 2"
        "ssh://root@builder2 i686-linux ${sshKey} 1 1"
      ];
      services.ekabuild.builderKeys = {
        builder1 = [ rl.keys.builderPub ];
        builder2 = [ rl.keys.builderPub ];
      };
    };
  };

  testScript = ''
    # fmt: off
    ${rl.pythonHelpers}

    start_all()
    seed_home(client)
    wait_for_ssh(client, [builder1, builder2])

    def build_in_background(tag, f):
        client.succeed(f"({EKA} nix-build --no-out-link {f} > /tmp/{tag}.out 2> /tmp/{tag}.err; echo $? > /tmp/{tag}.rc) >/dev/null 2>&1 &")

    def finished(tag):
        client.wait_until_succeeds(f"test -s /tmp/{tag}.rc", timeout=600)
        print(client.succeed(f"cat /tmp/{tag}.err"))
        assert client.succeed(f"cat /tmp/{tag}.rc").strip() == "0"
        return client.succeed(f"cat /tmp/{tag}.out").strip()

    with subtest("the remote session dies mid-build: placed again"):
        build_in_background("a", "${slow "a"}")
        builder1.wait_until_succeeds("pgrep -f 'slee[p] 30'", timeout=120)
        builder1.succeed("pkill -KILL -f 'nix-stor[e] --serve'")
        out = finished("a")
        on = [b.name for b in (builder1, builder2) if b.execute(f"test -e {out}")[0] == 0]
        print(f"slow-a is on {on}")
        assert on, out

    with subtest("the builder dies mid-build: placed again on builder2"):
        build_in_background("b", "${slow "b"}")
        builder1.wait_until_succeeds("pgrep -f 'slee[p] 30'", timeout=120)
        builder1.crash()
        out = finished("b")
        client.succeed(f"test -e ${rl.root}{out}/host")
        builder2.succeed(f"test -e {out}")
        print(client.succeed(f"cat {STATE}/remote/machines.json"))

    with subtest("signed imports only; the home store verifies"):
        i = imports(client, 2)
        print(i)
        assert i["unchecked"] == 0 and i["rejected"] == 0 and i["bySignature"] >= 2, i
        out = client.succeed(eka("nix-store --verify --check-contents 2>&1"))
        assert "error" not in out.lower(), out
        client.fail("ls -A ${rl.root}/nix/store | grep -q '^tmp-'")
  '';
}
