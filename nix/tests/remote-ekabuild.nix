# `vm-remote-ekabuild` (docs/m5-design.md §8.1 item 3): ekabuildd
# orchestrating two ekabuildd builders over `ssh-ng://`
# (`remote-program=ekabuildd`), which negotiate `ekabuild-cas-1` (§2.4).
#
# - Staging goes by CAS: a home-only input reaches the builder as CAS
#   objects; after a one-byte edit, staging the new version sends a small
#   delta, not the whole NAR.
# - Lazy copy-back (Decision 8): of a chain `inter -> final`, only the
#   requested `final` comes home (by CAS); `inter` stays on the builder and
#   is not valid at home.
# - `keep-intermediates = all` (set by a unit drop-in and a restart)
#   brings the next chain's intermediate home in the background.
# - `verified` builders (concern 162, `builder-trust` set by a drop-in
#   and a restart): with both verified, a deterministic build runs on
#   both and agrees (both hold it, home imports it); a non-deterministic
#   one disagrees and fails as `NotDeterministic` ("may not be
#   deterministic", no trusted machine to rerun on). With builder1
#   verified and builder2 trusted, the trusted run wins a disagreement
#   (home holds builder2's bytes).
# - Every import is signed by the builders' key; nothing unchecked.
{
  lib,
  pkgs,
  testers,
  module,
}:

let
  rl = import ./remote-lib.nix { inherit lib pkgs module; };
  inherit (rl) utils sshKey;

  # `consume`: reads a home-only input. `chain`: an intermediate of 4 MiB
  # random bytes and a small final output.
  expr = pkgs.writeText "ekabuild-remote.nix" ''
    { input ? null, tag ? "x" }:
    let
      utils = builtins.storePath ${utils};
      mk = name: script: env: derivation ({
        inherit name;
        system = "i686-linux";
        PATH = "''${utils}/bin";
        builder = "''${utils}/bin/sh";
        args = [ "-c" script ];
      } // env);
    in rec {
      consume = mk "consume-''${tag}" "wc -c < $input > $out; sha256sum $input >> $out" {
        input = builtins.storePath input;
      };
      inter = mk "inter-''${tag}" "head -c 4194304 /dev/urandom > $out" { };
      # Only the hash: the output must not reference `inter`, or the
      # closure of the requested output would bring it home.
      final = mk "final-''${tag}" "sha256sum $inter | cut -c1-64 > $out" { inherit inter; };
      agree = mk "agree-''${tag}" "echo agree > $out" { };
      differ = mk "differ-''${tag}" "head -c 16 /dev/urandom | od -An -tx1 > $out" { };
    }
  '';
in
testers.runNixOSTest {
  name = "ekabuild-remote-ekabuild";

  nodes = {
    builder1 = rl.ekabuildBuilder;
    builder2 = rl.ekabuildBuilder;
    client = {
      imports = [ (rl.home { extraSettings.max-jobs = 0; }) ];
      # builder1 is preferred (speedFactor 2), so the dedup check below
      # stages both versions to the same machine.
      services.ekabuild.machines = [
        "${rl.ekabuildUri "builder1"} i686-linux ${sshKey} 1 2"
        "${rl.ekabuildUri "builder2"} i686-linux ${sshKey} 1 1"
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
    for b in [builder1, builder2]:
        b.wait_for_unit("sockets.target")
    wait_for_ssh(client, [builder1, builder2])

    def machine(uri_part):
        return [m for m in status(client)["machines"] if uri_part in m["uri"]][0]

    def transfer(uri_part):
        time.sleep(3)
        t = machine(uri_part)["transfer"]
        print(uri_part, t)
        return t

    def build(attr, *args):
        return must(client, eka(f"nix-build --no-out-link ${expr} -A {attr} {' '.join(args)}")).strip()

    def held(b, path):
        return b.execute(f"test -e ${rl.root}{path}")[0] == 0

    with subtest("staging a home-only input goes by CAS"):
        client.succeed("head -c 8388608 /dev/urandom > /tmp/blob")
        blob = client.succeed(eka("nix-store --add /tmp/blob")).strip()
        before = transfer("builder1")
        out = build("consume", "--argstr input", blob, "--argstr tag a")
        assert held(builder1, out), out
        t = transfer("builder1")
        assert t["casStagedPaths"] > before["casStagedPaths"], t
        assert t["stagedBytes"] - before["stagedBytes"] >= 8 << 20, t

    with subtest("after a one-byte edit, staging sends a delta"):
        client.succeed("printf x | dd of=/tmp/blob bs=1 seek=4096 conv=notrunc")
        blob2 = client.succeed(eka("nix-store --add /tmp/blob")).strip()
        assert blob2 != blob
        before = transfer("builder1")
        out = build("consume", "--argstr input", blob2, "--argstr tag b")
        assert held(builder1, out), out
        t = transfer("builder1")
        sent = t["stagedBytes"] - before["stagedBytes"]
        print(f"delta staging sent {sent} bytes for an 8 MiB path")
        assert t["casStagedPaths"] > before["casStagedPaths"], t
        assert 0 < sent < 1 << 20, t

    with subtest("lazy copy-back: the intermediate stays remote"):
        drvs = client.succeed(eka("nix-instantiate ${expr} -A inter -A final --argstr tag c")).split()
        inter = client.succeed(eka(f"nix-store -q --outputs {drvs[0]}")).strip()
        final = build("final", "--argstr tag c")
        client.succeed(eka(f"nix path-info {final}"))
        client.fail(eka(f"nix path-info {inter}"))
        client.fail(f"test -e ${rl.root}{inter}")
        assert held(builder1, inter) or held(builder2, inter), inter
        t = machine("builder1")["transfer"]
        t2 = machine("builder2")["transfer"]
        assert t["casFetchedPaths"] + t2["casFetchedPaths"] >= 1, (t, t2)
        # The final output is the intermediate's sha256 (as stored there).
        h = client.succeed(f"cat ${rl.root}{final}").strip()
        assert len(h) == 64, h
        b = builder1 if held(builder1, inter) else builder2
        b.succeed(f"test \"$(sha256sum < ${rl.root}{inter} | cut -c1-64)\" = {h}")

    with subtest("keep-intermediates = all brings intermediates home"):
        client.succeed(
            "mkdir -p /run/systemd/system/ekabuild.service.d",
            "printf '[Service]\\nEnvironment=\"NIX_CONFIG=keep-intermediates = all\"\\n' "
            "> /run/systemd/system/ekabuild.service.d/keep.conf",
            "systemctl daemon-reload",
            "systemctl restart ekabuild.service",
        )
        drvs = client.succeed(eka("nix-instantiate ${expr} -A inter --argstr tag d")).split()
        inter = client.succeed(eka(f"nix-store -q --outputs {drvs[0]}")).strip()
        final = build("final", "--argstr tag d")
        client.wait_until_succeeds(eka(f"nix path-info {inter}"), timeout=60)
        client.succeed(f"test -e ${rl.root}{inter}")

    def trust(conf):
        client.succeed(
            "rm -f /run/systemd/system/ekabuild.service.d/*.conf",
            f"printf '[Service]\\nEnvironment=\"NIX_CONFIG=builder-trust = {conf}\"\\n' "
            "> /run/systemd/system/ekabuild.service.d/trust.conf",
            "systemctl daemon-reload",
            "systemctl restart ekabuild.service",
        )
        client.wait_for_unit("ekabuild.service")

    def out_of(attr, tag):
        d = client.succeed(eka(f"nix-instantiate ${expr} -A {attr} --argstr tag {tag}")).strip()
        return client.succeed(eka(f"nix-store -q --outputs {d}")).strip()

    with subtest("verified builders agree: both run it, home imports it"):
        trust("builder1=verified builder2=verified")
        out = build("agree", "--argstr tag v1")
        assert held(builder1, out) and held(builder2, out), out
        client.succeed(eka(f"nix-store --verify-path {out}"))
        print(client.succeed("journalctl -u ekabuild --no-pager | grep -iE 'again elsewhere|agree|verified' | tail -10 || true"))

    with subtest("verified builders disagree: NotDeterministic"):
        out = out_of("differ", "v2")
        rc, _ = client.execute(eka("nix-build --no-out-link ${expr} -A differ --argstr tag v2 2> /tmp/differ.err"))
        err = client.succeed("cat /tmp/differ.err")
        print(err)
        assert rc != 0, "a disagreement between two verified builders was accepted"
        assert "may not be deterministic" in err, err
        client.fail(eka(f"nix path-info {out}"))
        client.fail(f"test -e ${rl.root}{out}")

    with subtest("a trusted second run wins a disagreement"):
        trust("builder1=verified builder2=trusted")
        out = build("differ", "--argstr tag v3")
        assert held(builder2, out), out
        mine = client.succeed(f"cat ${rl.root}{out}")
        theirs = builder2.succeed(f"cat ${rl.root}{out}")
        assert mine == theirs, (mine, theirs)
        if held(builder1, out):
            print("builder1's copy:", builder1.succeed(f"cat ${rl.root}{out}"), "home's:", mine)

    with subtest("signed imports only; the home store verifies"):
        i = imports(client, 1)
        print(i)
        assert i["unchecked"] == 0 and i["rejected"] == 0, i
        out = client.succeed(eka("nix-store --verify --check-contents 2>&1"))
        assert "error" not in out.lower(), out
        print(client.succeed(f"cat {STATE}/remote/machines.json"))
  '';
}
