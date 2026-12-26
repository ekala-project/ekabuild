# `vm-remote-client-matrix` (docs/m5-design.md §8.2, D4, Decision 33):
# stock C++ clients 2.18, 2.24, 2.34 and 2.37 talking to the ekabuildd
# orchestrator, which offloads to a 2.37 (the pin) builder over
# `ssh-ng://` and a 2.34 (nixpkgs) builder over `ssh://`.
#
# Clients: 2.18.9 and 2.24.14 come from nixos-24.11 (the flake input
# `nixpkgs-old-nix`, substituted once from cache.nixos.org), 2.34 is this
# nixpkgs' `nix`, 2.37 the pin's `nix-cli`. 2.18 negotiates worker
# protocol 1.35, the oldest with `isTrustedClient`.
#
# Per client: a build runs on a builder and its output is valid at home
# (signed import), the client reads it back (`nix-store -q`), `nix-store
# --read-log` has its log, `nix-store -r drv!out` works, and a failing
# build fails with the builder's message.
{
  lib,
  pkgs,
  testers,
  module,
  # version -> package with bin/nix-build etc.
  clients,
  # The builder1 Nix (the pin).
  builderNix,
}:

let
  rl = import ./remote-lib.nix { inherit lib pkgs module; };
  inherit (rl) utils sshKey;

  expr = pkgs.writeText "matrix.nix" ''
    { tag, fail ? false, sleep ? 0 }:
    let utils = builtins.storePath ${utils}; in
    derivation {
      name = "matrix-''${tag}";
      system = "i686-linux";
      PATH = "''${utils}/bin";
      builder = "''${utils}/bin/sh";
      args = [ "-c" "echo building-''${tag}; if [ ''${if fail then "1" else "0"} = 1 ]; then echo MATRIX-FAIL; exit 1; fi; sleep ''${toString sleep}; echo ''${tag} > $out" ];
    }
  '';

  clientBins = lib.mapAttrs (_: p: "${p}/bin") clients;
in
testers.runNixOSTest {
  name = "ekabuild-remote-client-matrix";

  nodes = {
    builder1 =
      { ... }:
      {
        imports = [ rl.stockBuilder ];
        nix.package = builderNix;
      };
    builder2 = rl.stockBuilder;
    client = {
      imports = [ (rl.home { extraSettings.max-jobs = 0; }) ];
      services.ekabuild.machines = [
        "ssh-ng://root@builder1 i686-linux ${sshKey} 2"
        "ssh://root@builder2 i686-linux ${sshKey} 2"
      ];
      services.ekabuild.builderKeys = {
        builder1 = [ rl.keys.builderPub ];
        builder2 = [ rl.keys.builderPub ];
      };
      virtualisation.additionalPaths = lib.attrValues clients;
    };
  };

  testScript = ''
    # fmt: off
    ${rl.pythonHelpers}

    clients = json.loads('${builtins.toJSON clientBins}')

    start_all()
    seed_home(client)
    wait_for_ssh(client, [builder1, builder2])
    print(builder1.succeed("nix --version"), builder2.succeed("nix --version"))

    total = 0
    for version, bin in sorted(clients.items()):
        tag = "v" + version.replace(".", "-")
        with subtest(f"client {version}"):
            print(client.succeed(f"{bin}/nix-build --version"))
            out = must(client, eka(f"{bin}/nix-build --no-out-link ${expr} --argstr tag {tag}")).strip()
            on = [b.name for b in (builder1, builder2) if b.execute(f"test -e {out}")[0] == 0]
            print(f"{version}: {out} built on {on}")
            assert on, out
            client.succeed(f"test \"$(cat ${rl.root}{out})\" = {tag}")
            # Valid at home, read back through this client.
            assert must(client, eka(f"{bin}/nix-store -q --hash {out}")).startswith("sha256:")
            log = must(client, eka(f"{bin}/nix-store --read-log {out}"))
            assert f"building-{tag}" in log, log
            # `drv!out` realisation of a second derivation.
            drv = must(client, eka(f"{bin}/nix-instantiate ${expr} --argstr tag {tag}-r")).strip()
            out2 = must(client, eka(f"{bin}/nix-store -r '{drv}!out'")).strip()
            client.succeed(f"test \"$(cat ${rl.root}{out2})\" = {tag}-r")
            total += 2
            # A failing build fails with the builder's log.
            err = client.fail(eka(f"{bin}/nix-build --no-out-link ${expr} --argstr tag {tag}-f --arg fail true 2>&1"))
            print(err)
            assert "MATRIX-FAIL" in err, err

    with subtest("a burst spreads over both builders (ssh-ng 2.37, ssh 2.34)"):
        bin = clients["2.37"]
        drvs = " ".join(
            must(client, eka(f"{bin}/nix-instantiate ${expr} --argstr tag burst{n} --arg sleep 5")).strip() + "!out"
            for n in range(6))
        outs = must(client, eka(f"{bin}/nix-store -r {drvs}")).split()
        for b in (builder1, builder2):
            assert any(b.execute(f"test -e {o}")[0] == 0 for o in outs), (b.name, outs)
        total += 6

    with subtest("every import was signed"):
        i = imports(client, total)
        print(i)
        assert i["unchecked"] == 0 and i["rejected"] == 0 and i["bySignature"] >= total, i
  '';
}
