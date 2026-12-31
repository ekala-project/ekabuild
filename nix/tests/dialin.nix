# `vm-dialin` (docs/m8-dialin-design.md): a dial-in builder and its
# orchestrator, both `services.ekabuild` on relocated stores.
#
# - **home** (`peer.listen`, `dialin.enable`, `max-jobs = 1`): issues a join
#   token pinning the builder's signing key (`ekabuild dialin token issue
#   --key builder-1:…`), and signs what it stages with its upload key.
# - **builder** (no `peer.listen`, `dialin.tokenFile`): joins at start,
#   signs its outputs with `builder-1`, trusts home's upload key, and
#   offers the feature `on-builder` (home does not).
#
# 1. the builder joins with the token (read through `LoadCredential=`) and
#    gets the build that only it can run; the output is imported by its
#    signature;
# 2. `systemctl stop` on the builder in the middle of a build drains: the
#    running build finishes there, a new build is placed at home, then the
#    unit stops and home forgets the builder;
# 3. restarted, the builder rejoins; revoking the token disconnects it and
#    it stops trying.
{
  lib,
  pkgs,
  testers,
  module,
}:

let
  pl = import ./peer-lib.nix { inherit lib pkgs module; };
  inherit (pl) rl;
  inherit (rl) utils;

  expr = pkgs.writeText "ekabuild-dialin.nix" ''
    { tag ? "x" }:
    let
      utils = builtins.storePath ${utils};
      mk = name: features: script: derivation {
        inherit name;
        system = "i686-linux";
        PATH = "''${utils}/bin";
        builder = "''${utils}/bin/sh";
        args = [ "-c" script ];
        requiredSystemFeatures = features;
      };
    in {
      remote = mk "dialin-remote-''${tag}" [ "on-builder" ] "echo built-remotely > $out";
      slow = mk "dialin-slow-''${tag}" [ "on-builder" ] "echo start; sleep 30; echo slow > $out";
      any = mk "dialin-any-''${tag}" [ ] "echo anywhere > $out";
    }
  '';

  socketEnv = "NIX_DAEMON_SOCKET_PATH=${rl.socket}";
  tokenFile = "/etc/ekabuild-dialin.token";
in
testers.runNixOSTest {
  name = "ekabuild-dialin";

  nodes = {
    home =
      { config, lib, ... }:
      {
        imports = [
          (rl.home {
            extraSettings = {
              max-jobs = 1;
              extra-platforms = [ "i686-linux" ];
              sandbox = true;
              dialin-heartbeat = "2s";
            };
          })
          (pl.nodeKeyEtc "home")
        ];
        services.ekabuild.peer = {
          listen = [ "0.0.0.0:${toString pl.port}" ];
          openFirewall = true;
          uploadKeyFile = "/etc/ekabuild-upload.sec";
        };
        services.ekabuild.dialin.enable = true;
        environment.etc."ekabuild-upload.sec" = {
          text = pl.uploadSec;
          mode = "0400";
          user = "ekabuild";
          group = "ekabuild";
        };
        environment.systemPackages = [ config.services.ekabuild.package ];
        systemd.services.ekabuild.environment.EKABUILD_LOG = lib.mkForce "warn,ekabuildd=info,ekabuildd::dialin=debug,ekabuild_peer=info";
        virtualisation.memorySize = 2048;
      };

    builder =
      { config, ... }:
      {
        imports = [
          (rl.ekabuildRelocated {
            extraSettings = {
              secret-key-files = [ "/etc/ekabuild-builder.sec" ];
              extra-platforms = [ "i686-linux" ];
              sandbox = true;
              system-features = [ "on-builder" ];
              trusted-public-keys = [ pl.uploadPub ];
            };
            logFilter = "warn,ekabuildd=info,ekabuildd::dialin=debug";
          })
        ];
        services.ekabuild.dialin = {
          inherit tokenFile;
          speedFactor = 4;
          drainTimeout = "10m";
        };
        environment.etc."ekabuild-builder.sec" = {
          text = rl.keys.builderSec;
          mode = "0400";
          user = "ekabuild";
          group = "ekabuild";
        };
        environment.systemPackages = [ config.services.ekabuild.package ];
        virtualisation.memorySize = 2048;
      };
  };

  testScript = ''
    # fmt: off
    ${pl.pythonHelpers}

    ENV = "${socketEnv}"

    def dialin(m, *args):
        return must(m, f"{ENV} ekabuild dialin {' '.join(args)}").strip()

    def build(attr, tag):
        return must(home, eka(f"nix-build --no-out-link ${expr} -A {attr} --argstr tag {tag}")).strip()

    def held(m, path):
        return m.execute(f"test -e ${rl.root}{path}")[0] == 0

    def member(s):
        for x in s["machines"]:
            if x["source"] == "dialin":
                return x
        return None

    start_all()
    seed_home(home)
    home.wait_for_unit("ekabuild.service")
    home.wait_until_succeeds(f"ss -uln | grep -q ':{PORT} '")

    with subtest("join with a token and build"):
        token = must(home, f"{ENV} ekabuild dialin token issue --name vm --key ${rl.keys.builderPub} --addr {ip(home)}:{PORT}").strip()
        assert token.startswith("ekadialin1"), token
        builder.succeed(f"install -m 0400 /dev/stdin ${tokenFile} <<< '{token}'")
        builder.succeed("systemctl restart ekabuild.service")
        s = wait_status(home, lambda s: member(s) is not None)
        m = member(s)
        print(m)
        assert m["trust"] == "trusted" and m["dialin"]["state"] == "active", m
        out = build("remote", "one")
        assert held(builder, out), "not built on the builder"
        i = imports(home, 1)
        assert i["bySignature"] >= 1 and i["unchecked"] == 0, i
        print(dialin(builder, "status"))
        print(dialin(home, "token", "list"))

    with subtest("systemctl stop drains"):
        home.succeed(f"({EKA} nix-build --no-out-link ${expr} -A slow --argstr tag two > /tmp/slow.out 2> /tmp/slow.err; echo $? > /tmp/slow.rc) >/dev/null 2>&1 &")
        builder.wait_until_succeeds("pgrep -f 'slee[p] 30'", timeout=180)
        builder.succeed("systemctl stop --no-block ekabuild.service")
        wait_status(home, lambda s: member(s) is not None and member(s)["dialin"]["state"] == "draining")
        out = build("any", "three")
        assert held(home, out) and not held(builder, out), "placed on a draining builder"
        home.wait_until_succeeds("test -s /tmp/slow.rc", timeout=300)
        print(home.succeed("tail -20 /tmp/slow.err"))
        assert home.succeed("cat /tmp/slow.rc").strip() == "0"
        slow = home.succeed("cat /tmp/slow.out").strip()
        assert held(builder, slow), "the running build did not finish on the builder"
        builder.wait_until_fails("systemctl is-active ekabuild.service", timeout=120)
        builder.succeed("journalctl -u ekabuild --no-pager | grep -q 'left the orchestrator'")
        wait_status(home, lambda s: member(s) is None)

    with subtest("rejoin after a restart; revoking kicks it"):
        builder.succeed("systemctl start ekabuild.service")
        wait_status(home, lambda s: member(s) is not None)
        tid = json.loads(dialin(home, "token", "list", "--json"))["tokens"][0]["id"]
        print(dialin(home, "token", "revoke", tid))
        wait_status(home, lambda s: member(s) is None)
        builder.wait_until_succeeds(f"{ENV} ekabuild dialin status | grep -q refused", timeout=60)
        time.sleep(5)
        assert member(status(home)) is None
  '';
}
