# Shared pieces of the M6 peer VM tests (docs/m6-design.md §9.3, WP9),
# on top of the M5 ones (`remote-lib.nix`): fixed node keys, an
# orchestrator (home) and ekabuildd peers over iroh, and link counters.
#
# Every daemon runs `services.ekabuild` on the relocated store of
# `remote-lib.nix` (logical `/nix/store`). Peers listen on UDP 7461 with
# direct addresses only (`peer-relays = none`), give home `build`,
# `serve` and `orchestrate`, sign their outputs with the snakeoil
# `builder-1` key (which home trusts) and trust home's upload key, which
# home countersigns intermediates with (§4.2). Home has `max-jobs = 0`
# and one `ekabuild://` machine per peer, supporting the feature
# `on-<name>`, so tests steer stages onto peers by feature.
#
# The keys below are TEST-ONLY snakeoil keys, committed on purpose (node
# ids must be known at evaluation time). Never use them anywhere else.
{
  lib,
  pkgs,
  module,
}:

let
  rl = import ./remote-lib.nix { inherit lib pkgs module; };
in
rec {
  inherit rl;

  # `ekabuildd --peer-id` of each key.
  # Throwaway TEST-ONLY keys, used only inside NixOS VM tests; not secrets.
  nodeKeys = {
    home = "8e48ce3cda78e79cdd3f5e6c7b5315badca00d8867106062ff7e1519ab6bc11b";
    a = "f08c66266a4e5613ee4807002396a3c32c98583bcb5e0a30b1f9ab98cff1a4ed";
    b = "ac2d2b64eeb4364806afe9f89f643faa78ee7f433437cf1ace5e41c7aad8e5b9";
    c = "fbaeb20c3a864401893b4f97cfb566ae5945171e653347403443d39012cf1941";
  };
  nodeIds = {
    home = "44ffffff3503412c64f6a7882ed745cf69fce07ae9809c20efd35ab6f912f9b2";
    a = "0d25735857d0241c4e9529460125cf23239e254904d4e8489e1b2af39567edf3";
    b = "9826e7a1845b1c850c751ee7be95da1a2b290a277f3644740e2fb77dcbe51251";
    c = "da42dbe825d2b4c2f3cdb32c57c5051c200a7e0a0548c287e780b0eab238d6a0";
  };
  # Home's upload key (`remote-upload-secret-key-file`).
  # Throwaway TEST-ONLY key, used only inside NixOS VM tests; not a secret.
  uploadSec = "home-upload-1:Hl1uVGYltHrBwSWzJ4L1tQ/hocraNmpyFd4ykGiac69W3fM7d4bUs11plrX1oIVLo+jF97l6WgagWKI5c1hKWg==";
  uploadPub = "home-upload-1:Vt3zO3eG1LNdaZa19aCFS6Poxfe5eloGoFiiOXNYSlo=";

  port = 7461;

  # The node key as a root-only file; the module installs it 0600 for
  # the daemon user before each start.
  nodeKeyEtc = name: {
    environment.etc."ekabuild-node.key" = {
      text = nodeKeys.${name};
      mode = "0400";
    };
    services.ekabuild.peer.nodeKeyFile = "/etc/ekabuild-node.key";
  };

  # An ekabuildd peer named `name` (a key of `nodeKeys`).
  peer =
    {
      name,
      extraSettings ? { },
      allow ? {
        ${nodeIds.home} = [
          "build"
          "serve"
          "orchestrate"
        ];
      },
      logFilter ? "warn,ekabuildd=info,ekabuild_peer=info",
    }:
    { config, lib, ... }:
    {
      imports = [
        (rl.ekabuildRelocated {
          extraSettings = {
            secret-key-files = [ "/etc/ekabuild-builder.sec" ];
            extra-platforms = [ "i686-linux" ];
            sandbox = true;
            system-features = [ "on-${name}" ];
            trusted-public-keys = [ uploadPub ];
          }
          // extraSettings;
          inherit logFilter;
        })
        (nodeKeyEtc name)
      ];
      services.ekabuild.peer = {
        listen = [ "0.0.0.0:${toString port}" ];
        inherit allow;
        openFirewall = true;
      };
      environment.etc."ekabuild-builder.sec" = {
        text = rl.keys.builderSec;
        mode = "0400";
        user = "ekabuild";
        group = "ekabuild";
      };
      environment.systemPackages = [
        config.services.ekabuild.package
        pkgs.iptables
        pkgs.iproute2
      ];
      virtualisation.memorySize = 2048;
    };

  # The `ekabuild://` machine line of peer `name` (`nodes` of the test).
  machineLine =
    nodes: name: speed:
    "ekabuild://${nodeIds.${name}}?addr=${nodes.${name}.networking.primaryIPAddress}:${toString port} i686-linux - 1 ${toString speed} on-${name} -";

  # The orchestrator, with one machine per name in `peers`.
  home =
    {
      peers,
      speeds ? { },
      extraSettings ? { },
    }:
    { nodes, lib, ... }:
    {
      imports = [
        (rl.home {
          extraSettings = {
            max-jobs = 0;
            trusted-public-keys = [ rl.keys.builderPub ];
          }
          // extraSettings;
        })
        (nodeKeyEtc "home")
      ];
      services.ekabuild.machines = map (n: machineLine nodes n (speeds.${n} or 1)) peers;
      services.ekabuild.peer.uploadKeyFile = "/etc/ekabuild-upload.sec";
      environment.etc."ekabuild-upload.sec" = {
        text = uploadSec;
        mode = "0400";
        user = "ekabuild";
        group = "ekabuild";
      };
      environment.systemPackages = [ pkgs.iptables ];
      systemd.services.ekabuild.environment.EKABUILD_LOG =
        lib.mkForce "warn,ekabuild::place=debug,ekabuild::transfer=info,ekabuild_peer=debug,ekabuildd=info";
      virtualisation.memorySize = 2048;
    };

  # Python helpers on top of `rl.pythonHelpers`.
  pythonHelpers = ''
    ${rl.pythonHelpers}

    import re

    PORT = ${toString port}

    def ip(m):
        return m.succeed("ip -4 -o addr show dev eth1 | awk '{print $4}' | cut -d/ -f1").strip()

    def count_links(m, others):
        # Byte counters for traffic between `m` and each node of
        # `others` (both directions), in a chain of their own.
        m.succeed("iptables -N EKACNT")
        for o in others:
            a = ip(o)
            m.succeed(f"iptables -A EKACNT -s {a}", f"iptables -A EKACNT -d {a}")
        m.succeed("iptables -I INPUT 1 -j EKACNT", "iptables -I OUTPUT 1 -j EKACNT")

    def link_bytes(m, others):
        # {name: (bytes from it, bytes to it)} since the last reset.
        out = m.succeed("iptables-save -c -t filter | grep -- '-A EKACNT'")
        got = {}
        for o in others:
            a = ip(o)
            rx = tx = 0
            for line in out.splitlines():
                mm = re.match(r"\[(\d+):(\d+)\] -A EKACNT -([sd]) ([0-9.]+)/32", line)
                if mm and mm.group(4) == a:
                    if mm.group(3) == "s":
                        rx = int(mm.group(2))
                    else:
                        tx = int(mm.group(2))
            got[o.name] = (rx, tx)
        return got

    def reset_links(m):
        m.succeed("iptables -Z EKACNT")

    def machine_of(m, name):
        ids = ${builtins.toJSON nodeIds}
        for x in status(m)["machines"]:
            if ids[name] in x["id"]:
                return x
        raise Exception(f"no machine {name} in {status(m)}")

    def wait_status(m, pred, timeout=60):
        # machines.json is rewritten every 2 s, the first time 2 s after the
        # daemon starts: until then there is none.
        m.wait_for_file(f"{STATE}/remote/machines.json", timeout=30)
        for _ in range(timeout):
            s = status(m)
            if pred(s):
                return s
            time.sleep(1)
        raise Exception(f"status never matched: {json.dumps(s)}")

    def save_results(name, results):
        # Into the test's `$out` (the driver's `out`), for docs/m6-results.md.
        import os
        d = os.environ.get("out") or os.getcwd()
        os.makedirs(d, exist_ok=True)
        with open(f"{d}/{name}.json", "w") as f:
            json.dump(results, f, indent=1)
        print(name, json.dumps(results))

    def wait_peers(home, peers):
        for p in peers:
            p.wait_for_unit("ekabuild.service")
            p.wait_until_succeeds(f"ss -uln | grep -q ':{PORT} '")
        home.wait_for_unit("multi-user.target")
  '';
}
