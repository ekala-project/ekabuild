# `vm-peer-relay` (concern 166, D4): ekabuildd peers that reach each other
# only through a local iroh relay. home (ekabuildd, `max-jobs = 0`) runs
# the relay (`ekabuild-test-relay`, `iroh-relay`'s server over plain
# HTTP); peers A and B are homed on it (`peer.relays`), and home knows
# them by node id and `relay=` only (no `addr=`, no `peer-relays` of its
# own). Every node drops UDP to and from the others, so no direct path
# exists and every iroh connection (home → A, home → B, A → B) runs over
# the relay's TCP.
#
# 1. A build on B: home dials B through the relay; the output comes home.
# 2. A two-stage pipeline: s1 (8 MiB) on B, s2 on A reading it: A fetches
#    the intermediate from B **peer to peer through the relay** under
#    home's grant (home's machine line carries B's relay into the grant),
#    not relayed by home; the relay forwarded at least the intermediate's
#    bytes; UDP between the nodes stayed dropped (the dropped packets,
#    iroh's direct-path attempts, are counted).
# 3. Every import is signed.
{
  lib,
  pkgs,
  testers,
  module,
  # `ekabuild-test-relay` (ekabuild-bench's `test-relay` feature).
  relay,
}:

let
  pl = import ./peer-lib.nix { inherit lib pkgs module; };
  inherit (pl.rl) utils;
  relayPort = 3340;

  expr = pkgs.writeText "ekabuild-peer-relay.nix" ''
    { tag ? "x" }:
    let
      utils = builtins.storePath ${utils};
      mk = name: feature: script: env: derivation ({
        inherit name;
        system = "i686-linux";
        PATH = "''${utils}/bin";
        builder = "''${utils}/bin/sh";
        args = [ "-c" script ];
        requiredSystemFeatures = [ feature ];
      } // env);
    in rec {
      warm-b = mk "relay-warm-b-''${tag}" "on-b" "echo b > $out" { };
      s1 = mk "relay-s1-''${tag}" "on-b" "head -c 8388608 /dev/urandom > $out" { };
      s2 = mk "relay-s2-''${tag}" "on-a" "sha256sum < $s1 | cut -c1-64 > $out" { inherit s1; };
    }
  '';

  relayUrl = nodes: "http://${nodes.home.networking.primaryIPAddress}:${toString relayPort}/";

  relayed =
    name:
    { nodes, ... }:
    {
      imports = [ (pl.peer { inherit name; }) ];
      services.ekabuild.peer.relays = [ (relayUrl nodes) ];
    };
in
testers.runNixOSTest {
  name = "ekabuild-peer-relay";

  nodes = {
    a = relayed "a";
    b = relayed "b";
    home =
      { nodes, lib, ... }:
      {
        imports = [
          (pl.home {
            peers = [
              "a"
              "b"
            ];
          })
        ];
        # By node id and relay only.
        services.ekabuild.machines = lib.mkForce (
          map (
            n:
            "ekabuild://${pl.nodeIds.${n}}?relay=${relayUrl nodes} i686-linux - 1 1 on-${n} -"
          ) [ "a" "b" ]
        );
        systemd.services.ekabuild-test-relay = {
          wantedBy = [ "multi-user.target" ];
          before = [ "ekabuild.service" ];
          serviceConfig = {
            ExecStart = "${relay}/bin/ekabuild-test-relay --bind 0.0.0.0:${toString relayPort} --stats-file /run/relay/stats.json";
            DynamicUser = true;
            RuntimeDirectory = "relay";
          };
        };
        networking.firewall.allowedTCPPorts = [ relayPort ];
      };
  };

  testScript = ''
    # fmt: off
    ${pl.pythonHelpers}

    start_all()
    nodes = [home, a, b]
    # No direct path between any two nodes: UDP between them is dropped
    # (and counted) before anything dials.
    for m in nodes:
        m.wait_for_unit("multi-user.target")
    for m in nodes:
        m.succeed("iptables -N NOUDP")
        for o in nodes:
            if o is not m:
                ipo = ip(o)
                m.succeed(f"iptables -A NOUDP -p udp -s {ipo} -j DROP",
                          f"iptables -A NOUDP -p udp -d {ipo} -j DROP")
        m.succeed("iptables -I INPUT 1 -j NOUDP", "iptables -I OUTPUT 1 -j NOUDP")
    home.wait_for_unit("ekabuild-test-relay.service")
    home.wait_until_succeeds("ss -tln | grep -q ':${toString relayPort} '")
    seed_home(home)
    wait_peers(home, [a, b])

    def relay_stats():
        return json.loads(home.succeed("cat /run/relay/stats.json"))

    def udp_crossed():
        n = 0
        for m in nodes:
            out = m.succeed("iptables-save -c -t filter | grep -- '-A NOUDP'")
            for line in out.splitlines():
                mm = re.match(r"\[(\d+):(\d+)\]", line)
                n += int(mm.group(1)) if mm else 0
        return n

    def build(attr):
        return must(home, eka(f"nix-build --no-out-link ${expr} -A {attr} --argstr tag t")).strip()

    def drv_out(attr):
        d = home.succeed(eka(f"nix-instantiate ${expr} -A {attr} --argstr tag t")).strip()
        return home.succeed(eka(f"nix-store -q --outputs {d}")).strip()

    results = {}

    with subtest("home reaches a peer through the relay only"):
        home.wait_until_succeeds("test -s /run/relay/stats.json")
        out = build("warm-b")
        assert home.succeed(f"cat ${pl.rl.root}{out}").strip() == "b"
        print("UDP packets dropped so far", udp_crossed())
        for _ in range(30):
            st = relay_stats()
            if st["uniqueClientKeys"] >= 3 and st["sendPacketsSent"] > 0:
                break
            time.sleep(1)
        print("relay after warm-b", st)
        if not (st["uniqueClientKeys"] >= 3 and st["sendPacketsSent"] > 0):
            print(home.succeed("journalctl -u ekabuild -u ekabuild-test-relay --no-pager | tail -80"))
            print(b.succeed("journalctl -u ekabuild --no-pager | tail -40"))
            print(home.succeed("ss -tnp; ss -unp"))
        assert st["uniqueClientKeys"] >= 3, st
        assert st["sendPacketsSent"] > 0, st

    with subtest("an intermediate moves peer to peer through the relay"):
        before_relay = relay_stats()
        before = {n: machine_of(home, n)["transfer"] for n in ["a", "b"]}
        out = build("s2")
        assert len(home.succeed(f"cat ${pl.rl.root}{out}").strip()) == 64
        o1 = drv_out("s1")
        assert a.execute(f"test -e ${pl.rl.root}{o1}")[0] == 0, "s1 is not on A"
        home.fail(f"test -e ${pl.rl.root}{o1}")
        s = wait_status(home, lambda s: machine_of(home, "a")["transfer"]["fetchedPaths"] > before["a"]["fetchedPaths"])
        ta = machine_of(home, "a")["transfer"]
        time.sleep(3)
        after_relay = relay_stats()
        results = {
            "relayBytesSent": after_relay["bytesSent"] - before_relay["bytesSent"],
            "relayBytesRecv": after_relay["bytesRecv"] - before_relay["bytesRecv"],
            "relayClients": after_relay["uniqueClientKeys"],
            "peerPathsA": ta["peerPaths"] - before["a"]["peerPaths"],
            "peerBytesA": ta["peerBytes"] - before["a"]["peerBytes"],
            "homeRelayedBytes": s["homeLink"]["relayedBytes"],
            "relayFallbacks": s["homeLink"]["relayFallbacks"],
            "udpPacketsDropped": udp_crossed(),
        }
        print("relay", json.dumps(results, indent=1))
        assert results["peerPathsA"] == 1, results
        assert results["peerBytesA"] >= 8 << 20, results
        assert results["homeRelayedBytes"] == 0 and results["relayFallbacks"] == 0, results
        # The intermediate crossed the relay (both directions counted
        # from the relay's side).
        assert results["relayBytesSent"] >= 8 << 20, results
        assert results["relayBytesRecv"] >= 8 << 20, results

    with subtest("signed imports only"):
        i = imports(home, 2)
        assert i["unchecked"] == 0 and i["rejected"] == 0, i
        save_results("peer-relay", results)
  '';
}
