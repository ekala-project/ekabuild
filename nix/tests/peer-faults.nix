# `vm-peer-faults` (docs/m6-design.md §9.3, M6 WP9; E2 and E3 of §1.2):
# home and two ekabuildd peers over iroh, faults injected while they work.
#
# 1. **E2, a peer fetch cut three times.** A 512 MiB intermediate built on
#    B is fetched by A (B's egress shaped to 150 Mbit/s so that the fetch
#    lasts long enough to cut). While it runs: (a) the A↔B link is
#    dropped for 30 s (iptables `DROP` on A), (b) A's daemon is killed
#    (`SIGKILL`, systemd restarts it: home loses the staging connection,
#    re-places the job on A, and A fetches again), (c) B's daemon is
#    killed and restarted (A re-dials B and re-presents the grant). The
#    build completes peer to peer, and the bytes A received from B (its
#    iptables counter) stay within the intermediate's size plus one 64 MiB
#    commit window per cut: the transfer never restarts from zero.
# 2. **E3, a peer lost mid-build.** A build placed on A (speed factor 2)
#    while A crashes (the VM is killed): home re-places it on B and the
#    request succeeds; nothing partial is valid at home.
{
  lib,
  pkgs,
  testers,
  module,
}:

let
  pl = import ./peer-lib.nix { inherit lib pkgs module; };
  inherit (pl.rl) utils;

  mib = 512;

  expr = pkgs.writeText "ekabuild-peer-faults.nix" ''
    { tag ? "x" }:
    let
      utils = builtins.storePath ${utils};
      mk = name: features: script: env: derivation ({
        inherit name;
        system = "i686-linux";
        PATH = "''${utils}/bin";
        builder = "''${utils}/bin/sh";
        args = [ "-c" script ];
        requiredSystemFeatures = features;
      } // env);
    in rec {
      warm-a = mk "warm-a-''${tag}" [ "on-a" ] "echo a > $out" { };
      warm-b = mk "warm-b-''${tag}" [ "on-b" ] "echo b > $out" { };
      big = mk "big-''${tag}" [ "on-b" ] "head -c ${toString (mib * 1024 * 1024)} /dev/urandom > $out" { };
      use = mk "big-use-''${tag}" [ "on-a" ] "wc -c < $big > $out" { inherit big; };
      slow = mk "slow-''${tag}" [ ] "echo start; sleep 30; echo $RANDOM > $out" { };
    }
  '';

  peerNode =
    name:
    { ... }:
    {
      imports = [ (pl.peer { inherit name; }) ];
      virtualisation.diskSize = 4096;
      virtualisation.memorySize = lib.mkForce 3072;
    };
in
testers.runNixOSTest {
  name = "ekabuild-peer-faults";

  nodes = {
    a = peerNode "a";
    b = peerNode "b";
    home = pl.home {
      peers = [
        "a"
        "b"
      ];
      speeds.a = 2;
    };
  };

  testScript = ''
    # fmt: off
    ${pl.pythonHelpers}

    start_all()
    seed_home(home)
    wait_peers(home, [a, b])

    def build(attr):
        return must(home, eka(f"nix-build --no-out-link ${expr} -A {attr} --argstr tag t")).strip()

    def build_in_background(attr):
        home.succeed(f"({EKA} nix-build --no-out-link ${expr} -A {attr} --argstr tag t > /tmp/{attr}.out 2> /tmp/{attr}.err; echo $? > /tmp/{attr}.rc) >/dev/null 2>&1 &")

    def finished(attr, timeout=900):
        home.wait_until_succeeds(f"test -s /tmp/{attr}.rc", timeout=timeout)
        print(home.succeed(f"tail -20 /tmp/{attr}.err"))
        assert home.succeed(f"cat /tmp/{attr}.rc").strip() == "0"
        return home.succeed(f"cat /tmp/{attr}.out").strip()

    def drv_out(attr):
        d = home.succeed(eka(f"nix-instantiate ${expr} -A {attr} --argstr tag t")).strip()
        return home.succeed(eka(f"nix-store -q --outputs {d}")).strip()

    results = {}

    with subtest("warm up: inputs staged, counters on A"):
        build("warm-a")
        build("warm-b")
        count_links(a, [b])
        b.succeed("tc qdisc add dev eth1 root tbf rate 150mbit burst 256kb latency 400ms")

    with subtest("E2: a peer fetch cut three times resumes"):
        size = ${toString mib} * 1024 * 1024
        reset_links(a)
        before = machine_of(home, "a")["transfer"]
        build_in_background("use")

        def received():
            return link_bytes(a, [b])["b"][0]

        def wait_received(frac, timeout=600):
            for _ in range(timeout * 2):
                r = received()
                if r >= frac * size:
                    return r
                if home.execute("test -s /tmp/use.rc")[0] == 0:
                    raise Exception(f"the build ended before {frac:.0%} was received: {home.succeed('cat /tmp/use.err')}")
                time.sleep(0.5)
            raise Exception(f"only {received()} bytes after {timeout} s")

        cuts = []
        r = wait_received(0.2)
        cuts.append({"cut": "link drop 30 s", "atBytes": r})
        a.succeed(f"iptables -I INPUT 1 -s {ip(b)} -j DROP", f"iptables -I OUTPUT 1 -d {ip(b)} -j DROP")
        time.sleep(30)
        a.succeed(f"iptables -D INPUT -s {ip(b)} -j DROP", f"iptables -D OUTPUT -d {ip(b)} -j DROP")

        r = wait_received(0.45)
        cuts.append({"cut": "receiver (A) SIGKILL", "atBytes": r})
        a.succeed("systemctl kill -s KILL ekabuild.service")
        a.wait_until_succeeds("systemctl is-active ekabuild.service", timeout=60)

        r = wait_received(0.7)
        cuts.append({"cut": "sender (B) SIGKILL", "atBytes": r})
        b.succeed("systemctl kill -s KILL ekabuild.service")
        b.wait_until_succeeds("systemctl is-active ekabuild.service", timeout=60)

        out = finished("use")
        assert home.succeed(f"cat ${pl.rl.root}{out}").strip() == str(size)
        total = received()
        s = wait_status(home, lambda s: machine_of(home, "a")["transfer"]["fetchedPaths"] > before["fetchedPaths"])
        ta = machine_of(home, "a")["transfer"]
        results["e2"] = {
            "intermediateBytes": size,
            "cuts": cuts,
            "receivedFromB": total,
            "overhead": total / size - 1,
            "resentBoundBytes": 3 * (64 << 20),
            "relayedBytes": s["homeLink"]["relayedBytes"],
            "relayFallbacks": s["homeLink"]["relayFallbacks"],
            "peerFallbacks": ta["peerFallbacks"] - before["peerFallbacks"],
            "peerPaths": ta["peerPaths"] - before["peerPaths"],
        }
        print("E2", json.dumps(results["e2"], indent=1))
        print(home.succeed("journalctl -u ekabuild --no-pager | grep -E 'directly|resum|Lost|lost|relay' | tail -30 || true"))
        print(a.succeed("journalctl -u ekabuild --no-pager | grep -E 'resum|interrupted|fetched' | tail -20 || true"))
        # Peer to peer, never relayed through home.
        assert s["homeLink"]["relayedBytes"] == 0, s["homeLink"]
        held = a.execute(f"test -e ${pl.rl.root}{drv_out('big')}")[0] == 0
        assert held, "the intermediate is not on A"
        # QUIC/UDP/IP framing is ~3%; each cut may lose one window.
        assert total <= size * 1.06 + 3 * (64 << 20), results["e2"]
        # Never from zero: a restart after the last cut alone would have
        # re-sent 70%.
        assert total < size * 1.5, results["e2"]

    with subtest("E3: a peer lost mid-build; re-placed, the request succeeds"):
        b.succeed("tc qdisc del dev eth1 root")
        build_in_background("slow")
        running = None
        for _ in range(360):
            for m in (a, b):
                if m.execute("pgrep -f 'slee[p] 30'")[0] == 0:
                    running = m
            if running:
                break
            time.sleep(0.5)
        assert running, "the slow build never started"
        other = b if running is a else a
        t0 = time.time()
        running.crash()
        out = finished("slow", timeout=600)
        home.succeed(f"test -s ${pl.rl.root}{out}")
        other.succeed(f"test -e ${pl.rl.root}{out}")
        home.fail("ls -A ${pl.rl.root}/nix/store | grep -q '^tmp-'")
        s = status(home)
        results["e3"] = {"crashed": running.name, "rebuiltOn": other.name,
                         "secondsAfterCrash": round(time.time() - t0, 1)}
        print(home.succeed("journalctl -u ekabuild --no-pager | grep -iE 'lost|placed again|re-plac' | tail -10 || true"))

    with subtest("signed imports only; the home store verifies"):
        i = imports(home, 2)
        print(i)
        assert i["unchecked"] == 0 and i["rejected"] == 0, i
        out = home.succeed(eka("nix-store --verify --check-contents 2>&1"))
        assert "error" not in out.lower(), out
        save_results("peer-faults", results)
  '';
}
