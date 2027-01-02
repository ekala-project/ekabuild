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
# 1b. **E2 on a bump: a `CasSync` stream cut twice** (concern 303). A
#    holds v1 of a 512 MiB path (fetched from B); B builds v2, one 1 MiB
#    block in four replaced, and A fetches it by sync against v1 (B's
#    egress at 40 Mbit/s). While it runs the A↔B link is dropped for 20 s,
#    then B's daemon is killed and restarted. The build completes peer to
#    peer, A's journal shows a `by sync` fetch, and A received about the
#    new blocks plus one 64 MiB window per cut, far from the whole path.
# 2. **A lying peer** (`EKABUILD_TEST_LIE_TO_GRANTEES` on B, a test-only
#    hook: B lies to peers that read under a grant, never to home).
#    (a) `chunk`: every object record B streams to A is corrupted; A
#    rejects them (BLAKE3), gives up on the direct fetch, home relays the
#    intermediate (from B, honestly) and the build succeeds with the
#    right bytes. (b) `nar-hash`: B's manifests claim another narHash
#    than the one home vouched for; A refuses the path and the build
#    fails with the reason (a rejected intermediate is not relayed,
#    docs/m6-design.md §4.2); with B honest again, the same build
#    succeeds. Nothing B lied about becomes valid on A.
# 3. **A peer GC between grant and fetch.** A fetches a 64 MiB
#    intermediate from B under a grant; after the first 8 MiB the A↔B
#    link is dropped, B collects garbage (`nix-store --gc` on its
#    daemon), the link comes back: home's pin on B keeps the
#    intermediate, A resumes and the build succeeds.
# 4. **E3, a peer lost mid-build.** A build placed on A (speed factor 2)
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
      mid = mk "mid-''${tag}" [ "on-b" ] "head -c 8388608 /dev/urandom > $out" { };
      mid-use = mk "mid-use-''${tag}" [ "on-a" ] "sha256sum $mid | cut -c1-64 > $out" { inherit mid; };
      gcmid = mk "gcmid-''${tag}" [ "on-b" ] "head -c 67108864 /dev/urandom > $out" { };
      gcmid-use = mk "gcmid-use-''${tag}" [ "on-a" ] "sha256sum $gcmid | cut -c1-64 > $out" { inherit gcmid; };
      # A version bump: the same name without its version (CasSync's base
      # match), a quarter of the 1 MiB blocks new.
      bump1 = mk "bump-1-''${tag}" [ "on-b" ] "head -c ${toString (mib * 1024 * 1024)} /dev/urandom > $out" { };
      bump1-use = mk "bump1-use-''${tag}" [ "on-a" ] "wc -c < $bump1 > $out" { inherit bump1; };
      bump2 = mk "bump-2-''${tag}" [ "on-b" ] "i=0; while [ $i -lt ${toString mib} ]; do if [ $((i % 4)) -eq 0 ]; then head -c 1048576 /dev/urandom; else dd if=$bump1 bs=1048576 skip=$i count=1 2>/dev/null; fi; i=$((i + 1)); done > $out" { inherit bump1; };
      bump2-use = mk "bump2-use-''${tag}" [ "on-a" ] "wc -c < $bump2 > $out" { inherit bump2; };
    }
  '';

  peerNode =
    name:
    { ... }:
    {
      imports = [ (pl.peer { inherit name; }) ];
      # E2 and its bump: B holds four 512 MiB paths and their CAS objects.
      virtualisation.diskSize = 8192;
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

    def journal_since(m, since, pattern):
        return m.succeed(f"journalctl -u ekabuild --no-pager --since '{since}' | grep -E '{pattern}' || true")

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

    with subtest("E2 on a bump: a CasSync stream cut twice resumes"):
        size = ${toString mib} * 1024 * 1024
        new = size // 4
        # A holds v1 (a whole fetch, not measured).
        assert home.succeed(f"cat ${pl.rl.root}{build('bump1-use')}").strip() == str(size)
        assert a.execute(f"test -e ${pl.rl.root}{drv_out('bump1')}")[0] == 0, "v1 is not on A"
        # v2 is built on B as an intermediate of `bump2-use` (requesting it
        # would copy 512 MiB home); the waits below cover that build.
        b.succeed("tc qdisc del dev eth1 root", "tc qdisc add dev eth1 root tbf rate 40mbit burst 256kb latency 400ms")
        since = a.succeed("date '+%Y-%m-%d %H:%M:%S'").strip()
        reset_links(a)
        build_in_background("bump2-use")

        def received2():
            return link_bytes(a, [b])["b"][0]

        def wait_received2(n, timeout=600):
            for _ in range(timeout * 2):
                r = received2()
                if r >= n:
                    return r
                if home.execute("test -s /tmp/bump2-use.rc")[0] == 0:
                    raise Exception(f"the build ended after {r} bytes: {home.succeed('cat /tmp/bump2-use.err')}")
                time.sleep(0.5)
            raise Exception(f"only {received2()} bytes after {timeout} s")

        cuts = []
        r = wait_received2(new // 4)
        cuts.append({"cut": "link drop 20 s", "atBytes": r})
        a.succeed(f"iptables -I INPUT 1 -s {ip(b)} -j DROP", f"iptables -I OUTPUT 1 -d {ip(b)} -j DROP")
        time.sleep(20)
        a.succeed(f"iptables -D INPUT -s {ip(b)} -j DROP", f"iptables -D OUTPUT -d {ip(b)} -j DROP")
        r = wait_received2(new * 6 // 10)
        cuts.append({"cut": "sender (B) SIGKILL", "atBytes": r})
        b.succeed("systemctl kill -s KILL ekabuild.service")
        b.wait_until_succeeds("systemctl is-active ekabuild.service", timeout=60)

        out = finished("bump2-use")
        assert home.succeed(f"cat ${pl.rl.root}{out}").strip() == str(size)
        total = received2()
        s = status(home)
        synced = journal_since(a, since, "by sync")
        results["e2-bump"] = {
            "pathBytes": size,
            "newBytes": new,
            "cuts": cuts,
            "receivedFromB": total,
            "relayedBytes": s["homeLink"]["relayedBytes"],
        }
        print("E2 bump", json.dumps(results["e2-bump"], indent=1))
        print(synced)
        print(journal_since(a, since, "resum|interrupted|fetched|repair"))
        assert synced.strip(), "no CasSync fetch on A"
        assert s["homeLink"]["relayedBytes"] == 0, s["homeLink"]
        # The new blocks (with framing), one window per cut, and slack for
        # chunk boundaries around each changed block: far below the path.
        assert total <= new * 1.15 + 2 * (64 << 20), results["e2-bump"]
        assert total < size * 0.6, results["e2-bump"]
        b.succeed("tc qdisc del dev eth1 root", "tc qdisc add dev eth1 root tbf rate 150mbit burst 256kb latency 400ms")

    def out_of(attr, tag):
        d = home.succeed(eka(f"nix-instantiate ${expr} -A {attr} --argstr tag {tag}")).strip()
        return home.succeed(eka(f"nix-store -q --outputs {d}")).strip()

    def build_tag(attr, tag):
        return home.execute(eka(f"nix-build --no-out-link ${expr} -A {attr} --argstr tag {tag} 2> /tmp/{attr}-{tag}.err"))

    def valid(m, path):
        return m.execute(eka(f"nix-store -q --hash {path}"))[0] == 0

    def set_lie(value):
        d = "/run/systemd/system/ekabuild.service.d"
        if value:
            b.succeed(f"mkdir -p {d}", f"printf '[Service]\\nEnvironment=EKABUILD_TEST_LIE_TO_GRANTEES={value}\\n' > {d}/lie.conf")
        else:
            b.succeed(f"rm -f {d}/lie.conf")
        b.succeed("systemctl daemon-reload", "systemctl restart ekabuild.service")
        b.wait_for_unit("ekabuild.service")
        b.wait_until_succeeds(f"ss -uln | grep -q ':{PORT} '")

    with subtest("a lying peer: corrupted chunks are rejected, home relays"):
        set_lie("chunk")
        since = a.succeed("date '+%Y-%m-%d %H:%M:%S'").strip()
        s0 = status(home)["homeLink"]
        rc, _ = build_tag("mid-use", "lie1")
        print(home.succeed("tail -20 /tmp/mid-use-lie1.err"))
        assert rc == 0, "the build failed"
        mid = out_of("mid", "lie1")
        rejected = journal_since(a, since, "rejected object")
        assert rejected.strip(), "A rejected nothing"
        assert valid(a, mid), "the intermediate is not valid on A"
        a.succeed(eka(f"nix-store --verify-path {mid}"))
        want = b.succeed(f"sha256sum ${pl.rl.root}{mid} | cut -c1-64").strip()
        got = home.succeed(f"cat ${pl.rl.root}{out_of('mid-use', 'lie1')}").strip()
        assert got == want, (got, want)
        # The status file is rewritten every 2 s: wait for both counters.
        s = wait_status(home, lambda s: s["homeLink"]["relayFallbacks"] > s0["relayFallbacks"]
                        and s["homeLink"]["relayedBytes"] > s0["relayedBytes"])
        results["lyingChunk"] = {"rejectedRecordLines": len(rejected.splitlines()),
                                 "relayFallbacks": s["homeLink"]["relayFallbacks"] - s0["relayFallbacks"],
                                 "relayedBytes": s["homeLink"]["relayedBytes"] - s0["relayedBytes"]}
        print(results["lyingChunk"])

    with subtest("a lying peer: a wrong narHash is refused"):
        set_lie("nar-hash")
        rc, _ = build_tag("mid-use", "lie2")
        err = home.succeed("cat /tmp/mid-use-lie2.err")
        print(err[-3000:])
        assert rc != 0, "a path with a lying narHash was accepted"
        assert "not what the orchestrator vouched for" in err, err[-3000:]
        mid = out_of("mid", "lie2")
        assert not valid(a, mid), "the lied-about path is valid on A"
        set_lie("")
        rc, _ = build_tag("mid-use", "lie2")
        print(home.succeed("tail -5 /tmp/mid-use-lie2.err"))
        assert rc == 0, "the build failed with B honest again"
        assert valid(a, mid)
        a.succeed(eka(f"nix-store --verify-path {mid}"))
        results["lyingNarHash"] = {"refused": True, "honestRetry": "ok"}

    with subtest("a peer GC between grant and fetch: the pin holds, the fetch resumes"):
        b.succeed("tc qdisc del dev eth1 root", "tc qdisc add dev eth1 root tbf rate 40mbit burst 256kb latency 400ms")
        reset_links(a)
        home.succeed(f"({EKA} nix-build --no-out-link ${expr} -A gcmid-use --argstr tag g > /tmp/gc.out 2> /tmp/gc.err; echo $? > /tmp/gc.rc) >/dev/null 2>&1 &")
        for _ in range(600):
            r = link_bytes(a, [b])["b"][0]
            if r >= 8 << 20 or home.execute("test -s /tmp/gc.rc")[0] == 0:
                break
            time.sleep(0.5)
        assert r >= 8 << 20, f"A received only {r} bytes from B: {home.succeed('cat /tmp/gc.err')}"
        a.succeed(f"iptables -I INPUT 1 -s {ip(b)} -j DROP", f"iptables -I OUTPUT 1 -d {ip(b)} -j DROP")
        gcmid = out_of("gcmid", "g")
        gc = b.succeed(eka("nix-store --gc 2>&1 | tail -3"))
        kept = valid(b, gcmid)
        time.sleep(20)
        a.succeed(f"iptables -D INPUT -s {ip(b)} -j DROP", f"iptables -D OUTPUT -d {ip(b)} -j DROP")
        home.wait_until_succeeds("test -s /tmp/gc.rc", timeout=900)
        print(home.succeed("tail -20 /tmp/gc.err"))
        assert home.succeed("cat /tmp/gc.rc").strip() == "0"
        out = home.succeed("cat /tmp/gc.out").strip()
        assert valid(a, gcmid)
        a.succeed(eka(f"nix-store --verify-path {gcmid}"))
        results["gcBetweenGrantAndFetch"] = {"receivedBeforeDrop": r, "gc": gc.strip(),
                                             "keptOnB": kept, "receivedTotal": link_bytes(a, [b])["b"][0]}
        print(results["gcBetweenGrantAndFetch"])
        assert kept, "B's GC deleted an intermediate home had pinned"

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
