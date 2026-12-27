# `vm-peers` (docs/m6-design.md §9.3, M6 WP9; E1 and E5 of §1.2): home
# (ekabuildd, `max-jobs = 0`) and two ekabuildd peers A and B over iroh
# with direct addresses, configured through the NixOS module's `peer`
# options (fixed node keys, `peer.allow`, the upload key).
#
# 1. **E1, W1 pipeline**: s1 (32 MiB) on B, s2 on A reading s1 and
#    writing 32 MiB, s3 on B reading s2; only s3's small output is
#    wanted. Both intermediates move peer to peer under home's grants
#    (countersigned infos), never over home's links: home's iptables
#    counters for its links to A and B stay within 1% of the
#    intermediate bytes, home's `remote/machines.json` reports 0 relayed
#    bytes and 0 relay fallbacks, and A↔B carried them.
# 2. **E5, a peer delta end to end**: a 16 MiB `bump-blob` built on B
#    and fetched by A; then a "rebuild" of it (every 8 KiB a store hash
#    changes, so no chunk survives) built on B and fetched by A, which
#    asks B for a `delta.v1` against the old blob (same name, both hold
#    it): A receives a small fraction of the chunk bytes.
# 3. Every import is signed; home's store verifies.
{
  lib,
  pkgs,
  testers,
  module,
}:

let
  pl = import ./peer-lib.nix { inherit lib pkgs module; };
  inherit (pl.rl) utils;

  zeros = lib.fixedWidthString 32 "0" "";
  ones = lib.fixedWidthString 32 "1" "";

  expr = pkgs.writeText "ekabuild-peers.nix" ''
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
      warm-a = mk "warm-a-''${tag}" "on-a" "echo a > $out" { };
      warm-b = mk "warm-b-''${tag}" "on-b" "echo b > $out" { };
      # W1: two 32 MiB intermediates, alternating peers, no references.
      s1 = mk "w1-s1-''${tag}" "on-b" "head -c 33554432 /dev/urandom > $out" { };
      s2 = mk "w1-s2-''${tag}" "on-a"
        "{ head -c 33554432 /dev/urandom; sha256sum < $s1; } > $out" { inherit s1; };
      s3 = mk "w1-s3-''${tag}" "on-b" "sha256sum < $s2 | cut -c1-64 > $out" { inherit s2; };
      # E5: a 16 MiB blob and its "rebuild" (same name, every store
      # hash in it changed).
      blob1 = mk "bump-blob" "on-b" '''
        i=0
        while [ $i -lt 2048 ]; do
          head -c 6000 /dev/urandom | base64
          echo /nix/store/${zeros}-glibc-2.40/lib/libc.so.6
          i=$((i + 1))
        done > $out
      ''' { ver = "1"; };
      use1 = mk "bump-use1-''${tag}" "on-a" "wc -c < $blob > $out" { blob = blob1; };
      blob2 = mk "bump-blob" "on-b" "sed s/${zeros}/${ones}/g $old > $out" {
        old = blob1;
        ver = "2";
      };
      use2 = mk "bump-use2-''${tag}" "on-a" "wc -c < $blob > $out" { blob = blob2; };
    }
  '';
in
testers.runNixOSTest {
  name = "ekabuild-peers";

  nodes = {
    a = pl.peer { name = "a"; };
    b = pl.peer { name = "b"; };
    home = pl.home {
      peers = [
        "a"
        "b"
      ];
    };
  };

  testScript = ''
    # fmt: off
    ${pl.pythonHelpers}

    start_all()
    seed_home(home)
    wait_peers(home, [a, b])

    def build(attr, *args):
        return must(home, eka(f"nix-build --no-out-link ${expr} -A {attr} --argstr tag t {' '.join(args)}")).strip()

    def held(m, path):
        return m.execute(f"test -e ${pl.rl.root}{path}")[0] == 0

    def drv_out(attr):
        d = home.succeed(eka(f"nix-instantiate ${expr} -A {attr} --argstr tag t")).strip()
        return home.succeed(eka(f"nix-store -q --outputs {d}")).strip()

    with subtest("the peers answer; inputs staged once"):
        # Stages busybox to both, so that the counters below see only
        # the pipeline.
        build("warm-a")
        build("warm-b")
        s = wait_status(home, lambda s: all(m["builds"] for m in s["machines"]))
        for m in s["machines"]:
            print(m["id"], m.get("transfer"))
        count_links(home, [a, b])
        count_links(a, [b])

    results = {}

    with subtest("E1: intermediates never touch home"):
        reset_links(home)
        reset_links(a)
        before = {n: machine_of(home, n)["transfer"] for n in ["a", "b"]}
        t0 = time.time()
        out = build("s3")
        wall = time.time() - t0
        o1, o2 = drv_out("s1"), drv_out("s2")
        assert len(home.succeed(f"cat ${pl.rl.root}{out}").strip()) == 64
        assert held(b, o1) and held(a, o1), "s1 is not on A and B"
        assert held(a, o2) and held(b, o2), "s2 is not on A and B"
        for p in (o1, o2):
            home.fail(eka(f"nix path-info {p}"))
            home.fail(f"test -e ${pl.rl.root}{p}")
        s = wait_status(home, lambda s: machine_of(home, "b")["transfer"]["fetchedPaths"] > before["b"]["fetchedPaths"])
        links = link_bytes(home, [a, b])
        ab = link_bytes(a, [b])["b"]
        inter = 2 * 32 * 1024 * 1024
        home_total = sum(rx + tx for rx, tx in links.values())
        ta, tb = machine_of(home, "a")["transfer"], machine_of(home, "b")["transfer"]
        def d(t, n, k):
            return t[k] - before[n][k]
        peer_bytes = {"a": d(ta, "a", "peerBytes"), "b": d(tb, "b", "peerBytes")}
        peer_paths = {"a": d(ta, "a", "peerPaths"), "b": d(tb, "b", "peerPaths")}
        results["e1"] = {
            "wallSeconds": round(wall, 1),
            "intermediateBytes": inter,
            "homeLinkBytes": {k: {"rx": v[0], "tx": v[1]} for k, v in links.items()},
            "homeLinkTotal": home_total,
            "homeLinkShare": home_total / inter,
            "peerLinkAB": {"rx": ab[0], "tx": ab[1]},
            "relayedBytes": s["homeLink"]["relayedBytes"],
            "relayFallbacks": s["homeLink"]["relayFallbacks"],
            "peerBytes": peer_bytes,
            "peerPaths": peer_paths,
            "fetchedBytes": {"a": d(ta, "a", "fetchedBytes"), "b": d(tb, "b", "fetchedBytes")},
        }
        print("E1", json.dumps(results["e1"], indent=1))
        assert s["homeLink"]["relayedBytes"] == 0, s["homeLink"]
        assert s["homeLink"]["relayFallbacks"] == 0, s["homeLink"]
        assert peer_paths == {"a": 1, "b": 1}, results["e1"]
        assert min(peer_bytes.values()) >= 32 << 20, results["e1"]
        # The intermediates crossed A <-> B ...
        assert ab[0] >= 32 << 20 and ab[1] >= 32 << 20, ab
        # ... and home's links carried only control, logs and the final
        # output: at most 1% of the intermediate bytes.
        assert home_total <= inter // 100, links
        builds = [x for m in s["machines"] for x in m["builds"] if "w1-s" in x["derivation"]]
        for x in builds:
            assert x["relayedBytes"] == 0 and x["homeBytes"] == 0, x

    with subtest("E5: a rebuilt blob moves as a delta between peers"):
        before = machine_of(home, "a")["transfer"]
        build("use1")
        s = wait_status(home, lambda s: machine_of(home, "a")["transfer"]["peerPaths"] > before["peerPaths"])
        mid = machine_of(home, "a")["transfer"]
        chunks = mid["peerBytes"] - before["peerBytes"]
        build("use2")
        s = wait_status(home, lambda s: machine_of(home, "a")["transfer"]["peerPaths"] > mid["peerPaths"])
        after = machine_of(home, "a")["transfer"]
        delta = after["peerBytes"] - mid["peerBytes"]
        b1, b2 = drv_out("blob1"), drv_out("blob2")
        results["e5"] = {
            "blobBytes": int(a.succeed(f"stat -c %s ${pl.rl.root}{b2}")),
            "firstFetchBytes": chunks,
            "rebuildFetchBytes": delta,
            "ratio": chunks / max(delta, 1),
            "relayedBytes": s["homeLink"]["relayedBytes"],
        }
        print("E5", json.dumps(results["e5"], indent=1))
        assert held(a, b1) and held(a, b2)
        a.succeed(f"cmp <(sed s/${zeros}/${ones}/g ${pl.rl.root}{b1}) ${pl.rl.root}{b2}")
        assert s["homeLink"]["relayedBytes"] == 0
        assert chunks >= 8 << 20, results["e5"]
        assert delta * 10 <= chunks, results["e5"]
        print(a.succeed("journalctl -u ekabuild --no-pager | grep -i 'delta' | tail -5 || true"))

    with subtest("signed imports only; the home store verifies"):
        i = imports(home, 1)
        print(i)
        assert i["unchecked"] == 0 and i["rejected"] == 0, i
        out = home.succeed(eka("nix-store --verify --check-contents 2>&1"))
        assert "error" not in out.lower(), out
        save_results("peers", results)
  '';
}
