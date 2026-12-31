# `peer-latency` (research/cas/single-round-trip-sync.md §8 steps 2-3,
# concern 300): where the time of a peer fetch and of staging goes, with
# and without `ekabuild-cas-sync-1`, under `tc netem` latency and rate.
#
# The fleet of `vm-peers` (home with `max-jobs = 0`, ekabuildd peers A
# and B over iroh). Every VM's eth1 egress is shaped with
# `netem delay RTT/2 rate R`, so each link has round-trip time RTT and R
# each way. For each mode (`sync`, then `nosync`: every daemon restarted
# with `EKABUILD_TEST_NO_CAS_SYNC`, the complete sequence) and each
# (R, RTT) of the grid:
#
# - **W1**: the `vm-peers` pipeline (two fresh 32 MiB intermediates
#   between A and B). No base exists, so `CasSync` is never used
#   (`require_bases`): the complete sequence, and in `sync` mode the cost
#   of offering the feature (the repair session).
# - **peer bump**: 16 paths (40 files of ~48 KiB each) built on B and
#   fetched by A (`v1`); then their next version (`v2`: one file in ten
#   regenerated, the others with a changed first line) built on B and
#   fetched by A, which holds `v1`: `CasSync` in `sync` mode, `CasManifests`
#   + `CasDeltas` + `CasFetchStream` in `nosync`. The job on A records when
#   its builder started, for the time to first build.
# - **stage bump**: the same shape of 16 sources added at home and staged
#   to A for a job there (`v1`, the complete sequence), then their next
#   version (`CasStage` in `sync` mode, `CasMissing` + push in `nosync`).
#
# Recorded per run: wall clock of the job's `nix-build`, the daemons'
# phase lines (`fetched … directly from peer …`, `staged …`, `staging to …`)
# parsed into milliseconds, bytes on the wire (iptables counters), the
# sender's `CasSync:` trailer and the asker's `CasDeltas` counts, and the
# builder's start against the fetch's start on A (`ttfbMs`). The latter is
# only good to about a second: the fetch's start is taken from journald's
# receive time of its end line, which lags (`fetchEndToStartMs` is
# sometimes negative); the job's wall clock and the fetch's own total are
# the reliable numbers. Results in `$out/latency.json` and
# `$out/latency.md`.
#
# The full grid (4 RTTs x 2 rates x 2 modes) takes about 30 min and is a
# `vmTests` output only (`nix build .#vmTests.x86_64-linux.peer-latency`);
# `checks.*.vm-peer-latency` runs one point (80 ms, 20 Mbit/s) in both
# modes and keeps the assertions (sync used where expected, not otherwise;
# the bump by `CasSync` within 1.2x the complete sequence's link bytes,
# concern 301).
{
  lib,
  pkgs,
  testers,
  module,
  netemRtts ? [
    0
    20
    80
    150
  ],
  netemRates ? [
    "20mbit"
    "1gbit"
  ],
  name ? "ekabuild-peer-latency",
}:

let
  pl = import ./peer-lib.nix { inherit lib pkgs module; };
  inherit (pl.rl) utils;

  # 16 paths of 40 files, ~48 KiB each (~30 MiB a version).
  nPaths = 16;
  nFiles = 40;
  gen = ver: ''
    mkdir $out
    i=0
    while [ $i -lt ${toString nFiles} ]; do
      { echo version ${ver}; head -c 36000 /dev/urandom | base64; } > $out/f$i
      i=$((i + 1))
    done
  '';
  bump = ''
    mkdir $out
    i=0
    while [ $i -lt ${toString nFiles} ]; do
      if [ $((i % 10)) = 0 ]; then
        { echo version 1.1; head -c 36000 /dev/urandom | base64; } > $out/f$i
      else
        sed 's/^version 1.0$/version 1.1/' $old/f$i > $out/f$i
      fi
      i=$((i + 1))
    done
  '';
  # The job: its builder's start (A's clock), then a read of each input.
  use = ''
    date +%s.%N > $out
    for p in $ps; do wc -c < $p/f1 >> $out; done
  '';

  expr = pkgs.writeText "ekabuild-peer-latency.nix" ''
    { tag ? "x", srcs1 ? "", srcs2 ? "" }:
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
      range = builtins.genList (i: i) ${toString nPaths};
      words = s: builtins.filter (x: builtins.isString x && x != "") (builtins.split " " s);
    in rec {
      warm-a = mk "warm-a-''${tag}" "on-a" "echo a > $out" { };
      warm-b = mk "warm-b-''${tag}" "on-b" "echo b > $out" { };
      # W1, as vm-peers.
      s1 = mk "w1-s1-''${tag}" "on-b" "head -c 33554432 /dev/urandom > $out" { };
      s2 = mk "w1-s2-''${tag}" "on-a"
        "{ head -c 33554432 /dev/urandom; sha256sum < $s1; } > $out" { inherit s1; };
      s3 = mk "w1-s3-''${tag}" "on-b" "sha256sum < $s2 | cut -c1-64 > $out" { inherit s2; };
      # Peer bump: built on B; the barrier (no references) brings only
      # itself home.
      pk1 = map (k: mk "lpk''${toString k}-''${tag}-1.0" "on-b" ${builtins.toJSON (gen "1.0")} { }) range;
      pk2 = map (k: mk "lpk''${toString k}-''${tag}-1.1" "on-b" ${builtins.toJSON bump} {
        old = builtins.elemAt pk1 k;
      }) range;
      bar1 = mk "lbar-''${tag}-1.0" "on-b" "echo $ps | wc -c > $out" { ps = pk1; };
      bar2 = mk "lbar-''${tag}-1.1" "on-b" "echo $ps | wc -c > $out" { ps = pk2; };
      use1 = mk "luse-''${tag}-1.0" "on-a" ${builtins.toJSON use} { ps = pk1; };
      use2 = mk "luse-''${tag}-1.1" "on-a" ${builtins.toJSON use} { ps = pk2; };
      # Stage bump: sources added at home.
      suse1 = mk "suse-''${tag}-1.0" "on-a" ${builtins.toJSON use} { ps = map builtins.storePath (words srcs1); };
      suse2 = mk "suse-''${tag}-1.1" "on-a" ${builtins.toJSON use} { ps = map builtins.storePath (words srcs2); };
    }
  '';

  # Room for the grid: root on tmpfs (half the memory), 4 cores.
  big = {
    virtualisation.diskImage = null;
    virtualisation.memorySize = lib.mkForce 12288;
    virtualisation.cores = 4;
    boot.kernelModules = [ "sch_netem" ];
  };
in
testers.runNixOSTest {
  inherit name;
  globalTimeout = 3 * 3600;

  nodes = {
    a = {
      imports = [
        (pl.peer {
          name = "a";
          logFilter = "warn,ekabuildd=info,ekabuildd::cas_sync=debug,ekabuildd::peer_delta=debug,ekabuildd::peer_fetch=debug,ekabuild_peer=info";
        })
        big
      ];
    };
    b = {
      imports = [
        (pl.peer {
          name = "b";
          logFilter = "warn,ekabuildd=info,ekabuildd::cas_sync=debug,ekabuildd::peer_delta=debug,ekabuildd::peer_fetch=debug,ekabuild_peer=info";
        })
        big
      ];
    };
    home =
      { pkgs, ... }:
      {
        imports = [
          (pl.home {
            peers = [
              "a"
              "b"
            ];
          })
          big
        ];
        environment.systemPackages = [ pkgs.iproute2 ];
      };
  };

  testScript = ''
    # fmt: off
    ${pl.pythonHelpers}

    RTTS = ${builtins.toJSON netemRtts}
    RATES = ${builtins.toJSON netemRates}
    NPATHS = ${toString nPaths}
    NFILES = ${toString nFiles}

    start_all()
    seed_home(home)
    wait_peers(home, [a, b])

    def build(attr, tag, *args):
        t0 = time.time()
        out = must(home, eka(f"nix-build --no-out-link ${expr} -A {attr} --argstr tag {tag} {' '.join(args)}")).strip()
        return out, time.time() - t0

    def clock(m):
        return float(m.succeed("date +%s.%N"))

    def log_lines(m, since, pat):
        out = m.succeed(f"journalctl -u ekabuild --no-pager -o short-unix --since @{int(since) - 1} | grep -E '{pat}' || true")
        got = []
        for line in out.splitlines():
            parts = line.split(" ", 2)
            try:
                ts = float(parts[0])
            except ValueError:
                continue
            if ts >= since:
                got.append((ts, line))
        return got

    def phases(line):
        # "name 12.3 ms" segments, and "N bytes in S s".
        r = {}
        for seg in re.split(r"[,;(]", line):
            mm = re.match(r"^\s*([a-z][a-z ]*?) ([0-9.]+) ms\)?$", seg.strip())
            if mm:
                r[mm.group(1).strip()] = float(mm.group(2))
        mm = re.search(r"(\d+) bytes in ([0-9.]+) s", line)
        if mm:
            r["bytes"] = int(mm.group(1))
            r["totalMs"] = float(mm.group(2)) * 1000
        mm = re.search(r"by CasStage: (\d+) bytes", line) or re.search(r"by CAS: (\d+) bytes", line)
        if mm:
            r["bytes"] = int(mm.group(1))
        mm = re.search(r"in ([0-9.]+) ms \(first entry", line)
        if mm:
            r["totalMs"] = float(mm.group(1))
        return r

    def shape(rtt, rate):
        for m in (home, a, b):
            m.succeed(f"tc qdisc replace dev eth1 root netem delay {rtt // 2}ms rate {rate} limit 200000")

    def wire(m, others):
        return sum(rx + tx for rx, tx in link_bytes(m, others).values())

    def sources(tag, ver):
        # NPATHS directories at home, `ver` 1.0 fresh, 1.1 bumped from 1.0.
        paths = []
        for k in range(NPATHS):
            d = f"/tmp/st/spk{k}-{tag}-{ver}"
            if ver == "1.0":
                home.succeed(f"mkdir -p {d}; for i in $(seq 0 {NFILES - 1}); do {{ echo version 1.0; head -c 36000 /dev/urandom | base64; }} > {d}/f$i; done")
            else:
                old = f"/tmp/st/spk{k}-{tag}-1.0"
                home.succeed(f"mkdir -p {d}; for i in $(seq 0 {NFILES - 1}); do if [ $((i % 10)) = 0 ]; then {{ echo version 1.1; head -c 36000 /dev/urandom | base64; }} > {d}/f$i; else sed 's/^version 1.0$/version 1.1/' {old}/f$i > {d}/f$i; fi; done")
            paths.append(must(home, eka(f"nix-store --add {d}")).strip())
        return " ".join(paths)

    def builder_start(out):
        return float(home.succeed(f"head -1 ${pl.rl.root}{out}").strip())

    results = []

    def run_point(mode, rate, rtt):
        tag = f"{mode}x{rate}x{rtt}"
        shape(rtt, rate)
        r = {"mode": mode, "rate": rate, "rttMs": rtt}
        build("warm-a", tag)
        build("warm-b", tag)

        # W1: fresh intermediates.
        reset_links(home); reset_links(a)
        ta, tb = clock(a), clock(b)
        _, wall = build("s3", tag)
        r["w1"] = {
            "wallS": round(wall, 2),
            "homeWire": wire(home, [a, b]),
            "abWire": wire(a, [b]),
            "fetchA": [phases(l) for _, l in log_lines(a, ta, "fetched .* directly from peer")],
            "fetchB": [phases(l) for _, l in log_lines(b, tb, "fetched .* directly from peer")],
        }
        assert not any("by sync" in l for _, l in log_lines(a, ta, "by sync") + log_lines(b, tb, "by sync")), "W1 used CasSync"

        # Peer bump.
        build("bar1", tag)
        build("use1", tag)
        build("bar2", tag)
        time.sleep(3)
        reset_links(home); reset_links(a)
        ta, tb = clock(a), clock(b)
        out, wall = build("use2", tag)
        lines = log_lines(a, ta, "fetched .* directly from peer")
        assert len(lines) >= 1, lines
        ts, line = lines[0]
        p = phases(line)
        fetch_start = ts - p.get("totalMs", 0) / 1000
        start = builder_start(out)
        used_sync = "by sync" in line
        assert used_sync == (mode == "sync"), line
        r["peerBump"] = {
            "wallS": round(wall, 2),
            "abWire": wire(a, [b]),
            "homeWire": wire(home, [a, b]),
            "fetch": p,
            "line": line,
            "sender": [l for _, l in log_lines(b, tb, "CasSync: |no delta")][:20],
            "asker": [l for _, l in log_lines(a, ta, "deltas asked")],
            "ttfbMs": round((start - fetch_start) * 1000, 1),
            "fetchEndToStartMs": round((start - ts) * 1000, 1),
        }

        # Stage bump.
        s1 = sources(tag, "1.0")
        build("suse1", tag, f"--argstr srcs1 '{s1}'")
        s2 = sources(tag, "1.1")
        time.sleep(3)
        reset_links(home); reset_links(a)
        th = clock(home)
        out, wall = build("suse2", tag, f"--argstr srcs2 '{s2}'")
        st = [l for _, l in log_lines(home, th, "staged .* paths to|staging to")]
        start = builder_start(out)
        r["stageBump"] = {
            "wallS": round(wall, 2),
            "homeAWire": wire(home, [a]),
            "lines": st,
            "phases": [phases(l) for l in st],
        }
        assert any("by CasStage" in l for l in st) == (mode == "sync"), st
        results.append(r)
        print(tag, json.dumps(r, indent=1))

    count_links(home, [a, b])
    count_links(a, [b])

    for mode in ["sync", "nosync"]:
        if mode == "nosync":
            for m in (home, a, b):
                m.succeed("systemctl set-environment EKABUILD_TEST_NO_CAS_SYNC=1", "systemctl restart ekabuild.service")
            wait_peers(home, [a, b])
            home.wait_for_unit("ekabuild.service")
            time.sleep(5)
        for rate in RATES:
            for rtt in RTTS:
                with subtest(f"{mode} {rate} {rtt} ms"):
                    run_point(mode, rate, rtt)

    with subtest("CasSync moves no more than the complete sequence on a bump (concern 301)"):
        for s in [r for r in results if r["mode"] == "sync"]:
            n = next(r for r in results if r["mode"] == "nosync" and r["rate"] == s["rate"] and r["rttMs"] == s["rttMs"])
            sw, nw = s["peerBump"]["abWire"], n["peerBump"]["abWire"]
            assert sw <= 1.2 * nw, f"{s['rate']} {s['rttMs']} ms: CasSync {sw} B on the A-B link, the complete sequence {nw} B"

    with subtest("signed imports only; the home store verifies"):
        i = imports(home, 1)
        assert i["unchecked"] == 0 and i["rejected"] == 0, i
        out = home.succeed(eka("nix-store --verify --check-contents 2>&1"))
        assert "error" not in out.lower(), out

    save_results("latency", results)
    import os
    d = os.environ.get("out") or os.getcwd()
    with open(f"{d}/latency.md", "w") as f:
        f.write("| mode | rate | RTT ms | W1 wall s | bump fetch ms | bump wire B | bump job wall s | stage job wall s | stage wire B |\n|---|---|---|---|---|---|---|---|---|\n")
        for r in results:
            pb, sb = r["peerBump"], r["stageBump"]
            f.write(f"| {r['mode']} | {r['rate']} | {r['rttMs']} | {r['w1']['wallS']} | {pb['fetch'].get('totalMs')} | {pb['abWire']} | {pb['wallS']} | {sb['wallS']} | {sb['homeAWire']} |\n")
  '';
}
