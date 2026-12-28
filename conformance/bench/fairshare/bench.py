# `bench-fairshare` driver (test script of bench.nix). Globals from the
# test driver and peer-lib.nix: start_all, subtest, json, time, must,
# status, ip, PORT, eka; BENCH (config), BUILDERS, ORCHS.
# fmt: off
import os
import statistics

OUT = os.environ.get("out") or os.getcwd()
os.makedirs(OUT, exist_ok=True)
IDS = BENCH["ids"]
BB = BENCH["busybox"]
ROOT = BENCH["root"]
N = BENCH["jobs"]
SLOTS = BENCH["slots"] * len(BUILDERS)

# name, orchestrators: (node, weight, max-jobs per builder, fan-out jobs, chains)
SCENARIOS = [
    {"name": "S1", "title": "two fan-outs, weights 2:1",
     "orchs": [("o1", 2, 4, N, 0), ("o2", 1, 4, N, 0)]},
    {"name": "S2", "title": "two fan-outs, weights 1:1, 8 vs 2 outstanding per builder",
     "orchs": [("o1", 1, 8, N, 0), ("o2", 1, 2, N, 0)]},
    {"name": "S3", "title": "one orchestrator: two 3-stage pipelines and a fan-out",
     "orchs": [("o1", 1, 4, N, 2)]},
]
MODES = ["off", "on"]


def write_conf(m, text):
    m.succeed(f"cat > /run/bench/extra.conf <<'EOF'\n{text}EOF")


def configure(scen, mode):
    """Restart builders and orchestrators with this scenario's settings."""
    shares = " ".join(f"{IDS[o[0]]}={o[1]}" for o in scen["orchs"])
    for b in BUILDERS:
        write_conf(b, f"peer-reservations = {mode}\npeer-share = {shares}\n")
        b.succeed(": > /var/log/ekabuildd.log", "systemctl restart ekabuild.service")
    for b in BUILDERS:
        b.wait_until_succeeds(f"ss -uln | grep -q ':{PORT} '")
    jobs = {o[0]: o[2] for o in scen["orchs"]}
    for name, m in ORCHS.items():
        lines = " ; ".join(
            f"ekabuild://{IDS[b.name]}?addr={ip(b)}:{PORT} x86_64-linux - {jobs.get(name, 4)} 1 - -"
            for b in BUILDERS)
        write_conf(m, f"peer-reservations = {mode}\nbuilders = {lines}\n")
        m.succeed(": > /var/log/ekabuildd.log", "systemctl restart ekabuild.service")
    for m in ORCHS.values():
        m.wait_until_succeeds(eka(f"nix-store -q --hash {BB}"), timeout=60)


def clocks():
    """Per builder boot id: (epoch - uptime) offset, and skew against o1's
    clock (o1 before/after bracket, seconds)."""
    out = {}
    for b in BUILDERS:
        t0 = float(o1.succeed("date +%s.%N"))
        boot, up, now = b.succeed(
            "cat /proc/sys/kernel/random/boot_id; cut -d' ' -f1 /proc/uptime; date +%s.%N").split()
        t1 = float(o1.succeed("date +%s.%N"))
        out[boot] = {"builder": b.name, "offset": float(now) - float(up),
                     "skew": float(now) - (t0 + t1) / 2, "bracket": t1 - t0}
    return out


def launch(m, node, salt, fan, chains, go_ns):
    d = f"/tmp/run-{salt}"
    script = f"""d={d}; mkdir -p $d
while [ $(date +%s%N) -lt {go_ns} ]; do sleep 0.01; done
date +%s.%N > $d/start
NIX_REMOTE='{BENCH['ekaUri']}' nix-build --no-out-link /etc/bench/jobs.nix \\
  --argstr busybox {BB} --argstr orch {node} --argstr salt {salt} --arg n {fan} --arg chains {chains} \\
  > $d/outs 2> $d/err
echo $? > $d/rc
date +%s.%N > $d/end
"""
    m.succeed(f"cat > /tmp/run-{salt}.sh <<'EOF'\n{script}EOF")
    m.succeed(f"systemd-run --no-block --collect --unit=bench-{salt} --setenv=PATH=$PATH bash /tmp/run-{salt}.sh")


def counters(b):
    """The builder's last reservation counters (cumulative since its start)."""
    line = b.succeed("grep -a 'reservations: ' /var/log/ekabuildd.log | tail -n1 || true").strip()
    if not line:
        return None
    import re
    mm = re.search(r"(\d+) reserved, (\d+) granted, (\d+) bound, (\d+) cancelled, (\d+) expired", line)
    if not mm:
        return None
    return dict(zip(["reserved", "granted", "bound", "cancelled", "expired"], map(int, mm.groups())))


def integrate(intervals, lo, hi):
    """Slot-seconds of `intervals` [(s, e)] inside [lo, hi]."""
    return sum(max(0.0, min(e, hi) - max(s, lo)) for s, e in intervals)


def idle(intervals, lo, hi, slots):
    """Slot-seconds idle in [lo, hi] (slots - running, clipped at 0)."""
    ev = sorted([(s, 1) for s, _ in intervals] + [(e, -1) for _, e in intervals])
    run, t, tot = 0, lo, 0.0
    for x, d in ev:
        x2 = min(max(x, lo), hi)
        tot += max(0, slots - run) * (x2 - t)
        t = x2
        run += d
    tot += max(0, slots - run) * (hi - t)
    return tot


def pct(xs, p):
    xs = sorted(xs)
    return xs[min(len(xs) - 1, int(round(p * (len(xs) - 1))))]


def one_run(rnd, scen, mode):
    configure(scen, mode)
    clk = clocks()
    go = int(o1.succeed("date +%s%N")) + 3_000_000_000
    salts = {}
    for node, _w, _j, fan, chains in scen["orchs"]:
        salt = f"{scen['name'].lower()}{mode}{rnd}"
        salts[node] = salt
        launch(ORCHS[node], node, salt, fan, chains, go)
    rec = {"round": rnd, "scenario": scen["name"], "mode": mode, "slots": SLOTS,
           "builders": [b.name for b in BUILDERS], "clocks": clk, "orchs": {}}
    jobs = []
    for node, w, mj, fan, chains in scen["orchs"]:
        m, d = ORCHS[node], f"/tmp/run-{salts[node]}"
        m.wait_until_succeeds(f"test -e {d}/end", timeout=3600)
        rc = int(m.succeed(f"cat {d}/rc"))
        if rc != 0:
            print(m.succeed(f"tail -n 40 {d}/err"))
            raise Exception(f"{node}: nix-build failed ({rc})")
        start, end = (float(m.succeed(f"cat {d}/{f}")) for f in ("start", "end"))
        lines = m.succeed(f"sed 's|^|{ROOT}|' {d}/outs | xargs cat").splitlines()
        own = []
        for ln in lines:
            o, job, boot, u, v = ln.split()
            off = clk[boot]["offset"] - clk[boot]["skew"]  # onto o1's clock
            own.append({"orch": o, "job": job, "builder": clk[boot]["builder"],
                        "start": float(u) + off, "end": float(v) + off})
        jobs += own
        lat = [j["end"] - start for j in own]
        rec["orchs"][node] = {
            "weight": w, "maxJobs": mj, "jobs": len(own), "submitted": start,
            "makespan": end - start,
            "latencyMean": statistics.mean(lat), "latencyP95": pct(lat, 0.95),
            "perBuilder": {b.name: sum(1 for j in own if j["builder"] == b.name) for b in BUILDERS},
        }
    first = min(j["start"] for j in jobs)
    last_start = max(j["start"] for j in jobs)
    t_sub = min(o["submitted"] for o in rec["orchs"].values())
    t_end = max(j["end"] for j in jobs)
    allint = [(j["start"], j["end"]) for j in jobs]
    rec["span"] = t_end - t_sub
    rec["throughputPerMin"] = len(jobs) / rec["span"] * 60
    rec["utilisation"] = integrate(allint, t_sub, t_end) / (SLOTS * rec["span"])
    # Idle slot-seconds while some job had been requested and not started.
    rec["idleWhileWaiting"] = idle(allint, first, last_start, SLOTS)
    nodes = [o[0] for o in scen["orchs"]]
    if len(nodes) > 1:
        # Saturation: every orchestrator still has a requested job that
        # has not started (from the last first start to the first last start).
        lo = max(min(j["start"] for j in jobs if j["orch"] == n) for n in nodes)
        hi = min(max(j["start"] for j in jobs if j["orch"] == n) for n in nodes)
        ss = {n: integrate([(j["start"], j["end"]) for j in jobs if j["orch"] == n], lo, hi) for n in nodes}
        tot = sum(ss.values()) or 1.0
        wsum = sum(o[1] for o in scen["orchs"])
        shares = {n: ss[n] / tot for n in nodes}
        targets = {o[0]: o[1] / wsum for o in scen["orchs"]}
        x = [shares[n] / targets[n] for n in nodes]
        rec["saturated"] = hi - lo
        # Idle slot-seconds while every orchestrator still had unstarted
        # jobs (each keeps up to its max-jobs outstanding, together more
        # than the slots: the builder's queue was non-empty, the design's
        # metric).
        rec["idleSaturated"] = idle(allint, lo, hi, SLOTS)
        rec["shares"] = shares
        rec["targets"] = targets
        rec["maxDev"] = max(abs(v - 1) for v in x)
        rec["jain"] = sum(x) ** 2 / (len(x) * sum(v * v for v in x))
    rec["jobs"] = [[j["orch"], j["builder"], round(j["start"] - t_sub, 3), round(j["end"] - t_sub, 3)] for j in jobs]
    cs = [counters(b) for b in BUILDERS]
    if mode == "on" and all(cs):
        tot = {k: sum(c[k] for c in cs) for k in cs[0]}
        rec["reservations"] = tot
        rec["churn"] = tot["cancelled"] / max(1, tot["bound"])
    print(json.dumps(rec))
    with open(f"{OUT}/runs.jsonl", "a") as f:
        f.write(json.dumps(rec) + "\n")
    return rec


start_all()
for m in [*ORCHS.values(), *BUILDERS]:
    m.wait_for_unit("multi-user.target")
    m.wait_for_unit("bench-shape.service")
for m in ORCHS.values():
    seed_home(m)
for b in BUILDERS:
    b.wait_for_unit("ekabuild.service")
print(o1.succeed(f"ping -c 3 {BUILDERS[0].name}"))

# Warm-up: busybox staged on every builder, by each orchestrator.
with subtest("warm-up"):
    configure(SCENARIOS[0], "off")
    for node, m in ORCHS.items():
        must(m, eka(f"nix-build --no-out-link /etc/bench/jobs.nix --argstr busybox {BB} "
                    f"--argstr orch {node} --argstr salt warm --arg n {4 * len(BUILDERS)} --arg lo 0 --arg hi 0"))

runs = []
for rnd in range(1, BENCH["rounds"] + 1):
    for scen in SCENARIOS:
        order = MODES if rnd % 2 else list(reversed(MODES))
        for mode in order:
            with subtest(f"round {rnd}: {scen['name']} {mode}"):
                runs.append(one_run(rnd, scen, mode))


def med(xs):
    xs = [x for x in xs if x is not None]
    return statistics.median(xs) if xs else None


def rng(xs):
    return (min(xs), max(xs)) if xs else None


report = {"config": BENCH, "slots": SLOTS, "scenarios": {}}
for scen in SCENARIOS:
    e = {"title": scen["title"], "orchs": scen["orchs"]}
    for mode in MODES:
        rs = [r for r in runs if r["scenario"] == scen["name"] and r["mode"] == mode]
        nodes = [o[0] for o in scen["orchs"]]
        e[mode] = {
            "n": len(rs),
            "maxDev": med([r.get("maxDev") for r in rs]),
            "maxDevRange": rng([r["maxDev"] for r in rs if "maxDev" in r]),
            "jain": med([r.get("jain") for r in rs]),
            "shares": {n: med([r["shares"][n] for r in rs if "shares" in r]) for n in nodes},
            "makespan": {n: med([r["orchs"][n]["makespan"] for r in rs]) for n in nodes},
            "makespanRange": {n: rng([r["orchs"][n]["makespan"] for r in rs]) for n in nodes},
            "latencyMean": {n: med([r["orchs"][n]["latencyMean"] for r in rs]) for n in nodes},
            "latencyP95": {n: med([r["orchs"][n]["latencyP95"] for r in rs]) for n in nodes},
            "throughputPerMin": med([r["throughputPerMin"] for r in rs]),
            "utilisation": med([r["utilisation"] for r in rs]),
            "idleWhileWaiting": med([r["idleWhileWaiting"] for r in rs]),
            "idleSaturated": med([r.get("idleSaturated") for r in rs]),
            "churn": med([r.get("churn") for r in rs]),
            "churnMax": max([r["churn"] for r in rs if "churn" in r], default=None),
        }
    report["scenarios"][scen["name"]] = e

# Exit (docs/m7-design.md §5.2).
multi = [s for s in SCENARIOS if len(s["orchs"]) > 1]
sc = report["scenarios"]
report["exit"] = {
    "sharesWithin10pct": all(sc[s["name"]]["on"]["maxDev"] <= 0.10 for s in multi),
    "fifoMeasurablyNot": any(sc[s["name"]]["off"]["maxDev"] > 0.10 for s in multi),
    "soloNoRegression": all(
        sc[s["name"]]["on"]["makespan"]["o1"] <= sc[s["name"]]["off"]["makespan"]["o1"] * 1.05
        for s in SCENARIOS if len(s["orchs"]) == 1),
    "idleNotAboveFifo": all(
        sc[s["name"]]["on"]["idleSaturated"] <= sc[s["name"]]["off"]["idleSaturated"] * 1.05 + 1.0
        for s in multi),
    "churnAtMostOne": all((sc[s["name"]]["on"]["churnMax"] or 0) <= 1.0 for s in SCENARIOS),
}
with open(f"{OUT}/report.json", "w") as f:
    json.dump(report, f, indent=2)


def f1(x, p=1):
    return "–" if x is None else f"{x:.{p}f}"


md = [f"{len(BUILDERS)} builder(s) x {BENCH['slots']} slots; {N} fan-out jobs per orchestrator; "
      f"{BENCH['rounds']} rounds; medians (range)\n"]
for scen in SCENARIOS:
    e = sc[scen["name"]]
    md.append(f"### {scen['name']}: {scen['title']}\n")
    md.append("| mode | shares (target) | max dev | Jain | makespans s | latency mean / p95 s | jobs/min | util | idle slot-s (saturated / any waiting) | churn |")
    md.append("|---|---|---|---|---|---|---|---|---|---|")
    wsum = sum(o[1] for o in scen["orchs"])
    for mode in MODES:
        x = e[mode]
        nodes = [o[0] for o in scen["orchs"]]
        shares = ", ".join(f"{n} {f1(x['shares'][n], 3)} ({o[1] / wsum:.3f})" for n, o in zip(nodes, scen["orchs"]))
        dr = x["maxDevRange"]
        dev = "–" if x["maxDev"] is None else f"{x['maxDev'] * 100:.1f}% ({dr[0] * 100:.1f}–{dr[1] * 100:.1f})"
        mk = " / ".join(
            f"{f1(x['makespan'][n])} ({f1(x['makespanRange'][n][0])}–{f1(x['makespanRange'][n][1])})" for n in nodes)
        lat = " / ".join(f"{f1(x['latencyMean'][n])}, {f1(x['latencyP95'][n])}" for n in nodes)
        md.append(f"| {mode} | {shares if len(nodes) > 1 else '–'} | {dev} | {f1(x['jain'], 4)} | {mk} | {lat} "
                  f"| {f1(x['throughputPerMin'])} | {f1(x['utilisation'], 3)} | {f1(x['idleSaturated'])} / {f1(x['idleWhileWaiting'])} "
                  f"| {f1(x['churn'], 3)} |")
    md.append("")
md.append("Exit: " + ", ".join(f"{k} {v}" for k, v in report["exit"].items()))
text = "\n".join(md)
print(text)
with open(f"{OUT}/report.md", "w") as f:
    f.write(text + "\n")
