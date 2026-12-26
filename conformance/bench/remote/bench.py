# The M5 exit benchmark driver (test script of bench.nix). Globals from
# the test driver: start_all, home, builder1, builder2, subtest; from
# remote-lib.nix: json, time, must, status, seed_home, wait_for_ssh;
# BENCH (config).
# fmt: off
import os
import statistics

OUT = os.environ.get("out") or os.getcwd()
os.makedirs(OUT, exist_ok=True)
EKA_URI = BENCH["ekaUri"]
ROOT = BENCH["root"]
SHAPE = BENCH["shape"]
BUILDERS = [builder1, builder2]

# D1 (docs/m5-design.md §1.3): speed-up (C++ wall / ekabuildd wall) and
# home-link byte reduction (C++ bytes / ekabuildd bytes) required.
THRESHOLDS = {
    "w1": {"speedup": 1.3, "bytes": 2.0},
    "w2": {"speedup": 1.3},
    "w3": {"speedup": 1.2},
    # No regression: ekabuildd at most 1.05x the C++ time.
    "w4": {"speedup": 1 / 1.05},
}


def env(system):
    return "" if system == "cpp" else f"export NIX_REMOTE='{EKA_URI}';"


def link_bytes():
    rx, tx = home.succeed(
        "cat /sys/class/net/eth1/statistics/rx_bytes /sys/class/net/eth1/statistics/tx_bytes"
    ).split()
    return int(rx) + int(tx)


def add_blob(system, name, mib, directory=False):
    """A home-only input of `mib` MiB of random bytes (a file, or a
    directory with `data`), added to the store under test."""
    path = f"/tmp/bench-in/{name}"
    home.succeed("mkdir -p /tmp/bench-in")
    target = f"{path}/data" if directory else path
    if directory:
        home.succeed(f"mkdir -p {path}")
    home.succeed(f"head -c {int(mib * 1048576)} /dev/urandom > {target}")
    p = must(home, f"{env(system)} nix-store --add {path}").strip()
    home.succeed(f"rm -rf {path}")
    return p


def nix_args(d):
    out = []
    for k, v in d.items():
        if isinstance(v, list):
            out.append(f"--arg {k} '[ {' '.join(v)} ]'")
        elif isinstance(v, int):
            out.append(f"--arg {k} {v}")
        else:
            out.append(f"--argstr {k} {v}")
    return " ".join(out)


def set_keep_all(on):
    d = "/run/systemd/system/ekabuild.service.d"
    if on:
        home.succeed(
            f"mkdir -p {d}",
            f"printf '[Service]\\nEnvironment=\"NIX_CONFIG=keep-intermediates = all\"\\n' > {d}/bench.conf",
        )
    else:
        home.succeed(f"rm -f {d}/bench.conf")
    home.succeed("systemctl daemon-reload")


def restart_eka():
    home.succeed("systemctl restart ekabuild.service")
    home.wait_until_succeeds(f"{env('eka')} nix-store -q --hash {BENCH['busybox']}", timeout=60)


def cleanup(system, salt):
    """Fresh stores for the next run: every path of this run (its names
    carry the salt) is deleted on the builders and at home."""
    if system != "cpp":
        restart_eka()
        home.succeed(f"{env(system)} nix-store --gc > /dev/null 2>&1")
    else:
        home.succeed(
            f"ls /nix/store | grep -e '-{salt}' | sed 's|^|/nix/store/|' "
            "| xargs -r nix-store --delete --ignore-liveness > /dev/null 2>&1 || true"
        )
    for b in BUILDERS:
        b.succeed(
            f"ls /nix/store | grep -e '-{salt}' | sed 's|^|/nix/store/|' "
            "| xargs -r nix-store --delete --ignore-liveness > /dev/null 2>&1 || true"
        )


def place_lines(since):
    # ekabuildd's stderr (bench.nix); emptied after each run.
    out = home.succeed("grep -a 'place ' /var/log/ekabuildd.log || true")
    home.succeed(": > /var/log/ekabuildd.log")
    return out


def one_run(rnd, system):
    """W1..W4 on `system`, cold. Returns a list of run records."""
    salt = f"{rnd}{1 if system == 'cpp' else 2 if system == 'eka' else 3}0"
    keep_all = system == "eka-keepall"
    if system != "cpp":
        set_keep_all(keep_all)
        restart_eka()
    since = int(float(home.succeed("date +%s.%N")))
    inputs = {
        "toolchain": add_blob(system, f"toolchain-{salt}", BENCH["toolchainMiB"], directory=True),
        "src1": add_blob(system, f"src1-{salt}", 0.01),
        "src2": add_blob(system, f"src2-{salt}", 0.01),
        "big": [add_blob(system, f"big{i}-{salt}", BENCH["bigMiB"] / 4) for i in range(4)],
    }
    args = nix_args({"busybox": BENCH["busybox"], "salt": salt, **inputs, **SHAPE})
    records = []
    for w in BENCH["workloads"]:
        cmd = (f"{env(system)} nix-build --no-out-link /etc/bench/workloads.nix -A {w} {args} "
               f"--builders @/etc/bench/machines --max-jobs 2")
        b0 = link_bytes()
        t0 = time.monotonic()
        must(home, cmd)
        dt = time.monotonic() - t0
        nbytes = link_bytes() - b0
        rec = {"round": rnd, "system": system, "workload": w, "seconds": dt, "homeBytes": nbytes}
        if system != "cpp":
            time.sleep(2.5)  # the status file is rewritten every 2 s
            st = status(home)
            rec["imports"] = st["imports"]
            rec["machines"] = [
                {"uri": m["uri"], "transfer": m["transfer"], "stats": m["stats"]} for m in st["machines"]
            ]
        print(json.dumps(rec))
        with open(f"{OUT}/runs.jsonl", "a") as f:
            f.write(json.dumps(rec) + "\n")
        records.append(rec)
    if system != "cpp":
        with open(f"{OUT}/place.log", "a") as f:
            f.write(f"# round {rnd} {system}\n" + place_lines(since))
        if keep_all:
            set_keep_all(False)
    cleanup(system, salt)
    return records


start_all()
for m in [home, *BUILDERS]:
    m.wait_for_unit("multi-user.target")
    m.wait_for_unit("bench-shape.service")
seed_home(home)
wait_for_ssh(home, BUILDERS)
home.succeed(f"ln -sfn {BENCH['busybox']} {ROOT}/nix/var/nix/gcroots/bench-busybox")
print(home.succeed("tc qdisc show dev eth1"))
print(home.succeed("ping -c 3 builder1"))
print(home.succeed("nix --version"), builder1.succeed("nix --version"))

runs = []
for rnd in range(1, BENCH["rounds"] + 1):
    order = BENCH["systems"] if rnd % 2 else list(reversed(BENCH["systems"]))
    for system in order:
        with subtest(f"round {rnd}: {system}"):
            runs += one_run(rnd, system)


def summary(xs):
    return {"median": statistics.median(xs), "min": min(xs), "max": max(xs), "n": len(xs)}


report = {"config": BENCH, "workloads": {}}
for w in BENCH["workloads"]:
    entry = {}
    for system in BENCH["systems"]:
        rs = [r for r in runs if r["workload"] == w and r["system"] == system]
        if rs:
            entry[system] = {
                "seconds": summary([r["seconds"] for r in rs]),
                "homeBytes": summary([r["homeBytes"] for r in rs]),
            }
    if "cpp" in entry and "eka" in entry:
        speedup = entry["cpp"]["seconds"]["median"] / entry["eka"]["seconds"]["median"]
        byte_ratio = entry["cpp"]["homeBytes"]["median"] / max(1, entry["eka"]["homeBytes"]["median"])
        t = THRESHOLDS.get(w, {})
        entry["speedup"] = speedup
        entry["byteRatio"] = byte_ratio
        entry["pass"] = speedup >= t.get("speedup", 0) and byte_ratio >= t.get("bytes", 0)
    report["workloads"][w] = entry
unchecked = sum(r["imports"]["unchecked"] for r in runs if "imports" in r)
report["uncheckedImports"] = unchecked
report["pass"] = unchecked == 0 and all(e.get("pass", False) for e in report["workloads"].values())

with open(f"{OUT}/report.json", "w") as f:
    json.dump(report, f, indent=2)

lines = ["| Workload | C++ median s (min–max) | ekabuildd median s (min–max) | speed-up | C++ MB | ekabuildd MB | bytes ratio | target | pass |",
         "|---|---|---|---|---|---|---|---|---|"]
for w, e in report["workloads"].items():
    if "speedup" not in e:
        continue
    c, k = e["cpp"], e["eka"]
    t = THRESHOLDS.get(w, {})
    target = f"≥{t['speedup']:.2f}×" + (f", bytes ≥{t['bytes']:.0f}×" if "bytes" in t else "")
    lines.append(
        f"| {w} | {c['seconds']['median']:.1f} ({c['seconds']['min']:.1f}–{c['seconds']['max']:.1f}) "
        f"| {k['seconds']['median']:.1f} ({k['seconds']['min']:.1f}–{k['seconds']['max']:.1f}) "
        f"| {e['speedup']:.2f}× | {c['homeBytes']['median'] / 1e6:.0f} | {k['homeBytes']['median'] / 1e6:.0f} "
        f"| {e['byteRatio']:.1f}× | {target} | {'yes' if e['pass'] else 'NO'} |")
lines.append(f"\nUnchecked imports (all ekabuildd runs): {unchecked}")
md = "\n".join(lines)
print(md)
with open(f"{OUT}/report.md", "w") as f:
    f.write(md + "\n")
