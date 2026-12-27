#!/usr/bin/env python3
"""In-VM helper of the soak test (docs/m7-design.md §3.3, nix/tests/soak.nix).

    vmtool.py sample --out FILE [--interval S]   metrics, one JSON line per S
    vmtool.py once                               one metrics sample on stdout
    vmtool.py probe [--n N]                      op latency percentiles (JSON)
    vmtool.py light-check                        cheap invariants (JSON)

Configuration comes from the environment the soak module sets: SOAK_ROOT
(the relocated store's root, e.g. /ekabuild-root), SOAK_SOCKET (the daemon
socket), SOAK_PROBE_PATH (a valid path to query), NIX_BIN.
"""
import json
import os
import sqlite3
import subprocess
import sys
import time

ROOT = os.environ.get("SOAK_ROOT", "/ekabuild-root")
STATE = f"{ROOT}/nix/var/nix/ekabuild"
STORE = f"{ROOT}/nix/store"
DB = f"{STATE}/db/ekabuild.sqlite"
SOCKET = os.environ.get("SOAK_SOCKET", "/run/ekabuild/socket")
NIX_REMOTE = f"unix://{SOCKET}?root={ROOT}"
NIX_BIN = os.environ.get("NIX_BIN", "/run/current-system/sw/bin")


def size(p):
    try:
        return os.stat(p).st_size
    except OSError:
        return 0


def daemon_pid():
    out = subprocess.run(
        ["systemctl", "show", "-p", "MainPID", "--value", "ekabuild.service"],
        capture_output=True, text=True).stdout.strip()
    return int(out) if out.isdigit() and int(out) > 0 else None


def proc_status(pid):
    r = {}
    try:
        with open(f"/proc/{pid}/status") as f:
            for line in f:
                k, _, v = line.partition(":")
                if k in ("VmRSS", "VmHWM", "Threads", "VmSize"):
                    r[k] = int(v.split()[0])
        r["fds"] = len(os.listdir(f"/proc/{pid}/fd"))
        with open(f"/proc/{pid}/stat") as f:
            start_ticks = int(f.read().rsplit(")", 1)[1].split()[19])
        with open("/proc/uptime") as f:
            up = float(f.read().split()[0])
        r["uptime_s"] = round(up - start_ticks / os.sysconf("SC_CLK_TCK"), 1)
    except (OSError, ValueError, IndexError):
        pass
    return r


def db_counts():
    r = {}
    try:
        c = sqlite3.connect(f"file:{DB}?mode=ro", uri=True, timeout=10)
        try:
            for state, n in c.execute("select state, count(*) from paths group by state"):
                r[{0: "paths_cas_only", 1: "paths_valid", 2: "paths_pending"}.get(state, f"paths_{state}")] = n
            r["cold_paths"] = c.execute("select count(*) from cold_paths").fetchone()[0]
            r["objects"] = c.execute("select count(*) from objects").fetchone()[0]
            # Write-behind backlog (concern 203): adds not yet synced.
            r["unsynced_paths"] = c.execute("select count(*) from unsynced_paths").fetchone()[0]
        finally:
            c.close()
    except sqlite3.Error as e:
        r["db_error"] = str(e)
    return r


def status_line(rel):
    try:
        with open(f"{STATE}/{rel}") as f:
            return f.read().strip()
    except OSError:
        return None


def sample():
    s = {"t": round(time.time(), 1)}
    pid = daemon_pid()
    s["pid"] = pid
    if pid:
        st = proc_status(pid)
        s.update({
            "rss_kib": st.get("VmRSS"), "hwm_kib": st.get("VmHWM"),
            "vsz_kib": st.get("VmSize"), "threads": st.get("Threads"),
            "fds": st.get("fds"), "daemon_uptime_s": st.get("uptime_s"),
        })
    s["db_bytes"] = size(DB)
    s["wal_bytes"] = size(DB + "-wal")
    packs = f"{STATE}/cas/packs"
    try:
        names = os.listdir(packs)
        s["packs"] = len(names)
        s["pack_bytes"] = sum(size(f"{packs}/{n}") for n in names)
    except OSError:
        pass
    try:
        s["staging_entries"] = len(os.listdir(f"{STATE}/cas/staging"))
    except OSError:
        pass
    try:
        s["store_entries"] = len(os.listdir(STORE))
    except OSError:
        pass
    try:
        v = os.statvfs(ROOT)
        s["fs_bytes"] = v.f_blocks * v.f_frsize
        s["free_bytes"] = v.f_bavail * v.f_frsize
    except OSError:
        pass
    s.update(db_counts())
    s["cas_substitution"] = status_line("cas/substitution")
    s["last_compaction"] = status_line("cas/last-compaction")
    with open("/proc/loadavg") as f:
        s["load1"] = float(f.read().split()[0])
    with open("/proc/meminfo") as f:
        for line in f:
            if line.startswith("MemAvailable:"):
                s["mem_available_kib"] = int(line.split()[1])
    return s


def cmd_sample(args):
    out = args[args.index("--out") + 1]
    interval = float(args[args.index("--interval") + 1]) if "--interval" in args else 60
    while True:
        line = json.dumps(sample())
        with open(out, "a") as f:
            f.write(line + "\n")
            f.flush()
            os.fsync(f.fileno())
        time.sleep(interval)


def run_timed(cmd, env):
    t0 = time.monotonic()
    p = subprocess.run(cmd, env=env, capture_output=True, text=True)
    return (time.monotonic() - t0) * 1000, p.returncode


def pct(xs, q):
    if not xs:
        return None
    xs = sorted(xs)
    return round(xs[min(len(xs) - 1, int(q * len(xs)))], 2)


def cmd_probe(args):
    n = int(args[args.index("--n") + 1]) if "--n" in args else 40
    env = dict(os.environ, NIX_REMOTE=NIX_REMOTE)
    probe_path = os.environ.get("SOAK_PROBE_PATH", "")
    work = "/tmp/soak-probe"
    os.makedirs(work, exist_ok=True)
    ops = {
        # QueryPathInfo (+ handshake), the cheapest round trip.
        "path_info": lambda i: [f"{NIX_BIN}/nix-store", "-q", "--hash", probe_path],
        # IsValidPath on a path that is not there.
        "is_valid_missing": lambda i: [f"{NIX_BIN}/nix-store", "--check-validity",
                                      "/nix/store/00000000000000000000000000000000-soak-probe"],
        # AddToStore of a small new file (eval-shaped: builtins.toFile).
        "add_small": lambda i: [f"{NIX_BIN}/nix-store", "--add", f"{work}/f{i}"],
    }
    res = {}
    stamp = f"{time.time()}"
    for name, mk in ops.items():
        times, errors = [], 0
        for i in range(n):
            if name == "add_small":
                with open(f"{work}/f{i}", "w") as f:
                    f.write(f"soak probe {stamp} {i}\n")
            ms, rc = run_timed(mk(i), env)
            # --check-validity of a missing path exits 1 by design.
            ok = rc == (1 if name == "is_valid_missing" else 0)
            if ok:
                times.append(ms)
            else:
                errors += 1
        res[name] = {"n": n, "errors": errors, "p50_ms": pct(times, 0.5),
                     "p90_ms": pct(times, 0.9), "p99_ms": pct(times, 0.99),
                     "max_ms": round(max(times), 2) if times else None}
    print(json.dumps(res))


def cmd_light_check(_args):
    """Valid paths that are not on disk, valid paths without CAS content,
    pending registrations, and the store dir's names nobody registered."""
    r = {}
    try:
        c = sqlite3.connect(f"file:{DB}?mode=ro", uri=True, timeout=30)
        try:
            valid = [n for (n,) in c.execute("select base_name from paths where state = 1")]
            r["valid"] = len(valid)
            r["valid_without_cas_root"] = c.execute(
                "select count(*) from paths where state = 1 and root_kind is null").fetchone()[0]
            r["pending"] = c.execute("select count(*) from paths where state = 2").fetchone()[0]
        finally:
            c.close()
    except sqlite3.Error as e:
        print(json.dumps({"error": f"sqlite: {e}"}))
        return
    on_disk = set(os.listdir(STORE))
    missing = [n for n in valid if n not in on_disk]
    r["valid_not_on_disk"] = missing[:20]
    r["valid_not_on_disk_count"] = len(missing)
    vs = set(valid)
    r["unregistered_entries"] = sorted(
        n for n in on_disk if n not in vs and not n.startswith((".", "tmp-ekabuild-")) and not n.endswith(".lock")
    )[:20]
    print(json.dumps(r))


def main():
    cmd, args = sys.argv[1], sys.argv[2:]
    if cmd == "sample":
        cmd_sample(args)
    elif cmd == "once":
        print(json.dumps(sample()))
    elif cmd == "probe":
        cmd_probe(args)
    elif cmd == "light-check":
        cmd_light_check(args)
    else:
        sys.exit(f"unknown command {cmd}")


if __name__ == "__main__":
    main()
