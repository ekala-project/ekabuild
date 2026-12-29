# The soak driver (docs/m7-design.md §3.3; the test script of
# nix/tests/soak.nix). Globals from the test driver: home, cache, subtest;
# SOAK (config from soak.nix).
#
# Runs cycles until the deadline. Each cycle:
#   1. substitutes the next generation (rotating; wrapping around is a
#      rollback to a generation whose paths went to the cold tier);
#   2. builds the workload (root and an untrusted user; a failing build);
#   3. evaluates a nixpkgs attribute through the daemon, as root or as the
#      untrusted user, and floods small adds;
#   4. unroots the previous generation and collects garbage (auto-GC with a
#      tight `min-free` runs on its own during 1-3);
#   5. measures op latency;
#   6. when a fault is due: restart, SIGKILL or a power cut (QEMU
#      `system_reset`), idle or in the middle of a substitution or build;
#      the interrupted operation is then rerun and must succeed;
#   7. checks the invariants: light every cycle (valid paths on disk and in
#      the CAS, `nix-store --verify`), deep when due (`nix-store --verify
#      --check-contents` and `ekabuild-store-check check` on the stopped
#      daemon's state).
# Records: $out/cycles.jsonl (one line per cycle, written at once),
# $out/metrics.jsonl (the in-VM sampler's lines), $out/summary.json and
# $out/report.md (conformance/soak/report.py at the end), $out/failure.txt
# on an invariant violation (the run stops there).
#
# Duration and pacing come from the environment at run time, so the same
# driver serves a short validation run and the 7-day run:
#   SOAK_HOURS (default SOAK["hours"]), SOAK_FAULT_INTERVAL_MIN,
#   SOAK_DEEP_CHECK_INTERVAL_MIN, SOAK_SEED, out (the results directory).
# fmt: off
import json
import os
import random
import shlex
import subprocess
import sys
import time

OUT = os.environ.get("out") or os.getcwd()
os.makedirs(OUT, exist_ok=True)


def env_float(name, default):
    v = os.environ.get(name, "")
    return float(v) if v else float(default)


HOURS = env_float("SOAK_HOURS", SOAK["hours"])
FAULT_INTERVAL = env_float("SOAK_FAULT_INTERVAL_MIN", SOAK["faultIntervalMin"]) * 60
DEEP_INTERVAL = env_float("SOAK_DEEP_CHECK_INTERVAL_MIN", SOAK["deepCheckIntervalMin"]) * 60
SEED = int(env_float("SOAK_SEED", SOAK["seed"]))
rng = random.Random(SEED)

ROOT = SOAK["root"]
EKA = f"export NIX_REMOTE='unix://{SOAK['socket']}?root={ROOT}';"
STATE = f"{ROOT}/nix/var/nix/ekabuild"
ROOTS = "/var/lib/soak/roots"
VMTOOL = "python3 /etc/soak/vmtool.py"
CYCLES = open(f"{OUT}/cycles.jsonl", "a")
METRICS = open(f"{OUT}/metrics.jsonl", "a")
# The newest sample pulled (its `t`): samples are pulled once, in order.
metrics_last_t = 0.0
FAULTS = ["restart", "sigkill", "sigkill-substitute", "sigkill-build",
          "powercut", "powercut-substitute", "powercut-build"]


class Violation(Exception):
    pass


def say(msg):
    print(f"[soak {time.strftime('%H:%M:%S')}] {msg}", flush=True)


def run(cmd, timeout=3600, ok=(0,)):
    """`cmd` in the VM; returns (rc, stdout, stderr tail)."""
    rc, out = home.execute(f"{{ {cmd} ; }} 2>/tmp/soak.err", timeout=timeout)
    err = home.execute("tail -c 4000 /tmp/soak.err")[1] if rc not in ok else ""
    return rc, out, err


def must(cmd, timeout=3600):
    rc, out, err = run(cmd, timeout)
    if rc != 0:
        raise RuntimeError(f"command failed ({rc}): {cmd}\n{err}")
    return out


def eka(cmd):
    return f"{EKA} {cmd}"


def as_alice(cmd):
    return f"su alice -s /bin/sh -c {shlex.quote(EKA + ' ' + cmd)}"


def wait_daemon():
    home.wait_for_unit("ekabuild.socket")
    home.wait_until_succeeds(eka("nix-store -q --hash " + SOAK["busybox"]), timeout=300)


def subst_opts():
    return f"--option substituters '{SUBSTITUTERS}' --option trusted-public-keys '{KEYS}'"


def timed(rec, name, fn):
    t0 = time.monotonic()
    try:
        return fn()
    finally:
        rec["ops"][name] = round(time.monotonic() - t0 + rec["ops"].get(name, 0), 2)


def pull_metrics():
    """Appends the sampler's new lines (by their `t`, which only grows).

    Only the file's tail is read: the 7-day run (2026-12-27b) read the
    whole file every cycle, and the test driver's console garbled outputs
    of a megabyte (spliced lines, chunks missing), which made a line count
    shrink and the whole file be appended again, 62 times (concern 262).
    A sample every minute; cycles (with a deep check or a power cut) take
    minutes, so 600 lines are hours of slack. Lines that are not valid
    samples are dropped."""
    global metrics_last_t
    rc, out = home.execute("tail -n 600 /var/lib/soak/metrics.jsonl 2>/dev/null")
    for line in out.splitlines():
        try:
            m = json.loads(line)
            t = float(m["t"])
        except (ValueError, KeyError, TypeError):
            continue
        if t > metrics_last_t:
            METRICS.write(line + "\n")
            metrics_last_t = t
    METRICS.flush()


def daemon_errors(since):
    out = home.execute(f"journalctl -q -u ekabuild.service --since @{int(since)} -o cat 2>/dev/null")[1]
    lines = out.splitlines()
    errs = [l for l in lines if " ERROR " in l or l.startswith("ERROR") or "panicked" in l]
    warns = [l for l in lines if " WARN " in l or l.startswith("WARN")]
    return {"error_lines": len(errs), "warn_lines": len(warns), "error_sample": errs[:5],
            "warn_sample": warns[:3],
            "auto_gc_runs": sum("running auto-GC" in l for l in lines)}


# --- setup -----------------------------------------------------------------

home.start(allow_reboot=True)
cache.start()
cache.wait_for_unit("multi-user.target")
cache.wait_for_unit("soak-fod-http.service")
home.wait_for_unit("multi-user.target")
home.wait_for_unit("nix-daemon.socket")

with subtest("setup: seed, caches, settings"):
    # Busybox (the builders' tools) and the nixpkgs source (for
    # evaluations) from the VM's own store, rooted.
    must("mkdir -p /var/lib/soak/roots")
    must(f"nix copy --no-check-sigs --from daemon --to 'unix://{SOAK['socket']}?root={ROOT}' "
         f"{SOAK['busybox']} {SOAK['nixpkgs']}", timeout=1800)
    must(eka(f"nix-store -r --add-root {ROOTS}/seed {SOAK['busybox']} {SOAK['nixpkgs']} > /dev/null"))
    # The local CAS cache: generations from the VM's own store, pushed by
    # `ekabuild push` (the C++ daemon answers the metadata).
    must("test -s /var/lib/soak/key.sec || nix --extra-experimental-features nix-command "
         "key generate-secret --key-name soak-local-1 > /var/lib/soak/key.sec")
    local_pub = must("nix --extra-experimental-features nix-command key convert-secret-to-public "
                     "< /var/lib/soak/key.sec").strip()
    if not home.execute("test -e /var/lib/soak/cache/.complete")[0] == 0:
        paths = " ".join(p for g in SOAK["localGens"] for p in g["roots"])
        must("env XDG_CACHE_HOME=/var/lib/soak/push-home NIX_STORE_DIR=/nix/store "
             "NIX_DAEMON_SOCKET_PATH=/nix/var/nix/daemon-socket/socket "
             f"ekabuild push --to file:///var/lib/soak/cache --key /var/lib/soak/key.sec --no-nar {paths} "
             "&& touch /var/lib/soak/cache/.complete", timeout=3600)
    # The daemon user reads it.
    must("chmod -R a+rX /var/lib/soak/cache")
    subs, keys = ["file:///var/lib/soak/cache"], [local_pub]
    gens = list(SOAK["localGens"])
    if SOAK["fixture"]:
        keys.append(cache.succeed(
            "nix --extra-experimental-features nix-command key convert-secret-to-public < /fixture/key.sec").strip())
        cache.wait_for_unit("soak-fixture-http.service")
        subs.append(f"http://{SOAK['cacheAddr']}:8090")
        gens = list(SOAK["fixtureGens"])
    SUBSTITUTERS, KEYS = " ".join(subs), " ".join(keys)
    # Tight automatic GC (§3.3 item 4): min-free a little below what is
    # free now, so auto-GC runs as soon as the store grows by headroom.
    free = int(home.succeed(f"df -B1 --output=avail {ROOT} | tail -1"))
    min_free = max(free - SOAK["headroomMiB"] * 2**20, 256 * 2**20)
    max_free = min_free + 512 * 2**20
    home.succeed(
        "cat > /var/lib/soak/nix.conf <<EOF\n"
        f"substituters = {SUBSTITUTERS}\n"
        f"trusted-public-keys = {KEYS}\n"
        f"min-free = {min_free}\nmax-free = {max_free}\n"
        "EOF",
        "systemctl restart ekabuild.service",
        "systemctl start soak-metrics.service",
    )
    wait_daemon()
    say(f"generations: {[g['name'] for g in gens]}; min-free {min_free >> 20} MiB, "
        f"max-free {max_free >> 20} MiB; substituters {SUBSTITUTERS}")
    meta = {"hours": HOURS, "fault_interval_s": FAULT_INTERVAL, "deep_interval_s": DEEP_INTERVAL,
            "seed": SEED, "fixture": SOAK["fixture"], "generations": [g["name"] for g in gens],
            "min_free": min_free, "max_free": max_free, "started": time.time()}
    with open(f"{OUT}/meta.json", "w") as f:
        json.dump(meta, f, indent=1)


def find_in_closure(path, marker):
    out = must(eka(f"nix-store -qR {path}"))
    for p in out.split():
        if marker in p.split("/")[-1]:
            return p
    return ""


def realise_gen(gen, rec, name="substitute"):
    """Realises a generation and roots it (`gen-new*`, which the cycle's GC
    step replaces by `gen`). Unrooted, it is garbage as soon as `nix-store
    -r` exits: the 7-day run (2026-12-27b) lost r2d's gcc-wrapper to an
    auto-GC between this and `nix-store -qR` (concern 262)."""
    roots = " ".join(gen["roots"])
    def go():
        must(eka(f"nix-store -r {subst_opts()} --add-root {ROOTS}/gen-new {roots} > /dev/null"),
             timeout=7200)
    timed(rec, name, go)


def workload_args(cycle, gen):
    k = cycle % len(SOAK["fod"])
    fod = SOAK["fod"][k]
    args = [f"--argstr busybox {SOAK['busybox']}", f"--argstr cycle {cycle}",
            f"--argstr genPath {gen['roots'][0]}",
            f"--argstr fodUrl http://{SOAK['cacheAddr']}:8091/{fod['file']}",
            f"--argstr fodHash {fod['hash']}", f"--argstr fodName soak-fod-{k}"]
    cc = [r for r in gen["roots"] if "gcc-wrapper" in r]
    if cc:
        bash = find_in_closure(cc[0], "-bash-5")
        coreutils = find_in_closure(cc[0], "-coreutils-9")
        if bash and coreutils:
            args += [f"--argstr cc {cc[0]}", f"--argstr bash {bash}", f"--argstr coreutils {coreutils}"]
    return " ".join(args)


def build_workload(cycle, gen, rec, salt=""):
    args = workload_args(cycle, gen) if not salt else workload_args(cycle, gen).replace(
        f"--argstr cycle {cycle}", f"--argstr cycle {cycle}{salt}")
    attrs = ["chain", "join", "big", "files", "stable", "refs", "fod"]
    if "--argstr cc " in args:
        attrs.append("compile")
    def go():
        out = must(eka(f"nix-build --no-out-link /etc/soak/workload.nix {args} "
                       + " ".join(f"-A {a}" for a in attrs)), timeout=3600)
        rec["built"] = len(out.split())
        # An untrusted client builds too (a different cycle tag).
        must(as_alice(f"nix-build --no-out-link /etc/soak/workload.nix "
                      f"{args.replace(f'--argstr cycle {cycle}', f'--argstr cycle {cycle}u')} -A join -A files"))
        # The failing build fails, and nothing of it stays valid.
        rc, _, err = run(eka(f"nix-build --no-out-link /etc/soak/workload.nix {args} -A failing"), ok=(1, 100))
        if rc == 0:
            raise RuntimeError("the failing build succeeded")
        if "compile" in attrs:
            # The client sees the logical path; its tree is under ROOT.
            ran = must(eka(f"cat {ROOT}$(nix-build --no-out-link /etc/soak/workload.nix {args} -A compile)/ran"))
            assert ran.strip().startswith("soak "), ran
    timed(rec, "build", go)


def evaluate(cycle, rec):
    attr = SOAK["evalAttrs"][cycle % len(SOAK["evalAttrs"])]
    who = as_alice if cycle % 2 else (lambda c: eka(c))
    def go():
        must(who(f"nix-instantiate -I nixpkgs={SOAK['nixpkgs']} '<nixpkgs>' -A {attr} > /dev/null"), timeout=1800)
        # An eval-shaped flood of small adds (builtins.toFile, path imports)
        # from one client connection.
        must(who(f"sh -c 'd=$(mktemp -d); for i in $(seq 1 200); do echo {cycle}-$i > $d/f$i; done; "
                 "nix-store --add $d/f* > /dev/null; rm -rf $d'"))
    timed(rec, "eval", go)
    rec["eval_attr"] = attr
    rec["eval_as"] = "alice" if cycle % 2 else "root"


def gc(gen_index, gens, rec):
    def go():
        must(f"rm -f {ROOTS}/gen*")
        must(eka(f"nix-store -r --add-root {ROOTS}/gen {' '.join(gens[gen_index]['roots'])} > /dev/null"))
        out = must(eka("nix-store --gc 2>&1 | tail -n 3"), timeout=3600)
        rec["gc"] = out.strip().splitlines()[-1] if out.strip() else ""
    timed(rec, "gc", go)


def light_check(rec):
    r = json.loads(must(f"{VMTOOL} light-check"))
    rec["light"] = r
    if r.get("error"):
        raise Violation(f"light check: {r['error']}")
    if r["valid_not_on_disk_count"]:
        raise Violation(f"valid paths not on disk: {r['valid_not_on_disk']}")
    if r["valid_without_cas_root"]:
        raise Violation(f"{r['valid_without_cas_root']} valid paths without CAS content")
    rc, out, err = run(eka("nix-store --verify 2>&1"))
    if rc != 0 or "error" in out.lower():
        raise Violation(f"nix-store --verify: rc {rc}\n{out}\n{err}")


def deep_check(rec):
    def verify():
        rc, out, err = run(eka("nix-store --verify --check-contents 2>&1"), timeout=7200)
        if rc != 0 or "modified" in out or "error" in out.lower():
            raise Violation(f"nix-store --verify --check-contents: rc {rc}\n{out}\n{err}")
    timed(rec, "verify_contents", verify)

    def store_check():
        must("systemctl stop ekabuild.socket ekabuild.service")
        try:
            rc, out, err = run(
                f"setpriv --reuid=ekabuild --regid=ekabuild --clear-groups -- "
                f"ekabuild-store-check check --state {STATE} --store-dir {ROOT}/nix/store 2>&1",
                timeout=7200, ok=(0, 1))
            rec["store_check"] = out.strip().splitlines()[-1] if out.strip() else ""
            if rc != 0:
                raise Violation(f"ekabuild-store-check check: rc {rc}\n{out[-6000:]}\n{err}")
        finally:
            must("systemctl start ekabuild.socket")
            wait_daemon()
    timed(rec, "store_check", store_check)


def power_cut():
    say("power cut (system_reset)")
    home.send_monitor_command("system_reset")
    home.connected = False
    home.wait_for_unit("multi-user.target")
    home.wait_for_unit("soak-metrics.service")


def kill9():
    pid = home.succeed("systemctl show -p MainPID --value ekabuild.service").strip()
    if pid and pid != "0":
        home.succeed(f"kill -9 {pid}")
    # Restart=on-failure brings it back; the socket stays.


def background(cmd):
    """Starts `cmd` as the transient unit soak-bg; its output and exit
    status go to /var/log/soak-bg.log. The unit gets the test shell's PATH:
    systemd's default has no `nix-store`, so in the 7-day run (2026-12-27b)
    every mid-operation fault interrupted a command that had already
    failed with 127 (concern 262)."""
    home.succeed("systemctl reset-failed soak-bg.service 2>/dev/null || true")
    script = f"{{ {cmd} ; }} > /var/log/soak-bg.log 2>&1; echo \"soak-bg exit $?\" >> /var/log/soak-bg.log"
    home.succeed(f"systemd-run --unit soak-bg --collect --property=Type=exec --setenv=PATH=\"$PATH\" "
                 f"sh -c {shlex.quote(script)}")


def bg_started_or_fail():
    """The background operation must have started (not `command not found`
    or another immediate failure of the harness)."""
    out = home.execute("cat /var/log/soak-bg.log 2>/dev/null")[1]
    if "soak-bg exit 127" in out or "soak-bg exit 126" in out:
        raise RuntimeError(f"harness: the background operation did not start:\n{out[-2000:]}")


def inject(kind, cycle, gens, gi, rec):
    """Injects a fault; returns a function that reruns what it interrupted."""
    rerun = None
    if kind.endswith("-substitute"):
        # The next generation, interrupted mid-way.
        nxt = gens[(gi + 1) % len(gens)]
        background(eka(f"nix-store -r {subst_opts()} {' '.join(nxt['roots'])}"))
        rerun = lambda: realise_gen(nxt, rec, "rerun_substitute")
    elif kind.endswith("-build"):
        background(eka(f"nix-build --no-out-link /etc/soak/workload.nix "
                       f"{workload_args(cycle, gens[gi]).replace(f'--argstr cycle {cycle}', f'--argstr cycle {cycle}f')}"
                       " -A big -A files -A chain"))
        rerun = lambda: build_workload(cycle, gens[gi], rec, salt="f")
    if rerun:
        # Short: the workload's builds and a generation's substitution
        # take seconds; a later fault mostly hits a finished operation
        # (`fault_at_bg_state` says whether it was still active).
        time.sleep(rng.uniform(0.3, 2.5))
        bg_started_or_fail()
    rec["fault_at_bg_state"] = home.execute("systemctl is-active soak-bg.service")[1].strip() if rerun else None
    if kind.startswith("powercut"):
        power_cut()
    elif kind.startswith("sigkill"):
        kill9()
        home.wait_until_succeeds("systemctl is-active ekabuild.socket")
    elif kind == "restart":
        home.succeed("systemctl restart ekabuild.service")
    if rerun and not kind.startswith("powercut"):
        home.wait_until_fails("systemctl is-active soak-bg.service", timeout=600)
    wait_daemon()
    return rerun


# --- the loop ----------------------------------------------------------------

start = time.time()
deadline = start + HOURS * 3600
next_fault = start + min(FAULT_INTERVAL, 600)
next_deep = start
cycle = 0
gi = -1
failure = None
say(f"running {HOURS} h (until {time.ctime(deadline)}), faults every {FAULT_INTERVAL / 60:.0f} min, "
    f"deep checks every {DEEP_INTERVAL / 60:.0f} min, seed {SEED}")
while time.time() < deadline:
    cycle += 1
    prev_gi, gi = gi, (gi + 1) % len(gens)
    t_cycle = time.time()
    rec = {"cycle": cycle, "t": round(t_cycle, 1), "gen": gens[gi]["name"],
           "rollback": prev_gi > gi, "ops": {}, "fault": None}
    try:
        with subtest(f"cycle {cycle}: {gens[gi]['name']}{' (rollback)' if rec['rollback'] else ''}"):
            realise_gen(gens[gi], rec)
            build_workload(cycle, gens[gi], rec)
            evaluate(cycle, rec)
            gc(gi, gens, rec)
            rec["latency"] = json.loads(must(f"SOAK_PROBE_PATH={SOAK['busybox']} {VMTOOL} probe --n 30"))
            if time.time() >= next_fault:
                kind = rng.choice(FAULTS)
                rec["fault"] = kind
                say(f"fault: {kind}")
                rerun = inject(kind, cycle, gens, gi, rec)
                if rerun:
                    rerun()
                next_fault = time.time() + FAULT_INTERVAL * rng.uniform(0.5, 1.5)
            light_check(rec)
            if time.time() >= next_deep or rec["fault"] and rec["fault"].startswith("powercut"):
                deep_check(rec)
                rec["deep"] = True
                if time.time() >= next_deep:
                    next_deep = time.time() + DEEP_INTERVAL
    except Violation as e:
        failure = f"cycle {cycle}: INVARIANT VIOLATION: {e}"
    except Exception as e:  # an operation failed: recorded; the run stops
        failure = f"cycle {cycle}: operation failed: {e}"
    rec["daemon"] = daemon_errors(t_cycle)
    rec["duration_s"] = round(time.time() - t_cycle, 1)
    try:
        pull_metrics()
        rec["sample"] = json.loads(must(f"{VMTOOL} once"))
    except Exception as e:
        rec["sample_error"] = str(e)
    if failure:
        rec["failure"] = failure
    CYCLES.write(json.dumps(rec) + "\n")
    CYCLES.flush()
    say(f"cycle {cycle} ({rec['gen']}) {rec['duration_s']} s, ops {rec['ops']}, fault {rec['fault']}")
    if failure:
        with open(f"{OUT}/failure.txt", "w") as f:
            f.write(failure + "\n")
        try:
            home.execute(f"journalctl -u ekabuild.service --since @{int(t_cycle)} -o short-precise > /tmp/xchg/journal.txt 2>&1 || true")
            journal = home.execute(f"journalctl -u ekabuild.service --since @{int(t_cycle)} -o short-precise | tail -n 400")[1]
            with open(f"{OUT}/failure-journal.txt", "w") as f:
                f.write(journal)
        except Exception:
            pass
        break

with subtest("final deep check and report"):
    if not failure:
        rec = {"cycle": "final", "t": round(time.time(), 1), "ops": {}}
        try:
            light_check(rec)
            deep_check(rec)
        except Violation as e:
            failure = f"final: INVARIANT VIOLATION: {e}"
            rec["failure"] = failure
        CYCLES.write(json.dumps(rec) + "\n")
        CYCLES.flush()
    pull_metrics()
    CYCLES.close()
    METRICS.close()
    subprocess.run([sys.executable, SOAK["report"], OUT], check=False)
    if failure:
        raise Exception(failure)
