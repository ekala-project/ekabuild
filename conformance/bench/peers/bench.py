# The W5 "bump" benchmark driver (test script of bench.nix). Globals from
# the test driver: start_all, home, a, b, c, subtest; from peer-lib.nix
# (and remote-lib.nix): json, time, must, status, seed_home, wait_peers,
# machine_of, save_results; BENCH (config).
# fmt: off
import os
import random

OUT = os.environ.get("out") or os.getcwd()
os.makedirs(OUT, exist_ok=True)
ROOT = BENCH["root"]
PEERS = [a, b, c]
EKA_SOCKET = f"unix:///run/ekabuild/socket?root={ROOT}"
# The fixture's packs are private to the host user (0600), so the daemons
# (user `ekabuild`) cannot read the share; root serves it over HTTP
# instead, as the update-delta benchmark does.
FIXTURE = "http://127.0.0.1:8090"


def eka_on(m, cmd, timeout=3600):
    rc, out = m.execute(f"export NIX_REMOTE='{EKA_SOCKET}'; {{ {cmd} ; }} 2>/tmp/eka.err", timeout=timeout)
    if rc != 0:
        print(m.succeed("tail -30 /tmp/eka.err"))
        raise Exception(f"{m.name}: command failed ({rc}): {cmd}")
    return out


def subst_opts(pub):
    return f"--option substituters {FIXTURE} --option trusted-public-keys '{pub}'"


def realise(m, paths, pub):
    # In batches: argument lists stay short.
    t0 = time.time()
    for i in range(0, len(paths), 100):
        eka_on(m, f"nix-store -r {subst_opts(pub)} {' '.join(paths[i:i + 100])} > /dev/null")
    return time.time() - t0


def home_mode(chunk):
    home.succeed(
        "mkdir -p /run/systemd/system/ekabuild.service.d",
        "printf '[Service]\\nEnvironment=\"NIX_CONFIG=remote-chunk-affinity = "
        + ("true" if chunk else "false")
        + "\"\\n' > /run/systemd/system/ekabuild.service.d/w5.conf",
        "systemctl daemon-reload",
        ": > /var/log/ekabuildd.log",
        "systemctl restart ekabuild.service",
    )
    home.wait_for_unit("ekabuild.service")


def tx_bytes():
    return int(home.succeed("cat /sys/class/net/eth1/statistics/tx_bytes"))


start_all()
seed_home(home)
wait_peers(home, PEERS)
for m in (home, a):
    m.succeed("systemd-run --unit w5-serve $(command -v ekabuild-bench-serve) --root /fixture/channel --listen 127.0.0.1:8090")
    m.wait_until_succeeds("ss -tln | grep -q '127.0.0.1:8090 '", timeout=60)
home.succeed(f"tc qdisc replace dev eth1 root tbf rate {BENCH['mbit']}mbit burst 256kb latency 200ms")
pub = home.succeed(
    "nix --extra-experimental-features nix-command key convert-secret-to-public < /fixture/key.sec"
).strip()
import gzip

with open(BENCH["newPaths"]) as f:
    new = [p.strip() for p in f if p.strip()]
with gzip.open(BENCH["closureR0"]) as f:
    db0 = json.load(f)
with gzip.open(BENCH["closureR7d"]) as f:
    db7 = json.load(f)

rng = random.Random(BENCH["seed"])
job_paths = [rng.choice(new) for _ in range(BENCH["jobs"])]


def closure(paths, db):
    seen: set = set()
    todo = list(paths)
    while todo:
        p = todo.pop()
        if p in seen or p not in db:
            continue
        seen.add(p)
        todo.extend(db[p]["references"])
    return seen


def store_name(p):
    return p.split("/")[-1].split("-", 1)[1]


# A's old generation: the R-7d paths named as those of the jobs' closures.
names = {store_name(p) for p in closure(job_paths, db0)}
r7d = sorted(closure([p for p in db7 if store_name(p) in names], db7))
print(f"A gets {len(r7d)} R-7d paths ({sum(db7[p]['narSize'] for p in r7d) / 2**30:.2f} GiB NAR)")

runs: list = []
home_realise = 0.0

with subtest("home holds the jobs' closures (R0)"):
    home_realise = realise(home, sorted(set(job_paths)), pub)

# One run per boot: B and C empty, A holding R-7d only, fresh derivations.
name = BENCH["mode"]
chunk = name == "sample"
runs: list = []
with subtest("A holds R-7d"):
    a_realise = realise(a, r7d, pub)
    print(f"A holds R-7d ({a_realise:.0f} s)")
with subtest(f"W5: {name}"):
    home_mode(chunk)
    # The peers' inventories (and A's samples) reach home.
    time.sleep(20)
    salt = f"{name}{BENCH['seed']}"
    drvs = " ".join(f"-A job{j}" for j in range(len(job_paths)))
    paths_arg = "[ " + " ".join(f'"{p}"' for p in job_paths) + " ]"
    tx0 = tx_bytes()
    t0 = time.time()
    eka_on(home, f"nix-build --no-out-link /etc/bench/jobs.nix --argstr busybox {BENCH['busybox']} "
                 f"--arg paths '{paths_arg}' --argstr salt {salt} --arg run {BENCH['jobSeconds']} {drvs} > /dev/null")
    wall = time.time() - t0
    tx = tx_bytes() - tx0
    time.sleep(3)
    s = status(home)
    per = {}
    for pname in ["a", "b", "c"]:
        mm = machine_of(home, pname)
        t = mm["transfer"]
        per[pname] = {
            "jobs": len([x for x in mm["builds"] if "w5-" in x["derivation"]]),
            "stagedBytes": t["stagedBytes"],
            "stagedPaths": t["stagedPaths"],
            "peerBytes": t.get("peerBytes", 0),
        }
    placelog = home.succeed("cat /var/log/ekabuildd.log")
    run = {
        "mode": name,
        "wallSeconds": round(wall, 1),
        "homeTxBytes": tx,
        "stagedBytes": sum(p["stagedBytes"] for p in per.values()),
        "perPeer": per,
        "sampleDecisions": placelog.count("est=sample"),
        "placeDecisions": placelog.count(" place "),
        "imports": s["imports"],
        "aRealiseSeconds": round(a_realise, 1),
        "homeRealiseSeconds": round(home_realise, 1),
    }
    print("W5", json.dumps(run, indent=1))
    runs.append(run)
    with open(f"{OUT}/place-{name}.log", "w") as f:
        f.write(home.succeed("grep -a 'place \\|affinity ' /var/log/ekabuildd.log || true"))

with open(f"{OUT}/w5-{name}.json", "w") as f:
    json.dump({"config": BENCH, "jobPaths": job_paths, "run": runs[0]}, f, indent=1)
print(json.dumps(runs[0], indent=1))
