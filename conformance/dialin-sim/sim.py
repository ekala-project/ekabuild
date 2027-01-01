#!/usr/bin/env python3
"""Simulate an auto-scaling fleet of ephemeral dial-in builders.

docs/m8-dialin-design.md (Decision 42 (k)). Everything runs locally on
temporary relocated stores; nothing touches the host's Nix.

- One **orchestrator** ekabuildd with `dialin = true`, `peer-listen` on
  loopback and `max-jobs = 0`: it never builds itself, so every derivation
  has to go to a dial-in worker. It issues one fleet join token that pins
  the fleet's signing key (`ekabuild dialin token issue --key`).
- An **autoscaler** keeps `--workers` instances up while there is work.
  Each instance is a fresh ekabuildd (new store, new node key) that joins
  with `dialin-token-file`, lives about `--lifetime` seconds, and is then
  retired the way an ASG instance refresh would do it: a replacement is
  launched first, and once it has joined, the old one gets SIGTERM (drain:
  running builds finish, nothing new is placed, then it leaves). Every
  `--spot-every` seconds a busy worker is killed outright (SIGKILL of its
  process group, a spot interruption): the orchestrator must notice the
  missed pings and reschedule its builds. When the client is done the
  fleet scales to zero.
- A **client** (stock `nix-build -j0`) builds a synthetic package DAG:
  `toolchain` -> `--depth` layers of `--width` packages -> `release`. Each
  output holds a digest chained over its inputs' digests, so the final
  digest proves that every intermediate reached the right worker intact.

The report lists the timeline, each worker's life and the derivations the
orchestrator ran on it (sampled from `remote/machines.json`), reschedules,
and the orchestrator's import counters. Exit status 0 only when the build
succeeded, the digest matches, no import was rejected or unchecked, no
build ran on the orchestrator, and the fleet is gone at the end.

    conformance/dialin-sim/sim.py                      # defaults: 4 workers
    conformance/dialin-sim/sim.py --workers 8 --width 16 --lifetime 40
    conformance/dialin-sim/sim.py --spot-every 0 --keep  # no spot kills; keep the dirs

Needs `ekabuildd`, `ekabuild` and `ekabuild-sandbox` in `--bin` (default
`target/debug`: `cargo build -p ekabuildd -p ekabuild-cli -p
ekabuild-sandbox`), a stock Nix client (`--nix-bin`, default the newest
`nix-2.37*` in /nix/store, else `nix-build` on PATH) and a static busybox
(the builds' only tool).
"""

from __future__ import annotations

import argparse
import glob
import hashlib
import json
import os
import random
import shutil
import signal
import socket
import subprocess
import sys
import time
from dataclasses import dataclass, field
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
T0 = time.monotonic()


def now() -> float:
    return time.monotonic() - T0


EVENTS: list[tuple[float, str]] = []


def event(msg: str) -> None:
    EVENTS.append((now(), msg))
    print(f"  +{now():6.1f}s  {msg}", flush=True)


def die(msg: str) -> None:
    print(f"sim: {msg}", file=sys.stderr)
    sys.exit(2)


def newest(pattern: str) -> str | None:
    hits = sorted(p for p in glob.glob(pattern) if ".drv" not in p)
    return hits[-1] if hits else None


def free_udp_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def short(node: str) -> str:
    return node[:10]


def drv_name(drv: str) -> str:
    """`/nix/store/<hash>-sim-l1-03.drv` -> `sim-l1-03`."""
    base = drv.rsplit("/", 1)[-1]
    return base.split("-", 1)[1].removesuffix(".drv")


# --- daemons ---------------------------------------------------------------


class Daemon:
    """An ekabuildd on a relocated store under `dir`."""

    def __init__(self, cfg: "Config", name: str, dir: Path):
        self.cfg = cfg
        self.name = name
        self.dir = dir
        self.proc: subprocess.Popen | None = None
        for d in ("root", "etc"):
            (dir / d).mkdir(parents=True, exist_ok=True)

    @property
    def socket(self) -> Path:
        return self.dir / "socket"

    @property
    def root(self) -> Path:
        return self.dir / "root"

    def env(self) -> dict[str, str]:
        return {
            "PATH": "/usr/bin:/bin",
            "HOME": str(self.dir),
            "NIX_CONF_DIR": str(self.dir / "etc"),
            "NIX_USER_CONF_FILES": "",
            "NIX_DAEMON_SOCKET_PATH": str(self.socket),
            "EKABUILD_SANDBOX_SHELL": self.cfg.busybox,
            "EKABUILD_LOG": os.environ.get(
                "SIM_LOG", "warn,ekabuildd=info,ekabuildd::dialin=debug,ekabuild_sched=info"
            ),
        }

    def start(self, conf: str) -> None:
        (self.dir / "etc/nix.conf").write_text(
            "substituters =\nbuild-users-group =\nbuilders =\n" + conf
        )
        if self.socket.exists():
            self.socket.unlink()
        log = open(self.dir / "daemon.log", "wb")
        self.proc = subprocess.Popen(
            [
                str(self.cfg.bin / "ekabuildd"),
                "--store",
                str(self.root),
                "--coexistence",
                "isolated",
                "--force-trusted",
            ],
            env=self.env(),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=log,
            start_new_session=True,  # its own process group: a spot kill takes all of it
        )
        log.close()
        t = time.monotonic()
        while not self.socket.exists():
            if self.proc.poll() is not None:
                die(f"{self.name} exited at start:\n{self.log_tail()}")
            if time.monotonic() - t > 30:
                die(f"{self.name}: no socket after 30 s:\n{self.log_tail()}")
            time.sleep(0.02)

    def log_tail(self, n: int = 30) -> str:
        try:
            lines = (self.dir / "daemon.log").read_text(errors="replace").splitlines()
        except OSError:
            return ""
        return "\n".join(lines[-n:])

    def cli(self, *args: str, check: bool = True) -> str:
        r = subprocess.run(
            [str(self.cfg.bin / "ekabuild"), *args],
            env=self.env(),
            capture_output=True,
            text=True,
            timeout=30,
        )
        if check and r.returncode != 0:
            die(f"{self.name}: ekabuild {' '.join(args)}: {r.stderr.strip()}")
        return r.stdout

    def peer_id(self) -> str:
        r = subprocess.run(
            [str(self.cfg.bin / "ekabuildd"), "--store", str(self.root), "--peer-id"],
            env=self.env(),
            capture_output=True,
            text=True,
            timeout=30,
        )
        if r.returncode != 0:
            die(f"{self.name}: --peer-id: {r.stderr.strip()}")
        return r.stdout.strip()

    def alive(self) -> bool:
        return self.proc is not None and self.proc.poll() is None

    def signal(self, sig: int) -> None:
        if self.alive():
            try:
                os.kill(self.proc.pid, sig)
            except ProcessLookupError:
                pass

    def kill_group(self) -> None:
        if self.proc is not None:
            try:
                os.killpg(self.proc.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            try:
                self.proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                pass


# --- the fleet -------------------------------------------------------------


@dataclass
class Worker:
    name: str
    daemon: Daemon
    launched: float
    lifetime: float
    node: str = ""
    joined: float | None = None
    state: str = "booting"  # booting, active, draining, gone
    retiring: float | None = None  # SIGTERM sent
    spot_killed: float | None = None
    removed: float | None = None  # gone from the orchestrator's members
    exited: float | None = None
    exit_code: int | None = None
    running: int = 0
    builds: list[str] = field(default_factory=list)  # drv names, first seen order

    @property
    def executor(self) -> str:
        return f"dialin:{self.node}"

    def expired(self) -> bool:
        return self.joined is not None and now() - self.joined >= self.lifetime


@dataclass
class Config:
    bin: Path
    nix_bin: Path
    busybox: str
    work: Path
    args: argparse.Namespace


class Sim:
    def __init__(self, cfg: Config):
        self.cfg = cfg
        self.a = cfg.args
        self.rng = random.Random(self.a.seed)
        self.workers: list[Worker] = []
        self.serial = 0
        self.port = free_udp_port()
        self.orch = Daemon(cfg, "orchestrator", cfg.work / "orchestrator")
        # drv name -> [(worker, first seen, last seen)]
        self.placements: dict[str, list[list]] = {}
        self.client: subprocess.Popen | None = None
        self.client_rc: int | None = None
        self.client_done: float | None = None
        self.max_builders = self.a.workers * 2 + 2
        self.local_builds_seen: set[str] = set()

    # --- setup ---

    def keys(self) -> None:
        nix = str(self.cfg.nix_bin / "nix")
        xp = ["--extra-experimental-features", "nix-command"]
        env = {"PATH": "/usr/bin:/bin", "HOME": str(self.cfg.work), "NIX_CONF_DIR": str(self.cfg.work)}
        sec = subprocess.run(
            [nix, *xp, "key", "generate-secret", "--key-name", "sim-fleet-1"],
            env=env, capture_output=True, text=True, check=True,
        ).stdout
        pub = subprocess.run(
            [nix, *xp, "key", "convert-secret-to-public"],
            input=sec, env=env, capture_output=True, text=True, check=True,
        ).stdout.strip()
        self.sec_file = self.cfg.work / "fleet.sec"
        self.sec_file.write_text(sec)
        self.sec_file.chmod(0o600)
        self.pub = pub

    def start_orchestrator(self) -> None:
        self.orch.start(
            f"max-jobs = 0\n"
            f"peer-listen = 127.0.0.1:{self.port}\n"
            f"dialin = true\n"
            f"dialin-heartbeat = {self.a.heartbeat}s\n"
            f"dialin-heartbeat-misses = 3\n"
            + (f"keep-intermediates = {self.a.keep_intermediates}\n" if self.a.keep_intermediates else "")
        )
        out = self.orch.cli(
            "dialin", "token", "issue",
            "--for", "2h",
            "--name", "sim-asg",
            "--max-builders", str(self.max_builders),
            "--key", self.pub,
            "--addr", f"127.0.0.1:{self.port}",
        )
        token = next((l for l in out.splitlines() if l.startswith("ekadialin1")), None)
        if token is None:
            die(f"no token in: {out!r}")
        self.token_file = self.cfg.work / "fleet.token"
        self.token_file.write_text(token + "\n")
        self.token_file.chmod(0o600)
        listing = json.loads(self.orch.cli("dialin", "token", "list", "--json"))
        self.token_id = listing["tokens"][0]["id"]
        event(
            f"orchestrator up (node {short(self.orch.peer_id())}, udp 127.0.0.1:{self.port}, "
            f"max-jobs = 0); token {self.token_id[:8]} pins {self.pub.split(':')[0]}, "
            f"max {self.max_builders} builders"
        )

    # --- workers ---

    def launch(self) -> Worker:
        self.serial += 1
        name = f"w{self.serial}"
        d = Daemon(self.cfg, name, self.cfg.work / name)
        jitter = self.rng.uniform(0.7, 1.3)
        w = Worker(name, d, now(), self.a.lifetime * jitter)
        sandbox = (self.cfg.bin / "ekabuild-sandbox").exists()
        d.start(
            f"max-jobs = {self.a.jobs}\n"
            f"sandbox = true\n"
            + ("sandbox-fallback = false\n" if sandbox else "")
            + f"secret-key-files = {self.sec_file}\n"
            f"trusted-public-keys = {self.pub}\n"
            f"dialin-token-file = {self.token_file}\n"
            f"dialin-drain-timeout = 5m\n"
        )
        w.node = d.peer_id()
        self.workers.append(w)
        event(f"{name} launched (node {short(w.node)}, lifetime {w.lifetime:.0f}s)")
        return w

    def retire(self, w: Worker) -> None:
        w.retiring = now()
        w.daemon.signal(signal.SIGTERM)
        event(f"{w.name} retiring: SIGTERM (drain, then leave); {w.running} build(s) running there")

    def spot_kill(self, w: Worker) -> None:
        w.spot_killed = now()
        running = ", ".join(self.running_on(w)) or "nothing seen yet"
        w.daemon.kill_group()
        event(f"{w.name} SPOT-KILLED (SIGKILL of its process group) while running: {running}")

    def running_on(self, w: Worker) -> list[str]:
        return [d for d, ps in self.placements.items() if ps and ps[-1][0] is w and ps[-1][2] >= now() - 2.5]

    # --- observation ---

    def observe(self) -> None:
        try:
            st = json.loads(self.orch.cli("dialin", "status", "--json", check=False) or "{}")
        except json.JSONDecodeError:
            st = {}
        members = {m["node"]: m for m in (st.get("orchestrator") or {}).get("members", [])}
        for w in self.workers:
            m = members.get(w.node)
            if m is not None:
                w.running = m.get("running", 0)
                if w.joined is None:
                    w.joined = now()
                    event(f"{w.name} joined as {short(w.executor)}… after {w.joined - w.launched:.1f}s "
                          f"({m['maxJobs']} jobs, {', '.join(m['systems'])})")
                if m["state"] == "draining" and w.state != "draining":
                    event(f"{w.name} is draining on the orchestrator ({w.running} running)")
                w.state = m["state"]
            elif w.joined is not None and w.removed is None:
                w.removed = now()
                w.state = "gone"
                why = "after missed pings / lost connection" if w.spot_killed else "it left"
                event(f"orchestrator removed {w.name} ({why})")
            if w.exited is None and w.daemon.proc is not None and w.daemon.proc.poll() is not None:
                w.exited = now()
                w.exit_code = w.daemon.proc.returncode
                if not w.spot_killed:
                    event(f"{w.name} exited (code {w.exit_code}) after {w.exited - w.launched:.0f}s up")
                    if w.exit_code != 0:
                        print(w.daemon.log_tail(), file=sys.stderr)

        # What the orchestrator runs where (rewritten every 2 s).
        try:
            ms = json.loads((self.orch.root / "nix/var/nix/ekabuild/remote/machines.json").read_text())
        except (OSError, json.JSONDecodeError):
            return
        by_exec = {w.executor: w for w in self.workers}
        for m in ms.get("machines", []):
            w = by_exec.get(m.get("id"))
            if w is None:
                continue
            for b in m.get("builds", []):
                name = drv_name(b["derivation"])
                ps = self.placements.setdefault(name, [])
                if ps and ps[-1][0] is w:
                    ps[-1][2] = now()
                else:
                    ps.append([w, now(), now()])
                    if name not in w.builds:
                        w.builds.append(name)
                    if len(ps) > 1:
                        event(f"{name} rescheduled: {ps[-2][0].name} -> {w.name}")
        slots = (ms.get("local") or {}).get("slots") or {}
        if slots.get("used", 0):
            self.local_builds_seen.add(f"+{now():.0f}s")

    # --- the autoscaler ---

    def scale(self) -> None:
        alive = [w for w in self.workers if w.exited is None and w.spot_killed is None]
        desired = 0 if self.client_done is not None else self.a.workers
        if desired == 0:
            for w in alive:
                if w.retiring is None:
                    self.retire(w)
            return
        serving = [w for w in alive if w.retiring is None]
        fresh = [w for w in serving if not w.expired()]
        # Launch replacements first (surge), capped by the token's builder limit.
        while len(fresh) < desired and len(alive) < self.max_builders:
            w = self.launch()
            alive.append(w)
            fresh.append(w)
        # Retire one expired worker per tick, once enough fresh ones have joined.
        fresh_joined = [w for w in fresh if w.state == "active"]
        expired = [w for w in serving if w.expired()]
        if expired and len(fresh_joined) >= max(1, desired - 1):
            self.retire(min(expired, key=lambda w: w.joined or 0))

    def maybe_spot(self) -> None:
        if self.a.spot_every <= 0 or self.client_done is not None:
            return
        if now() < self.next_spot:
            return
        active = [w for w in self.workers if w.state == "active" and w.retiring is None and w.spot_killed is None]
        busy = [w for w in active if w.running > 0]
        if len(active) >= 2 and busy:
            self.spot_kill(self.rng.choice(busy))
            self.next_spot = now() + self.a.spot_every * self.rng.uniform(0.6, 1.4)

    # --- the package DAG ---

    def write_dag(self) -> tuple[Path, str, int]:
        """The Nix expression, the expected release digest, and its size."""
        rng = random.Random(self.a.seed + 1)
        nodes: list[tuple[str, int, list[str]]] = [("sim-toolchain", rng.randint(self.a.min_secs, self.a.max_secs), [])]
        prev = ["sim-toolchain"]
        for layer in range(1, self.a.depth + 1):
            cur = []
            for i in range(self.a.width):
                name = f"sim-l{layer}-{i:02}"
                if layer == 1:
                    deps = ["sim-toolchain"]
                else:
                    deps = sorted({prev[i], prev[(i + 1) % len(prev)]}) + ["sim-toolchain"]
                nodes.append((name, rng.randint(self.a.min_secs, self.a.max_secs), deps))
                cur.append(name)
            prev = cur
        nodes.append(("sim-release", 1, prev))

        digest: dict[str, str] = {}
        for name, _, deps in nodes:
            text = name + "\n" + "".join(digest[d] + "\n" for d in deps)
            digest[name] = hashlib.sha256(text.encode()).hexdigest()

        def ident(n: str) -> str:
            return n.replace("-", "_")

        lines = [
            "# Generated by conformance/dialin-sim/sim.py",
            "let",
            f'  bb = builtins.path {{ path = {self.cfg.busybox}; name = "busybox"; }};',
            "  mk = name: secs: deps: derivation {",
            "    inherit name deps;",
            '    system = "x86_64-linux";',
            "    builder = bb;",
            '    args = [ "sh" "-c" \'\'',
            "      set -e",
            "      ${bb} mkdir -p $TMPDIR/bin && ${bb} --install -s $TMPDIR/bin && export PATH=$TMPDIR/bin",
            "      mkdir $out",
            "      { echo ${name}; for d in $deps; do cat $d/digest; done; } | sha256sum | cut -d' ' -f1 > $out/digest",
            '      echo "building ${name} (${toString secs}s)"',
            "      sleep ${toString secs}",
            "    '' ];",
            "  };",
        ]
        for name, secs, deps in nodes:
            lines.append(f'  {ident(name)} = mk "{name}" {secs} [ {" ".join(ident(d) for d in deps)} ];')
        lines += ["in", "  sim_release", ""]
        f = self.cfg.work / "dag.nix"
        f.write_text("\n".join(lines))
        return f, digest["sim-release"], len(nodes)

    def start_client(self, dag: Path) -> None:
        env = {
            "PATH": "/usr/bin:/bin",
            "HOME": str(self.cfg.work / "client"),
            "NIX_CONF_DIR": str(self.cfg.work / "client"),
            "NIX_USER_CONF_FILES": "",
            # `root=`: the C++ client reads .drv files through its LocalFSStore.
            "NIX_REMOTE": f"unix://{self.orch.socket}?root={self.orch.root}",
        }
        (self.cfg.work / "client").mkdir(exist_ok=True)
        self.client_log = self.cfg.work / "client.log"
        self.client = subprocess.Popen(
            [str(self.cfg.nix_bin / "nix-build"), "--no-out-link", "-j0", str(dag)],
            env=env,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=open(self.client_log, "wb"),
            text=True,
        )

    # --- main loop ---

    def run(self) -> int:
        print("== dial-in fleet simulation ==")
        print(f"work dir: {self.cfg.work}")
        self.keys()
        self.start_orchestrator()
        dag, expected, n = self.write_dag()
        event(f"DAG: {n} derivations (toolchain -> {self.a.depth} layers x {self.a.width} -> release)")

        # max-jobs = 0 rejects a build when no machine is live, as upstream:
        # bring the first instances up before submitting.
        self.scale()
        deadline = now() + 60
        while not any(w.state == "active" for w in self.workers):
            if now() > deadline:
                die("no worker joined within 60 s:\n" + self.workers[0].daemon.log_tail())
            self.observe()
            time.sleep(0.2)
        self.start_client(dag)
        event("client: nix-build -j0 dag.nix submitted to the orchestrator")
        self.next_spot = now() + self.a.spot_every

        deadline = now() + self.a.timeout
        result = ""
        while True:
            self.observe()
            if self.client_done is None and self.client.poll() is not None:
                self.client_done = now()
                self.client_rc = self.client.returncode
                result = (self.client.stdout.read() or "").strip()
                event(f"client finished: exit {self.client_rc} {result}")
                event("scaling in to 0")
            self.scale()
            self.maybe_spot()
            if self.client_done is not None and all(w.exited is not None for w in self.workers):
                # Let the orchestrator catch up on removals.
                self.observe()
                if all(w.removed is not None or w.joined is None for w in self.workers):
                    break
            if now() > deadline:
                event("TIMEOUT")
                break
            time.sleep(0.5)

        return self.report(result, expected, n)

    # --- report ---

    def report(self, result: str, expected: str, n: int) -> int:
        problems: list[str] = []
        print("\n== summary ==")
        if self.client_rc != 0:
            problems.append(f"client exit {self.client_rc}")
            print(Path(self.client_log).read_text(errors="replace")[-3000:])
        digest_ok = False
        if result:
            real = self.orch.root / result.lstrip("/") / "digest"
            try:
                got = real.read_text().strip()
                digest_ok = got == expected
                print(f"release: {result}\ndigest:  {got} ({'matches' if digest_ok else 'EXPECTED ' + expected})")
            except OSError as e:
                print(f"release: cannot read {real}: {e}")
        if not digest_ok:
            problems.append("release digest missing or wrong")

        print(f"\n{'worker':<7}{'node':<12}{'up':>12}  {'join':>6}  {'ended':<28}builds run there")
        for w in self.workers:
            ended = (
                f"spot-killed (+{w.spot_killed:.0f}s)" if w.spot_killed
                else f"drained, exit {w.exit_code}" if w.exit_code is not None
                else "still running?"
            )
            up = f"{w.launched:.0f}-{(w.exited or now()):.0f}s"
            join = f"{w.joined - w.launched:.1f}s" if w.joined else "never"
            print(f"{w.name:<7}{short(w.node):<12}{up:>12}  {join:>6}  {ended:<28}{len(w.builds):>2}: "
                  + " ".join(b.removeprefix("sim-") for b in w.builds))
            if w.spot_killed is None and w.exit_code not in (0, None):
                problems.append(f"{w.name} exited with {w.exit_code}")
            if w.exited is None:
                problems.append(f"{w.name} did not exit")

        resched = {d: ps for d, ps in self.placements.items() if len(ps) > 1}
        unseen = n - len(self.placements)
        print(f"\nreschedules: {len(resched)}" + "".join(
            f"\n  {d}: " + " -> ".join(p[0].name + (" (spot-killed)" if p[0].spot_killed else "") for p in ps)
            for d, ps in sorted(resched.items())))
        if unseen:
            print(f"(builds shorter than the 2 s machines.json refresh may be unattributed: {unseen} of {n})")

        try:
            ms = json.loads((self.orch.root / "nix/var/nix/ekabuild/remote/machines.json").read_text())
            imp = ms.get("imports", {})
        except (OSError, json.JSONDecodeError):
            imp = {}
        st = json.loads(self.orch.cli("dialin", "status", "--json"))["orchestrator"]
        tok = next(t for t in st["tokens"] if t["id"] == self.token_id)
        print(f"\norchestrator imports: " + ", ".join(f"{k}={v}" for k, v in imp.items()))
        print(f"orchestrator members now: {len(st['members'])}; token joins: {tok['joins']}")
        if imp.get("unchecked", 0) or imp.get("rejected", 0) or imp.get("unsigned", 0):
            problems.append(f"imports not all by signature: {imp}")
        if st["members"]:
            problems.append(f"{len(st['members'])} member(s) left on the orchestrator")
        if self.local_builds_seen:
            problems.append(f"the orchestrator used local slots at {sorted(self.local_builds_seen)}")
        if not any(w.spot_killed for w in self.workers) and self.a.spot_every > 0:
            print("(no spot kill happened: the build finished first; try a larger DAG)")

        print(f"\ntotal {now():.0f}s, {len(self.workers)} instances over the run")
        if problems:
            print("\nPROBLEMS:\n  " + "\n  ".join(problems))
            return 1
        print("\nOK")
        return 0

    def cleanup(self) -> None:
        if self.client is not None and self.client.poll() is None:
            self.client.kill()
        for w in self.workers:
            w.daemon.kill_group()
        if self.orch.alive():
            self.orch.signal(signal.SIGTERM)
            try:
                self.orch.proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                self.orch.kill_group()


def remove_tree(d: Path) -> None:
    """rm -rf, store paths included (read-only directories)."""
    for root, dirs, _ in os.walk(d):
        for x in dirs:
            path = os.path.join(root, x)
            if not os.path.islink(path):
                try:
                    os.chmod(path, 0o755)
                except OSError:
                    pass
    shutil.rmtree(d, ignore_errors=True)


def main() -> int:
    p = argparse.ArgumentParser(description=__doc__.split("\n\n")[0],
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--workers", type=int, default=4, help="desired capacity while there is work (default 4)")
    p.add_argument("--jobs", type=int, default=2, help="max-jobs per worker (default 2)")
    p.add_argument("--lifetime", type=float, default=20, help="seconds an instance serves before it is replaced, ±30%% (default 20)")
    p.add_argument("--spot-every", type=float, default=25, help="seconds between spot kills, ±40%%; 0: none (default 25)")
    p.add_argument("--keep-intermediates", choices=["none", "small", "all"],
                   help="the orchestrator's keep-intermediates (default: the daemon's, none)")
    p.add_argument("--heartbeat", type=int, default=1, help="dialin-heartbeat in seconds (default 1)")
    p.add_argument("--width", type=int, default=8, help="packages per DAG layer (default 8)")
    p.add_argument("--depth", type=int, default=4, help="DAG layers between toolchain and release (default 4)")
    p.add_argument("--min-secs", type=int, default=3, help="shortest build (default 3)")
    p.add_argument("--max-secs", type=int, default=8, help="longest build (default 8)")
    p.add_argument("--seed", type=int, default=1)
    p.add_argument("--timeout", type=float, default=900, help="give up after this many seconds (default 900)")
    p.add_argument("--bin", type=Path, default=REPO / "target/debug", help="dir with ekabuildd, ekabuild, ekabuild-sandbox")
    p.add_argument("--nix-bin", type=Path, help="stock Nix client bin dir (default: newest nix-2.37* in /nix/store)")
    p.add_argument("--busybox", help="a static busybox (default: from /nix/store)")
    p.add_argument("--work", type=Path, help="parent of the run dir (default /cache if present, else $TMPDIR)")
    p.add_argument("--keep", action="store_true", help="keep the run dir (kept anyway on failure)")
    a = p.parse_args()

    for b in ("ekabuildd", "ekabuild"):
        if not (a.bin / b).is_file():
            die(f"no {a.bin / b}: cargo build -p ekabuildd -p ekabuild-cli -p ekabuild-sandbox (or --bin)")
    if not (a.bin / "ekabuild-sandbox").is_file():
        print(f"sim: warning: no {a.bin}/ekabuild-sandbox: builds run WITHOUT the sandbox", file=sys.stderr)
    nix_bin = a.nix_bin
    if nix_bin is None:
        hit = newest("/nix/store/*-nix-2.37*/bin/nix-build")
        if hit is None and shutil.which("nix-build"):
            hit = str(Path(shutil.which("nix-build")).resolve())
        if hit is None:
            die("no Nix client: pass --nix-bin")
        nix_bin = Path(hit).parent
    busybox = a.busybox or newest("/nix/store/*-busybox-static-*/bin/busybox")
    if not busybox:
        die("no static busybox in /nix/store: pass --busybox")

    parent = a.work or (Path("/cache") if Path("/cache").is_dir() else Path(os.environ.get("TMPDIR", "/tmp")))
    parent.mkdir(parents=True, exist_ok=True)
    work = Path(__import__("tempfile").mkdtemp(prefix="ekb-dialin-sim.", dir=parent))

    sim = Sim(Config(a.bin.resolve(), nix_bin, busybox, work, a))
    rc = 1
    try:
        rc = sim.run()
    except KeyboardInterrupt:
        print("\ninterrupted", file=sys.stderr)
    finally:
        sim.cleanup()
        if a.keep or rc != 0:
            print(f"kept: {work}")
        elif work.name.startswith("ekb-dialin-sim."):
            remove_tree(work)
    return rc


if __name__ == "__main__":
    sys.exit(main())
