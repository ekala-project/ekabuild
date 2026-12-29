# Release readiness (M7b WP8)

What has to hold before ekabuild is recommended beyond VMs (docs/m7-design.md
§3.2), what is proven today, the soak, the dev-machine rollback guide and the
upgrade guarantees. Decision 36: after a passing **7-day VM soak** the user
switches one dev machine for 30 days, with the rollback guide below, before
shared machines are considered (D4 (b)).

**Verdict (2026-12-27): not yet beyond VMs, for the soak only.** The tests
and the procedure exist and pass in VMs (below). The two **must** items the
rehearsal found are closed: the unprivileged GC fails closed on a
potential root it cannot read (`/root/result`, 0700 homes; concern 221),
and `ekabuild-roots`, now **on by default** in the module (Decision 37
(a): a dynamic user with only `CAP_DAC_READ_SEARCH` and `CAP_SYS_PTRACE`,
read-only file system, no network), resolves such roots so GC works; the
takeover has an import tool, `ekabuild-store-check import-nix-db`, which
adopts C++'s store in place (concern 210). Of the **should** items, the
fence is released by a stop (concern 222) and rollback keeps signatures
and every CA field (concern 211): `ekabuild rollback --to-nix` writes the
CA fields of ekabuild-era paths into `db.sqlite` after `--load-db`, with
the daemon stopped and the fence held (Decision 37 (b); never during
normal operation). The 7-day soak is **running** (§3.2). Four bugs that
made owner mode unusable on a standard NixOS layout were fixed in WP8
(concerns 218–220, 222).

## 1. What is proven, and by what

| Claim | Evidence | Status |
|---|---|---|
| Owner mode on the machine's real `/nix/store` (ext4, NixOS read-only bind mount), takeover from the C++ daemon with the in-place import (`import-nix-db`), fence, local sandboxed builds, remote builds orchestrated from the owner and imported by signature (concern 170), GC keeping the system, C++ roots and roots in `/root` and a 0700 home (`ekabuild-roots`, the module's default), and refusing to delete without the resolver; `db.sqlite` and its WAL unchanged over the owner era | `vm-owner` (`nix/tests/owner.nix`) | pass (2026-12-27) |
| Rollback to the C++ daemon on the same store (`export-validity` → `--load-db` + `copy-sigs` → `ekabuild rollback --to-nix` → `--verify --check-contents`), with no fd-store step, signatures and every CA field kept (C++-era and ekabuild-era: `nix store verify --sigs-needed 1` trusts them); C++ building on ekabuild outputs, C++ GC keeping ekabuild's rooted paths; forward again with `--verify --repair` invalidating paths C++ removed | `vm-owner`; fence released on stop, kept over a crash: `vm-module` | pass (2026-12-27) |
| Upgrade across every store and DB migration (ekabuild-db v1, ekabuild-store v1→v7, ekabuild-lease v1) with populated stores from M2b, M3b and M6 releases; inventory journal; cold tier; store-check clean | `conformance/upgrade/run.sh` (`nix/tests/upgrade.nix`) | pass (§5) |
| Long-run stability under work, faults and invariant checks | `nix run .#soak` (`nix/tests/soak.nix`, `conformance/soak/`) | harness validated by short runs (§3.1); **7-day run started 2026-12-27** (§3.2) |
| Per-build subuids, AppArmor, roots daemon | `vm-uid-isolation` (M7a WP5) | pass (earlier WPs) |
| Rootless mode C (`systemd --user` unit, per-build subuids, fd-store restart) | `vm-user-unit` (concern 194) | pass (2026-12-27) |
| Ubuntu 24.04 (own kernel, `apparmor_restrict_unprivileged_userns = 1`) with `nix/apparmor/ekabuildd`, `single` and `subuid` | `ubuntu-apparmor` (concern 195) | pass (2026-12-27) |
| Upstream functional suite with `subuid` (VM) | `vm-conformance-subuid` (concern 195) | same outcomes as `single`, and both gated on expectations.toml (one retry of unexpected failures): 222 pass / 26 skip / 5 xfail in each mode (2026-12-27, after the post-hook deadlock fix, concern 236) |
| Upstream functional suite | `conformance-ekabuild` | per `conformance/upstream/expectations.toml` |

## 2. The §3.2 checklist

1. `subuid` in the module: the default since 2026-12-27 (M7a's exit met, concern 200: `bench` +1.0–1.3% against the 2% bar); the soak runs with it. `buildUsers = "single"` opts out (e.g. for `kvm` via `extraGroups` with a `/dev/kvm` that is not world-accessible).
2. Every **must** row of §3.1: closed except 36's privhelper part (runtime
   and permanent roots go through the read-only `ekabuild-roots`, on by
   default, Decision 37 (a)). The **must** items WP8 found are closed (221
   unreadable indirect roots: fail closed, plus `ekabuild-roots`; 210:
   `import-nix-db`). The GC rule for unreadable roots (concern 223): an
   unprivileged reader fails closed; `ekabuild-roots`, which bypasses read
   and search permission checks, skips a root even it cannot read (a link in
   another user's FUSE mount) with a log line, as upstream's root daemon
   does, so one user cannot block every deleting GC.
3. Rollback rehearsed in a VM: **done** (`vm-owner`, §4).
4. 7-day soak: **running** since 2026-12-27 (§3.2); passes if it ends
   with zero failures and no trend (`report.md`).
5. Upgrade path: **done** (`upgrade`, §5), on a store populated by three old
   releases; not yet on a *soaked* store (§5).
6. Operator docs: this file's §4 (rollback guide) and §3 (logs and metrics);
   the settings that differ from upstream remain in the decisions (22, 28,
   31, 33) and the module's comments.

## 3. The soak

`nix/tests/soak.nix` (two VMs) with the driver `conformance/soak/driver.py`.

- **home** runs `services.ekabuild` as production would: `buildUsers =
  "subuid"` (sibling unit, NoNewPrivileges daemon), the default roots
  daemon (`ekabuild-roots`, Decision 37 (a); reporting under the logical
  `/nix/store`; the running soak's build predates `--real-store-dir`,
  concern 36), sandbox without fallback,
  `fod-network = pasta` (default), automatic GC with a tight `min-free` (free
  space at start minus 3 GiB, 400 MiB for `--smoke`), write-behind
  durability (default), CAS substitution from local caches. Its store
  (relocated: logical `/nix/store`, physical `/ekabuild-root/nix/store`) is on
  its own disk, which survives power cuts.
- **cache** serves the M4 channel fixture (`~/.cache/ekabuild-bench/channel-v2`,
  CAS `ekm.v2` with deltas) over HTTP and the files fixed-output builds fetch
  through `pasta`.

Each cycle: substitute the next generation (a slice of R-7d, R-2d, R-1d, R0:
curl, openssh, python3, git, gcc-wrapper, ~1 GiB of NAR each; R0 → R-7d is a
rollback through the cold tier); build the workload (`conformance/soak/workload.nix`:
a chain, a fan-in, 64 MiB random, 3000 files, a reference into the
generation, a `pasta` FOD, a C compile with the substituted gcc, a failing
build; as root and as an untrusted user); evaluate a nixpkgs attribute
through the daemon (root or untrusted, alternating) and flood 200 small adds;
unroot the previous generation and `nix-store --gc`; probe op latency. When a
fault is due (default every 60 min ± 50%): `systemctl restart`, `SIGKILL`, or a
power cut (QEMU `system_reset`), idle or in the middle of a substitution or a
build; the interrupted operation is rerun and must succeed.

**Invariants**, every cycle: every valid path is on disk and has CAS content,
nothing pending, `nix-store --verify`. **Deep**, every 6 h and after every
power cut: `nix-store --verify --check-contents` and `ekabuild-store-check
check` on the stopped daemon's state (DB integrity, every NAR re-renders,
every object reads back, materialised trees hash right, closure invariant,
cold tier consistent). A violation or a failed operation stops the run.

**Metrics** (`metrics.jsonl`, one line a minute from the in-VM sampler
`conformance/soak/vmtool.py`): daemon RSS/HWM, fds, threads, uptime; DB and
WAL size; packs and pack bytes; staging entries; free space; path counts
(valid, cas-only, pending, cold), objects, write-behind backlog
(`unsynced_paths`); the `cas/substitution` and `cas/last-compaction` lines;
load and memory. Per cycle (`cycles.jsonl`): op wall times, latency p50/p90/
p99 (path info, missing-path validity, small add), daemon error/warning
lines, auto-GC runs, the fault and the check results. `report.py` writes
`summary.json` and `report.md`: pass = no failure and no monotonic growth
after the warm-up (a sixth of the run, at most a day) in RSS (per daemon
lifetime), fds, threads or WAL.

**Run it** (needs KVM, offline; the fixture from `nix run .#bench-update-delta`
once):

```sh
nix run .#soak -- --hours 168 --out ~/soak-7d          # the 7-day run
nix run .#soak -- --hours 0.75 --out /tmp/soak-short   # validation
nix run .#soak -- --smoke --hours 0.25                 # no fixture
```

Options: `--fault-interval MIN` (60), `--deep-check-interval MIN` (360),
`--seed N`. Disk: the VM images go to `OUT/vm` (sparse, up to ~30 GiB with
the fixture) and are removed at the end; results stay in `OUT`. Watch
`OUT/cycles.jsonl` while it runs. Not in the soak yet (design §3.3): the two
peers, the C++ control node (so no throughput comparison), the 8-client
version matrix, disk-full on a loop image, fork-bomb/memory-limit builds
(the test instrumentation panics on any OOM), and the tooling check of
roadmap item 5.

### 3.1 Short runs (2026-12-26/27), harness validation

Both passed: zero invariant violations, zero failed operations, no daemon
error or warning lines.

| Run | Duration | Cycles | Rollbacks | Faults | Deep checks | Auto-GC runs |
|---|---|---|---|---|---|---|
| `--smoke` (VM closure slices, faults every 2 min) | 0.35 h | 54 | 17 | powercut ×2, powercut-build ×2, restart, sigkill, sigkill-substitute | 8 | 0 (headroom then 1.5 GiB; now 400 MiB) |
| channel fixture, `--hours 0.6 --fault-interval 8 --deep-check-interval 20` | 0.63 h | 120 | 29 (R0 → R-7d, cold tier) | powercut, powercut-build ×2, restart | 6 | 55 |

Fixture run, medians per cycle: substitute 0.8 s (max 8.8 s: R-7d → R-2d,
the glibc mass rebuild), build 3.6 s (8 attributes including the gcc
compile and the `pasta` FOD), eval 3.3 s, GC 1.4 s; deep checks 10.7 s
(`--verify --check-contents`) and 11.2 s (`ekabuild-store-check`). Op
latency p50/p99 (median of cycles): path info 46/63 ms, missing-path
validity 43/54 ms, small add 46/66 ms; the worst p99 of a small add was
4.7 s, in a cycle right after a power cut (write-behind recovery). WAL
settled at 64 MiB; fds 70–107 and threads 65–119 with no trend. RSS has no
verdict: the daemon never lived 10 minutes (deep checks and faults restart
it), so the 7-day run needs `--deep-check-interval 360` (the default) for
RSS to mean anything. DB size grows with the generations' contents (not
judged). Results: `~/soak-wp8/fixture1/` and `~/soak-wp8/smoke3/`
(`report.md`, `summary.json`, `cycles.jsonl`, `metrics.jsonl`).

After the blocker fixes (2026-12-27), `--smoke --hours 0.25` passed again:
0.28 h, 62 cycles, 20 rollbacks, powercut, powercut-build and restart
faults, 5 deep checks, 22 auto-GC runs, zero violations, failures or daemon
error lines (`/tmp/soak-smoke-blockers`). The same day `conformance-ekabuild`
gave 222 pass, 26 skip, 5 expected failures, matching
`conformance/upstream/expectations.toml`, and `vm-owner`, `vm-module` and
`vm-uid-isolation` passed.

The harness also found its own bugs on the way (cache permissions, the
relocated store's physical paths, trend verdicts from too few samples);
no ekabuild defect showed up in the soak itself. The owner-mode defects came
from `vm-owner` (§4, §6).

### 3.2 The 7-day run (restarted 2026-12-27 19:24)

Approved by the user (Decision 37 (c)); it runs while the remaining M7 work
continues, on a frozen snapshot so edits in the tree do not affect it.

- **Current run:** started 2026-12-27T19:24:24-08:00 on commit `dba2294`
  (`/tmp/ekabuild-soak-20261227b`, run directory
  `~/.cache/ekabuild-soak/2026-12-27b/`); deadline 168 h later
  (2027-01-03 ~19:30 -08:00). The user chose to restart it (2026-12-27) so
  the soak covers the concern 240 durability fix and the new defaults
  (`buildUsers = "subuid"`, Landlock filesystem rules opt-in). Paths below
  that name `2026-12-27/` apply to `2026-12-27b/` for this run.
- **Result: FAILED at cycle 4694 after 21.6 h (2026-12-28 17:02 local),
  not restarted** (the lead decides with the user). 4,694 cycles, 1,173
  rollbacks, 20 faults, 16 deep checks, 1,362 auto-GC runs; zero invariant
  violations and zero daemon error lines; RSS, WAL, fds and threads within
  their trend limits (RSS median 1.4 GB, closest to its limit: projected
  growth 319 MB against 352 MB). The one failed operation: right after a
  power cut, `nix-store -qR` of generation r2d's gcc-wrapper found it
  invalid; an auto-GC running concurrently had deleted it. Root cause and
  fix: concern 262. Product: a temp root taken while a GC ran (the
  scheduler's, or a session's that ended before the GC reached the path)
  did not protect the path for that run, unlike upstream; fixed, with a
  deterministic test. Harness: generations were not rooted between their
  substitution and use (a race even against upstream); every
  mid-operation fault (`*-substitute`, `*-build`, 9 of the 20) interrupted
  a background command that had already failed with 127 (no `nix-store`
  on the transient unit's `PATH`), so those faults were only idle faults;
  `metrics.jsonl` holds each sample up to ~40 times (re-read through a
  console that garbles megabyte outputs) and one spliced line crashed
  `report.py`, so no final report was written. All fixed; `report.py`
  now writes a report from this run's directory (verdict FAIL, the one
  failure). Validated with `nix run .#soak -- --smoke --hours 0.25
  --fault-interval 2` from the fixed tree (2026-12-28): PASS, 0.29 h, 63
  cycles, 20 rollbacks, 6 deep checks, 17 auto-GC runs, faults powercut,
  powercut-build ×2, restart, sigkill-substitute (the background commands
  now run), 20 metrics samples each once, zero violations, failures or
  daemon error lines. In it every background operation had finished before
  its fault (`fault_at_bg_state` inactive), so the delay before a
  mid-operation fault is now 0.3–2.5 s (was 1–8 s). A new 7-day run needs
  a new snapshot.
- **First run (stopped):** 2026-12-27T11:46–19:20 on `78f746b`, 1,291
  cycles, 7 faults (2 powercut, 2 powercut-build, restart, sigkill,
  sigkill-substitute), no failures; logs kept in
  `~/.cache/ekabuild-soak/2026-12-27-aborted-78f746b/`.
- **Code of the first run:** snapshot of the tree at that time: base commit `12953b2` plus
  the uncommitted working tree, including Decision 37 (a) (`ekabuild-roots`
  on by default; the soak's `home` runs it) and (b) (`ekabuild rollback
  --to-nix`), and the other agents' M7d/M7e work in progress then. Frozen
  as git commit `78f746b` in `/tmp/ekabuild-soak-20261227` and as
  `snapshot.bundle` in the run directory (`git clone snapshot.bundle`).
  Validated first from the same snapshot: `vm-owner`, `vm-module`,
  `module-owner-units`, `module-subuid-units` and `nix run .#soak --
  --smoke --hours 0.25` (PASS: 0.30 h, 40 cycles, 13 rollbacks, powercut,
  powercut-build and restart faults, 5 deep checks, 20 auto-GC runs through
  `ekabuild-roots`, zero violations, failures or daemon error lines).
- **Run directory:** `~/.cache/ekabuild-soak/2026-12-27/`: `soak.log`
  (driver output), `cycles.jsonl`, `metrics.jsonl`, `meta.json`, at the end
  `summary.json` and `report.md`; `watchdog.log`; `soak.pid` (the run's
  process group), `watchdog.pid`; `gcroot-app`/`gcroot-driver` keep the
  built driver from host GCs; `start-soak.sh` is the launcher
  (`start-soak.sh SNAPSHOT OUT`: builds `.#vmTests.x86_64-linux.soak.driver`
  and the `soak` app from the snapshot, then runs `--hours 168 --out OUT`
  under `setsid`, detached from any terminal or agent).
- **Progress:** `wc -l ~/.cache/ekabuild-soak/2026-12-27/cycles.jsonl` (one
  line per cycle, a few per minute); `tail -n1 …/cycles.jsonl | jq .`
  (failures and invariant results of the last cycle); `tail …/soak.log`;
  `tail -n1 …/metrics.jsonl` (one a minute); `kill -0 $(cat …/soak.pid)`
  (still running). An interim report: `python3
  conformance/soak/report.py ~/.cache/ekabuild-soak/2026-12-27` (writes
  `summary.json`/`report.md` there; the final run overwrites them). A
  violation or failed operation ends the run early with exit status ≠ 0
  in `soak.log`.
- **Stop:** `kill -TERM -- -$(cat ~/.cache/ekabuild-soak/2026-12-27/soak.pid)`
  (the whole process group: driver and both QEMUs), then `kill $(cat
  …/watchdog.pid)` if it is still there, and `rm -rf …/vm` if the VM
  images remain.
- **Disk budget: ≤ 40 GiB.** The VM images are sparse qcow2 files in
  `…/vm`: `home`'s store disk is fixed at 24 GiB (its automatic GC keeps
  the store within it: `min-free` at the free space at start minus 3 GiB,
  `cas-retention-max-size = 2G`), its root disk 8 GiB, `cache`'s 1 GiB; the
  fixture is shared read-only. So at most ~33 GiB plus results (a few
  hundred MiB of JSON lines over 7 days). The watchdog checks every 5
  minutes and stops the run (`SIGTERM` to the process group) if the run
  directory exceeds 40 GiB allocated or `/` has less than 10 GiB free;
  `watchdog.log` records both numbers each time. `/` had 88 GiB free at
  the start.

## 4. Rollback guide (dev machine)

This is the procedure `vm-owner` runs, step for step. It assumes NixOS with
the flake's module; the store is `/nix/store`, the state `/nix/var/nix`.
Keep a root shell open throughout. Commands as root.

### 4.1 Before the switch

- Turn off C++ GC timers and auto-GC: `nix.gc.automatic = false`,
  `nix.optimise.automatic = false`, no `min-free` in `nix.settings`.
- Add the owner configuration as a **specialisation**, so switching back is
  one command and does not need ekabuild to evaluate:

  ```nix
  # The daemon user in both configurations, with a fixed id.
  users.users.ekabuild = { isSystemUser = true; uid = 400; group = "ekabuild"; home = "/nix/var/nix/ekabuild"; };
  users.groups.ekabuild.gid = 400;
  # `ekabuild-store-check` (takeover import, rollback export) in both.
  environment.systemPackages = [ config.services.ekabuild.package ];
  specialisation.ekabuild.configuration = {
    services.ekabuild = {
      enable = true;
      coexistence = "owner";
      buildUsers = "subuid";
      # extra-: the daemon's nix.conf starts with `!include /etc/nix/nix.conf`,
      # and a plain `trusted-users` would replace what services add there
      # (Hydra's `hydra-queue-runner`, §4.6).
      settings = { extra-trusted-users = [ "root" "@wheel" ]; build-users-group = ""; };
      # Runtime and permanent roots come from `ekabuild-roots`, on by
      # default (`rootsDaemon`, Decision 37 (a)).
      # The store shows as root:root to all but the daemon (§4.6); the
      # default with a kernel >= 5.12.
      ownerStoreView = "idmapped";
    };
  };
  ```
- **GC roots the `ekabuild` user cannot read** (concern 221): a `result`
  link in `/root` or in a 0700 home is an indirect root the unprivileged
  daemon cannot resolve. ekabuild fails closed: a deleting GC (`nix-store
  --gc`, `--delete`, auto-GC) refuses with `cannot read potential root
  '/root/result' (from '/nix/var/nix/gcroots/auto/…'): Permission denied;
  refusing to delete garbage …`, while `--print-dead`/`--print-live` answer
  with a warning. The module's default roots daemon (`ekabuild-roots`,
  `rootsDaemon.permanentRoots = true`) resolves every root and GC works; it
  runs as a dynamic user with only `CAP_DAC_READ_SEARCH` (read and search
  checks) and `CAP_SYS_PTRACE` (other users' `/proc/<pid>`), on a
  read-only file system, without network. With it turned off, move such
  links under a readable directory or remove them before collecting.
- **Root-only secrets and hooks** (concern 247): nix-daemon is root and
  reads `secret-key-files` and `netrc-file` (usually `/etc/nix/netrc`,
  0600) itself. The module loads them with systemd `LoadCredential=`
  (`loadCredentials`, on by default: from `services.ekabuild.settings`,
  else `nix.settings`; `netrc-file` defaults to nix-daemon's
  `/etc/nix/netrc`), and the daemon's nix.conf names the copies in
  `/run/credentials/ekabuild.service`. Restart `ekabuild.service` after
  changing a key or netrc. A missing file is replaced by a `#missing` stand-in; a key the
  daemon cannot use fails every build when it signs, as upstream (and is
  logged at startup). The `post-build-hook` runs as the `ekabuild` user,
  never as root, with the daemon's environment and settings (`NIX_CONFIG`):
  root's `~/.aws`, ssh keys or tokens are out of its reach. Give it what it
  needs without privilege: `services.ekabuild.extraCredentials` (e.g.
  `{ aws = "/root/.aws/credentials"; }`, then
  `AWS_SHARED_CREDENTIALS_FILE=$CREDENTIALS_DIRECTORY/aws` in the hook) and
  `services.ekabuild.envVars`; ssh keys for `nix copy --to ssh-ng://` in the
  hook go in the `ekabuild` user's `~/.ssh` (`/nix/var/nix/ekabuild/.ssh`).
  Proxies (`networking.proxy`), `nix.envVars` and `CURL_CA_BUNDLE` reach the
  daemon as they reach nix-daemon (concern 246).
- The module handles four NixOS specifics (concerns 219, 220, 256): a
  writable view of the read-only `/nix/store` bound into the daemon's
  namespace only (`ekabuild-store-rw.service`), a read-only idmapped view
  that shows the daemon-owned store as `root:root` to everything else
  (`ekabuild-store-view.service`, §4.6), the daemon user in `nixbld` (a root
  C++ `LocalStore` re-owns the store dir before the fence stops it), and a
  build dir of its own (`/nix/var/nix/ekabuild-builds`).
- **ssh and logrotate** refuse config files in the store not owned by root
  (concern 256). The idmapped view (`ownerStoreView = "idmapped"`, the
  default) fixes both; it needs Linux ≥ 5.12 and a file system with
  idmapped mounts (ext4, xfs, btrfs, f2fs, tmpfs ≥ 6.3, zfs ≥ 2.2). Check
  first: `uname -r` and `stat -f -c %T /nix/store`. Between the takeover's
  `chown` and the switch (§4.2), and between the rollback's switch and its
  `chown` (§4.3), no view is mounted and ssh *from* the machine fails: keep
  a root shell or console open, run each block in one go.
- **Long-lived daemon clients**: stopping `nix-daemon.service` leaves the
  workers of connected clients running (`KillMode=process`), and they hold
  `big-lock`. Stop services that keep a daemon connection (nix-serve,
  harmonia 1.x, hydra-queue-runner, `cachix watch-store`, …) for the
  takeover; they reconnect to ekabuildd afterwards. A harmonia ≥ 3 cache
  must be replaced by nix-serve or harmonia 1.x (§4.6, known difference
  255).
- Disk: the takeover ingests every path into ekabuild's CAS
  (`/nix/var/nix/ekabuild/cas`) where it lies (no copy of the trees, no
  NAR round trip); the CAS is compressed and deduplicated, measured at
  about half of the store's size in the VM (§4.5). Check `df` first.

### 4.2 Takeover (C++ → ekabuild)

```sh
nixos-rebuild boot   # the specialisation exists in the current generation
systemctl stop nix-daemon.socket nix-daemon.service
systemctl stop nix-serve.service   # and other long-lived daemon clients (§4.1)
pgrep -x nix-daemon && echo "wait: C++ workers still running"   # repeat until empty
# NixOS bind-mounts /nix/store read-only; chown in a private namespace:
unshare -m sh -c 'mount -o remount,rw,bind /nix/store && chown -R ekabuild:ekabuild /nix/store'
# Root-owned entries only: user-owned dirs (legacy profiles/per-user/<user>,
# gcroots/per-user/<user>, Hydra's gcroots/hydra) keep their owners (§4.6).
chown -R --from=root ekabuild:ekabuild /nix/var/nix
# Import every C++-valid path in place, as the daemon user (concern 210):
# db.sqlite is read read-only with its WAL (no checkpoint needed), every
# tree is hashed and ingested into the CAS where it lies and registered
# with C++'s metadata (signatures, CA, deriver, registration time,
# realisations). It holds the fence and the state lock as ekabuildd does,
# refuses while nix-daemon or ekabuildd runs, and is resumable: rerun it
# after an interruption. Prints the paths it could not adopt.
runuser -u ekabuild -- ekabuild-store-check import-nix-db
/run/current-system/specialisation/ekabuild/bin/switch-to-configuration test
systemctl status ekabuild-store-view.service   # active; else see §4.6
stat -c %U:%G /run/current-system/sw/bin/bash   # root:root (the view)
nix store ping --store daemon
nix path-info --store daemon --all | wc -l     # must equal the C++ count:
nix path-info --extra-experimental-features read-only-local-store --store 'local?read-only=true' --all | wc -l
systemctl start nix-serve.service  # what you stopped above
```

Until the import has finished, ekabuildd refuses deleting GCs
(`<state>/ekabuild/takeover-import.incomplete` exists): a whole-store GC
deletes every store entry ekabuild does not know (upstream semantics). If
some paths fail (a tree that no longer matches C++'s narHash, a missing
tree, and their referrers), fix them and rerun, or rerun with
`--accept-failures` (their trees are then collected by the next GC).
Check that the fence holds:
`timeout 10 nix-store --store local --gc --print-dead` must time out
("waiting for the big Nix store lock"). `nixos-rebuild switch` into the
specialisation (or making it the default) is the permanent form.

### 4.3 Rollback (ekabuild → C++)

```sh
# The daemon's validity, read-only (the daemon may still run): validity.dump
# lists the paths C++'s db.sqlite lacks or has with other contents, cache/
# holds every valid path's signatures and CA as narinfos.
EXPORT=/nix/var/nix/ekabuild/rollback
runuser -u ekabuild -- ekabuild-store-check export-validity --to $EXPORT
# Stopping ekabuild releases the fence (fd store `restart`, concern 222).
systemctl stop ekabuild.socket ekabuild.service
cat /proc/locks | grep ":$(stat -c %i /nix/var/nix/db/big-lock) " && echo "STOP: big-lock still held"
/run/booted-system/bin/switch-to-configuration test        # or the base generation's
# The switch removed the idmapped view (§4.6): the chown below must see the
# real owners, or it would write the daemon's ids through the view's map.
awk '$5 == "/nix/store" && $6 ~ /idmapped/' /proc/self/mountinfo | grep -q . && echo "STOP: idmapped view still mounted"
unshare -m sh -c 'mount -o remount,rw,bind /nix/store && chown -R root:root /nix/store && chown root:nixbld /nix/store && chmod 1775 /nix/store'
chown -R --from=ekabuild root:root /nix/var/nix    # what ekabuild owns; user-owned dirs stay
nix-store --load-db < $EXPORT/validity.dump
nix store copy-sigs --all -s file://$EXPORT/cache        # signatures back (C++ writes them)
# CA fields (and ultimate, registration times, realisations) of
# ekabuild-era paths, which --load-db cannot carry (Decision 37 (b)).
# Takes ekabuild's state lock (refuses while ekabuildd runs) and the fence
# (big-lock; waits up to 30 s for C++ processes); only updates rows C++
# wrote with the same narHash. --dry-run reports without writing.
ekabuild rollback --to-nix
nix-store --verify --check-contents          # "disappeared" lines for paths ekabuild GC'd are expected
nix-store --gc --print-dead | grep -F -f <(nix-store -qR /run/current-system) && echo "STOP: system paths dead"
systemctl start nix-daemon.socket
```

Kept: every path's signatures (C++-era paths keep their `db.sqlite` row,
ekabuild-era ones get theirs back through `copy-sigs`), and the `ca` field
of every path: C++-era rows are untouched, ekabuild-era ones get theirs
from `ekabuild rollback --to-nix` (when the content address reproduces the
path, as C++'s own `addValidPath` checks), so C++ trusts them as
content-addressed (`nix store verify --sigs-needed 1`). Realisations are
written only if C++ Nix has its `BuildTraceV3` table (`ca-derivations`
enabled there once); otherwise CA derivations rebuild or re-substitute.
This is the only time ekabuild writes `db.sqlite` (Decision 12, exception
37 (b)): ekabuildd never opens it for writing (`owner_never_writes_the_nix_db`,
and `vm-owner` checks the DB and its WAL are byte-for-byte unchanged over
the owner era). ekabuild's state (`/nix/var/nix/ekabuild`) stays; delete it
only once the C++ daemon has run for a while.

### 4.4 Forward again

As §4.2, then through ekabuild:

```sh
nix-store --verify --check-contents --repair   # invalidates what C++ deleted, repairs changed trees
```

The import (`import-nix-db`, §4.2) adopts only what C++ added in between;
paths already valid in ekabuild are skipped.

### 4.5 Timing in the VM

The VM's store: 632 paths, 1.16 GiB of NAR (its NixOS closure plus the
test's), ext4 root, 2 cores (run 2026-12-27).

| Step | Time |
|---|---|
| `chown -R` of the store (private namespace) | 1.5 s |
| import (`import-nix-db`: 632 paths adopted in place, 123 MiB/s) | 10.1 s (was 21.2 s with `nix copy --all`) |
| owner era: local, remote and untrusted builds | 2.7 s |
| GC through ekabuild (with `ekabuild-roots`), the fail-closed check, `--verify --check-contents`, restart with the fence kept | 13.3 s |
| rollback: export (8 of 637 paths to `--load-db`, 8 narinfos), stop, switch, `chown`, `--load-db`, `copy-sigs`, `--verify --check-contents`, C++ build on an ekabuild output, C++ GC | 4.6 s (registration 1.3 s) |
| forward again: `chown`, import of the 4 new paths 0.3 s, `--verify --repair`, builds, GC | 14.6 s |

Extra disk of the import: 568.5 MiB of CAS packs for a 1,177.5 MiB store
(48%: 83,919 objects, compressed and deduplicated); the trees are not
copied, and nothing goes through the socket. On a dev machine the import
scales with the store's bytes (every file is read once and hashed); plan
for about half the store's size free in `/nix/var/nix/ekabuild/cas` and for
a window with no builds. An interrupted import is rerun and resumes.

### 4.6 Tools known to work in owner mode

From `vm-owner-tooling` (`nix/tests/owner-tooling.nix`), which runs this
guide's takeover with the tools installed; details and sources in
[privilege-model.md §6.1](../research/privilege-model.md). Two system
programs check that store files are root-owned (concern 256); the module's
root-owned view (below, on by default) keeps them working. One cache server
does not work (harmonia ≥ 3, known difference 255).

| Tool | Status |
|---|---|
| OpenSSH client (root and users; so `nix copy`/remote builds *from* this machine, `git` over ssh) | good with the root-owned view (VM: root, a user, `nix copy` over `ssh://` and `ssh-ng://` both ways, after a reboot). Without it (`ownerStoreView = "none"`): `Bad owner or permissions on /nix/store/…/20-systemd-ssh-proxy.conf` (NixOS's `/etc/ssh/ssh_config` includes it from the store; a home-manager `~/.ssh/config` is a store link too); then set `programs.ssh.systemd-ssh-proxy.enable = false` and avoid a store-linked `~/.ssh/config`. Incoming ssh (sshd) works either way |
| logrotate | good with the root-owned view (VM). Without it: refuses its config (`file owner is wrong`), logs are not rotated |
| sudo | good (VM) |
| nix-serve (`services.nix-serve`) | good (VM): signed narinfos, NARs, ekabuild-era paths, after a reboot |
| harmonia 1.x | good (VM) |
| **harmonia ≥ 3 (`services.harmonia` in current nixpkgs)** | **known difference** (concern 255, decided 2026-12-28): it reads `/nix/var/nix/db/db.sqlite` itself, which ekabuild never writes; ekabuild-era paths are missing and collected paths keep stale narinfos. Workaround: serve the store with nix-serve (`services.nix-serve`) or harmonia 1.x (a daemon client, e.g. from nixos-24.11), both good in the VM |
| `nix copy` over `ssh-ng://` and `ssh://`, both directions, owner as client or server | good (VM) |
| `nix-store --verify --check-contents`, `--optimise`, `nix why-depends`, `nix path-info --closure-size` | good (VM) |
| `nix profile install` (root, users), legacy `profiles/per-user/<user>`, `nix-collect-garbage -d` | good (VM) |
| `nixos-rebuild switch`/`boot` into the owner configuration, reboot | good (VM: `nix-env -p …/system --set`, `switch-to-configuration boot`, reboot; no tmpfiles warnings) |
| `cachix watch-store` / `watch-exec` | good after the `.lock` fix (VM: its inotify trigger, emulated) |
| `cachix push` | expected good (source: daemon for path info, NAR from the files); not run, needs the cachix service |
| Hydra | expected good (source: everything through the daemon, roots in `gcroots/hydra` honoured); use `extra-trusted-users` (§4.1) and stop the queue runner for the takeover |

**Root-owned view (`ownerStoreView`, concern 256).** In owner mode on
`/nix/store` with a kernel ≥ 5.12 the module mounts, early in boot (before
`sysinit.target`), a read-only idmapped bind over `/nix/store`
(`ekabuild-store-view.service`) that shows the daemon's files as
`root:root`, as upstream's layout, to everything but ekabuildd; ekabuildd
writes through its own unmapped view (`/run/ekabuild-store-rw`), and new
paths show as root's at once. Details: [privilege-model.md
§6.1](../research/privilege-model.md). To check it:

```sh
systemctl status ekabuild-store-view.service
findmnt -o TARGET,VFS-OPTIONS --mountpoint /nix/store   # the last line: ro,…,idmapped
stat -c %U:%G /run/current-system/sw/bin/bash             # root:root
stat -c %U:%G /run/ekabuild-store-rw/$(basename $(readlink -f /run/current-system))   # ekabuild:ekabuild (on disk)
```

- It needs Linux ≥ 5.12 and a file system with idmapped mounts (ext4,
  xfs, btrfs, f2fs, tmpfs ≥ 6.3, zfs ≥ 2.2; not 9p or NFS). If the mount is
  refused the unit fails with the kernel, the file system and the hint to
  set `services.ekabuild.ownerStoreView = "none"`, and ekabuildd, which
  requires the view, does not start. With `"none"`, ssh and logrotate fail
  as in the table.
- `ekabuild.service` requires the view and starts after it; restarting the
  view restarts the daemon, and **stopping the view stops the daemon** (and
  releases the fence). A switch never re-mounts it.
- The rollback (§4.3) removes it: switching to a configuration without
  `services.ekabuild` stops the unit (`umount -l /nix/store`, only if the
  top mount there is idmapped), and the store then shows its real owner,
  `ekabuild`, until the guide's `chown` makes it `root`'s again. The guide's
  check (`STOP: idmapped view still mounted`) guards that `chown`: through
  the view, `chown root` would write the daemon's ids. Forward again (§4.4),
  the switch mounts it again.
- `/run/ekabuild-store-rw` is a writable view of the store in the host
  namespace (as before); only root and the daemon user can write through it.

## 5. Upgrade guarantees

`conformance/upgrade/run.sh` builds ekabuild at three earlier commits from
their own `nix/package.nix` (by `builtins.fetchGit`, no shared target dir)
and runs `nix/tests/upgrade.nix`: one store and state dir used in turn by
M2b `03e87d1` (store schema v1: adds, roots, GC), M3b `917e913` (v2:
sandboxed builds, substitution from a `file://` cache) and M6 `bc81948` (v5
and the lease domain: builds, substitution, GC with the cold tier), then
opened by HEAD (v7). Proven (run 2026-12-26):

- the migrations apply in order across releases: after M2b `ekabuild-db` 1,
  `ekabuild-store` 1; after M3b store 1–2; after M6 store 1–5 and
  `ekabuild-lease` 1; HEAD adds store 6 (`build-history`) and 7
  (`write-behind`);
- every rooted path of every era stays valid with the narHash it had, and
  `nix-store --verify --check-contents` is clean; paths an era collected stay
  deleted; every era's roots are still roots;
- the inventory journal (v4) gets an epoch and records new paths;
- HEAD builds, substitutes from a cache, and its GC sends an old era's
  unrooted paths to the cold tier (5 cold paths);
- `ekabuild-store-check check` on the stopped store: integrity ok, 15 paths
  rendered, 241 objects read, 0 problems.

Guarantee: a store written by any release since M2b opens under HEAD with no
manual step; migrations are forward-only (no downgrade: an older release
refuses a newer schema). Not covered: commits before M2b (no daemon), a store
with peers' and leases' rows (the M6 era runs without peers), and an
upgrade on a soaked store.

## 6. Open concerns that block "beyond VMs"

| # | Concern | Why it blocks | Bar |
|---|---|---|---|
| — | The 7-day soak (§3). | Decision 36 | must |
| 234 | `PrivateTmp` on ekabuildd and the roots daemon hides indirect roots under `/tmp`: their `gcroots/auto` links look dangling, are removed and the paths collected. | GC safety | should |
| 172 | iptables fault cases and `verified` pairs untested in VMs. | Peers only | should |
| 235 | Rest of 39: worker-level substitution progress, `actFileTransfer`, CAS byte progress, warnings from other threads. | Operability | nice |

Closed on 2026-12-28: 256 (ssh and logrotate in owner mode: the module's
root-owned idmapped view, `ownerStoreView`, §4.6) and 255 (harmonia ≥ 3:
decided as a known difference, workaround nix-serve or harmonia 1.x).
Closed on 2026-12-27: 223 (the GC rule for unreadable roots: a reader
that bypasses permission checks, i.e. `ekabuild-roots`, logs and skips a
root even it cannot read, as upstream's root daemon does; an unprivileged
reader still fails closed, Decision 37 (a); see the concern), 36's relocated
part (`/proc` scan and `ekabuild-roots --real-store-dir` match the physical
store dir too), 9 (dropped log lines reported), 26/95 (persistent narinfo
cache for HTTP caches), 39 (live warnings, `actSubstitute`/`actCopyPath`
with progress; rest in 235), 192 (startup sweep of stale build dirs);
221 (fail closed, and `ekabuild-roots` on by
default, Decision 37 (a)), 210 (`import-nix-db`), 222 (fd store released on
stop) and 211 (signatures by `copy-sigs`; CA fields by `ekabuild rollback
--to-nix`, Decision 37 (b)). Fixed by WP8: 218 (owner mode refused its own socket-activated listener
as "foreign": it never started on `/nix/var/nix`), 219 (`ReadWritePaths`
cannot make NixOS's read-only store writable), 220 (store dir and build dir
re-owned by C++ `LocalStore` and the nix package's tmpfiles). Concern 140
(CLAUDE.md check) is fixed (`scripts/check.sh`), and 170 is covered by
`vm-owner`.
