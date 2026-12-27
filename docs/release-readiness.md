# Release readiness (M7b WP8)

What has to hold before ekabuild is recommended beyond VMs (docs/m7-design.md
§3.2), what is proven today, the soak, the dev-machine rollback guide and the
upgrade guarantees. Decision 36: after a passing **7-day VM soak** the user
switches one dev machine for 30 days, with the rollback guide below, before
shared machines are considered (D4 (b)).

**Verdict (2026-12-27): not yet beyond VMs, for the soak only.** The tests
and the procedure exist and pass in VMs (below). The two **must** items the
rehearsal found are closed: the unprivileged GC now fails closed on a
potential root it cannot read (`/root/result`, 0700 homes; concern 221),
and the optional root-run `ekabuild-roots` resolves such roots so GC works
(awaiting sign-off against Decision 23, §6); the takeover has an import
tool, `ekabuild-store-check import-nix-db`, which adopts C++'s store in place
(concern 210). Of the **should** items, the fence is released by a stop
(concern 222) and rollback keeps signatures and C++-era CA fields (concern
211; ekabuild-era CA fields still need a Decision 12 call). What remains
is the 7-day soak. Four bugs that made owner mode unusable on a standard
NixOS layout were fixed in WP8 (concerns 218–220, 222).

## 1. What is proven, and by what

| Claim | Evidence | Status |
|---|---|---|
| Owner mode on the machine's real `/nix/store` (ext4, NixOS read-only bind mount), takeover from the C++ daemon with the in-place import (`import-nix-db`), fence, local sandboxed builds, remote builds orchestrated from the owner and imported by signature (concern 170), GC keeping the system, C++ roots and roots in `/root` and a 0700 home (`ekabuild-roots`), and refusing to delete without the resolver | `vm-owner` (`nix/tests/owner.nix`) | pass (2026-12-27) |
| Rollback to the C++ daemon on the same store (`export-validity` → `--load-db` + `copy-sigs` → `--verify --check-contents`), with no fd-store step, signatures and C++-era CA fields kept; C++ building on ekabuild outputs, C++ GC keeping ekabuild's rooted paths; forward again with `--verify --repair` invalidating paths C++ removed | `vm-owner`; fence released on stop, kept over a crash: `vm-module` | pass (2026-12-27) |
| Upgrade across every store and DB migration (ekabuild-db v1, ekabuild-store v1→v7, ekabuild-lease v1) with populated stores from M2b, M3b and M6 releases; inventory journal; cold tier; store-check clean | `conformance/upgrade/run.sh` (`nix/tests/upgrade.nix`) | pass (§5) |
| Long-run stability under work, faults and invariant checks | `nix run .#soak` (`nix/tests/soak.nix`, `conformance/soak/`) | harness validated by a short run (§3); **7-day run not started** |
| Per-build subuids, AppArmor, roots daemon | `vm-uid-isolation` (M7a WP5) | pass (earlier WPs) |
| Upstream functional suite | `conformance-ekabuild` | per `conformance/upstream/expectations.toml` |

## 2. The §3.2 checklist

1. `subuid` in the module: done (M7a); the soak runs with it.
2. Every **must** row of §3.1: closed except 36's privhelper part (runtime
   roots go through upstream's `nix store roots-daemon`, D2 (a)). The
   **must** items WP8 found are closed (221 unreadable indirect roots: fail
   closed, plus the candidate `ekabuild-roots`; 210: `import-nix-db`).
3. Rollback rehearsed in a VM: **done** (`vm-owner`, §4).
4. 7-day soak: harness ready (§3), run pending (the user starts it).
5. Upgrade path: **done** (`upgrade`, §5), on a store populated by three old
   releases; not yet on a *soaked* store (§5).
6. Operator docs: this file's §4 (rollback guide) and §3 (logs and metrics);
   the settings that differ from upstream remain in the decisions (22, 28,
   31, 33) and the module's comments.

## 3. The soak

`nix/tests/soak.nix` (two VMs) with the driver `conformance/soak/driver.py`.

- **home** runs `services.ekabuild` as production would: `buildUsers =
  "subuid"` (sibling unit, NoNewPrivileges daemon), sandbox without fallback,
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
      settings = { trusted-users = [ "root" "@wheel" ]; build-users-group = ""; };
      # Runtime roots, and (pending sign-off, Decision 23) every permanent
      # root resolved as root by `ekabuild-roots`:
      rootsDaemon = { enable = true; permanentRoots = true; };
    };
  };
  ```
- **GC roots the `ekabuild` user cannot read** (concern 221): a `result`
  link in `/root` or in a 0700 home is an indirect root the unprivileged
  daemon cannot resolve. ekabuild fails closed: a deleting GC (`nix-store
  --gc`, `--delete`, auto-GC) refuses with `cannot read potential root
  '/root/result' (from '/nix/var/nix/gcroots/auto/…'): Permission denied;
  refusing to delete garbage …`, while `--print-dead`/`--print-live` answer
  with a warning. With `rootsDaemon.permanentRoots` the root-run
  `ekabuild-roots` resolves every root and GC works; without it, move such
  links under a readable directory or remove them before collecting.
- The module handles three NixOS specifics (concerns 219, 220): a writable
  view of the read-only `/nix/store` bound into the daemon's namespace only
  (`ekabuild-store-rw.service`), the daemon user in `nixbld` (a root C++
  `LocalStore` re-owns the store dir before the fence stops it), and a build
  dir of its own (`/nix/var/nix/ekabuild-builds`).
- Disk: the takeover ingests every path into ekabuild's CAS
  (`/nix/var/nix/ekabuild/cas`) where it lies (no copy of the trees, no
  NAR round trip); the CAS is compressed and deduplicated, measured at
  about half of the store's size in the VM (§4.5). Check `df` first.

### 4.2 Takeover (C++ → ekabuild)

```sh
nixos-rebuild boot   # the specialisation exists in the current generation
systemctl stop nix-daemon.socket nix-daemon.service
pgrep -x nix-daemon && echo "wait: C++ workers still running"   # repeat until empty
# NixOS bind-mounts /nix/store read-only; chown in a private namespace:
unshare -m sh -c 'mount -o remount,rw,bind /nix/store && chown -R ekabuild:ekabuild /nix/store'
chown -R ekabuild:ekabuild /nix/var/nix
# Import every C++-valid path in place, as the daemon user (concern 210):
# db.sqlite is read read-only with its WAL (no checkpoint needed), every
# tree is hashed and ingested into the CAS where it lies and registered
# with C++'s metadata (signatures, CA, deriver, registration time,
# realisations). It holds the fence and the state lock as ekabuildd does,
# refuses while nix-daemon or ekabuildd runs, and is resumable: rerun it
# after an interruption. Prints the paths it could not adopt.
runuser -u ekabuild -- ekabuild-store-check import-nix-db
/run/current-system/specialisation/ekabuild/bin/switch-to-configuration test
nix store ping --store daemon
nix path-info --store daemon --all | wc -l     # must equal the C++ count:
nix path-info --extra-experimental-features read-only-local-store --store 'local?read-only=true' --all | wc -l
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
unshare -m sh -c 'mount -o remount,rw,bind /nix/store && chown -R root:root /nix/store && chown root:nixbld /nix/store && chmod 1775 /nix/store'
chown -R root:root /nix/var/nix
nix-store --load-db < $EXPORT/validity.dump
nix store copy-sigs --all -s file://$EXPORT/cache        # signatures back (C++ writes them)
nix-store --verify --check-contents          # "disappeared" lines for paths ekabuild GC'd are expected
nix-store --gc --print-dead | grep -F -f <(nix-store -qR /run/current-system) && echo "STOP: system paths dead"
systemctl start nix-daemon.socket
```

Kept: every path's signatures (C++-era paths keep their `db.sqlite` row,
ekabuild-era ones get theirs back through `copy-sigs`) and the `ca` field
and realisations of every C++-era path. Still lost: the `ca` field of
ekabuild-era content-addressed paths and their realisations, since C++ Nix
can only register those by copying the NAR again and Decision 12 keeps
ekabuild from writing `db.sqlite` (concern 211); such paths need a
signature (`nix store sign`) to be copied to a store that requires one, and
CA derivations rebuild or re-substitute. ekabuild's state
(`/nix/var/nix/ekabuild`) stays; delete it only once the C++ daemon has run
for a while.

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
| 221 | **Sign-off: `ekabuild-roots`**, a root-run reader of permanent and runtime roots (module `rootsDaemon.permanentRoots`, off by default): a root helper of ekabuild's own, which Decision 23 defers. Without it the GC is safe (it fails closed) but refuses to delete while any `result` link sits in `/root` or a 0700 home. | GC usability on a desktop | decision |
| 223 | A user can block every deleting GC with a root even root cannot read (a link in their FUSE mount). | GC availability | should |
| 211 | The `ca` fields and realisations of ekabuild-era paths are still lost on rollback: registering them needs a NAR copy or writing `db.sqlite` (Decision 12 forbids). Signatures and C++-era fields are kept. | Rollback fidelity | should (decision) |
| 36 | Runtime roots need upstream's `nix store roots-daemon` (module `rootsDaemon.enable`); the soak's relocated store does not run it. | GC safety on a desktop with long-running processes | should (enable it on the dev machine) |
| 172 | iptables fault cases and `verified` pairs untested in VMs. | Peers only | should |
| 9, 26/95, 39 | Operational (dropped log lines, narinfo cache in memory, late warnings). | Operability | should |

Closed on 2026-12-27: 221 (fail closed, plus the candidate helper above),
210 (`import-nix-db`), 222 (fd store released on stop) and 211's
signatures. Fixed by WP8: 218 (owner mode refused its own socket-activated listener
as "foreign": it never started on `/nix/var/nix`), 219 (`ReadWritePaths`
cannot make NixOS's read-only store writable), 220 (store dir and build dir
re-owned by C++ `LocalStore` and the nix package's tmpfiles). Concern 140
(CLAUDE.md check) is fixed (`scripts/check.sh`), and 170 is covered by
`vm-owner`.
