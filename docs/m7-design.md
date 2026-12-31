# M7 design: mesh and extensions

*Proposed 2026-12-26. Inputs: `research/README.md` (Decisions 1–35, especially 3, 5, 6, 22–24, 26, 27, 29–35), `research/architecture-roadmap.md` (M7 row; open items 5 and 7), `research/orchestrator.md` (**OR §n**: §3.6 hedging, §6 phase (c), §7.1 topology), `research/privilege-model.md` (**PM §n**: §2.3 model C, §3 kernel realities, §5.1–5.6), `research/iets-inspiration.md` (**II §n**), `research/eval-store-load.md` (**ESL §n**), `research/experiments/materialisation.md`, `docs/m3-design.md` (§4.5, D3), `docs/m4-design.md` (D13), `docs/m5-design.md`, `docs/m5-results.md`, `docs/m6-design.md`, `docs/concerns.md` (open items up to 179), and the code seams `ekabuild-build::local::UidBroker`, `ekabuild-sandbox`, `ekabuild-gc::roots::RuntimeRoots`, `nix/module.nix`. `docs/m6-results.md` does not exist yet (the M6 exit tests are running). Design only; nothing is implemented. Items for the user are marked **DECISION NEEDED** and collected in §10.*

## 0. Summary

- The roadmap's M7 row is a bundle of unrelated extensions, and its exit is "each feature behind a flag, with its own benchmark". This document therefore splits M7 into **seven independent sub-milestones** (M7a–M7g). Each has its own flag, benchmark and exit criterion, and none blocks another except where §1 says so.
- It **re-orders** the row by value to the user's goals (Decision 3 and the project goal: a drop-in daemon, cheap updates, an orchestrator) and by risk. It also **adds** two items the row lacks: per-build subuids (the Decision 26 follow-up) and a hardening and release-readiness track (Decision 29).
- **"v3 deltas" is reconciled with what shipped.** M4b already ships published `zstd --patch-from` deltas (weekly 7.36×). M6c ships on-demand peer deltas (`CasDeltas`, concern 178). Decision 34 dropped casita slicing. What is left is overhead around the deltas: manifests are 9% of the weekly transfer (concern 129), delta range requests (158), push limits (160) and CAS substitution throughput (106, 130). M7c covers these; no new delta codec is proposed.
- **composefs** turns out to conflict with the unprivileged daemon (it needs root mounts) and with Decision 3's "the store dir behaves exactly as upstream". It drops to an optional, export-only experiment at the end (M7g, D6).
- **Evaluator co-design** is split. Everything ekabuild can do alone (benchmarks, a `NixRemote` front-end, an experimental `ekabuild-trees` feature) is internal. Contacting numtide or Mic92, or proposing proto changes, is **DECISION NEEDED** (D5).

| Order | Sub-milestone | Flag (default until its exit is met) | Goal served |
|---|---|---|---|
| 1 | **M7a** per-build subuids and mode C | `build-uid-broker = single \| subuid` (`single`) | drop-in: closes the biggest security gap of the unprivileged daemon |
| 1′ | **M7b** hardening, release readiness, VM soak (runs alongside every other item) | per item; the soak is a VM test | drop-in: what must hold before recommending ekabuild beyond VMs |
| 2 | **M7c** update transfer v3 (manifests, delta packing, throughput) | `cas-manifest-version = 1 \| 2` (push side), client accepts both | cheap updates |
| 3 | **M7d** runtime estimates, reservations and fair share across orchestrators | `placement-estimates = off \| history`, `peer-reservations = off \| on` | orchestrator |
| 4 | **M7e** speculative and duplicate execution | `speculative = off \| stragglers \| critical-path` (`off`) | orchestrator |
| 5 | **M7f** evaluator co-design (internal parts; outreach gated by D5) | `grpc-listen` (unset), `ekabuild-trees` feature (`experimental-features`) | drop-in for non-CppNix evaluators; cheap source updates |
| 6 | **M7g** composefs export (experiment, D6) | `ekabuild export-image` (separate tool) | none directly; runtime/CI images |

Common rules: each flag ships **off**. A feature's default can flip only after its exit criterion is met and recorded in `docs/m7-results.md`. Each benchmark lives under `conformance/bench/<name>/` with a `nix run .#bench-<name>` entry, offline unless a decision says otherwise. Upstream's suite stays at **214 pass / 26 skip / 4 xfail / 0 unexpected**, with each flag both off and on (the control stays 218/26/0).

## 1. Prioritisation

| Sub-milestone | Value | Risk | Depends on | Why this position |
|---|---|---|---|---|
| M7a subuids + mode C | **High.** Today every build runs as the daemon uid (Decision 26, M3 §4.5): one kernel-level sandbox escape yields the **store owner**. That is deferred root on NixOS. Concurrent builds of different users, and lease borrowers' builds (M6 §8.4), share that uid. It also restores the `uid-range` system feature | Medium: setuid `newuidmap` versus `NoNewPrivileges` (D1); output ownership hand-back; kernel and distro variance | none | It is the precondition for recommending ekabuild on shared machines (Decision 26) and for leases to strangers. It is self-contained, behind the existing `UidBroker` seam |
| M7b hardening + soak | **High.** It decides whether ekabuild leaves VMs (Decision 29) | Low per item; the soak needs machine time, not design | none (M7a's broker joins the soak once it lands) | It runs in parallel from day one. It is the only path to a real-machine switch |
| M7c update transfer v3 | **Medium–high.** Decision 3's headline. Weekly is 7.36× today; the manifest share caps it, and fast-link throughput is 3–4× worse than NAR (concern 130) | Medium: an `ekm.v1` successor touches a frozen format (M4 D3) and ekapkgs-serve (concerns 114, 115) | Decision 32 hosting, for the ekapkgs side only | Highest remaining lever on the user's first goal, but the 7.36× and 6.77× gates are already met, so it follows the security work |
| M7d estimates + fair share | **Medium.** Every placement uses `R = 60 s` today (concern 175). Fair share matters once two homes share builders (Decision 6) | Medium–high: distributed protocol and policy | M6a sessions | Estimates are cheap and help placement at once. Reservations matter only under real contention, which the user does not have yet |
| M7e hedging | **Low–medium.** It cuts tail latency, and can double as `verified` runs (concern 162) | Medium: two NARs for one input-addressed path; network side effects of FODs | M7d estimates (stragglers are defined against them) | Useless without estimates; the OR §3.6 gains assume heterogeneous fleets |
| M7f evaluator co-design | **Medium, partner-dependent.** Cold iets upload 1.89 s → ~0.3 s [I]; a nixpkgs bump upload ~212 MB → ~5 MB [I] (II §4c) | High external risk: iets is young and changes fast, and the proto is Mic92's (II §5) | D5 for anything outward-facing | Internal parts are cheap and produce the numbers an outreach would need |
| M7g composefs | **Low.** Materialisation is not a bottleneck (update ~1 s; cold 7.8 GiB closure 24–36 s, M4) | High: root mounts, overlay `/nix/store`, ext4 verity flag | D6; a root helper if ever in-daemon | Conflicts with Decisions 3 and 23 as an in-daemon mode |

**Critical path:** M7a → (M7b soak with `subuid`) → D4 (leave VMs). M7c, M7d and M7f-internal can run in parallel with M7a, since they touch disjoint crates (§9).

**Not in M7** (non-goals, or deferred again):
- macOS, Lix clients and builders, an own evaluator (roadmap §1; Decisions 4, 10);
- tier-3 per-connection parser workers (PM §5.2), which wait for the soak's evidence on where parsing risk actually sits;
- the root helper (model B), unless D2 says otherwise;
- a minimum-client-protocol decision (roadmap open item 6), which stays synthetic-only.

## 2. M7a: per-build subuids and mode C

### 2.1 The gap

- `SingleUid` is the only `UidBroker` (`ekabuild-build/src/local.rs:120-145`). The sandbox helper hard-codes the maps `1000 <uid> 1` and `100 <gid> 1` (concern 52, `ekabuild-sandbox/src/lib.rs:90`).
- Consequences (M3 §4.5):
  - a builder that escapes its namespaces runs as the store owner;
  - builds of different clients can tamper with each other's outputs after an escape;
  - store inputs appear inside the sandbox as owned by uid 1000, the builder itself, where upstream shows the overflow uid. Read-only binds keep that harmless, but it is observable;
  - `uid-range` derivations get `InputRejected`;
  - leases are documented as "for machines whose builds you would run anyway" (M6 §8.4).

### 2.2 Design: one mapped build namespace, nested per-build maps (PM §5.4)

```
init userns                anchor userns (made once, newuidmap)    per-build userns (nested)
┌──────────────────────┐   ┌──────────────────────────────────┐    ┌───────────────────────────────┐
│ ekabuildd as D       │fd │ 0 → D;  [B, B+N) → [B, B+N)      │    │ 1000 → B+s·k                  │
│ acceptor (PEERCRED)  │──►│ stage 1 (setns; root here):      │───►│ (uid-range: 0..65535 → B+s·k) │
│ store, CAS, DB, sched│   │ writes child map, chowns outputs │    │ builder; D unmapped (65534)   │
└──────────────────────┘   └──────────────────────────────────┘    └───────────────────────────────┘
```

1. **At startup** (`build-uid-broker = subuid`), ekabuildd runs `ekabuild-sandbox --userns-anchor`. This child `unshare(CLONE_NEWUSER)`s and waits on a pipe. The daemon runs `newuidmap`/`newgidmap` on the child's pid with `0 → D` (the daemon's uid) and `B → B` for the configured subordinate range `[B, B + N)`. This is exactly upstream nswrapper's map (PM §1.2), and `newuidmap` must run from a process other than its target. The daemon opens `/proc/<pid>/ns/user` and keeps that fd; the anchor exits. An nsfs fd keeps the namespace alive with no process in it. (Since concern 200, a `--stdio` store server's anchor child instead leaves a holder, `ekabuild-sandbox --userns-hold`, in the namespace, serving the fd on `$XDG_RUNTIME_DIR/ekabuild/userns-<ranges>.sock` to later daemons of the user until `build-userns-hold` seconds (600) pass idle; they check it by reading the holder's `/proc` maps instead of entering it.)
   - In Owner mode the fd also goes into systemd's fd store (as the fence fd, concern 56), so restarts don't re-run `newuidmap`.
   - Startup checks as nswrapper (`nswrapper.cc:32-42`): the range doesn't wrap and contains neither D nor the daemon's gid, and `/etc/subuid` grants it. Fail loudly; never fall back to `single` silently (C.15).
2. **Per build**, the broker hands out a **slot** `s` with host uid `B + s·k`, where `k = 1`, or `k = 65536` for a slot that serves `uid-range` builds. The `SandboxSpec` gains `userns_fd` and `id_map` fields (concern 52).
   - Stage 1 (single-threaded, exec'd) `setns`es into the anchor namespace. Its euid D owns that namespace, so this needs no privilege; inside, it is uid 0 with `CAP_SETUID` over the range.
   - Stage 1 then forks stage 2 into a **nested** user namespace and writes its map `1000 → B + s·k` (one uid) or `0 → B + s·k` (65536 ids, `uid-range`). No setuid binary runs per build.
   - D is unmapped in the nested namespace, so store inputs show as the overflow uid (65534), as upstream.
3. **After the builder exits** (PID namespace and cgroup empty, M3 §5 step 1), a short stage-1 step inside the anchor namespace, where it is root over the range, walks each output with `openat2` beneath and no symlinks. It `fchown`s each entry to 0 (= D on the host). Then normal registration runs: canonicalise, scan, publish. `UidBroker::uid_range` returns the slot's range, so canonicalisation rejects foreign owners as upstream does (`derivation-builder-impl.cc:160-240`).
   - **Build-dir cleanup and `keep-failed`** use the same in-namespace step, because D cannot unlink S-owned files in S-owned directories. `keep-failed` directories are chowned to D and made 0755, as today.
4. **Unchanged:** `cgroup.kill` (the cgroup belongs to D), pidfd supervision, netns, seccomp, NNP for builders.
   - PTYs: the sandbox already mounts its own devpts; the slave is chowned in the nested namespace.
   - `kvm`: `newgidmap` maps only subgid ranges and D's own gid, so the host `kvm` group cannot be mapped. The `kvm` feature then needs a world-accessible `/dev/kvm` (PM §2.3). The probe reports this; `system-features` drops `kvm` when it isn't accessible.
5. **Range sizing.** Default `build-subuid-slots = max-jobs + 8` (nested recursive builds and peer jobs, at most 65536). It uses 65536-wide slots only when `uid-range` is in `system-features`. The module allocates `ekabuild:<B>:<N>` explicitly, with `N` = 2^23 as PM §3 suggests. Slot offsets are fixed (concern 239): one-id slots at `0..slots`, 65536-id slots at every later multiple of 65536 (`uid-range` therefore needs `N` ≥ 131072), so daemons with different `build-subuid-slots` agree on them.
6. **Slots across daemons of one user (concern 239).** Every ekabuildd of the user with the same ranges (the socket daemon, `--stdio` store servers of other stores) takes a slot by `flock`ing `slot-<offset>` (`LOCK_EX|LOCK_NB`, lowest free first) in `<home>/.local/state/ekabuild/uid-slots/<uidbase>-<count>-<gidbase>-<count>/`, `<home>` from `/etc/passwd` (the module's `ekabuild` user: the ekabuild state dir; mode C: the user's home), else a private `$XDG_RUNTIME_DIR`, else the store's ekabuild state dir with a warning. That mirrors upstream's `auto-allocate-uids` (`<state>/userpool2/slot-<n>`, `nix:src/libstore/unix/user-lock.cc`), but per user rather than per store. The lock fd travels to the helper with the anchor (`SCM_RIGHTS`), which keeps it until it exits, so the slot stays taken while anything of the build may run even if the daemon dies; the kernel releases a killed holder's lock. A process-local table and condvar still order the daemon's own builds; slots held elsewhere are polled (100 ms) within the 60 s wait. `reclaim_any` (the startup sweep of concern 192, stale chroots) holds a `gate` lock exclusively, which keeps new slots from being taken meanwhile, and hands back only ids whose slots no other process holds.
7. **`unsafe` scope (Decision 24).** The anchor fd is an fd-inheritance case: one fd left without `CLOEXEC` for the helper. (Since concern 200 the daemon instead sends it with the spec as `SCM_RIGHTS` over a socket on the helper's stdin, `SandboxSpec::userns_fd_passed`: the inherited fd's `pre_exec` hook made every build spawn a `fork` of the daemon, ≈ 8 ms, instead of a `posix_spawn`, ≈ 0.2 ms. Only `--userns-check` and `--userns-chown` still inherit it.) rustix's safe `setns` (`rustix::thread::move_into_link_name_space`) covers the rest. Concern 31's `close_range` wrapper lands in `ekabuild-sys::sandbox` at the same time, so the helper can close stray fds instead of refusing to run.

**NixOS module.** `services.ekabuild.buildUsers = "single" | "subuid"` sets `users.users.ekabuild.subUidRanges`/`subGidRanges` and the setting. It must also resolve `NoNewPrivileges = true` (`nix/module.nix:532-537`): with NNP set, the setuid `newuidmap` exec'd by the daemon does not gain privilege. **DECISION NEEDED (D1)**, §10.

### 2.3 Completing mode C (PM §2.3, §5.4)

- **AppArmor:** ship `nix/apparmor/ekabuildd` with `userns,` for the daemon and helper binaries, and a module option to load it. The startup probe already hints on `apparmor_restrict_unprivileged_userns` (`ekabuild-sandbox/src/probe.rs:227`). The profile turns that hint into a documented fix.
- **Rootless deployments:** a `systemd --user` unit and docs for a dev laptop or CI container, with no NNP and with `Delegate=yes`. There the daemon runs `newuidmap` itself. Document Docker's default seccomp blocking userns, and the remedies.
- **Runtime roots (concern 36):** an unprivileged daemon cannot scan other users' `/proc`. `RuntimeRoots::RootsDaemon` already speaks upstream's `use-roots-daemon` protocol (`ekabuild-gc/src/roots.rs:41-43`). The module can run upstream's own `nix store roots-daemon` as root, so ekabuild adds no root code of its own. **D2** decides whether that, rather than our privhelper, closes the item.
- **Legacy root-owned paths** (PM §5.5): mode C cannot adopt them. Keep `ignore-gc-delete-failure` semantics and document `ekabuild migrate --chown`, a root one-shot run offline, as the path.

### 2.4 Benchmark, tests and exit

- **Isolation VM test** `nix/tests/uid-isolation.nix`:
  - two concurrent builds, each trying to signal, ptrace, read `/proc/<pid>/environ` of, and write into the other's build dir and outputs. All are refused, and the `user-sandboxing` and `setuid` security ports pass;
  - a probe that runs as its slot uid **on the host** (via the anchor) cannot write `/nix/store`, the state dir or another slot's tree;
  - a `uid-range` derivation builds;
  - a `keep-failed` tree is readable and deletable.
- **Difftest:** the 19 probes are identical to the C++ daemon with `sandbox = true`. The identity probe gains a store-owner check (65534 in both).
- **Benchmark** `bench-uid`: `nix run .#bench` plus 200 trivial sandboxed builds, `single` against `subuid`.
- **Exit:** all of the above pass, the upstream suite is unchanged with `subuid`, and the median per-build overhead is ≤ 5 ms and ≤ 2% on `bench`. The dogfood and soak VMs (§3.3) run with `subuid`. Then the module default flips to `subuid` wherever `/etc/subuid` is managed (NixOS), and the M6 §8.4 lease caveat is lifted.
- **Rootless CI matrix** (roadmap test gate): NixOS with AppArmor enabled is offline. A real Ubuntu 24.04 image or GitHub runner needs a network fetch (**D3**).
- **Exit status (2026-12-27): met; the module default is now `subuid`.**

  | Item | Result |
  |---|---|
  | Isolation VM test, difftest, `uid-range`, `keep-failed` | pass (`vm-uid-isolation`, concern 195) |
  | Rootless `systemd --user` unit booted (mode C) | pass: `vm-user-unit` (concern 194) |
  | Upstream suite unchanged with `subuid` | pass: `vm-conformance-subuid`, the suite in a NixOS VM (the build sandbox cannot run `newuidmap`), 220 pass / 26 skip / 5 xfail in both modes, identical per test; `post-hook` timed out in the VM in both modes. That was a daemon deadlock (a post-build hook's `nix copy $DRV_PATH^*` joined its own unfinished build), fixed 2026-12-27 (concern 236); since then the VM run gates on expectations.toml too: **222 / 26 / 5 xfail, all as expected, in both modes** |
  | Ubuntu 24.04 AppArmor (D3 (b)) | pass: `ubuntu-apparmor`, the real cloud image and kernel with `apparmor_restrict_unprivileged_userns = 1`: the sandbox fails without `nix/apparmor/ekabuildd`, works with it for `single` and `subuid` |
  | ≤ 5 ms per build | pass: +0.1–0.25 ms (was +3.6–4.0 ms) |
  | ≤ 2% on `bench` | pass: +1.0% and +1.3% (medians of 31 and 41 alternating rounds, host load 6–11; was +6.8%) after concern 200: the anchor fd travels with the spec (`posix_spawn` instead of a `fork` of the daemon: ≈ 8 ms → 0.2 ms per build), an anchor holder serves later `--stdio` store servers (start cost ≈ 21 ms → ≈ 0), and `--stdio`'s server-start polling (20 ms steps) |
  | Soak with `subuid` | running (the 7-day soak's `home` uses `subuid`); dogfood runs ekabuildd `--stdio` as root without the module, so it has no subuid mode |

  Flipped (2026-12-27) after `vm-uid-isolation`, `vm-user-unit`, `module-subuid-units`, `vm-module` and `vm-owner` passed with these changes. Also fixed: builders may mount in a nested user namespace as upstream's may (Landlock filesystem rules now opt-in, concern 237). Concurrent daemons of one user now share the slots through per-user lock files (concern 239, item 6 above).

## 3. M7b: hardening and release readiness

### 3.1 Open concerns M7 absorbs

About 80 concerns are open. Most are recorded choices or accepted divergences: 3, 8, 44, 46, 86, and the design-deviation notes of M4–M6. The table lists those that matter before recommending ekabuild beyond VMs (**must**), or that the soak would otherwise trip over (**should**).

| Class | Concerns | Action in M7 | Bar |
|---|---|---|---|
| Sandbox isolation | 31 (no `close_range`), 34 (builder descendants survive a helper `SIGKILL`; non-UTF-8 strings), 52 (Landlock skipped, probe reports no ABI) | `close_range` in `ekabuild-sys`; cancel by lifeline and process-group kill first; Landlock through the cached `landlock` 0.4.7 crate, best-effort ABI 6 as upstream; `OsString` builder args | must |
| FOD network | Decision 27: `fod-network = pasta` was never implemented (no `pasta` in the crates). Peer FODs are therefore refused (M6 §8.4) | Implement `pasta` per FOD; run the nixpkgs difftest sample (concern 99) with it; then flip the default as Decision 27 says | must |
| Multi-user policy | 2 (root's user `nix.conf` read by a system daemon), 20 (no NSS: LDAP/sssd names) | A `system` load profile that ignores user config; NSS through `getpwnam_r` in a subprocess, or documented numeric ids | must (2), should (20) |
| GC safety | 36 (runtime roots), 40 (no `min-free`/`max-free`, no `--repair`), 64 (repair window shows a path invalid) | D2's roots service; automatic GC; `BuildMode::Repair`; repair without an invalid window | must (36, 40 min-free), should (repair) |
| Durability under load | 80–82 (pending packs never compacted until restart), 93/96 (`syncfs` chain cost) | Expire pending objects; soak metrics watch pack count and commit latency | should |
| Operational | 9 (dropped log lines uncounted), 26/95 (narinfo cache in memory only), 39 (warnings arrive late) | Counter and warning; a persistent narinfo cache (own SQLite) | should |
| Test debt | 113 (flaky recursive sandbox test), 137 (difftest client), 170 (owner mode on a shared store untested), 172 (iptables faults, `verified` pairs), 4–7, 140/143 (dev shell gone) | Fix or quarantine 113; VM-test owner-mode orchestration and §8.1 faults; repair CLAUDE.md's check command (the `gcc-wrapper` path is gone) | must (113, 170, 140), should (rest) |
| Roadmap open item 5 | Does tooling (Hydra, nix-serve, harmonia, cachix push) assume a root-owned `/nix/store`? | Check each against an `ekabuild`-owned store in the soak VM, offline where the tool is in the pin | should |

**Left open on purpose** (recorded divergences, no M7 work): 3 (include cycles), 8 (error framing on bad payloads), 10 (`QueryActiveBuilds` from untrusted clients), 44 and 46 (mirrored upstream quirks), 86 (client `-jN`, Decision 28; fixed 2026-12-28 by Decision 40 (c)), 102 and 112 (frozen-format and client simplifications), and the M5/M6 choice notes (141, 145, 154–157, 165–169, 174, 177, 179). The soak reopens any of them that it trips over.

**Peer and lease exposure** follows from M7a and the `pasta` row: once both land, M6 §8.4's two caveats (shared build uid; FODs refused without `pasta`) are lifted together, and `vm-lease` gains a cross-slot tampering case.

### 3.2 Release-readiness checklist ("beyond VMs")

1. M7a `subuid` is on in the module, or the docs state the single-uid limit for single-user machines.
2. Every **must** row above is closed.
3. Rollback is rehearsed in a VM: `ekabuild` → C++ `nix-daemon` via `nix-store --load-db` and `chown`, and back (PM §5.5, Decision 18).
4. The soak (§3.3) passes its 7-day run.
5. Upgrade path: an ekabuild upgrade across every store and DB migration since M1 (`ekabuild-store` v1–v5, `ekabuild-lease` v1) on a soaked store.
6. Operator docs: settings that differ from upstream (Decisions 22, 28, 31, 33), fence mode, the recovery runbook, and where logs and metrics live.

### 3.3 Dogfood soak plan (VMs only, Decision 29)

`nix/tests/soak.nix` builds on `dogfood.nix` and the M5/M6 fleet library. It is driven outside the build sandbox, like `dogfood`, so it can run for days.

- **Nodes:** `home` (`services.ekabuild`, Owner mode, fence, `subuid` once M7a lands), two peers (M6a), and a control node running the C++ daemon of the pin with the same workload.
- **Offline loop:**
  1. Substitute the next generation of the M4 channel fixture (`~/.cache/ekabuild-bench/channel`, served by `ekabuild-bench-serve`).
  2. Build a rotating slice of the nixpkgs difftest sample, locally and on peers.
  3. Run 8 concurrent clients (2.18, 2.24, 2.34, 2.37), including untrusted ones, issuing eval-shaped floods (`AddToStore`, `IsValidPath`, `AddTempRoot`).
  4. Run `nix-collect-garbage --delete-older-than` and a `min-free` trigger.
  5. Roll back and forward between generations, through the cold tier.
  6. Run `nix store verify --all` every 6 h.
- **Faults**, one per hour at random: `kill -9` and `systemctl restart` of ekabuildd; a peer link `DROP` for 30 s; disk-full on the state fs (via a loop image); a sandbox build that fork-bombs or allocates past `build-memory-max`.
- **Invariants** after each fault: M1's crash-loop checker (valid ⇒ materialised, no orphan tree); fence lock held; no unchecked imports; every path's narHash re-renders.
- **Metrics** sampled each minute to a JSON log: RSS, open fds, threads, DB and WAL size, pack count, CAS bytes against store bytes, p50/p99 op latency, build and substitution throughput, and the same counters from the C++ control.
- **Pass:** 24 h nightly runs plus one 7-day run with zero invariant violations. No monotonic growth in RSS, fds or WAL size after the first day (slope within noise). Every build result equals the control's (statuses, and narHashes for deterministic outputs). Throughput is within 10% of the control.

**Exit M7b:** §3.2 complete. Leaving VMs stays the user's call (**D4**).

## 4. M7c: update transfer v3

**Reconciliation.** The roadmap's "v3 deltas (zstd patch-from, slicing)" predates three outcomes:
- M4b shipped `zstd --patch-from` published deltas (`delta.v1`, weekly 244 vs 1797 MiB, **7.36×**);
- M6c shipped on-demand peer deltas at level 3 (concern 178);
- Decision 34 dropped casita slicing, because on hash-only rebuilds both methods reduce a 24-byte difference to a few hundred bytes (M6 §7).

The remaining costs are **around** the deltas, so M7c is "transfer v3", with no new codec.

| Item | Today | Design |
|---|---|---|
| Manifest overhead (129) | 9% of weekly (21.8 of 244 MiB); E1 6.7%; one `google-chrome` manifest is 1.0 MiB | **`ekm.v2`**: a manifest may name a **base path** (the same name in a listed generation) and then carries locations only for objects not in the base's manifest. Digests are elided from locations (they repeat the blob index). The format is frozen and versioned beside `ekm.v1`. The narinfo `CASManifest` gains a version tag, and clients without the base fall back to `v1`, so publishers write both for one transition window (D7) |
| Delta range requests (158) | 7354 requests weekly versus 1695 in M4a; deltas from different bases interleave | Push only, format unchanged: one delta pack sequence per base generation, so one client's deltas are contiguous |
| Push limits (160) | `--delta-base` handles directory targets only; no HTTP `push/delta-pack`; deltas not journaled; `downloadSize` ignores deltas | File targets; a `push/delta-pack` endpoint in `cache_http.rs` (and in ekapkgs-serve once concern 115 is unblocked); delta journaling in `ekabuild-cli/src/journal.rs`; D11's estimate counts the chosen delta |
| Throughput (130, 106, 96) | Cold 782-path closure 46–55 s by CAS versus ~14 s by NAR on loopback | Verify the narHash during the staging render (one render, not two); per-record verify and ingest across a worker pool; batch adoption commits across independent paths. **Profile first**: `bench-update-delta --profile` with `perf` captures in the results |

- **Benchmark:** `nix run .#bench-update-delta` (the existing pairs), plus a throughput mode (cold closure, loopback).
- **Exit:**
  - weekly ≥ **7.8×** (the 7.36× today minus most of the manifest share) and E1 ≥ **7.0×**;
  - manifests ≤ 3% of transferred bytes on weekly and E1;
  - weekly requests ≤ 1.5× M4a's 1695;
  - cold-closure CAS substitution ≤ 1.5× the NAR time on loopback (from ~3.5×);
  - rollback still fetches 0 bytes;
  - daily and daily-b do not regress.

## 5. M7d: estimates, reservations and fair share

### 5.1 Runtime estimates (concern 175), first and small

- A `build_history` table in a new store migration (v6), keyed by `(pname, system)`, plus a shape hash for unnamed drvs (OR §6 sketch). It holds an EWMA and p90 of wall time normalised by executor speed. The scheduler records every finished build; `JobShape.est` comes from it, and `speed(e)` learns as M5 designed.
- Flag `placement-estimates = history`.
- **Benchmark:** `ekabuild-placesim` replay of the M5 W1–W3 decision logs with learned estimates, plus the M5 VM benchmark.
- **Exit:** no regression on W1–W4 (D1 thresholds), and the estimate's median absolute error ≤ 30% after one warm-up round.

### 5.2 Reservations and late binding (OR §6 phase (c), §7.1)

- **New negotiated feature `ekabuild-reserve-1`** (ops `0x6b40`–`0x6b43`, same framing as `ekabuild-peer-1`; `0x6b30`–`0x6b32` went to `ekabuild-trees-1`, concern 224):
  - `ReserveSlot{job shape (system, features, cpus, mem, est), orchestrator node, ttl}` → `Granted{token, expires}` | `Queued{position, eta}` | `Refused{reason}`;
  - `ReserveCancel{token}`;
  - `ReserveStatus{token?, wait}` (long-polls a queued reservation, and keeps it queued; plus the per-orchestrator shares);
  - `ReserveBind{token}`: the worker protocol's `BuildDerivation` has no room for a token, so a token is bound to the **session** and consumed by its next `BuildDerivation`/`BuildPathsWithResults`/`BuildPaths` (released when that build ends or the session closes). Binding a queued reservation binds it when granted (no grant-to-bind round trip: the single-candidate case).
- An unused grant expires after `ttl` (default 10 s).
- **Late binding (Sparrow, OR §2.2):** an orchestrator reserves on its best two candidates, binds the first grant and cancels the other. Only jobs whose `T` near-ties within 10% do this; others reserve on one candidate. As built (concern 225): with `peer-reservations = on`, `ExecutorSet::late_targets`/`late_bind` reserve on the two near-tied `ekabuild://` builders, the build binds the first grant with `ReserveBind` after staging, and the other reservation is cancelled.
- **Builder-side policy** (replaces Decision 6's FIFO plus cap when on):
  - weighted fair queueing across orchestrator node ids, over dominant resource share (DRF on slots and memory);
  - weights from `peer-share = <node>=<weight>`;
  - local clients keep strict priority (Decision 6) up to `local-reserved-slots`;
  - work-conserving: an idle slot is always granted.
  - Leases (M6b) map to an orchestrator weight from their ticket.
- **Failure handling:**
  - a builder restart drops its grant table; orchestrators see `Refused{restarted}` on bind and re-reserve;
  - an orchestrator that dies holds nothing past `ttl`;
  - grants are advisory for stock ssh-ng builders, which keep M5 behaviour: no reservation, and their own `max-jobs` queues the surplus.
- **Visibility:** `QueryActiveBuilds` on a builder shows per-orchestrator shares and queued reservations, and placement's decision log records `Queued`/`Refused` reasons (M5's structured "why not placed").
- **Benchmark** `bench-fairshare`:
  - placesim with 2–3 orchestrators and asymmetric loads (one W1 pipeline against a 500-job fan-out);
  - then 3 VMs with two homes sharing a builder;
  - metrics: each orchestrator's slot share against its weight under saturation (Jain index), makespan per orchestrator, idle-slot-seconds while any queue is non-empty, and reservation churn (cancels per bound job).
- **Exit:** under saturation each share is within ±10% of its weight, where FIFO measurably is not. A single orchestrator shows no regression on W1–W4. Idle-slot-seconds are ≤ the FIFO baseline, and churn is ≤ 1 cancel per bound job.

### 5.3 Exit status (2026-12-27): not met; defaults stay `off`

**The 3-VM benchmark** (`conformance/bench/fairshare/`, concern 229): two homes o1 and o2 (ekabuildd orchestrators, `max-jobs = 0`) share one ekabuildd builder over iroh (`vmTests.*.bench-fairshare`, 3 VMs), or two builders (`bench-fairshare-late`, 4 VMs, where `peer-reservations = on` also means late binding). Builders: 2 vCPU, `max-jobs = 4`; jobs are `sleep` of 1–5 s (mean 3 s), so slots are the resource; 5 ms each way on every link. Each run restarts every daemon with `peer-reservations = off` (FIFO: the builder runs peers' builds in arrival order, each home keeps its machine line's `max-jobs` outstanding) or `on` (weighted DRF, `peer-share` on the builder), alternating which goes first. Every build records its start and end on the builder; the driver derives shares while both homes still had unstarted jobs (saturation), idle slot-seconds in that window, makespans, per-job latency (result time from the `nix-build` start), throughput, and the builders' reservation counters. Scenarios: **S1** two 60-job fan-outs, weights 2:1, 4 outstanding each; **S2** weights 1:1, o1 8 outstanding and o2 2 (concern 226's depth limit); **S3** one home alone, two 3-stage pipelines and a 60-job fan-out. Host: 24 threads, shared with the 7-day soak VM (5 vCPU) and another agent's builds; load average median 17 (3–48) during the run. Results: `/nix/store/nzkzchxr4a1z7px83r0shlbxrk61qydy-vm-test-run-ekabuild-bench-fairshare` (`report.md`, `runs.jsonl` with every job's interval).

The first run found that **weighted DRF inverted the weights** on the real daemon (S1: o1 at weight 2 got 28–31%): ekabuildd orchestrators state no estimate, the builder charged M5's 60 s, and a newcomer copied the advance charges into its starting virtual time (concern 241, fixed; `placesim fairshare` had stated exact run times and missed it; it now has `--est 0`/`--est 60`). After the fix, one builder, 5 rounds, medians (range):

| Scenario | mode | shares (target) | max dev | Jain | makespans o1 / o2 s | latency mean o1 / o2 s | jobs/min | idle slot-s (saturated) |
|---|---|---|---|---|---|---|---|---|
| S1 2:1 | off (FIFO) | 0.501 / 0.499 (0.667 / 0.333) | 49.6% (48.2–50.0) | 0.901 | 96.1 / 98.5 | 45.0 / 47.8 | 77.1 | 2.5 |
| S1 2:1 | on (DRF) | 0.660 / 0.340 | **2.1%** (0.8–2.4) | 0.9998 | 76.7 / 100.4 | 36.8 / 60.1 | 74.1 | 12.4 |
| S2 1:1, depth 8 vs 2 | off | 0.796 / 0.204 (0.5 / 0.5) | 59.2% (57.1–60.0) | 0.740 | 62.0 / 135.8 | 29.0 / 78.4 | 54.6 | 1.5 |
| S2 1:1, depth 8 vs 2 | on | 0.631 / 0.369 | **26.2%** (19.5–31.2) | 0.936 | 81.2 / 125.5 | 39.1 / 63.5 | 60.3 | 11.1 |
| S3 one home | off | – | – | – | 63.5 (61.0–70.1) | 31.1 | 66.6 | – |
| S3 one home | on | – | – | – | 64.5 (62.7–71.2) (+1.6%) | 32.0 | 65.1 | – |

Churn: 0 cancels and 0 expiries per bound job in every one-builder run (single-candidate reservations bind when granted).

**Late binding** (two builders, `bench-fairshare-late`, 120 jobs per home, 3 rounds; `/nix/store/nzsw391cs4cndmh0mmryhdgv59x0yby7-vm-test-run-ekabuild-bench-fairshare-late`). Its first run collapsed: every reservation exchange of a machine went over the single control connection, `ReserveStatus` polls fell behind the 10 s ttl, and the builders counted 1,247 expiries for 240 bound jobs (concern 242). With a reservation pool per machine, expiries fell to 7–177 per run, but late binding still loses most of the fleet:

| Scenario | mode | shares (target) | max dev | makespans o1 / o2 s | jobs/min | utilisation | cancels per bound job |
|---|---|---|---|---|---|---|---|
| S1 2:1 | off | 0.505 / 0.495 | 48.6% | 100.7 / 100.0 | 155.2 | 0.97 | – |
| S1 2:1 | on (late) | 0.692 / 0.308 | 30.4% (7.5–62.4) | 175.8 / 189.1 | 78.9 | 0.49 | 1.03 |
| S2 1:1, depth 8 vs 2 | off | 0.800 / 0.200 | 59.9% | 66.4 / 137.9 | 109.4 | 0.68 | – |
| S2 1:1, depth 8 vs 2 | on (late) | 0.980 / 0.020 | 96.0% | 121.7 / 319.7 | 46.0 | 0.29 | 1.00 |
| S3 one home | off | – | – | 61.3 | 137.6 | 0.89 | – |
| S3 one home | on (late) | – | – | **203.7** (3.3×) | 39.2 | 0.25 | 0.92 |

Every job holds a queued reservation on both builders (doubling the queues), a grant that reaches a job already bound elsewhere holds its slot until the cancel arrives, and a granted slot waits for the job's staging and `ReserveBind`; the simulator modelled one round trip of that, the VM shows far more. Late binding as built is a regression even for one home (S3), not just under contention; it is only reached with `peer-reservations = on` and two near-tied `ekabuild://` builders.

Against the exit criteria:

| Criterion | Result |
|---|---|
| Under saturation each share within ±10% of its weight, where FIFO measurably is not | **met for S1** (2.1% against FIFO's 49.6%); **not for S2** (26.2%, FIFO 59.2%): a home that keeps fewer builds outstanding than its share of the slots never has a reservation queued when its slot frees, and the work-conserving builder grants it to the other (concern 226; `placesim --depth 2` removes it) |
| A single orchestrator shows no regression on W1–W4 | **met** in the VM's single-home scenario (S3 +1.6% makespan, within the spread). The M5 W1–W4 benchmark uses stock builders, which never reserve (`RemoteExecutor::reserves` is `ekabuild://` only), so `on` cannot change it there |
| Idle-slot-seconds ≤ the FIFO baseline | **not met**: 12.4 against 2.5 (S1), 11.1 against 1.5 (S2), about 3% of the slot-time; S1's throughput is 4% lower. `placesim` shows 0, so it is in the daemon path (concern 243) |
| Churn ≤ 1 cancel per bound job | **met** with one builder (0); late binding 0.92–1.03, and its throughput falls by half or more (S1 78.9 against 155.2 jobs/min; S3 3.3× the makespan for one home) |
| Upstream suite with the flags on | **met**: `conformance-ekabuild` with `peer-reservations = on` and `placement-estimates = history` in every test daemon, 222 pass / 26 skip / 5 xfail, all as expected |

**Defaults.** §0 lets a flag's default flip once its exit is met and recorded; it does not require the flip. `peer-reservations` stays **`off`**: its exit is not met (idle slots, depth-limited shares, and late binding). `placement-estimates = history` has now met its own exit (concern 180: the suite with the flag on was the last item) but also stays **`off`** for now: the 7-day soak that gates the dev-machine trial runs today's defaults, and at the M5 benchmark's scale `history` changed bytes, not wall clock. Flipping it after the soak is the user's call; it is recorded here, so §0's precondition holds.

## 6. M7e: speculative and duplicate execution (OR §3.6)

- **Policy**, all within idle capacity only and capped at `speculative-max-share` (10% of fleet slots):
  - `stragglers`: a run past 2× its estimate plus 30 s gets a second run elsewhere, if that run is expected to finish in under half the remaining time;
  - `critical-path`: additionally hedge a job within 3% of the top critical-path rank, if a second executor is idle and expected within 1.5× of the first (as built: the factor is `speculative-critical-slowdown`, default 1.5; `critical-path` is a mode of `speculative`, not a placement weight; concern 231).
- **Correctness:**
  - input-addressed: the first run to **commit at the consumer site** wins, and the loser is cancelled (connection drop, or `Cancel` to peers). The loser's inventory entry is marked "different NAR" so it is never a staging source;
  - floating CA: the first realisation wins;
  - never hedge `--check`/`--rebuild`, `__impure`, or builds marked non-hedgeable via `requiredSystemFeatures` (`no-hedge`);
  - FODs are hedged only as stragglers, and charged against a network budget.
- **Cancellation by executor type:** ekabuildd peers get `Cancel`. Stock ssh-ng builders are cancelled by closing the session (upstream's `MonitorFdHup` kills the build), which costs a reconnect, so stragglers there are hedged only when the estimated saving exceeds `remote-reconnect-cost` (new setting, default 10 s).
- **Synergy with `verified` (concern 162):** a hedge on a second machine of a different trust domain *is* the agreement run. When both finish, compare instead of discarding.
- **Benchmark** `bench-hedge`: W1 with one builder throttled mid-run (`cpu.max` at 10%), and W3 fan-out on a heterogeneous fleet.
- **Exit:** ≥ 1.3× makespan on the straggler workload. With stragglers absent, no W1–W4 regression and ≤ 10% extra CPU-seconds. Zero double registrations or unchecked imports, and no hedge of excluded classes (decision-log assertion).

## 7. M7f: evaluator co-design

**Internal (no outside contact, no protocol proposals):**
1. **Numbers first** (II §6 "suggested next step"): reproduce iets's `transports.md:33-35` (cold NixOS upload of 4,184 paths: 1.89 s against the C++ daemon) against ekabuildd. The iets clone in `/tmp/ekabuild-src/iets` is LGPL; we only run it. If it does not build offline, record that and use the `nix copy` equivalent.
2. **B0 check (II §4b):** iets's `QueryValidPaths(substitute = true)` for locked inputs hits the cold tier. Under Decision 31 this happens only when a substituter is configured; document that, and do not change it.
3. **`(root → narHash)` cache** (ESL §6 #6) in `ekabuild-store`. It is the enabler for 5.
4. **`NixRemote` gRPC front-end** (ESL §6 #8, II §6 #4): ekabuildd serves the MIT nix-grpc-store proto (a vendored `.proto` with its licence) on `grpc-listen`. It maps onto the same session code, with `Scheduler` mapped to the orchestrator. `tonic`/`prost` 0.14 appear in the cargo cache; offline resolution is the WP's first step, and anything uncached is a fetch to ask for. Consuming a published MIT proto is not outward-facing.
5. **`ekabuild-trees`** (II §4c), a worker-protocol feature behind `experimental-features`: `AddTrees` with `Tree | DirRef` roots, `Missing` and `Blobs`, verified entirely daemon-side (never trust the client's root or narHash). It is implemented against our own test client, so the benefit is measured before anyone is asked to adopt it.

- **Benchmark** `bench-eval-upload`:
  - cold NixOS-sized upload (4,184 paths) through the worker protocol, `NixRemote` and `ekabuild-trees`;
  - a nixpkgs-bump source upload, in bytes and seconds;
  - against the C++ daemon.
- **Exit (internal):** a cold upload ≥ 4× faster than the C++ daemon over the worker protocol (this needs no partner), and `ekabuild-trees` bump bytes ≤ 10% of NAR bytes.

**Outward-facing (DECISION NEEDED, D5):** proposing `AddTrees`/`DirRef` to numtide (iets) and to Mic92 (nix-grpc-store), opening a PR or issue on either, or sending a patch to iets's backend. Roadmap item 7 deferred these "after M2 benchmarks"; those exist now, and item 1 above makes them specific. Decision 5 (no engagement with Cachix) is not affected: casita stays a design reference only.

## 8. M7g: composefs (experiment, D6)

The roadmap kept composefs as "an M7 option" (`materialisation.md` takeaway 3). Re-examined against later decisions:
- **Root:** EROFS and data-only overlay mounts cannot be made from a user namespace (`materialisation.md` § kernel options). An in-daemon mode needs the privhelper (Decision 23 defers it) or systemd mount units per path.
- **Decision 3 (re-iterated 2026-12-23):** `/nix/store` must behave exactly as upstream. That includes `optimise-store` hard links via `.links`, `bytesFreed` counted in store-dir bytes, and verify reading the store dir. An overlay store dir changes all three.
- **No disk win:** objects stay uncompressed on ext4. Verity needs `tune2fs -O verity`. `composefs-rs` is not in the cargo cache.
- **No speed need:** updates materialise in ~1 s. Only the full cold closure (24–36 s against a 35 s budget, M4) is borderline.

**Proposal:** no daemon mode. If anything, an **export-only** tool, `ekabuild export-image <closure>`: an EROFS metadata image plus an object dir for VMs and CI runners, built from the CAS without touching the store.
- Benchmark: time to a ready, mounted 7.8 GiB closure against materialisation (24–36 s), and inode count.
- Exit: ≥ 3× faster to ready. Otherwise the experiment is recorded and dropped.

## 9. Work packages

| WP | Sub | Content | Files (owner) | Depends on |
|---|---|---|---|---|
| 1 | a | `NewUidMap` broker: anchor namespace, `newuidmap` spawn, slots, range checks, fd-store hand-off; `uid_range` | `ekabuild-build/src/local.rs` (broker), `ekabuild-build/src/uids.rs` (new), `ekabuildd/src/state.rs`, `ekabuild-config/src/settings.rs` | D1 |
| 2 | a | Helper: `--userns-anchor`, `setns` into the anchor, nested per-build map, in-namespace chown-back and cleanup; `SandboxSpec.userns_fd`/`id_map`; `close_range` (31) | `ekabuild-sandbox/src/helper/{stage1,isolation,procs}.rs`, `ekabuild-sandbox/src/lib.rs`, `ekabuild-sys/src/sandbox.rs` | — (spec agreed with 1) |
| 3 | a | Registration and build dir with slot uids; `keep-failed`; `uid-range` feature gating; `kvm` probe | `ekabuild-build/src/{register/*,builddir.rs,sandbox.rs}`, `ekabuild-sandbox/src/probe.rs` | 1, 2 |
| 4 | a | Module `buildUsers`, subuid ranges, NNP per D1, AppArmor profile, `systemd --user` unit, roots-daemon unit per D2 | `nix/module.nix`, `nix/apparmor/ekabuildd` (new), `nix/user-unit.nix` (new) | 1, D1, D2 |
| 5 | a | `uid-isolation` VM test, identity-probe owner check, `bench-uid` | `nix/tests/uid-isolation.nix` (new), `ekabuild-difftest`, `conformance/bench/uid/` | 3, 4 |
| 6 | b | Sandbox hardening: Landlock (52), lifeline/process-group cancel (34), `OsString` args, `pasta` FOD netns (Decision 27) | `ekabuild-sandbox/src/helper/{isolation,netlink}.rs`, `ekabuild-sandbox/src/pasta.rs` (new), `Cargo.toml` (`landlock`) | 2 (shared helper files; sequence after 2) |
| 7 | b | Policy and GC: system load profile (2), automatic GC `min-free`/`max-free`, `--repair` (40), repair without an invalid window (64), pending-pack expiry (80) | `ekabuild-config/src/load.rs`, `ekabuild-gc/src/collect.rs`, `ekabuildd/src/{gc,verify}.rs`, `ekabuild-store/src/compact.rs` | — |
| 8 | b | Soak VM test, metrics log, rollback rehearsal, upgrade test; flaky 113; owner-mode orchestration (170); CLAUDE.md check fix (140) | `nix/tests/soak.nix` (new), `nix/tests/remote-*.nix`, `conformance/soak/` (new) | 7 (6 for its parts) |
| 9 | c | `ekm.v2` format and golden encodings; client accepts v1/v2 | `ekacas/src/manifest.rs`, `ekacas/FORMATS.md`, `ekabuild-subst/src/cas/{fetch,plan}.rs` | D7 |
| 10 | c | Push: per-base delta packs (158), file targets, `push/delta-pack`, delta journal, `downloadSize` (160) | `ekabuild-cli/src/{push,deltas,journal}.rs`, `ekabuildd/src/cache_http.rs` | 9 for v2 output |
| 11 | c | Throughput: single-render adoption (106), parallel verify and ingest, batched adoption commits (96); profile | `ekabuild-store/src/adopt.rs`, `ekabuild-subst/src/cas/fetch.rs`, `conformance/bench/update-delta/` | — |
| 12 | d | `build_history` (migration v6), estimates into `JobShape`, speed learning | `ekabuild-store/src/history.rs` (new), `ekabuild-sched/src/{nodes.rs,place/cost.rs}` | — |
| 13 | d | `ekabuild-reserve-1`, builder-side DRF queue, late binding, `peer-share` | `ekabuild-wire/src/peer.rs`, `ekabuildd/src/{peer_ops,reserve}.rs` (`reserve.rs` new), `ekabuild-sched/src/place/{plan,queue}.rs`, `ekabuild-bench/src/placesim.rs` | 12 |
| 14 | e | Hedging policy, cancel and winner rules, `verified` reuse, `bench-hedge` | `ekabuild-sched/src/place/hedge.rs` (new), `ekabuild-sched/src/nodes.rs`, `conformance/bench/hedge/` | 12 (13 for peers) |
| 15 | f | Eval-upload benchmark (internal); `(root → narHash)` cache | `conformance/bench/eval-upload/` (new), `ekabuild-store/src/manifest.rs` | — |
| 16 | f | `NixRemote` front-end (after an offline resolution check of tonic/prost) | `ekabuildd/src/grpc/*` (new), `proto/` (vendored, MIT) | 15 |
| 17 | f | `ekabuild-trees` experimental feature | `ekabuild-wire/src/trees.rs` (new), `ekabuildd/src/add.rs` | 15 |
| 18 | g | `export-image` experiment (only if D6 = b) | `ekabuild-cli/src/export.rs` (new) | D6 |

**First work packages:** WP1 and WP2 in parallel (agree the `SandboxSpec` fields on day one); WP7 and WP12 alongside, since they touch disjoint files; WP11's profiling run. Then WP3, WP4 and WP5 close M7a; WP6 follows WP2 in the helper. WP8's soak starts as soon as WP7 lands and gains `subuid` when WP5 is green.

**Conflicts to manage:** WP2 and WP6 both edit `ekabuild-sandbox/src/helper/*`, so they are sequential. WP13 and WP14 both edit `ekabuild-sched/src/nodes.rs`. The store migrations are numbered in landing order (WP12 takes v6).

**Risks:** `newuidmap` behaviour differs across distros (setuid versus file caps) and is outside our control (PM §2.3). Ubuntu's AppArmor restriction cannot be reproduced on the NixOS kernel without D3. `ekm.v2` adds a second frozen format. Reservations add a distributed protocol whose value shows only under contention that the user does not yet have. iets and the gRPC proto may move under us (II §5).

## 10. Decisions needed

| # | Question | Options | Recommendation |
|---|---|---|---|
| D1 | `NoNewPrivileges` and the setuid `newuidmap` (§2.2) | (a) the module drops NNP for the daemon unit when `buildUsers = "subuid"`; builders keep NNP from the helper; one `newuidmap` call at startup; (b) a oneshot sibling unit `ekabuild-userns.service` (no NNP, user `ekabuild`) creates and maps the anchor and passes its fd by `SCM_RIGHTS` (Decision 24) to ekabuildd's fd store, so the daemon unit keeps NNP; (c) a root `ExecStartPre=+` writes the maps directly (no subuid files; effectively privhelper op 2) | **(b)**. It costs ~100 lines and one unit. It keeps NNP on the long-running process that parses client data, and its fd path is the same one Owner mode already uses. (a) is acceptable as a first step if (b) slips |
| D2 | Privhelper scope (Decisions 23, 26) | (a) keep deferred; runtime roots via upstream's `nix store roots-daemon` run as root by the module (concern 36), legacy adoption via an offline `ekabuild migrate --chown`; (b) build `ekabuild-privhelper` ops 0–2 and 4 now; (c) both | **(a)**. M7a removes the main reason for B (uid ranges), and (a) adds no root code of ours. Revisit only if composefs (D6 c) or helper-less cgroups are wanted |
| D3 | Rootless CI on real distros (§2.4) | (a) NixOS VMs only (AppArmor on; Ubuntu's restriction sysctl may be absent); (b) a one-time network fetch of an Ubuntu 24.04 cloud image for an offline qemu test thereafter; (c) a GitHub Actions job on `ubuntu-24.04` (needs the remote, Decision 32) | **(b)**, then (c) once the remote exists. PM §6 already flags runner behaviour as unverified |
| D4 | When ekabuild leaves VMs (Decision 29) | (a) after §3.2 is complete, on one dev machine with a rehearsed rollback; (b) after (a) plus 30 days on that machine before any shared or multi-user machine; (c) stay VM-only through M7 | **(b)**. It gives a concrete, reversible first step with an evidence bar before shared machines |
| D5 | Outreach on evaluator co-design (§7) | (a) none in M7, internal work only; (b) after `bench-eval-upload` and `ekabuild-trees` exist, contact numtide and Mic92 with numbers and a proto draft; (c) contact now | **(b)**. iets's history shows it adopts what measurably pays (II §4c). Nothing is sent without your explicit go-ahead on the text |
| D6 | composefs (§8) | (a) drop from the roadmap; (b) export-only experiment, last in M7; (c) an in-daemon materialiser mode (needs the privhelper and an overlay `/nix/store`) | **(a)**, or (b) only if VM/CI images become a goal. (c) contradicts Decision 3's store-dir invariants |
| D7 | `ekm.v2` (§4) | (a) add `ekm.v2` beside the frozen `ekm.v1`; publishers write both during a transition; (b) a manifest extension inside v1 (an optional trailing section that old clients ignore, if the v1 parser tolerates it); (c) accept the 9% | **(a)**. Clean versioning; the ekapkgs-serve side waits on Decision 32 either way |

Settled here without the user, following earlier decisions:
- every M7 feature ships behind an off-by-default flag with its own benchmark (roadmap exit);
- no new delta codec and no casita slicing (Decision 34);
- per-build maps nest inside one startup-mapped namespace rather than calling `newuidmap` per build (PM §5.4);
- `kvm` under `subuid` requires a world-accessible `/dev/kvm`;
- the cold tier's Decision 31 gate is unchanged for iets;
- Decision 5 stands: no Cachix contact;
- fair share keeps local clients' strict priority (Decision 6);
- hedging never runs `--check` or impure builds.
