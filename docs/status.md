# ekabuild status (2026-12-27)

ekabuild is a Rust replacement for `nix-daemon` (MIT OR Apache-2.0, Linux first)
with a block content-addressed store beside `/nix/store`. Milestones and their
evidence: [research/architecture-roadmap.md](../research/architecture-roadmap.md) §5.
Decisions: [research/README.md](../research/README.md) "Decisions" (1–37). Small
items: [concerns.md](concerns.md). Readiness for real machines:
[release-readiness.md](release-readiness.md).

**In one line:** M0–M6 are done; M7 is partial. Before ekabuild runs on a real
machine, the 7-day VM soak has to pass. It is running now (restarted on `dba2294`) and ends ~2027-01-03 19:30 -08:00.

## What exists

### Crates

| Crate | What it is |
|---|---|
| `ekabuild-core` | nix32, hashes, store paths, content addresses, derivations (exact to upstream) |
| `ekacas` | CAS object model: BLAKE3 blobs, `directory.v1`, FastCDC, packs, `ekm.v1`/`ekm.v2` manifests, `delta.v1`, `CASSig`, keys |
| `ekabuild-wire` | worker, common and serve protocol codecs; ekabuild's own features (`ekabuild-cas-1`, `-peer-1`, `-trees-1`, …) |
| `ekabuild-nar` | NAR parser, writer, dumper |
| `ekabuild-db` | ekabuild's metadata DB; read-only access to Nix's `db.sqlite`; the explicit rollback writer (Decision 37 (b)) |
| `ekabuild-store` | ingest, CAS, NAR render, materialisation, write-behind, cold tier, takeover import, history |
| `ekabuild-config` | `nix.conf` parsing, daemon settings, machines, client overrides |
| `ekabuild-coexist` | detection of a running C++ Nix; the fence |
| `ekabuild-gc` | roots, temp roots, liveness, `ekabuild-roots` |
| `ekabuild-subst` | narinfo/NAR and CAS substitution clients |
| `ekabuild-build` | local builds: environment, build dir, executor, registration, uid broker |
| `ekabuild-sandbox` | unprivileged namespace sandbox helper (seccomp, Landlock, `pasta`, subuids) |
| `ekabuild-builtins` | `builtin:` builders (fetchurl, buildenv, unpack-channel) |
| `ekabuild-sched` | the one global scheduler, placement and orchestrator, hedging |
| `ekabuild-peer` | remote executors (ssh, ssh-ng, unix), iroh peers, leases |
| `ekabuild-sys` | the only crate with `unsafe` (Decision 24): fd inheritance, sandbox syscalls |
| `ekabuildd` | the daemon |
| `ekabuild-cli` | the `ekabuild` command |
| `ekabuild-difftest`, `ekabuild-conformance`, `ekabuild-bench` | test and benchmark tools |
| `ekabuild-privhelper` | stub (privhelper deferred, Decisions 23, 36) |

### Binaries

- `ekabuildd`: the daemon (socket activation, `--stdio`, coexistence modes `isolated | owner | guest | auto`).
- `ekabuild`: `push`, `rollback --to-nix`, `lease issue/accept/list/revoke/drain`, `machines`, `add-tree`.
- `ekabuild-store-check`: `check`, `import`, `import-nix-db` (takeover), `export-validity` (rollback), `compact`, `stats`, `crash-loop`, ….
- `ekabuild-sandbox` (build helper), `ekabuild-builtins`, `ekabuild-roots` (read-only roots reader, Decision 37 (a)).
- Test and benchmark tools: `ekabuild-difftest`, `ekabuild-conformance`, `ekabuild-bench-serve`, `ekabuild-placesim`, `ekabuild-ekalease1-lender`.

### NixOS module (`nix/module.nix`, `services.ekabuild`)

Main options:
- `enable`, `package`, `user`/`group`;
- `coexistence` (`isolated` default; `owner` takes over `/nix/store` and fences C++ Nix out);
- `buildUsers` (`subuid` default since 2026-12-27: per-build uids; `single`) with `subUidRange`;
- `apparmor.enable`;
- `rootsDaemon.{enable,permanentRoots}` (on by default);
- `settings`, `extraConfig`, `includeNixConf`;
- `machines`, `useNixBuildMachines`, `builderTrust`, `builderKeys`;
- `peer.{listen,allow,relays,nodeKeyFile,uploadKeyFile,openFirewall,lease.*}`;
- `socketPath`, `stateDir`, `logDir`, `extraArgs`.

Also in `nix/`: `user-unit.nix` (rootless `systemd --user`, mode C),
`apparmor/ekabuildd`, and VM tests under `nix/tests/` (module, owner, soak,
upgrade, uid-isolation, user-unit, conformance-vm, remote-*, peers, lease, …),
and `ubuntu-apparmor` (the Ubuntu 24.04 cloud image under qemu).

## Measured headline numbers

| Area | Result | Source |
|---|---|---|
| Upstream functional suite | ekabuild **222 pass / 26 skip / 5 xfail**, 0 unexpected (re-run after the late-binding change, 2026-12-27); control (C++) **227 / 26 / 0** | [expectations.toml](../conformance/upstream/expectations.toml), [release-readiness §3.1](release-readiness.md) |
| Difftest vs C++ daemon | 19/19 probes identical with `sandbox = true`; nixpkgs sample 74 of 75 identical and the stdenv bootstrap chain 459 of 460 (each one difference is non-determinism in upstream); 54 of 58 FODs identical under `pasta`, and the other 4 fail with the same status; peer difftest 13/13, sandboxed 18/18 | roadmap M3, concerns 99, 201; [m6-results](m6-results.md) |
| M1 store core | 4,022 of 4,022 paths re-render byte-identical; 38 GiB of NAR stored in 13.7 GiB of CAS | [m1-results](m1-results.md) |
| Update transfer, M4a (chunks) | stock / CAS: daily 1.54×, weekly 2.19×, system update 6.25× | [dedup-results § M4a](../research/experiments/dedup-results.md#m4a-transfer-update-delta-benchmark) |
| Update transfer, M4b (deltas) | daily 4.85×, weekly 7.36×, system update 6.77× | [§ M4b](../research/experiments/dedup-results.md#m4b-transfer-byte-deltas-wp9) |
| Update transfer, M7c (`ekm.v2`) | daily 5.08×, daily-b 3.34×, **weekly 8.03×**, system update 7.09×; manifests 2.0% of weekly; rollback fetches 0 bytes | [§ M7c](../research/experiments/dedup-results.md#m7c-manifests-and-delta-packing-wp9-wp10-concerns-129-158-160) |
| Throughput, M7c | weekly cold closure by CAS 69 → 43 s (0.92× the NAR path); whole-closure rollback median 26.5 s | [§ M7c throughput](../research/experiments/dedup-results.md#m7c-throughput-wp11-concerns-96-106-130) |
| Orchestrator, M5 (3 VMs vs `nix-build --builders`) | W1 **3.24×** faster with 12× fewer home-link bytes, W2 2.86×, W3 1.97×, W4 16.6×; 0 unchecked imports; client matrix 2.18–2.37 passes | [m5-results](m5-results.md) |
| Fair share, M7d (3 VMs: two homes, one builder) | weights 2:1: DRF **0.660 / 0.340** (2.1% off) against FIFO's 0.501 / 0.499; throughput −4%; one home alone +1.6% makespan; late binding (4 VMs) halves throughput (78.9 against 155.2 jobs/min) and one home alone takes 3.3× as long | [m7-design §5.3](m7-design.md) |
| Peers, M6 | 0 intermediate bytes via home; a 512 MiB transfer survives 3 cuts (+10.5%); a build survives a peer crash; a rebuilt 16 MiB blob moves as a 49.9 KB delta | [m6-results](m6-results.md) |
| Eval upload, M7f | cold NixOS eval 3.6–3.8 s vs C++ 2.4–2.9 s (was 15.8 s, before write-behind); an unchanged 212 MB tree re-add 1.1 s vs 2.0 s; `ekabuild-trees`: a nixpkgs bump sends 3.76% of the NAR | [m7f-eval-results](m7f-eval-results.md) |
| Subuids, M7a | +0.1–0.25 ms per sandboxed build (`subuid` vs `single`; was +3.6–4.0); `bench` +1.0–1.3% (bar 2%; was +6.8%); upstream suite in a VM identical with `subuid` and `single`; Ubuntu 24.04 with AppArmor's userns restriction works with the profile | concerns 195, 200 |
| Owner takeover (VM, 632 paths) | in-place import 10.1 s; rollback to C++ 4.6 s; CAS 48% of the store's size | [release-readiness §4.5](release-readiness.md) |

## Milestones

M0–M6 are done. M7 is split into sub-milestones:

| Sub | Status |
|---|---|
| M7a subuids, mode C, AppArmor | done (2026-12-27): isolation VM, rootless `systemd --user` unit, upstream suite with `subuid`, Ubuntu 24.04 AppArmor; `bench` +1.0–1.3% against ≤ 2% (concern 200), so the module default is now `subuid`; builders may mount in nested user namespaces as upstream (concern 237) |
| M7b hardening, release readiness, soak | done except the soak, which is running |
| M7c transfer v3 | done |
| M7d estimates, reservations | implemented behind flags (off). Estimates: exit met (the upstream suite with the flag on passes), default left `off` until after the soak (concern 180). Reservations: the 3-VM fair-share benchmark is done; DRF holds a 2:1 split within 2.1% where FIFO is 50% off, but the exit is not met (idle slots +3%, a shallow orchestrator still 26% short, late binding collapses under contention), so `peer-reservations` stays `off` (m7-design §5.3, concerns 241–243) |
| M7e speculative execution | behind a flag (off); exit not met |
| M7f evaluator co-design (internal) | done; bytes exit met, speed exit needs a protocol change |
| M7g composefs | dropped |

Details: roadmap §5 M7 table.

## What is still open

### The 7-day soak (Decision 37 (c))

The soak restarted 2026-12-27 at 19:24 -08:00 on commit `dba2294`, at the
user's request, to cover the concern 240 durability fix and the new defaults.
It runs for 168 h, until ~2027-01-03 19:30 -08:00, then writes `report.md`. It
runs on a frozen snapshot (`/tmp/ekabuild-soak-20261227b`), so edits to this
tree do not affect it. The first run (on `78f746b`, 1,291 cycles, 7 faults, no
failures) was stopped; its logs are in `2026-12-27-aborted-78f746b/`. To check:

```sh
D=~/.cache/ekabuild-soak/2026-12-27b
kill -0 $(cat $D/soak.pid) && echo running
wc -l $D/cycles.jsonl                 # cycles so far
tail -n1 $D/cycles.jsonl | jq .       # last cycle: faults, checks, latency
tail $D/soak.log $D/watchdog.log
python3 conformance/soak/report.py $D # interim report.md / summary.json
```

The run ends early, with a non-zero status in `soak.log`, on any violation or
failed operation. The soak passes if it finishes with zero failures and no
upward trend in RSS, fds, threads or WAL size. How to stop it:
[release-readiness §3.2](release-readiness.md).

### Then the dev-machine trial (Decision 36)

After a passing soak, the plan is to switch one dev machine for 30 days, before
any shared machine is considered. The configuration (a specialisation) and the
takeover, rollback and forward steps are in
[release-readiness §4](release-readiness.md). `vm-owner` rehearses them. This is
the user's step.

### Closed today

- Concern 217, the `mesh.rs` relay-fallback flake: a test race (a status
  file written mid-relay); fixed in the test and proven by 100 runs 12 at a
  time. No product bug.
- Concern 200, M7a's last exit item: `bench` with `subuid` +1.0–1.3% (bar
  2%; was +6.8%): the anchor fd now travels with the spec, so the helper is
  `posix_spawn`ed instead of a `fork` of the daemon (≈ 8 ms per build), and
  `--stdio` store servers reuse an anchor holder instead of `newuidmap`
  each start. The module default is now `buildUsers = "subuid"`.
- Concern 237: builders may mount in nested user namespaces (bubblewrap,
  `unshare -rm`) as upstream's may; Landlock's filesystem rules are opt-in
  (`sandbox-landlock-filesystem`). Difftest probe `sandbox-nested-userns`.
- Concern 225, M7d late binding: wired behind `peer-reservations` (off by
  default), with an integration test; it found and fixed an orphaned
  reservation when a job bound elsewhere mid-`ReserveSlot`.

- Concern 236, `post-hook` timing out in the NixOS-VM suite: a daemon
  deadlock, not the VM. A post-build hook that asks the daemon for its own
  derivation joined the shared goal of the build running it. Offline, the
  Nix sandbox hid it (`nix` turns substitution off, so the hook's request
  got its own goal). Fixed in `ekabuild-sched` (`already_valid`); the VM
  runner now also gates on expectations.toml (one retry), and passes
  222 / 26 / 5 xfail in both broker modes in 7 minutes.
- Concern 229, the 3-VM `bench-fairshare`: built and run (m7-design §5.3).
  It found two defects in weighted DRF (the weights came out inverted,
  concern 241; fixed) and that late binding collapses under two
  orchestrators (concern 242; the expiry storm is fixed, the throughput
  loss is not).

### Open concerns by severity

**Beta triage (Decision 39, 2026-12-28):** [beta-parity.md](beta-parity.md) defines beta parity and classifies every open concern as beta blocker, known difference, deferred or stale (B/N/D/X).

There are 102 rows marked Open in [concerns.md](concerns.md), plus 8 marked
"Partly fixed". Most of them record choices or accepted divergences.

**Must** (block leaving VMs; release-readiness §6): only the soak. No open
concern is a must. Concerns 210, 211, 221 and 222 were closed on 2026-12-27,
and from the should list 223, 36 (relocated part), 9, 26/95, 39 (rest: 235)
and 192.

**Should** (before or during the trial; mostly operability and coverage):
- Fixed 2026-12-27/28: 9, 26/95, 36 (relocated part), 39 (partly; rest in 235), 99 (stdenv chain: 459 of 460 identical, the one difference upstream's), 166 (local relay), 172/188 (VM faults, lying peers, GC races, lease expiry), 179 (refusals, CPU accounting), 192, 194, 195, 200 (`subuid` is the default), 223, 234, 237, 239, 240 (durability), 244, 245 (Decision 38).
- 99: the nixpkgs leaf sample has 83 packages, not the design's ~200.
- 166/188 leftovers: NAT traversal, connection migration, TLS relays, E2 at 2 GiB.
- Upgrade test on a soaked store (release-readiness §5), after the soak.

**Nice** (M7 follow-ups, divergences, tooling):
- M7c leftovers: 160 (c, e, f), 191 (rollback limited by disk writeback), 197–199.
- M7d: 180 (default flip after the soak, the user's call), 226–228, 242 (late binding's throughput), 243 (idle slots with reservations). M7e: 230–233 (exit not met). M7f: 204, 205, 212–216.
- Placement and orchestration choices: 141, 151, 154–157, 162–165, 167–169, 173, 174, 184, 186, 187, 209.
- Store and CAS notes: 13, 37, 63, 81, 82, 93, 96, 100, 102, 103, 112, 117–119, 122, 124, 125, 128, 131, 133, 159.
- Protocol, build and GC divergences: 8, 10, 20, 22, 25, 29, 38, 42, 44, 46, 53–55, 65–69, 76, 86, 90, 189, 193, 196, 201, 202.
- Test and tooling debt: 4–7, 59 (uid part), 94, 137, 139, 143.
- Substitution progress details: 235.
- Blocked on hosting: 114, 115, 126 (see below).

## Waiting on the user (outward-facing)

1. **ekabuild hosting** (Decision 32). There is no git remote yet (`git remote -v`
   is empty). The user creates one and pushes. Everything below that touches
   ekapkgs-cli depends on it.
2. **The ekapkgs-cli PR** (M4 WP8, Decisions 30, 32). It is branch
   `ekacas-backend` in the worktree `/tmp/ekapkgs-wp8` (3 commits: an ekacas
   backend for ekapkgs-serve serving `cas/v1`, integration tests, docs), and it
   is unpushed. It depends on `ekacas` through an absolute path (`TODO(ekacas-dep)`),
   so it needs the hosted rev first (concern 115). The ekapkgs-serve zstd
   empty-body fix is uncommitted in that worktree (concern 126). Push endpoints
   are not implemented (concern 114).
3. **The proto LICENSE file.** `crates/ekabuildd/proto/LICENSE-nix-grpc-store`
   is the standard MIT text with the copyright line from the proto, because the
   upstream LICENSE was not available offline. It needs replacing with
   Mic92/nix-grpc-store's actual LICENSE (needs network) before anything is
   redistributed (concern 214 (f)). A related item: `nix/package.nix` vendors
   the gRPC crates from crates.io (concern 215).
4. **Outreach** (Decision 36, D5). `AddTrees`/`DirRef` and `NixRemote` numbers
   for numtide (iets) and Mic92 (nix-grpc-store) are ready
   ([m7f-eval-results](m7f-eval-results.md)). Draft texts are in `docs/proposals/`
   (untracked). Nothing has been sent; any text needs the user's explicit
   approval.
5. **crates.io** (Decision 30). `ekacas` is shared as a path or git dependency.
   Publishing to crates.io needs the user's go-ahead.
6. **Leaving VMs** (Decision 36). The user decides on the dev-machine switch
   after the soak.
7. Smaller approvals already given but not used yet: the Ubuntu 24.04 cloud
   image fetch for AppArmor/rootless CI (Decision 36, concern 195) and the
   `iroh-relay` server crates for relay tests (Decision 34, concern 166). Both
   need network.
