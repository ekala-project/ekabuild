# ekabuild: architecture and roadmap

*Consolidated 2026-12-21. It synthesises every report in `research/` and the user's decisions ([README § Decisions](README.md#decisions-2026-12-21)). This is a proposal; numbers and claims are cited in the linked reports. Items marked **[open]** still need a decision.*

## 1. What ekabuild is

ekabuild is a Rust (MIT/Apache-2.0), Linux-first replacement for `nix-daemon`. It serves **unmodified C++ Nix clients** over the worker protocol, with these additions:

1. **A block content-addressed store.** It makes frequent updates and retained generations cheap: a measured system update needed ~31 MiB instead of ~220 MiB of NARs ([dedup-results](experiments/dedup-results.md#update-deltas-what-an-update-costs-when-the-previous-generation-is-present)).
2. **One machine-wide, resource-aware scheduler.** It can be promoted into a **build orchestrator** with builder affinity ([orchestrator](orchestrator.md)).
3. **Structural fixes upstream can't easily make:**
   - handle-based sandbox operations, and per-build netns for FODs;
   - an async engine, batched commits and an in-memory GC graph;
   - privilege separation.

Non-goals for now: macOS, Lix clients/builders, its own evaluator, and writing Nix's `db.sqlite`.

## 2. Architecture

### 2.1 Processes ([privilege-model](privilege-model.md))

```
  root (init userns)            user `ekabuild` (owns /nix/store, CAS, DB)                per-build userns
┌──────────────────────┐  fds  ┌─────────────────────────────────────────────────────┐ spawn ┌─────────────┐
│ ekabuild-privhelper  │◄─────►│ ekabuildd                                           │──────►│ sandbox     │
│ ~1 kLoC, ~8 ops:     │       │  acceptor (SO_PEERCRED, trust) ─► session tasks     │       │ helper ─►   │
│ uid ranges, cgroups, │       │  front-ends: unix socket · --stdio · ssh-ng ·       │       │ builder     │
│ /proc roots, fence   │       │              iroh peers · (later) gRPC NixRemote    │       └─────────────┘
│ lock fd, legacy ops  │       │  services: Store · Substituter · Scheduler/Orch ·   │
└──────────────────────┘       │            GC · Coexistence · Observability         │
                               └─────────────────────────────────────────────────────┘
```

- **Default: model B.** An unprivileged daemon owns the store; a tiny fd-only root helper grants resources. **Mode C** (no root; `newuidmap`, systemd `Delegate=yes`) is supported for CI and containers. systemd hardening is applied on top of both.
- **Optional tier 3:** per-connection parser workers without store write access, first for orchestrator peers and `lease` borrowers.

### 2.2 Store service ([design-space](cas/design-space.md), [substitution-protocol](substitution-protocol.md))

| Layer | Design |
|---|---|
| **Metadata** | Our own SQLite DB (rusqlite, one writer task, WAL, `temp_store=memory`, `WITHOUT ROWID` digest tables). It holds path info (narHash, narSize, refs, deriver, sigs, ca), realisations/build traces, the CAS index, the materialisation state, and GC epochs. Nix's `db.sqlite` is opened **read-only** for import only ([coexistence §2](coexistence.md)) |
| **CAS objects** | `ekacas` crate (MIT/Apache, shared with ekapkgs-serve and peers). File blob = BLAKE3 of contents. Directory = casita-style canonical `directory.v1` (byte names, sorted, exec bit). Small objects go in append-only verified packs; per-object zstd -3. **FastCDC 4/16/64 KiB inside file blobs from v1** (above a size threshold, e.g. ≥64 KiB; parameters frozen and pinned). Real channel bumps showed whole-file dedup saves ~nothing over stock NARs, while CDC 16K saves ~30% (daily) to 2.1× (weekly glibc rebuild) ([dedup-results § Channel bumps](experiments/dedup-results.md)) |
| **Ingest** | Streaming NAR parse with SHA-256 + BLAKE3 in one pass and per-file dedup. Nothing is written if the path is already valid. Chunk/pack bytes are fsynced before one short metadata commit. **Group commit** for small CA adds (`.drv`, `toFile`). Parallel `AddMultipleToStore` ([eval-store-load §6](eval-store-load.md), [iets-inspiration §6](iets-inspiration.md)) |
| **Materialiser** | "Valid ⇒ real files in `/nix/store`" is a hard invariant. Verify-then-publish via a private staging dir and `rename`, with canonical metadata. **ext4 default: parallel full copies from the CAS, one `syncfs` then DB commit.** Reflink where supported; hardlinks only as opt-in (they need an uncompressed object dir: 10.4 vs 4.5 GiB). Measured: update ~1 s; whole 10.5 GiB closure ~10–33 s, disk-bound ([materialisation](experiments/materialisation.md)). Publish objects with no-replace semantics |
| **Tiers** | Hot = materialised. Cold = CAS-only and compressed, presented to clients as **substitutable, not valid**, via a zero-latency local substituter. A retention policy (generations, LRU, byte budget) is separate from Nix GC roots |
| **GC** | Path level: Nix semantics (gcroots/profiles/auto/indirect/runtime/temp roots, keep-outputs/derivations). The reference graph is in memory (fast-nix-gc design). Determinate's stop-at-alive marking, "why alive" explanations and progress streaming. Chunk level: epoch mark/sweep, orphan sweep, pack compaction |

### 2.3 Coexistence: fence mode ([coexistence](coexistence.md), Decision 18)

The C++ GC deletes every `/nix/store` entry that isn't valid in *its* DB, and ignores roots pointing at such paths (`gc.cc:835-850`, `238-241`). So, when ekabuild owns the store:

- hold `db/big-lock` **exclusively**, with the fd kept in systemd's fd store across restarts;
- ship `store = daemon`;
- mask the Nix daemon and GC units;
- detect conflicts passively (`/proc/locks`, `/proc/net/unix`, unit state), and never by connecting to the socket;
- refuse to start on conflicting evidence;
- roll back via `nix-store --load-db`, run by C++ Nix.

### 2.4 Protocol front-end ([protocol-and-store](nix-daemon/protocol-and-store.md))

- Worker protocol 1.18–1.38 plus feature sets, with all live opcodes. Determinate's ops 49/50 and an active-builds API (op 48, trust-checked).
- Exact error semantics (an error before `startWork` is sent twice and the connection closes).
- `--stdio` for ssh-ng.
- An async, pipelined engine with in-memory validity and temp roots per session.
- Start from a fork of `harmonia-protocol` (MIT election) extended down to 1.18 ([rust-stack](rust-stack.md)).

### 2.5 Substitution ([substitution-protocol](substitution-protocol.md))

- Stock narinfo/NAR substitution: parallel substituter queries, `FileHash` checked, graceful degradation.
- Plus **ekacas** substitution:
  - signed per-path manifests (narinfo fields `CASRoot`, `CASManifest`, `CASSig`, ignored by stock Nix);
  - the client computes its missing blobs from the trees;
  - plain HTTP GET with range requests into packs, so it works from static S3/R2;
  - an optional server (ekapkgs-serve, peers) adds have-root hints and streamed packs;
  - fallback is per path.
- Trust invariant unchanged: commit only when the NAR hash matches a trusted signature.

### 2.6 Builds and scheduler ([build-execution](nix-daemon/build-execution.md), [nixos-nix-build-sandbox](upstream/nixos-nix-build-sandbox.md))

- **One global scheduler** over all clients. `max-jobs`, `cores` and `max-substitution-jobs` are **daemon-wide**; client values can only lower a request's share (Decision 22):
  - a token pool exported to builders as a GNU make jobserver;
  - cgroup-v2 memory admission;
  - consumable resources;
  - client priority;
  - eval-blocking (IFD) priority.
- **Sandbox:**
  - `clone3(CLONE_INTO_CGROUP)` and fd-based mount API;
  - dirfd/`openat2` everywhere and a daemon-owned 0700 build root;
  - verify-then-publish outputs;
  - per-build netns + pasta for FODs, with the Landlock abstract-socket scope;
  - an in-house multi-arch seccomp generator;
  - pidfd + `cgroup.kill` supervision.
- **The builder contract is reproduced exactly:** env vars and order, `/build`, passwd, uid/gid, PTY, `ADDR_NO_RANDOMIZE`.
- CA and dynamic derivations are supported, following RFC 203.

### 2.7 Orchestrator ([orchestrator](orchestrator.md) §6–7)

- **Executors:** local, `ssh-ng` (stock daemons), ekabuild peers (iroh), and `lease`.
- **Placement:** cost = max(wait, ship) + run + copy-back + penalties.
  - Affinity is measured as missing *compressed chunk bytes*, not path overlap.
  - Bounded-load randomisation prevents herding.
- **One protocol; a central orchestrator is a degenerate mesh.**
- **Trust classes:** trusted, verified, untrusted.
- **Lazy copy-back:** `keep-intermediates` controls background copy-home, and logs always stream home.

## 3. Key flows

1. **`nix build` of a cached closure.**
   1. The client sends `QueryMissing`, then `BuildPaths`.
   2. The scheduler marks paths substitutable from the cold tier, ekacas caches, or NAR caches.
   3. ekacas fetches only the missing blobs, critical path first.
   4. Each path is verified (narHash), committed, then materialised.
   5. The client sees ordinary substitution.
2. **Evaluation.** Floods of `IsValidPath`/`AddTempRoot` are answered from memory; `.drv` adds are group-committed. Re-adding an unchanged source tree writes nothing ([eval-store-load](eval-store-load.md)).
3. **Local build.**
   1. The scheduler admits the job and gets a uid range and cgroup from the helper.
   2. The sandbox helper builds the chroot from dirfds and runs the builder.
   3. Outputs are scanned for references, canonicalised and verified in staging, then ingested into the CAS and published by `rename`.
4. **Update and rollback.** The new generation adds about the update delta to the CAS. Rollback re-materialises from the cold tier (cost: see [materialisation](experiments/materialisation.md)).
5. **GC.**
   1. Roots are gathered from the gcroots conventions, profiles, runtime and session temp roots.
   2. The in-memory graph is marked and dead paths are dematerialised.
   3. Dead CAS paths are moved to cold or dropped according to retention policy.
   4. The chunk sweep and pack compaction run asynchronously.

## 4. Workspace layout (proposal)

| Crate | Purpose |
|---|---|
| `ekacas` | Object model, canonical encodings, packs, manifests, verification. MIT/Apache; shared with ekapkgs-serve |
| `ekabuild-wire` | Worker/serve protocol codecs, versions, features (forked from harmonia-protocol) |
| `ekabuild-store` | DB schema, ingest, NAR render, materialiser, tiers, `db.sqlite` importer |
| `ekabuild-gc` | Roots discovery, temproots/gc-socket compatibility, mark/sweep, compaction |
| `ekabuild-subst` | Narinfo/NAR client and ekacas client; trust policy |
| `ekabuild-sched` | Global scheduler, executors, orchestrator cost model |
| `ekabuild-sandbox` | Sandbox helper binary: namespaces, mounts, seccomp, landlock, cgroups, pasta |
| `ekabuild-privhelper` | Root helper (~8 ops, fd-only) |
| `ekabuild-peer` | iroh peer protocol, `lease` executor |
| `ekabuildd` | Daemon binary: acceptor, sessions, front-ends, coexistence/fence |
| `ekabuild-difftest`, `golden`, `fuzz` | Conformance tooling ([conformance-testing](conformance-testing.md)) |

The estimated in-house code is 30–45k LoC ([rust-stack](rust-stack.md#components-to-write-in-house)).

## 5. Roadmap

Each milestone ends in something usable and is gated by the conformance phase shown ([conformance-testing §8](conformance-testing.md)).

| # | Milestone | Scope | Exit criteria | Test gate |
|---|---|---|---|---|
| **M0** ✅ | Foundations | Workspace and crates above (stubs); `ekacas` formats with golden encodings; codecs with upstream golden vectors; `nix-upstream` pin; test shim control run against the C++ daemon | All upstream protocol `.bin` vectors pass; control run green | Conformance phases 0–1 |
| **M1** ✅ | Store core | DB schema; CAS v1 (file blobs, packs, zstd, single-pass hashing); NAR render; materialiser (copy/reflink, verify-then-publish); read-only import from `db.sqlite`; fence lock and conflict detection | Import this machine's store and re-render every NAR with a byte-identical narHash; crash-loop invariant checker clean | Crash-safety subset (phase 6 §5.2, early) |
| **M2** | Store daemon (no builds) | Acceptor + privhelper (model B); all non-build ops; `--stdio`; ops 48–50; in-memory validity/temp roots; group commit; parallel `AddMultipleToStore`; stock NAR substitution; GC with gcroots conventions and Determinate's improvements | Evaluation, `nix copy`, `nix-store --gc`, and substitution of cached closures work with unmodified Nix 2.18…2.37 and Determinate clients | Difftest fast tier; ~40 upstream store-op functional tests |
| **M3** | Local builds (dogfood) | Sandbox helper; global scheduler with jobserver and memory admission; exact builder contract; output registration incl. CA/dynamic; FOD netns + pasta; cgroup stats; logs; NixOS module (`services.ekabuild`, fence, `store = daemon`) | Rebuild of a NixOS system closure matches C++ narHashes outside a known non-reproducible set; replaces nix-daemon on a dev machine | Builder-contract probes; VM tests incl. CVE regression rows (phases 4–5) |
| **M4** | Cheap updates | ekacas substitution v1 (manifests, `CASSig`, packs, static layout); `ekabuild push`; ekapkgs-serve adopts `ekacas`; cold tier + retention policy + local-substituter semantics | Measured daily and weekly update transfer ≈ blob delta (target ≥5× below NAR transfer); rollback within the materialisation budget | Update-delta benchmark (phase 7) |
| **M5** | Orchestrator (a) | Affinity placement over stock ssh-ng builders (path inventories, wait+ship+run), lazy copy-back, signature-checked import, trust classes | Beats `nix build --builders` on a 3-machine fleet; no unsigned imports | `remote-builds{,-ssh-ng}` VM tests × client matrix |
| **M6** | Peers and lease | iroh peer protocol (same objects and pack stream), `lease` executor, chunk-level affinity, bao streaming, byte-level wire deltas (casita slicing / `zstd --patch-from`) for hash-only rebuilds | Peer-to-peer intermediates never touch home; resumable large transfers | Peer difftest; fault injection on peer loss |
| **M7** | Mesh and extensions | Multi-orchestrator reservations + fair share; speculative/duplicate execution; mode C (unprivileged) + AppArmor profile; composefs materialisation option; v3 deltas (zstd patch-from, slicing); evaluator co-design (`AddTrees`/`DirRef` with iets; nix-grpc-store `NixRemote` front-end) | Each feature behind a flag, with its own benchmark | Phase 7 benchmarks; rootless CI |

Status at a glance (2026-12-27): **M0–M6 done** (M4's ekapkgs-serve PR waits on hosting, Decision 32); **M7 partial**: M7c done; M7a and M7f implemented with open exit items (M7a: only the 2% `bench` bar); M7b's 7-day soak running; M7d and M7e behind off-by-default flags (M7d's fair-share VM benchmark done, exit not met); M7g (composefs) dropped. Project overview: [docs/status.md](../docs/status.md).

**M0 status (2026-12-22): done.**
- `ekabuild-core`, `ekacas` (casita-vector-exact) and `ekabuild-wire` are implemented; all 66 upstream golden vectors round-trip byte-exact.
- The control run of upstream's functional suite through the shim is green: 218 pass, 26 skip, 0 fail (`conformance/upstream/expectations.toml`).

**M1 status (2026-12-22): done** ([docs/m1-results.md](../docs/m1-results.md)):
- Full-store dry pass: 72,387 of 72,388 paths match `db.sqlite`; the only mismatch is the one path modified on disk.
- Import and re-render: 4,022 of 4,022 paths byte-identical (38 GiB of NAR into a 13.7 GiB CAS, 35.9%).
- Materialise: 200 of 200 verified.
- Crash loop: 25 SIGKILLs, all invariant checks clean.
- Follow-ups done in M1 (`docs/m1-results.md` "M1 follow-ups"): intra-path parallel ingest (`ekabuild-store/src/pipeline.rs`), end-to-end power-loss simulation, the fence on open.
- Open: the parser thread caps one path at ~1 GiB/s; SQLite power-loss coverage drops only a suffix past the last sync.

**M2 status (2026-12-22, updated 2026-12-27): done, as M2a and M2b** ([docs/m2a-design.md](../docs/m2a-design.md), [docs/concerns.md](../docs/concerns.md)):
- M2a: `ekabuildd` serves every non-build op, unprivileged (Decision 23), with socket activation (Decision 24). Upstream's suite against ekabuildd: 108 pass, 26 skip, 110 xfail, 0 unexpected. The control run stays 218/26/0.
- M2b: `ekabuild-gc` and `ekabuild-subst` are wired into ekabuildd.
  - **Store API:** adds are two-phase (`Store::ingest_nar`, then `Store::register_ingested` with the `.drv` outputs in the same write), so every check runs before anything is registered; a cas-only row is overwritten by the next add, or rolled back (`unregister_cas_only`) when materialisation fails. NAR adds stream into the CAS; only flat dumps are still spooled.
  - **GC:** `CollectGarbage` (all actions, `maxFreed`; `ignoreLiveness` refused) on a blocking thread; `FindRoots` censored for untrusted clients; roots through `GcLayout`; one temp-root session per connection, and every added or substituted path is temp-rooted before it is registered; `gc.lock`, `gc-socket` and `temproots/*` in Owner and Isolated modes; Guest refuses GC. Deleting a path drops its row and tree; a deleting GC then compacts the CAS by a retention policy (`cas-*` settings, `docs/m1-design.md` "CAS reclamation"), reported apart from `bytesFreed`.
  - **Substitution:** `EnsurePath`, `BuildPaths(WithResults)` (missing outputs are substituted; anything needing a build still fails with the M3 stub), `QueryValidPaths` with `substitute`, `QuerySubstitutablePath(s|Infos)` and `QueryMissing` (willSubstitute, sizes). Client overrides, `trusted-substituters`, `require-sigs` and `allowSubstitutes` are honoured; one daemon-wide `max-substitution-jobs` (Decision 22). The store checks the NAR again and verifies `git:` CAs before committing.
  - Upstream's suite: **110 pass, 26 skip, 108 xfail** (all "M3: builds"), 0 unexpected; `path-info` and `substitute-with-invalid-ca` now pass. Every other GC and substitution test (`gc*`, `nix-collect-garbage-d`, `binary-cache-compression`, `nix-copy*`, `selfref-gc`, …) first fails at the M3 build stub. The control run stays 218/26/0.
  - Open at M2 and closed since: the NixOS module (`nix/module.nix`, `services.ekabuild`, M3b); automatic GC (`min-free`/`max-free`, M7b WP7, concerns 40, 202); runtime roots of other users' processes through the read-only `ekabuild-roots` reader, on by default (Decision 37 (a); concern 36 stays open for relocated stores).
  - Still deferred: the privilege helper (Decisions 23, 36; `ekabuild-privhelper` is a stub).

**M3 status (2026-12-24, updated 2026-12-27): M3a, M3b and M3c done; the "replaces nix-daemon on a dev machine" exit item is Decision 36's 30-day trial, after the 7-day soak (M7b)** ([docs/m3-design.md](../docs/m3-design.md), [docs/concerns.md](../docs/concerns.md)):
- M3a: builds through one global scheduler on an unprivileged daemon (unsandboxed executor with NNP, seccomp and personality), IA/FOD/floating-CA/impure registration, logs, hooks, `--check`, builtins.
- Floating CA outputs are substituted through the build trace (`build-trace-v2/<drv>/<out>.doi`, signature-checked), and resolution learns input paths from the build trace without fetching them (concern 53 (a)): `ca/build-cache`, `ca/issue-13247` and `ca/signatures` pass.
- M3c (WP10): recursive Nix and `builder-rpc-v0`. A build requiring `recursive-nix` or `builder-rpc-v0` gets `<tmpDir>/.nix-socket` (`NIX_REMOTE`), served by the session code over a restricted view (input closure plus added/built paths; `AddToStoreScanning`; `SubmitOutput` and the operation allowlist for `builder-rpc-v0`); outputs may reference added paths, and submitted outputs are checked and registered as realisations. Nested builds go through the global scheduler without waiting for a slot. Dynamic-derivation inputs resolve through their trampoline goals. Divergences: concern 83.
- M3b: the local executor runs builds in the unprivileged namespace sandbox with upstream's `sandbox = true|relaxed|false` table (`__noChroot`, relocated stores force it): a chroot in `<real store>/<drv>.chroot` with the input closure read-only, `sandbox-paths`/`extra-sandbox-paths` (`/x=/y`, `?`) plus the closure of their store paths, `allowed-impure-host-deps`, `sandbox-build-dir`, `sandbox-dev-shm-size`, `pre-build-hook`, `filter-syscalls`, `allow-new-privileges`. The kernel probe runs at daemon start (logged; a loud warning when the sandbox is unavailable) and `sandbox-fallback` warns per build (Decision 27); `QueryActiveBuilds` shows each build's `sandbox` (namespaces, disabled, fallback). Recursive Nix's `addDependency` binds added paths into the running sandbox over the helper's control channel (concern 84). `ekabuildd --stdio --store /root?k=v` serves a relocated "chroot" store (concern 16). Differential test with `sandbox = true` in both daemons: 19/19 probes identical, including six sandbox probes (identity and `/etc`, `/proc` and capabilities, network isolation, FOD network, seccomp, `sandbox-build-dir`). The M3 VM test builds sandboxed, fixed-output and failing derivations through the socket and verifies the store; a dogfood VM run substitutes and builds a curl closure through ekabuildd and the C++ daemon, now at parity (ekabuild 4.0–4.6 s vs C++ 4.0–4.3 s, was 7.9–8.3 s: group commit of `AddMultipleToStore`, downloads overlapping reference substitution, shared `syncfs`; concerns 88, 91–96; local benchmark `nix run .#bench`). Per-build cgroups with `use-cgroups` (the module's default): `cgroup.kill` teardown, `cpuUser`/`cpuSystem` in the build result, `memory.peak` in `QueryActiveBuilds`, `build-memory-max` (concern 97; module VM test). The nixpkgs differential sample (`nix run .#difftest-nixpkgs`, concern 99): 74 of 75 built packages identical (all equal to cache.nixos.org), the one difference an upstream non-determinism, no failures. Still open for the M3b exit: replacing nix-daemon on a dev machine, now Decision 36's trial (one dev machine for 30 days after a passing 7-day VM soak, with the rollback guide in [docs/release-readiness.md](../docs/release-readiness.md) §4, rehearsed in `vm-owner`); a larger sample (concern 99; the stdenv bootstrap chain is in, `nix run .#difftest-stdenv`: 459 of 460 derivations identical, the one difference upstream's).
- Upstream's suite against ekabuildd: **214 pass, 26 skip, 4 xfail**, 0 unexpected (the xfails act on the C++ local store; concern 69). The control run stays 218/26/0. With M5's 9 orchestrator ports added: ekabuild **222/26/5 xfail**, control **227/26/0** (latest run 2026-12-27, `conformance/upstream/expectations.toml`).
- NixOS module: staging happens inside the store dir's own mount, so a self-bind-mounted `/nix/store` works (concern 57); `openat2` falls back to an `openat` walk, so `RestrictSUIDSGID=` is on (concern 58); Owner mode keeps the fence in systemd's fd store across restarts and stops (concern 56). The module VM test covers isolated (with a bind-mounted store) and owner nodes.

**M4 status (2026-12-25): M4a implemented (WP1–WP7) and its transfer gate met; M4b (WP9, byte deltas) implemented and its gate met (weekly 7.36×); WP8 (ekapkgs-serve) on an unpushed ekapkgs-cli branch, blocked on hosting (Decision 32, concern 115)** ([docs/m4-design.md](../docs/m4-design.md), [experiments/dedup-results.md § M4a transfer](experiments/dedup-results.md#m4a-transfer-update-delta-benchmark) and [§ M4b transfer](experiments/dedup-results.md#m4b-transfer-byte-deltas-wp9), [docs/concerns.md](../docs/concerns.md) 101–133, 158–161):
- Formats (`ekm.v1`, `EKBPACK1` publish packs, `CASSig`, listings), the CAS client in ekabuildd (manifest-first discovery, coalesced range fetch, verbatim ingest, `adopt_tree`, NAR fallback), the cold tier (Decision 31), `ekabuild push` and the ekabuildd HTTP endpoint.
- **Update-delta benchmark** (`nix run .#bench-update-delta`), with real bytes counted at the server:

  | Pair | CAS vs stock |
  |---|---|
  | daily | 84 vs 130 MiB (**1.54×**) |
  | daily-b | 102 vs 134 MiB (**1.31×**) |
  | weekly | 822 vs 1797 MiB (**2.19×**) |
  | E1 system update | 30 vs 186 MiB (**6.25×**) |

  Every pair is within 0.90–0.94 of the dedup-measure prediction.
- **Rollback** fetches 0 bytes. An update-sized rollback takes 1.1–1.9 s; the whole 7.8 GiB cold closure takes 24–36 s against a 35 s budget, so it is borderline.
- Push publishes at zstd 19, which turned daily-b (1.18×) and weekly (1.98×) from misses into passes.
- Open at M4a, closed in M7c: manifest overhead (concern 129) and CAS substitution throughput (concern 130).
- Open: ekapkgs-serve push endpoints and its zstd encoding fix (concerns 114, 126; the fix sits uncommitted in the WP8 worktree), with the PR (concern 115);
- **M4b (WP9): byte deltas.**
  - `delta.v1` objects (kind 4, `zstd --patch-from`) live in published delta packs and are listed in the manifest's delta section.
  - `ekabuild push --delta-base` picks each base by name: the same file of the same package in the generations clients update from.
  - The client applies a delta only when it holds the base and the delta is cheaper than the chunks, verifies BLAKE3 against the target, and otherwise falls back to chunks.
  - Results with deltas:

    | Pair | CAS vs stock |
    |---|---|
    | daily | 26.7 vs 130 MiB (**4.85×**) |
    | daily-b | 41.0 vs 134 MiB (**3.27×**) |
    | weekly | 244 vs 1797 MiB (**7.36×**) |
    | E1 | 27.5 vs 186 MiB (**6.77×**) |

  - Rollback still fetches 0 bytes.
  - Costs: publisher CPU (concern 159, open), more range requests (concern 158) and manifests at 9% of the weekly transfer (concern 129); the last two were fixed in M7c.

**M5 status (2026-12-26): implemented (WP1–WP9; WP10 optional, not done); VM tests and client matrix pass; exit gate met** ([docs/m5-design.md](../docs/m5-design.md), [docs/m5-results.md](../docs/m5-results.md), [docs/concerns.md](../docs/concerns.md) 134–157, 162–165, 170–173, 175):
- In-daemon remote executors (`ssh-ng://`, `ssh://`, `unix://`, local paths) under the one scheduler, affinity placement (`T = max(W, S) + R + B + Π`), lazy copy-back, per-machine trust classes and signature-checked import, `ekabuild-cas-1` CAS staging and copy-back between ekabuildd machines.
- **VM tests** (`checks.*.vm-remote-*`, KVM): upstream's `remote-builds{,-ssh-ng}` with the client on `services.ekabuild`; a stock + ekabuildd fleet; builder loss mid-build (session killed, VM crashed); ekabuildd builders (an 8 MiB input re-staged after a one-byte edit sends ~60 KB). All pass, with zero unchecked imports.
- **Client matrix:** stock 2.18.9, 2.24.14, 2.34.8 and 2.37 clients against the ekabuildd orchestrator, with 2.37 (`ssh-ng`) and 2.34 (`ssh`) builders; all pass. 2.18 and 2.24 come from the flake input `nixpkgs-old-nix`.
- **Benchmark** (3 VMs, 100 Mbit/s shaped home link, 5 alternating rounds, ekabuildd vs the pin's `nix-build --builders`, medians): W1 pipeline **3.24×** faster with **12.0×** fewer home-link bytes (112 vs 1349 MB), W2 second generation **2.86×**, W3 fan-out **1.97×**, W4 cold big inputs **16.6×** (kept at home); **0** unchecked imports.
- Fixed on the way (concern 171): re-placement thrash of waiting jobs in bursts, and near-ties that gave data affinity away.
- Open: `verified` pairs and iptables faults are not VM-tested (concern 172); `post-build-hook` for remote builds (concern 163, the one remote xfail). Owner-mode orchestration on a shared store is now covered by `vm-owner` (concern 170, M7b WP8).

**M6 status (2026-12-26, updated 2026-12-27): done (WP1–WP9); E1–E5 met, E4 after concern 209's fix** ([docs/m6-design.md](../docs/m6-design.md), [docs/m6-results.md](../docs/m6-results.md), [docs/concerns.md](../docs/concerns.md) 166–169, 174, 176–179 and WP9's rows):
- ekabuildd peers over iroh (`ekabuild://` machines, node keys, `peer-allow` roles, peers never trusted users), streamed resumable CAS ops, push inventories, direct peer-to-peer intermediates under grants with countersigned infos, the `lease` executor (`ekalease2`, and ekapkgs `ekalease1` tickets), chunk samples in placement, on-demand `delta.v1` between peers; NixOS options `services.ekabuild.peer.*`.
- **E1:** `vm-peers` W1 pipeline: 0 intermediate bytes relayed, 0 fallbacks, home's links 0.06% of the intermediate bytes. **E2:** a 512 MiB peer fetch cut by a link drop and receiver and sender kills completes (+10.5% bytes, framing included); 3 source-side cuts in `mesh.rs` cost +0.8%. **E3:** a peer crashed mid-build; the build completed on the other. **E5:** a fully rebuilt 16 MiB blob moved between peers as a 49.9 KB delta.
- **E4:** `ekabuild-placesim affinity`: first 1.06× fewer bytes on the mean but more than path-level on 3 of 5 seeds; W5 in VMs (n = 1) shipped 1.36× more. After the fix (`choose_guarded`: chunk samples only move a job towards clearly fewer bytes, concerns 185, 209): 0 of 5 and 0 of 20 seeds ship more (1.10× and 1.17× fewer), 1 of 50 ships 4.5% more; the estimator stays within its bound (max 2.7σ). W5 in VMs was not re-run (concern 186).
- **Peer difftest:** every probe built on two ekabuildd peers matches the C++ daemon (13/13; sandboxed 18/18 plus `sandbox-build-dir`, which a remote builder does not receive). Conformance unchanged (ekabuild 222/26/5 xfail, control 227/26/0).
- Open: relays untested (D4, concern 166); `verified`/lying peers and peer GC races not VM-tested (concerns 172, 188); leases lack `__noChroot` refusal and CPU accounting (concern 179; their FODs now always use `pasta`, concern 196); E4's 1-in-50 seed (concern 209). The `mesh.rs` relay-fallback flake was a test race, fixed (concern 217).

**M7 status (2026-12-27): partial** ([docs/m7-design.md](../docs/m7-design.md) splits it into M7a–M7g, Decision 36; [docs/release-readiness.md](../docs/release-readiness.md), [docs/concerns.md](../docs/concerns.md) 180–233). Each feature sits behind a flag that ships off; a default flips only once its exit is recorded in `docs/m7-results.md` (not written yet).

| Sub | Content | Status | Evidence | Open |
|---|---|---|---|---|
| **M7a** | Per-build subuids (`build-uid-broker = subuid`), mode C: AppArmor profile, rootless `systemd --user` unit | **Done (2026-12-27): exit met; module default `subuid`** | WP1–WP5: `NewUidMap` broker, nested per-build maps, sibling unit `ekabuild-userns.service` so the daemon keeps NoNewPrivileges (D1 (b)), `nix/apparmor/ekabuildd`, `nix/user-unit.nix`; `vm-uid-isolation`, `vm-user-unit` (rootless unit booted, 194) and `ubuntu-apparmor` (Ubuntu 24.04 cloud image, AppArmor restriction on, D3 (b)) pass; upstream suite with `subuid` in a VM: same outcomes as `single` (`vm-conformance-subuid`, 195); `bench-uid`: `bench` +1.0–1.3% (bar 2%), +0.1–0.25 ms per build (bar 5 ms) after concern 200's fixes (anchor fd sent with the spec so the helper is `posix_spawn`ed; anchor holder reused across `--stdio` servers); builders may mount in nested user namespaces as upstream (237); the soak runs with `subuid` | post-hook timeouts and first-run flakes in the VM suite (236); concurrent daemons of one user share slots (239); `uid-range` differences (193) |
| **M7b** | Hardening, release readiness, VM soak | **Partial: hardening and release tests done; the 7-day soak is running** (started 2026-12-27, ends ~2027-01-03) | WP6: Landlock, lifeline cancel, OS-string builder args, `fod-network = pasta` (default since 2026-12-26; concerns 34, 52, 196, 201); WP7: `system` config profile, automatic GC, `--repair`, pending-pack expiry (concerns 2, 40, 64, 80, 202); WP8: `vm-owner` (takeover by `import-nix-db`, rollback to C++ and forward again), `upgrade` across every migration, soak harness (concerns 170, 210, 211, 218–222; Decision 37) | the soak's verdict, then Decision 36's dev-machine trial; should-rows of release-readiness §6: 223, 36 (relocated stores), 172, 9, 26/95, 39; not in the soak: peers, C++ control, client matrix, disk-full, fork bombs, tooling check (§7 item 5); upgrade on a soaked store |
| **M7c** | Update transfer v3 (the roadmap's "v3 deltas": `ekm.v2`, per-base delta packs, throughput); no new codec, no casita slicing (Decision 34) | **Done** | WP9–WP11, [dedup-results § M7c](experiments/dedup-results.md#m7c-manifests-and-delta-packing-wp9-wp10-concerns-129-158-160): weekly **8.03×**, E1 7.09×, daily 5.08×, daily-b 3.34×; manifests 2.0% of weekly; requests 2433 (≤ 2542); cold closure by CAS 0.92× the NAR time (≤ 1.5×); rollback 0 bytes (concerns 96, 106, 129, 130, 158, 190) | 160 (c, e, f), 191 (rollback writeback-bound), 197–199; ekapkgs-serve side waits on hosting (115) |
| **M7d** | Runtime estimates; reservations, late binding and fair share across orchestrators | **Partial.** Estimates: implemented behind `placement-estimates = history` (default `off`); reservations (`ekabuild-reserve-1`, builder-side weighted DRF, `peer-share`) and late binding over the two near-tied `ekabuild://` builders, behind `peer-reservations` (default `off`; concern 225) | WP12: build history (store migration v6), median-of-runs estimates, learnt speeds; M5 VM benchmark with `history` meets every threshold ([m5-results](../docs/m5-results.md) "Re-run at M7"), placesim median error 7–16% (concerns 175, 180); WP13: `ekabuildd/tests/reserve.rs` (protocol, two orchestrators sharing a builder, late binding binding the first grant and cancelling the other), `ekabuild-placesim fairshare` (concerns 224–229); the 3-VM `bench-fairshare` (`conformance/bench/fairshare/`, 2026-12-27): weights 2:1 held within 2.1% (FIFO 50% off) after fixing two DRF defects it found (concern 241), but exit not met: +3% idle slots (243), a shallow orchestrator 26% short (226), late binding collapses with two orchestrators (242); the upstream suite passes with both flags on ([m7-design §5.3](../docs/m7-design.md)) | 180 (estimates: exit met, default flip left to the user after the soak); 226–228 (orchestrator depth, local-priority approximation, visibility); 242, 243 (late binding's throughput under contention, idle slots with reservations) |
| **M7e** | Speculative and duplicate execution | **Partial: implemented behind `speculative = off \| stragglers \| critical-path` (default `off`); exit not met** | WP14: hedge policy, winner and cancel rules, `speculative-max-share`; `ekabuild-placesim hedge`: `stragglers` 0.79× on W1 with a throttled builder; with occasional 5× slowdowns p95 1.14× (`stragglers`) or 1.40× at +38% CPU (`critical-path`) (concern 230) | 230 (exit; VM bench not run), 231–233 |
| **M7f** | Evaluator co-design, internal (benchmarks, `NixRemote` gRPC front-end, `ekabuild-trees`) | **Internal work done; bytes exit met, speed exit not** | WP15 [m7f-eval-results](../docs/m7f-eval-results.md): cold NixOS eval 3.6–3.8 s vs C++ 2.4–2.9 s after write-behind (was 15.8 s; concern 203), `(root → narHash)` cache; WP16 `grpc-listen` (`NixRemote`, vendored MIT proto); WP17 `ekabuild-trees-1`: a nixpkgs bump sends 3.76% of the NAR (≤ 10%), an unchanged tree 141 bytes | "≥ 4× faster cold upload" needs a protocol change; 204, 205, 212–216 (incl. the proto's LICENSE text to check against upstream, 214 (f)); outreach to numtide/Mic92 waits on the user (Decision 36) |
| **M7g** | composefs | **Dropped** (Decision 36, m7-design D6) | conflicts with the unprivileged daemon and Decision 3's store-dir behaviour | — |

**Critical path:** M0 → M1 → M2 → M3 makes a trustworthy drop-in. M4 is the headline feature and can start, for its `ekacas` and publisher parts, in parallel with M3.

## 6. Risks

| Risk | Mitigation |
|---|---|
| Subtle protocol or builder-contract divergence breaks real clients or reproducibility | Difftest against C++ daemon, upstream functional suite, probe derivations, nixpkgs repro sample (from M0) |
| Two sources of truth (CAS vs `/nix/store`) drift | Valid ⇒ materialised invariant; verify-then-publish; `verify` reconciles; crash-loop tests |
| C++ Nix touches the store despite fence | Exclusive big-lock + `store = daemon` + masked units; alert on `db.sqlite` drift / foreign temproots |
| Ingest CPU on every build output and eval add | Single-pass hashing, group commit, ingest off the critical path |
| Materialisation latency on ext4 (no reflinks) | Measured as acceptable: update ~1 s, full closure ~10–33 s. Keep current/previous generations hot; composefs later |
| Weekly channel bumps behave like mass rebuilds | Confirmed (764/782 paths new after a glibc bump). CDC 16K from v1 gives 2.1×; wire deltas next (rebuilt binaries differ by tens of bytes) |
| Unprivileged userns unavailable (Ubuntu AppArmor, Docker) | Mode B default; ship AppArmor profile; fail loudly |
| Scope creep (orchestrator, eval co-design) before the drop-in is solid | Milestone gates; extensions behind feature flags |

## 7. Open items

1. **Decided (19): plain BLAKE3** with casita's `directory.v1`, for interop.
2. **Done (20): real channel-bump measurement.** Chunking (CDC 4/16/64K) is needed from v1; masking is not worth it in storage; byte-level wire deltas are the next experiment ([dedup-results](experiments/dedup-results.md)).
3. **Decided (21): ekapkgs-cli relicensed** to MIT OR Apache-2.0 (merged, PR #65), so `ekacas` can absorb its CAS code.
4. **Resolved: ext4 default is parallel full copies** from the CAS, with hardlinks as opt-in ([materialisation](experiments/materialisation.md)). composefs is viable kernel-wise, but needs `tune2fs -O verity` and tools; it was dropped from M7 (Decision 36, m7-design D6).
5. **Resolved (2026-12-28): common tooling and an ekabuild-owned `/nix/store`.** None of the four checks the owner; what breaks them is reading C++ Nix's own state. Two system programs do check it: the OpenSSH client and logrotate refuse store-owned config files not owned by root (concern 256; an idmapped root-owned view of the store fixes both, prototyped). nix-serve, harmonia 1.x, `nix copy` over ssh/ssh-ng, optimise/verify/profiles/`nixos-rebuild` and a reboot work (`vm-owner-tooling`); Hydra and `cachix push` go through the daemon (source). harmonia ≥ 3 reads the frozen `db.sqlite` and fails (concern 255); `cachix watch-store` needed upstream's `<path>.lock` files on adds and substitutions (fixed). See [privilege-model §6.1](privilege-model.md#61-common-tooling-on-an-owner-mode-store-roadmap-7-item-5-resolved-2026-12-28).
6. **[open] Minimum supported client protocol.** 1.18 can only be tested synthetically, since no maintained client speaks 1.18–1.20 ([conformance-testing](conformance-testing.md)).
7. **[open, user] Partner proposals:** `AddTrees`/`DirRef` with numtide (iets) and Mic92 (nix-grpc-store). Decision 36: only after internal numbers (now in [m7f-eval-results](../docs/m7f-eval-results.md)), and nothing is sent without the user's approval of the text.
