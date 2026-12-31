# ekabuild research: a Rust nix-daemon with a block CAS store

*Compiled 2026-12-21. This is research only; nothing was implemented.*

## Scope and assumptions

- **"Just the build daemon"** is read as follows: replace `nix-daemon` (worker-protocol server, local store + DB, builds, substitution, GC) with a Rust implementation. The C++ `nix` CLI/evaluator keeps working as an **unmodified client** over the existing worker protocol. See [Decisions](#decisions-2026-12-21).
- **"Block content-addressed store"** means chunk-level, deduplicated, compressed storage of store-path contents in the style of casita, the ekapkgs-cli castore, and snix castore.

### Sources examined

| Source | Version |
|---|---|
| NixOS/nix | 2.37.0 @ `2984107c` |
| DeterminateSystems/nix-src | 2.36.1-based @ `1064a644` |
| cachix/casita | @ `fe0da38c` |
| ekapkgs-cli | @ `532cc424` |

Plus snix, attic and harmonia clones, GitHub issues/PRs/advisories/RFCs, and project docs.

## Index

| Document | What it is |
|---|---|
| [nix-daemon/protocol-and-store.md](nix-daemon/protocol-and-store.md) | **Behaviour spec**: process model, full worker-protocol opcode table and type encodings, serve protocol, on-disk layout, SQLite schema, locks, canonicalisation, optimise, NAR format, GC, settings, compatibility hazards |
| [nix-daemon/build-execution.md](nix-daemon/build-execution.md) | **Behaviour spec**: goal scheduler, builder env contract, Linux sandbox construction, output registration, Darwin/FreeBSD, substitution, remote-build hook, logging, weaknesses |
| [cas/design-space.md](cas/design-space.md) | **Synthesis**: how a block CAS fits under a Nix daemon. Materialisation options, object model, DB, GC, transfer, op mapping |
| [cas/casita.md](cas/casita.md) | casita deep-dive and fit assessment |
| [cas/ekapkgs-cli.md](cas/ekapkgs-cli.md) | ekapkgs-cli castore/negotiation deep-dive, with defects found |
| [prior-art.md](prior-art.md) | snix/tvix, Lix, attic, harmonia, other Rust worker-protocol crates, casync family, composefs/EROFS/FUSE |
| [upstream/nixos-nix-store-daemon.md](upstream/nixos-nix-store-daemon.md) | NixOS/nix issues/PRs/RFCs: store, daemon, protocol, GC, substitution, dedup (~145 queries) |
| [upstream/nixos-nix-build-sandbox.md](upstream/nixos-nix-build-sandbox.md) | NixOS/nix issues/PRs/RFCs and 21 security advisories: builds, sandbox, scheduling, remote builds, CA/dynamic derivations |
| [upstream/determinate-nix.md](upstream/determinate-nix.md) | Determinate Nix divergences (code-diffed against 2.36.1), protocol extensions, determinate-nixd, issues/PRs |
| [experiments/dedup-results.md](experiments/dedup-results.md) | **Measured** dedup/compression ratios and **update deltas** on this machine's `/nix/store` (tool in `experiments/dedup-measure/`) |
| [architecture-roadmap.md](architecture-roadmap.md) | **Start here for the plan**: consolidated architecture, workspace layout, milestones M0–M7, risks, open items |
| [substitution-protocol.md](substitution-protocol.md) | ekacas substitution design: signed manifests, client-computed missing set, static S3 layout, trust |
| [cas/single-round-trip-sync.md](cas/single-round-trip-sync.md) | Proposal (deferred, Decision 39): one-round-trip peer pull (`CasSync`) and push (`CasStage`) with have-path hints, based manifests and overlapped repair |
| [coexistence.md](coexistence.md) | Living alongside C++ Nix: read-only `db.sqlite`, detection, the verified GC hazard, fence mode, gcroots, Determinate GC improvements |
| [privilege-model.md](privilege-model.md) | Root vs privsep vs unprivileged daemon, CVE mapping, root helper API |
| [rust-stack.md](rust-stack.md) | MIT/Apache crate stack, in-house components, licence risks |
| [conformance-testing.md](conformance-testing.md) | Upstream functional tests via `test-daemon`, golden vectors, differential harness, CVE tests, phases |
| [eval-store-load.md](eval-store-load.md) | What evaluation costs the daemon (measured) and how to cut it |
| [iets-inspiration.md](iets-inspiration.md) | Ideas from numtide's iets evaluator |
| [experiments/materialisation.md](experiments/materialisation.md) | Measured cost of writing CAS content back out as files on ext4 (update ~1 s; full closure ~10–33 s) |
| [orchestrator.md](orchestrator.md) | Promoting the daemon into a build orchestrator with builder affinity: prior art, chunk-level affinity cost model, ssh-ng driving of stock daemons, phased plan |

---

## Executive summary

1. **The project is feasible, and nobody has done it yet.**
   - No Rust project is a complete drop-in `nix-daemon`.
   - **harmonia** (MIT) has the most reusable pieces: protocol framework and client, a `db.sqlite` crate, and a GC that is compatible with a live nix-daemon.
   - **snix** (GPL-3.0) has the best CAS-backed daemon design, but no builds, `AddToStore`, or GC.
   - Lix is replacing the *protocol* (Cap'n Proto) rather than rewriting the daemon, and plans to drop the classic protocol. Supporting Lix clients long-term is therefore a separate decision.

2. **Drop-in compatibility is a wider surface than the socket.** C++ clients bypass the daemon in places:
   - They read NARs and logs from disk directly.
   - Root with `store=auto` opens `db.sqlite` itself.
   - They create perm-root symlinks themselves.
   - They assume implicit temp roots for paths they just added.
   - The `ssh-ng://` remote side execs `nix-daemon --stdio`.

   So `db.sqlite` schema v10, `flock` locks, temp roots and the GC socket, the log layout, and `/nix/store` contents must all stay interoperable. See [protocol-and-store §0, §7](nix-daemon/protocol-and-store.md).

3. **Measured storage efficiency comes mostly from compression, not chunking.** On this machine's store ([dedup-results](experiments/dedup-results.md)):

   | Measure | Dedup only | With zstd-3 |
   |---|---|---|
   | Whole-file dedup (≈ today's `optimise`) | 76–94% of logical bytes | — |
   | FastCDC dedup | 57–88% | — |
   | Stored bytes, either strategy | — | **23–41%** |
   | CDC's advantage over whole-file | 5–19 points | 0–2.4 points |

   - casita's NixOS-rebuild benchmark agrees: ~10.6% new bytes per rebuild.
   - **Reference masking** gave ~1 point over CDC here. Upstream #1644 reports 24% vs *whole-NAR* storage. Re-measure on a hash-only mass-rebuild before investing.

   Because builds and runtime need decompressed real files, **the key design decision is materialisation, not chunking** ([design-space §1–2](cas/design-space.md)).

4. **Recommended CAS architecture** (see Decisions: with a separate DB allowed, metadata and CAS can share one store):
   - The CAS (BLAKE3 per-file blobs, FastCDC inside large files, packed small objects, per-chunk zstd) is the source of truth for content.
   - `/nix/store` is a materialised view. Use reflinks where available; avoid hardlinks by default, because upstream now considers them observable (Wine breakage, the `.links` bug tail).
   - Cold paths live only compressed in the CAS and are exposed to clients as a **zero-latency local substituter**. The client contract stays "valid ⇒ real files".
   - composefs/EROFS or FUSE passthrough are later options for runtime/CI.
   - Keep `db.sqlite` compatible, and put CAS tables in a separate DB.

5. **The biggest wins beyond storage are structural fixes that upstream can't easily make.**
   - **One machine-wide, resource-aware scheduler.** Today `max-jobs` is *per client request*, set by any client. The goal loop is single-threaded and blocks on fork, the SSH hook handshake, and output registration. You filed #7091 on load limits years ago; it's still open.
   - **Fold remote builds into the scheduler.** The external hook bypasses daemon locks and signature checks and causes deadlocks/starvation.
   - **Handle-based (dirfd/`openat2`) build-tree operations.** Four of the last nine build CVEs were path-vs-handle TOCTOU bugs.
   - **A per-build network namespace for FODs.** Upstream FODs still share the host netns; Lix already isolates them.

6. **Determinate Nix compatibility is cheap.** All of its worker-protocol extensions are feature-negotiated (7 feature strings, ops 48/50, stringly stderr messages), *except* `BuildResult` status 15/16, which ekabuild must accept as a client but never emit. Several Determinate designs are directly portable:
   - parallel NAR extraction plus one-transaction registration (`nix copy` 2.5× faster);
   - GC marking that stops at known-alive paths (2.4×);
   - `clone3(CLONE_INTO_CGROUP)`;
   - `temp_store=memory`;
   - an active-builds API.

---

## Prioritised recommendations

The source documents carry citations; this is the distilled list.

### A. Compatibility (must-match from day one)

1. **Wire protocol.**
   - Speak 1.18–1.38 plus feature-set negotiation (from 1.38). Take `min` of the two versions.
   - Implement all live opcodes, including batch ops 49 (AddTempRoots) and 50 (QueryPathInfos).
   - Treat 48–50 as allocated.
   - Mimic error semantics exactly: errors before `startWork` are sent twice and the connection closes; afterwards the connection stays usable.
2. **`--stdio` mode** (ssh-ng remote side, and splice-to-daemon for non-root), plus `--process-ops`/trust flags.
3. **On-disk interop with concurrent C++ processes.** `flock` locks (big-lock, gc.lock, per-path `.lock`, temproots), the GC socket, the log layout, and canonical file metadata. *`db.sqlite` compatibility is no longer required (Decision 2); guard against root `store = auto` opening it instead.*
4. **Builder contract.** Exact env vars and order, `/build`, `/etc/passwd`, UID 1000/GID 100, seccomp rules, `ADDR_NO_RANDOMIZE`, PTY output, structured attrs, `passAsFile`.
5. **Output registration semantics.**
   - CA scratch paths, rewriting, and masked self-reference hashing (including the #15837 position-hashing fix).
   - FOD fd-smuggling copy.
   - Wrong-hash FODs are still registered.
   - `OutputRejected` on the wire.
   - Results may be shorter than requests.
6. **Strict NAR parsing.** Sorted names, depth < 64, name ≤ 255 bytes, zero padding.
7. **Testing.**
   - Golden vectors in `nix/src/libstore-tests/data/`.
   - `numtide/nix-wire` (MIT) for record/replay of real client sessions.
   - Upstream functional tests run against ekabuild.

### B. Store and CAS

8. Adopt the CAS architecture from the executive summary ([design-space](cas/design-space.md)). Specifically:
   - Byte (not UTF-8) names.
   - Canonical directory encoding (casita's `directory.v1` is a good template).
   - Domain-separated BLAKE3.
   - Compute SHA-256 narHash and BLAKE3 in one streaming pass. SHA-256 was 39% of CPU in a profiled `nix copy`.
   - Verify narHash on ingest. ekapkgs's server doesn't.
9. **Ingest pipeline.**
   - Write and fsync chunks outside the transaction, then commit metadata in one short transaction (re-check reused chunks against GC).
   - Batch whole closures: parallel extract, one commit (the Determinate pattern).
   - Resumable by construction.
10. **GC.**
    - Load the path graph into memory once (Mic92's fast-nix-gc: 20 s → 1 s; Determinate's stop-at-alive marking).
    - Daemon-owned in-memory temp roots per session, while still honouring the file/socket protocol for C++ processes.
    - Epoch mark/sweep for chunks, an orphan sweep, and **pack compaction**.
    - LRU/min-age/"only substitutable" policies (top-requested upstream).
11. **SQLite hygiene** (ekapkgs production lessons): WAL checkpoint (TRUNCATE) on a timer, at shutdown and at startup; `WITHOUT ROWID` digest tables; no blobs in SQLite; `temp_store=memory`; no pre-release SQLite engines (casita's Turso risk).

### C. Builds, sandbox, scheduling

12. **One global scheduler** over local and remote machines, with no build hook:
    - a token pool exported to builders as a GNU make jobserver;
    - cgroup-v2 memory admission;
    - consumable resources;
    - client priority;
    - persistent builder connections;
    - structured "why not placed" reasons.
13. **A fully async engine.** Never block the loop on fork, SSH, hashing or SQLite. Pipeline ingest of outputs off the critical path.
14. **Sandbox hardening.**
    - dirfd/`openat2(RESOLVE_BENEATH|NO_SYMLINKS)` everywhere (cap-std/rustix).
    - A daemon-owned 0700 build root.
    - Verify-then-publish via private staging.
    - Per-build netns + pasta for FODs, with the Landlock abstract-socket scope.
    - fd-based mount API.
    - `clone3`/`posix_spawn` with no allocation between fork and exec.
    - cgroup.kill plus a pidfd reaping sequence.
15. **Build-user models.** Static nixbld, auto-allocated UID ranges, and an unprivileged daemon via subuid. Fail loudly when user namespaces are missing.
16. **CA/dynamic derivations.** Follow RFC 203's direction (shallow build traces, restricted builder RPC instead of full recursive Nix). Its wire format is still open, so this is a chance to influence it.

### D. Transfer, substitution, observability

17. **Substitution.** Query substituters in parallel, verify `FileHash`, and degrade gracefully when a cache is down. Consume RFC 195 (HLSSI cache index) when it lands.
18. **Chunk-aware transfer between ekabuild peers.** Single-round-trip negotiation (the ekapkgs idea, fixed); casita-style sliced deltas over SSH (8× fewer bytes for rebuilt closures); bao-verified, resumable streams.
19. **Observability.**
    - `nix ps`-style active-builds API (op 48, *with* a trust check, unlike Determinate).
    - Per-build cgroup stats in `BuildResult`.
    - The `tracing` → OpenTelemetry subset that Determinate negotiates.
    - Optional unsigned provenance blob per path.

### E. Reuse candidates and licences

| Candidate | Licence | Use |
|---|---|---|
| harmonia crates (protocol, store-db, store-gc, file-nar, ref-scan, signature) | MIT (`harmonia-protocol` EUPL-1.2 OR MIT) | Strong code-reuse candidates. Git deps only (not on crates.io) |
| snix castore/store/nix-compat | GPL-3.0 code; MIT/OSL protos | Formats and design only, unless GPL is acceptable |
| casita | Apache-2.0 | Design reference + potential interop target. Pre-release, Turso risk; ask about the private "Obrador" Nix layer first |
| ekapkgs-cli | MPL-2.0 declared, no LICENSE file | Yours. Reusable: NAR codec, packs, signing fingerprint normalisation, negotiate protocol |
| composefs-rs | MIT/Apache-2.0 | Later materialisation backend |
| numtide/nix-wire, Tweag nix-remote | MIT | Conformance testing |
| Cachix `nix-archive`/`nix-narinfo`/`nix-derivation` crates | Apache-2.0 | NAR/narinfo/drv parsing |

---

## Issues found in ekapkgs-cli along the way

See [cas/ekapkgs-cli.md](cas/ekapkgs-cli.md); I spot-checked the first item. **Update 2026-12-21:** the bloom and NAR-hash bugs are fixed, merged as ekapkgs-cli PR #64.

- **Bloom false positives skip paths.** A false positive in `NegotiateChunks` makes the server omit a chunk the client lacks. NAR reassembly for that path then fails and the path is skipped, while `cas_pull` still returns success if any other path imported (`crates/ekapkgs/src/cas_pull.rs:183-243`). Nix's normal substitution later papers over it, so the failure is quiet and costly, not corrupting. A path missing *k* chunks survives with probability ≈ 0.99^k.
- **NAR hashes aren't checked.**
  - `verify_nar_hash` (`cas_pull.rs:248-258`) only understands `sha256:<hex>`, and returns `true` for anything without the `sha256:` prefix. The server passes the narinfo's `NarHash` through unchanged (`negotiate.rs:105`), so:
    - narinfos uploaded by `nix copy` (`sha256:<nix32>`) would always *fail* the hex comparison and fall back;
    - pushes by ekapkgs copy `narHash` from `nix path-info --json`, which in recent Nix is, I believe, SRI `sha256-…`, so they skip verification entirely. This part is unverified; check against your Nix version.
  - Either way the check needs to parse every Nix hash format (the server's `signing.rs:51-146` normaliser already does).
  - The server never checks an uploaded NAR against its narinfo `NarHash`.
- **Castore protos use UTF-8 `string`** for names and symlink targets, which rejects valid NARs. Chunk files are not fsynced. There is no pack compaction. GC eviction ignores references.
- **No LICENSE file**, although the workspace declares MPL-2.0 and member crates don't inherit it.

## Decisions (2026-12-21)

The user answered the open questions. Each decision is followed by what it changes in the recommendations.

1. **Compatibility floor: unmodified CppNix clients.** Adopt features from Determinate, Lix or other forks only where they are advantageous.
   - Determinate's negotiated extensions (batched ops 49/50, active builds) are candidates on their merits.
   - Lix's Cap'n Proto RPC is out of scope.
2. **Break compatibility only when necessary, with no obligation to stay compatible.** A separate DB is acceptable.
   - ekabuild can own its metadata (paths + CAS in one transactional store, which fixes upstream's two-sources-of-truth problem). `db.sqlite` compatibility is dropped as a requirement.
   - **The one hazard to handle:** a C++ `nix` run as root with `store = auto` opens `/nix/var/nix/db` directly and would see a stale or empty DB, and could write to it.
   - Mitigations: ship `store = daemon` in `nix.conf`, and/or make the legacy DB path unopenable or read-only (e.g. a stub `db.sqlite` holding no valid paths behind a lock that forces failure).
   - `/nix/store` contents, log layout, and the temp-roots/GC-socket protocol still matter for unmodified clients.
3. **Goal: cheap frequent updates.** Store paths stay real and runnable; the CAS should make daily or weekly updates cost only their small divergence. See [update deltas](experiments/dedup-results.md#update-deltas-what-an-update-costs-when-the-previous-generation-is-present). *Re-iterated 2026-12-23:* the CAS is a **duplicated state directory** for efficient transfer of closures and paths; `/nix/store` must keep behaving exactly as upstream expects (validity = materialised; `optimise-store`/`auto-optimise-store` hard-link via `.links`; GC `bytesFreed` counts store-dir bytes; verify reads the store dir; CAS retention never touches the store dir).
   - A real system update needed ~31 MiB instead of ~220 MiB (~7× less) with content-level dedup, and **whole-file dedup already captures almost all of it**.
   - CDC helps more for rebuild-heavy updates (~22% better than whole-file).
   - **Update (2026-12-22): real nixos-unstable channel bumps contradict the "whole-file suffices" finding.** Whole-file dedup ≈ stock (daily 130→132 MiB; weekly glibc bump 1797→1801 MiB). CDC 16K: 91 and 855 MiB (~30% and 2.1× less). So chunking is needed from v1. Hash-only masking adds only 1–3.5%; rebuilt binaries differ by tens of bytes, which points to byte-level wire deltas as the next lever.
   - **Therefore, the key feature is file/chunk-granular substitution** against a CAS-aware cache (ekapkgs-serve castore, or ekabuild peers), with NAR fallback for stock caches. Second is cheap local retention of previous generations.
   - The materialisation tier (§2 of design-space) stays as recommended: hot = real files, cold/previous = compressed CAS.
4. **Linux first.** Drop macOS-specific work from the initial scope: sandbox-exec, the NAR case-hack, and APFS clones.
5. **No engagement with Cachix about casita.** ekabuild builds its own store, borrowing formats and ideas.

### Build orchestrator decisions

Context for these decisions is in [orchestrator.md](orchestrator.md) §7.

6. **Topology: one protocol, where a central orchestrator is a degenerate mesh.**
   - Every daemon orchestrates its own clients' builds over its configured executors, and can itself serve as an executor.
   - The builder side starts with a simple policy: local clients first, then FIFO across remote orchestrators, with a per-orchestrator slot cap. Fair-share and late binding come later.
   - A central orchestrator is just configuration.
7. **Trust is per executor**, in three classes:
   - `trusted`: signed by the builder's key.
   - `verified`: a second builder must produce the same narHash.
   - `untrusted`: FODs and non-consumed check jobs only.

   Secret-adjacent inputs stay on `trusted` executors, and remote work never gets trusted-user powers on the lender.
8. **Lazy copy-back.** Only requested outputs come home. Intermediates stay on the builder and move builder-to-builder when needed. Two knobs:
   - `keep-intermediates = none | small | all` does a background copy-home.
   - Build logs always stream home.
9. **`lease` becomes an ekabuild executor type**, with the lender running the ekabuild peer protocol.
10. **Lix builders are not a target**, so driving them is not required.

### Further decisions (2026-12-21)

11. **Licence: MIT/Apache-2.0.** GPL code (snix crates) cannot be reused. Only its MIT-licensed formats and protos and its design can. Reuse candidates are harmonia (MIT), Cachix crates (Apache) and composefs-rs (MIT/Apache). See [rust-stack.md](rust-stack.md).
12. **Coexistence with C++ Nix:**
    - Treat a Nix `db.sqlite` as **read-only**. Never write it.
    - Detect when Nix (nix-daemon or a direct local-store user) is running, to avoid contention on `/nix/store`.
    - Respect the gcroots conventions (`/nix/var/nix/gcroots`, profiles, auto/indirect roots, runtime roots).
    - Adopt Determinate's GC improvements.

    See [coexistence.md](coexistence.md).
13. **Conformance testing:** build an equivalent of upstream's functional tests plus protocol record/replay and golden vectors. See [conformance-testing.md](conformance-testing.md).
14. **Support content-addressed and dynamic derivations.** Track RFC 203.
15. **Daemon privilege model:** pros and cons requested. See [privilege-model.md](privilege-model.md).
16. **Evaluator load on the daemon:** further research requested. See [eval-store-load.md](eval-store-load.md).
17. **Write a consolidated architecture and roadmap document.** Done: [architecture-roadmap.md](architecture-roadmap.md).
18. **Coexistence mode: fence.**
    - When ekabuild owns the store, it holds Nix's `db/big-lock` exclusively. The fd is kept in systemd's fd store so the lock survives restarts. Any C++ process opening the local store then blocks instead of writing or garbage-collecting.
    - Combined with `store = daemon` in `nix.conf` and masking the Nix GC timers/units.
    - `db.sqlite` is read only (import/migration). Rollback goes through `nix-store --load-db`, run by C++ Nix.
    - The reason: C++ Nix's GC deletes every `/nix/store` entry not valid in *its* DB, and ignores roots pointing at such paths (verified at `gc.cc:835-850`, `gc.cc:238-241`). See [coexistence.md](coexistence.md).

19. **Hashing: plain BLAKE3 with casita-style `directory.v1`.** This gives interop with casita, snix and ekapkgs blob digests. Domain separation comes from the object kind/namespace, not from keyed hashing.
20. **Channel-bump measurement approved** (network use). Results go into [experiments/dedup-results.md](experiments/dedup-results.md).
21. **Relicense ekapkgs-cli to `MIT OR Apache-2.0`.** Merged as ekapkgs-cli PR #65. All 269 commits on master are by the copyright holder.

22. **`max-jobs` (and `cores`) are daemon-wide settings, not per-invocation.** One machine-wide token pool limits concurrent local builds across *all* clients, so many clients issuing builds can't oversubscribe the machine. Today upstream applies `max-jobs` per client request (each `Worker` gets its own semaphores), and any client, trusted or not, can set it ([build-execution §0](nix-daemon/build-execution.md)).
    - A client's `max-jobs`/`cores` from `SetOptions` can only **lower** its own share (`min(client, daemon)`), never raise the daemon limit.
    - Client `max-jobs = 0` keeps its meaning: "no local builds for this request" (remote/orchestrator only).
    - *Refinement (M2a, 2026-12-22):* C++ clients always send `max-jobs` in the fixed `SetOptions` field (default 1) and erase it from the overrides map (`nix:src/libstore/remote-store.cc:139,150`), so an explicit `-j1` is indistinguishable from the default. The fixed field therefore honours only `0`; any other value defers to the daemon limit. An explicit `max-jobs` override (trusted, non-C++ clients) is still clamped by `min`. *Superseded by Decision 40 (c) (2026-12-28):* a trusted client's fixed field N is honoured as a per-request share (at most N local builds at once, weight N), as upstream's per-`Worker` limit; a client that keeps the default 1 therefore builds one derivation at a time, exactly as with the C++ daemon.
    - `cores` handed to a builder comes from the daemon's allocation (jobserver tokens), not from the client value.
    - Concurrent substitutions (`max-substitution-jobs`) are likewise daemon-wide.

23. **Privilege model: unprivileged daemon for now.** `ekabuildd` runs as an unprivileged user that owns its store and state, with no root helper yet (model C first). The root helper (model B) is revisited in M2b/M3, when multi-user build isolation needs it ([privilege-model.md](privilege-model.md)).
24. **`unsafe` policy:** forbidden by workspace lint, except a minimal, audited exception for **fd inheritance** (systemd socket activation, the fence fd store, and later `SCM_RIGHTS`). It is confined to one small module with `SAFETY` comments. *Extended 2026-12-22 (M3 D2):* a second narrow category, **sandbox-helper syscalls** (`unshare` without `CLONE_FILES`/`CLONE_VM`, `personality`, seccomp filter install), in `ekabuild-sys::sandbox` (~60 lines), used only by the single-threaded exec'd sandbox helper, never in the daemon process.
25. **M3 split** (2026-12-22): M3a builds (unsandboxed, conformance gate), M3b unprivileged sandbox (difftest, dogfood), M3c dynamic derivations / recursive Nix ([docs/m3-design.md](../docs/m3-design.md)).
26. **Build-uid isolation:** single daemon uid for M3b (upstream single-user parity), behind a `UidBroker` seam; per-build subuids via `newuidmap` are the first follow-up, before recommending ekabuild for shared multi-user machines. The privhelper stays deferred (Decision 23).
27. **M3 defaults:** `NIX_BUILD_CORES` is a dynamic share of the daemon-wide token pool at admission (jobserver opt-in later; *abandoned 2026-12-31 by the owner: no jobserver*); fixed-output network `fod-network = host` in M3b, switching to `pasta` after the difftest; remote `builders` unsupported (warning) until M5; `sandbox-fallback = true` as upstream, with loud startup and per-build warnings. **2026-12-26: default flipped to `pasta`.** The nixpkgs fixed-output sample (`conformance/difftest/nixpkgs-fod-sample.nix`: 58 FODs over https, plain http, ftp, mirror redirects, GitHub/GitLab archives, git over https and `git://`, DNS over UDP/TCP, IPv4-only and IPv6-only fetches, a hash mismatch and an NXDOMAIN) gave identical narHashes for all 54 that the C++ daemon built and identical failure statuses for the other 4. With `fod-network` unset, ekabuildd uses `pasta` when it finds it, else the host's network with a loud startup warning. An explicit `fod-network = pasta` keeps the per-build warning, or a failure with `sandbox-fallback = false`. `host` stays available. Peers' and leases' FODs additionally get egress rules blocking private, link-local and LAN destinations (concern 196).
28. **Client `-jN` (2026-12-24), replaced by Decision 40 (c) (2026-12-28):** ~~only client `max-jobs = 0` is honoured; any other client value defers to the daemon-wide limit (Decision 22 refinement, concern 86). The harness restarts the daemon with `max-jobs = 1` only around `build.sh`'s `-j1` block.~~ A trusted client's `-jN` is now its request's share of the daemon-wide pool, and the harness no longer restarts the daemon around that block.
29. **Dogfooding (2026-12-24):** VM only for now (module, dogfood and soak VM tests); no real machine is switched until the user decides. The M3b exit item "replaces nix-daemon on a dev machine" is deferred to the user.
30. **M4 decisions (2026-12-24, [docs/m4-design.md](../docs/m4-design.md)):** split M4a (chunk-level CAS substitution; exit within 10% of the measured prediction: ≥2× weekly, ≥1.3× daily, ≥5× system update) and M4b (publisher-computed `zstd --patch-from` byte deltas toward ≥5× weekly, entered only if an experiment shows it reachable; casita slicing stays M6). ekapkgs-serve gets a new ekacas backend with a one-shot migration via a PR to ekapkgs-cli (old chunk RPCs deprecated, ekapkgs chunked pull retired for now). ekacas is shared as a path/git dependency; publishing to crates.io only after asking. Accepted D2 (wire packs = local pack format), D3 (frozen custom binary manifests), D7 (standalone `ekabuild push`), D8 (no native S3; dir + `aws s3 sync`), D9 (CAS caches keep NARs), D10 (prefer CAS cache on equal narHash), D11 (deduplicated `downloadSize`), D12 (cold tier on by default, never valid until re-materialised).
31. **Cold tier activation (2026-12-24):** the cold tier restores a GC'd path only when substitution would run anyway: the client allows `substitute` **and** at least one substituter is configured. It then acts as the highest-priority local source. With `substituters = ""`, behaviour matches upstream exactly (a realise after GC rebuilds or fails).
32. **ekabuild hosting (2026-12-24):** the user will create a git remote for ekabuild and push it; ekapkgs-cli then depends on `ekacas` via a pinned git rev, and its `ekacas-backend` PR is opened after that.
33. **M5 decisions (2026-12-25, [docs/m5-design.md](../docs/m5-design.md)):** remote build outputs are imported only when signed by a key in `trusted-public-keys` (strict by default; a machine must be explicitly opted out to allow unsigned imports, so NixOS `nix.buildMachines` users add keys or opt out). A trusted client's `builders` replace the daemon's machines for that request (upstream behaviour); untrusted clients' are ignored with a warning. Exit gate vs `nix build --builders` on 3 VMs: ≥1.3× faster on the two pipeline workloads, ≥1.2× on fan-out, no regression on cold big inputs, ≥2× fewer bytes over the home link, zero unchecked imports. A one-time network fetch of Nix 2.18 and 2.24 for the client matrix is approved.
34. **M6 decisions (2026-12-26, [docs/m6-design.md](../docs/m6-design.md)):** peer protocol over iroh 1.5.0 (+177 crates, permissive licences); a one-time network fetch of `iroh-relay`'s `server` feature crates for relay tests is approved. No bao (per-chunk BLAKE3 verification, resumable streams committing every 64 MiB). No casita slicing: on-demand `delta.v1` between peers, gated by an experiment. Exit gate E1–E5: zero intermediate bytes over home links, resumable transfers, builds survive peer loss, ≥2× fewer bytes from chunk-level vs path-level affinity, peer deltas work. Split M6a (trusted mesh), M6b (`lease` executor, accepting ekapkgs `ekalease1` tickets), M6c (chunk affinity, peer deltas).
35. **M6 E4 revised (2026-12-26):** chunk-level affinity measured 1.06× fewer bytes than path-level on the glibc mass-rebuild benchmark; the ceiling there is 1.46× (best peer already holds 67% of bytes) and an exact oracle does no better than the sampled estimator. E4 becomes: chunk-level placement never ships more bytes than path-level on the benchmark, and the estimator stays within its error bound. The measured ceiling is recorded in `docs/m6-results.md`.
36. **M7 decisions (2026-12-26, [docs/m7-design.md](../docs/m7-design.md)):** order M7a (per-build subuids via `newuidmap` + mode C/AppArmor), M7b (hardening, release readiness, 7-day VM soak; in parallel), M7c (transfer overhead: `ekm.v2` beside frozen `ekm.v1`), M7d (estimates, reservations, fair share), M7e (speculative execution), M7f (evaluator co-design, internal), composefs dropped. `newuidmap` runs in a small sibling unit without NoNewPrivileges that passes the user-namespace fd to ekabuildd; the daemon keeps NNP. The privhelper stays deferred; runtime roots via upstream's `nix store roots-daemon`. One-time Ubuntu 24.04 image fetch for rootless/AppArmor CI approved. Leaving VMs: after a passing 7-day VM soak, the user switches one dev machine (config and rollback guide prepared) for 30 days before shared machines are considered. Outreach to numtide/Mic92 only after internal numbers, and nothing is sent without the user's explicit approval of the text.
37. **Release decisions (2026-12-27):** (a) narrow exception to Decision 23: the read-only, root-run `ekabuild-roots` reader (roots-daemon protocol, lists permanent and runtime roots, never writes the store) is **on by default** in the NixOS module; GC stays fail-closed when a root is unreadable, except that a reader with root-level read access (`CAP_DAC_READ_SEARCH`/`CAP_DAC_OVERRIDE` in the initial user namespace) logs and skips roots that give `EACCES`/`EPERM` even to it, as upstream's root-run daemon does (user-confirmed 2026-12-27, concern 223); `EIO`/`ENOTCONN` still fail closed. (b) Exception to Decision 12: an explicit `ekabuild rollback` (daemon stopped, fence held) may write CA fields into Nix's `db.sqlite`; never during normal operation. (c) The 7-day VM soak starts now, on the code with (a) and (b), while remaining M7 work continues.
38. **Build slots are held through registration, released before the post-build hook (user, 2026-12-28, concern 245).** As upstream (`nix:src/libstore/build/goal.cc:88-96`, `derivation-building-goal.cc:616-620`), a failed build (an FOD hash mismatch found in registration included) keeps its slot until the failure has reached the waiting goals, so without `keep-going` the others are cancelled first. Upstream also holds the slot through the post-build hook; ekabuild releases it before the hook, so a hook that builds through the daemon cannot deadlock on daemon-wide slots (the remaining divergence). Replaces the release at builder exit planned in [docs/m3-design.md](../docs/m3-design.md) §3.2.
39. **Beta first: correctness and parity only (user, 2026-12-28).** Until ekabuildd has initial parity with nix-daemon (a beta), work and test scope is limited to correctness issues: upstream conformance, difftest parity, durability, isolation, compatibility with real clients and tools. Benchmarks and improvements (M7d reservation/late-binding tuning, M7e speculative execution, M7f speed, throughput work, default flips of performance flags) are deferred; the stopped M7d tuning work is saved as `~/.cache/ekabuild-deferred/m7d-reservations-2026-12-28.patch`.
40. **Beta parity choices (user, 2026-12-28, docs/beta-parity.md).** (a) Concern 249, amends Decision 27: FODs keep `pasta`, but the loopback ports named in the daemon's proxy environment (`http_proxy`, `https_proxy`, `all_proxy`, `ftp_proxy`, upper and lower case) are forwarded from the namespace's loopback to the host's, so a local proxy works as with upstream; egress filtering stays. (b) Concern 25 (c): `s3://` substituters via hand-rolled SigV4 over the existing `hmac`/`sha2` (no AWS SDK), credentials from the environment and `~/.aws` as upstream. *Implementation note (2026-12-28):* `hmac` is not in `Cargo.lock`, so HMAC-SHA256 is hand-rolled over `sha2` too (`ekabuild-subst/src/s3/sigv4.rs`, RFC 4231 vectors); the credential chain also covers upstream's STS web identity, ECS and IMDS providers, and (2026-12-28) SSO, profile role assumption (`sts:AssumeRole` signed with the same SigV4 code) and `credential_process`, as aws-c-auth 1.0.0 (concern 25). (c) Concern 86, replaces Decision 28: a client's `max-jobs` (`-jN`) becomes a share of the daemon-wide pool, not a separate limit: the request runs at most N builds at once, contended slots are divided among requests in proportion to their N, and the global `max-jobs`/`cores` are never oversubscribed; `-j0` still means no local builds. ~~An untrusted client's value is ignored as upstream.~~ *(corrected 2026-12-28: untrusted fixed fields apply as upstream)*: upstream applies the fixed `SetOptions` fields (`maxBuildJobs`, `buildCores`, `keepGoing`, …) for every client, trusted or not (`nix:src/libstore/daemon.cc:235-245`), and restricts only the overrides map (untrusted clients may set `timeout`/`build-timeout`, `max-silent-time`, `build-poll-interval`, `connect-timeout`, an empty `builders`, and `substituters` filtered to the trusted ones; `daemon.cc:297-310`). Under Decision 39 ekabuildd matches that: an untrusted client's fixed-field `max-jobs` N is its request's share exactly as a trusted client's (cap and weight, clamped to the daemon's `max-jobs`, so it can never oversubscribe the pool), and its `--cores` applies as upstream (lowering only, below); a `max-jobs` (or any other restricted) entry in an untrusted client's overrides map stays restricted, with upstream's warning. Attribution: a build that several requests want is charged to the one, among those below their N, with the lowest `used / N` (ties: larger N, then the older request), until its slot is released; contended slots go to the waiter whose request has the lowest `used / N` within the same priority class (`ekabuild-sched/src/pool.rs` docs). Only the local pool applies shares; remote machines keep their own `max-jobs`. Client `--cores` (fixed field, every client, as upstream) is `min(client, daemon cores)` and then at most the build's share of free CPU tokens at admission (Decision 27), so it never oversubscribes `build-cpus`.
41. **Owner mode on NixOS (user, 2026-12-28, concerns 255, 256).** (a) In owner mode the module mounts an idmapped, read-only view over `/nix/store` (`services.ekabuild.ownerStoreView = "idmapped"`, the default where supported) so every process except ekabuildd sees the store as root-owned, as programs like the OpenSSH client and logrotate require; the daemon writes through its own unmapped view. (b) Tools that read Nix's `db.sqlite` directly instead of asking the daemon (harmonia ≥ 3) are a known difference for the beta; Decision 12 stands (workaround: nix-serve or harmonia 1.x).
42. **Post-beta feature choices (user, 2026-12-31).** Decision 39's freeze is lifted for these. (a) Testing: cargo-fuzz is approved (a separate `fuzz/` workspace, not built by `scripts/check.sh`); protocol record/replay is written in `ekabuild-wire`, not with nix-wire. (b) gRPC `NixRemote` stays loopback-only; only a module option for `grpc-listen` is added. (c) `http3` stays a known difference (concern 252). (d) Evaluation priority: a heuristic, not a protocol flag. A single-derivation build on a session that has done evaluation-style traffic (adds) first gets `Priority::Evaluation`. (e) Memory admission: per-derivation peak memory from the estimate store (concern 227); a build waits while its estimate exceeds free memory. Behind a setting, off by default. (f) `ekabuild-trees-1` is offered to trusted clients only (concerns 212, 216). (g) `external-builders` is implemented as upstream 2.37, behind its experimental feature. (h) M7d/M7e: `placement-estimates` turns on after the soak; `peer-reservations` and speculation stay off, and only their leftovers are finished, without tuning. (i) Determinate's four remaining negotiated features are implemented: `provenance`, `open-telemetry`, `named-activities`/`stringly-results`, `versionedAddToStoreMultiple`. (j) GC: a trash directory with background unlink, LRU/min-age/only-substitutable policies (new settings, off by default) and an in-memory whole-store mark (same answers as upstream's walk). (k) Dial-in builders: builders (e.g. in auto-scaling groups) register with a central orchestrator and hold the session open. (l) fd passing for adds: pending the owner's answer on the security design (trusted users only, one fd per regular file, no directory fds). (m) Deferred: the privilege helper, ekapkgs-serve, publishing. (n) The soak for this round is a 2-hour run, not 7 days. (o) The GNU make jobserver is abandoned (amends Decision 27).

Written: [substitution-protocol.md](substitution-protocol.md) (chunk-aware substitution + signing), [rust-stack.md](rust-stack.md), [privilege-model.md](privilege-model.md), [coexistence.md](coexistence.md), [conformance-testing.md](conformance-testing.md), [eval-store-load.md](eval-store-load.md). Also written: [iets-inspiration.md](iets-inspiration.md), [architecture-roadmap.md](architecture-roadmap.md). All research items above are complete. Measuring a real channel bump waits on approval for network use.

## Housekeeping notes

- **Scratch clones are in `/tmp/ekabuild-src/`**: shallow clones of upstream refs plus snix/attic/harmonia, and Determinate diff material.
  - The Determinate agent downloaded the closed-source determinate-nixd v3.25.0 binaries into `/tmp/ekabuild-src/det-diff/web/dnixd-bin/`. They were only inspected with `strings` and never executed. Delete them if you prefer.
  - Raw query data from the build-issues agent is in `/tmp/ekb-build-data/`.
- **The dedup tool** (`experiments/dedup-measure/`) builds offline. It needs a C compiler on PATH for zstd-sys; I used an existing gcc-wrapper from the store.
