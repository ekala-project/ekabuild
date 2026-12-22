# Block CAS for a Rust nix-daemon: design space

*Synthesis written 2026-12-21. It draws on [casita.md](casita.md), [ekapkgs-cli.md](ekapkgs-cli.md), [../prior-art.md](../prior-art.md), the two `nix-daemon/` specs, and the measurements in [../experiments/dedup-results.md](../experiments/dedup-results.md). Statements tagged **[rec]** are recommendations, i.e. judgement, not fact.*

## 1. The core tension

Two things the user wants pull against each other:

- **The Nix contract is "real files at `/nix/store/<hash>-<name>`".** Builders exec and mmap their inputs. Runtime closures exec binaries, and `ld.so` mmaps libraries. Tools stat and hash trees. Anything the daemon stores must eventually be visible to the kernel as ordinary files with Nix-canonical metadata (0444/0555, mtime 1, root-owned).
- **Storage efficiency comes mostly from compression.** On this machine:
  - Dedup alone keeps 57–94% of bytes unique, depending on dataset and strategy.
  - zstd-3 on top brings stored bytes to 23–41% of logical.
  - CDC chunking beats today's hardlink optimiser by about 5–19 points before compression, and by 0–2.4 points after.
  - casita's own NixOS-rebuild benchmark agrees: about 10.6% new bytes per rebuild at 256 KiB chunks.

You can only realise compression savings for data that is **not** sitting decompressed in `/nix/store`. So the central design decision is **how and when the CAS is materialised**, not which chunker to use.

## 2. Materialisation options

| # | Option | Disk savings | Read performance | Complexity / risk | Notes |
|---|---|---|---|---|---|
| M1 | **Tiered: CAS as local "deep store", `/nix/store` holds materialised hot paths** | Full compression and dedup for cold data only. Hot data uses today's hardlink/reflink dedup | Native | Low–medium | "Valid" means materialised. CAS-only paths act like a zero-latency local substituter. GC of `/nix/store` dematerialises; CAS retention is a separate budget/policy. Big win for many generations, rollbacks, re-builds after GC, and serving peers |
| M2 | **Reflink materialisation** (btrfs/XFS/bcachefs/ZFS block cloning) from a decompressed whole-file object dir | Whole-file dedup only, plus fs compression on btrfs/ZFS | Native | Low | Like `.links` but with no hardlink count limits or shared-inode quirks. Not available on ext4 (the default here) |
| M3 | **composefs**: EROFS metadata images + overlayfs data-only lower to a content-addressed object dir, fs-verity | Whole-file dedup; objects uncompressed unless fs-compressed | Native, shared page cache | High | Images are immutable, so per-path vs per-closure image granularity is an open problem: thousands of mounts vs image rebuilds. Kernel ≥6.6. `composefs-rs` exists (MIT/Apache) |
| M4 | **FUSE** (snix, casita-fs) | Full chunk dedup + compression | Userspace data path. casita-fs measures about 3.5 ms on first open per file; snix/Replit say caching "mostly mitigates" | Medium | `allow_other`, sandbox bind-mount interplay, daemon becomes a hard runtime dependency (a crash makes the store disappear). Fine for build inputs in an isolated builder, risky for `/` |
| M5 | **FUSE passthrough** (Linux ≥6.9) | Same as M2/M3, since it needs a materialised backing file | Near-native data path | Medium | Privileged server only. Turns M4 into a lazy-materialisation front-end for M1 |
| M6 | **EROFS compressed images** (erofs-utils with compressed extents, dedupe, fixed-size chunk blobs; Nydus RAFS v6 + fscache on-demand) | Kernel-side compression + fixed-chunk dedup | Native kernel FS with decompression | High | Fixed-size, not CDC, chunks. Immutable images. Promising for system closures and image-based deployments rather than a mutable store |

**[rec]** Start with **M1 + M2/hardlink**, designed so M3/M5 can be added later:

1. The CAS is the source of truth for content, with per-file BLAKE3 blob identity and CDC inside large files.
2. `/nix/store` is a materialised cache of the CAS. Use reflinks (FICLONE) where the fs supports them. Elsewhere (ext4, like this machine), either use plain copies or offer opt-in hardlinks to a decompressed object dir.
   - Upstream maintainers now argue hard links are *observable*: they share an inode, `st_nlink` changes, and Wine broke (PR #16458 discussion). The `.links` design also has a long bug tail (#14599 linked non-identical files).
   - So hardlinks should be the status-quo opt-in, not the default. Only ever link sealed, registered, re-hashed objects.
3. Every store path in the DB has a materialisation state:
   - `materialised` — it is in `/nix/store`.
   - `cas-only` — it is held only in the CAS, as a cold, compressed tier.
   - `pending` — materialisation is in progress.
4. To the worker protocol, `cas-only` paths are *substitutable*, not *valid*. `QueryValidPaths` must not report them (a client would then try to read the files). Answer them through `QuerySubstitutablePathInfos`/`QueryMissing`, and materialise them on `EnsurePath`/`BuildPaths` like a substitution.
5. This keeps 100% client compatibility and puts all the novelty behind the "substituter" seam the protocol already has.

**Open questions for the user:**

- Is the efficiency goal mainly local disk (then M1 + an eviction policy is the lever)?
- Is it transfer and caching (then CDC + negotiation is the lever)?
- Or is it fleet/CI storage (then shared CAS, S3-backed, and M4/M5 for lazy builders)?

## 3. Object model

**[rec]** Adopt the snix/casita shape and fix the defects found in ekapkgs:

- **Blob identity:** BLAKE3 of the full file content. This is compatible with snix, ekapkgs and casita blob digests, which enables interop and sync. Use CDC inside files above a threshold.
  - casita and snix use avg 256 KiB (min 128, max 512).
  - ekapkgs uses 16/64/256 KiB with a 1 KiB pack-inline threshold.
  - Here, 16 KiB average dedups 2–5 points better than 64 KiB, at about 2× the records.
  - Chunk params are effectively permanent: changing them breaks dedup continuity (attic docs). Benchmark before freezing.
- **Small objects:** 63–79% of files are <16 KiB and 25–44% are <1 KiB. Use append-only, self-verifying **packs** for small blobs/chunks (ekapkgs `EKPACK01`, casita 4 MiB packs). Consider **pack-level or dictionary zstd** for small objects, because per-object zstd is weak on tiny files. This is untested here and worth measuring.
- **Directories:** use a canonical binary encoding. casita's `casita.directory.v1` is frozen, raw-byte names, sorted, exec bit only, and maps 1:1 to NAR.
  - Names and symlink targets **must be bytes, not UTF-8**. ekapkgs's protobuf `string` rejects valid NARs.
  - Validate ordering and uniqueness on ingest. ekapkgs doesn't.
  - Use domain-separated hashing (BLAKE3 keyed/derive_key per object kind). casita relies on the namespace only.
- **Store-path record:** the ValidPathInfo fields:
  - narHash (SHA-256), narSize, references, deriver, sigs, ca, registrationTime, ultimate
  - **root node digest**
  - materialisation state
  - Compute narHash at ingest and **verify it against the claimed narinfo/AddToStoreNar value**. ekapkgs's server never does. NAR rendering from the tree is deterministic, so the stored narHash can be re-verified at any time (`verify --check-contents`).
- **Reference masking** (normalising embedded store hashes before chunking): the evidence is mixed.
  - Upstream [#1644](https://github.com/NixOS/nix/issues/1644) reports **24%** savings, but measured against whole-NAR storage, where one changed reference makes a whole NAR unique.
  - Over CDC, my measurement shows only about **1 point** of marginal gain (datasets A–C, including same-version rebuilds).
  - casita finds slicing 4–300× better than 256 KiB chunks for *hash-only* rebuilds, which my datasets may under-represent.
  - The design must also hash positions: upstream had a self-reference collision bug, #15837, fixed in 2.35.
  - **[rec]** Don't put it in the v1 storage format. Re-measure on a staging mass-rebuild pair (two nixpkgs revisions where most changes are hash-only) before committing. It is clearly valuable for *wire deltas* (casita's SSH format).
- **macOS:** the NAR case-hack (`~nix~case~hack~N`) lives at the materialisation layer, not in the CAS tree.

## 4. Metadata DB

> **Superseded by Decision 2 (2026-12-21):** a separate ekabuild DB is acceptable. The preferred design is now **one transactional store** for path metadata, references, realisations, the CAS index and materialisation state. That removes the upstream two-sources-of-truth problem. Keep an import tool from `db.sqlite` (migration) and possibly an export tool (rollback), and guard the legacy DB path against root clients using `store = auto` (see README Decisions). The text below is the original, compatibility-first option.

- **Keep Nix's `db.sqlite` schema** (ValidPaths, Refs, DerivationOutputs, Realisations) **[rec]**, either byte-compatible or in a clearly migratable superset. Tools read it directly: harmonia, nix-index-ish tooling, `nix-store --load-db`/`--dump-db`, and rollback to C++ nix-daemon. `harmonia-store-db` (MIT) already models it in Rust.
- Put CAS tables (blobs, chunks, packs, dirs, path→root, materialisation state, chunk refcounts/epochs) in a **separate DB file**, or in an attached DB, so C++ Nix can still open the store after a rollback.
- SQLite lessons from ekapkgs production:
  - WAL growth with long readers needs periodic `wal_checkpoint(TRUNCATE)`.
  - Checkpoint on clean shutdown and at startup.
  - Avoid long startup scans under systemd timeouts.
  - Use `WITHOUT ROWID` for digest-keyed tables.
  - Keep blobs out of SQLite.
  - Use one short write transaction per ingest, with chunk bytes written *before* and outside it.
- casita warning: avoid pre-release engines (Turso multi-process WAL) and global-CAS revisions. Plain SQLite (rusqlite) with a single writer task is the conservative choice.

## 5. Crash safety and GC

Ingest ordering (from ekapkgs and casita):

1. Write and fsync chunk/pack bytes. ekapkgs forgot to fsync chunk files.
2. Commit metadata rows in one transaction, re-checking that reused chunks still exist (the race with GC).
3. Then materialise.

Deletion runs in reverse order: dematerialise, then delete metadata, then reclaim chunks.

GC has two levels:

- **Path level:** exactly Nix semantics. Roots: gcroots dir, indirect roots, runtime roots, temp roots via the GC socket, keep-outputs/derivations, and min-free/max-free. See `nix-daemon/protocol-and-store.md`; harmonia-store-gc is a Rust reference.
- **Chunk level:** reclaim blobs and chunks unreachable from any retained path record. Choose between:
  - refcounts maintained transactionally (cheap incremental delete; attic hit stuck refcounts: #64/#66/#361), or
  - epoch mark/sweep (simpler, robust, O(store) per run).
  
  **[rec]** Use mark/sweep with a generation counter, plus an orphan sweep for chunk files written but never committed. Add **pack compaction** from day one; neither ekapkgs nor attic has it.
- Add a separate **CAS retention policy** for `cas-only` paths, e.g. keep N generations / last-access LRU / byte budget, distinct from Nix GC roots.

## 6. Transfer and substitution

- Keep full compatibility with the HTTP binary cache protocol (narinfo + NAR) for substituters and `nix copy`. Render NARs from the CAS on demand, streaming and seekable as in snix.
- **Opt-in chunk-aware substitution** between ekabuild peers or caches:
  - One round-trip path negotiation (ekapkgs `Negotiate`: want/have → manifest + topo plan).
  - Then chunk-level fetch of what's missing.
  - Do **not** use a lossy bloom filter without a repair step. ekapkgs silently skips paths whose chunks were false positives (`cas_pull.rs:183-243`). Use exact sets, have-path implied chunk sets, or a second round for misses.
  - Batch chunk GETs (ekapkgs does one GET per chunk).
- casita's sliced-delta SSH transfer (8× fewer bytes for a rebuilt closure) is the strongest published result for **remote-builder copies and `nix copy --to ssh-ng`**. Worth adopting for daemon↔daemon transfer.
- Signatures: keep Nix ed25519 narinfo signatures as the trust root. ekapkgs's fingerprint normalisation (`signing.rs:51-146`) is reusable.

## 7. Integration with the worker protocol

The protocol needs no changes. Map ops as follows:

| Op family | CAS behaviour |
|---|---|
| AddToStoreNar / AddMultipleToStore / AddToStore | Stream-parse NAR → chunk → verify narHash/CA → commit → materialise |
| NarFromPath | Render from CAS (or from `/nix/store` if hot), using the stored narHash |
| QueryPathInfo / QueryValidPaths | Materialised paths only (see §2) |
| QuerySubstitutablePaths / QueryMissing | Include `cas-only` paths as substitutable, from a pseudo-substituter "local-cas" |
| EnsurePath / BuildPaths | Materialise `cas-only` before building/substituting from the network |
| CollectGarbage | Path-level GC; chunk reclamation async |
| OptimiseStore | Becomes "move files into CAS + re-link"; idempotent |
| VerifyStore | Re-render NAR hashes from CAS and compare to `/nix/store` content |

## 8. Biggest risks

1. Ingest CPU and latency: CDC + BLAKE3 + zstd on every build output. Mitigations: pipeline it off the build's critical path (materialise from the build dir first, ingest async), and pick zstd levels carefully.
2. Materialisation latency for large closures, e.g. after a rollback. Mitigations: reflinks, and keeping hot generations materialised.
3. Divergence from C++ Nix on-disk state, which hurts rollback. Mitigation: keep `db.sqlite` authoritative and compatible.
4. A second source of truth (CAS vs `/nix/store`) can drift. Mitigations: `verify` must reconcile, and the materialisation state machine must be crash-safe.
5. **C++ Nix processes bypass the daemon.** Per `../nix-daemon/protocol-and-store.md`:
   - Root, or `store=auto` with write access, opens `db.sqlite` directly, with its flock locks, temp roots and GC socket.
   - Clients read NARs and build logs straight from disk.

   So "valid ⇒ materialised in `/nix/store` and registered in a compatible `db.sqlite`" is a **hard requirement**, not a preference. A design where valid paths exist only in the CAS (pure M4 FUSE without a compatible DB) breaks local root clients.
