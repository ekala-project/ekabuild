# casita as a storage engine or design reference for an ekabuild Nix daemon

**Subject:** [cachix/casita](https://github.com/cachix/casita), commit `fe0da38cb3d26e283e197917d8888192f224a406` (2026-12-20). This is a shallow clone at `/tmp/ekabuild-src/casita`, read only: nothing was built or run.
**Sources:**
- the source tree: `crates/casita`, `crates/casita-fs`, `docs/src/content/docs/**`, `benchmarks/**`, `SECURITY.md`, `CHANGELOG.md`
- GitHub metadata (issues, PRs, commits) fetched read-only through `gh`
- the crates.io API
**Date:** 2026-12-21.

**Convention:** plain statements are facts, cited to code (`crates/...:LINE`) or docs (path). **(inference)** marks my own judgement or extrapolation. Unless stated otherwise, paths are relative to the repository root. `docs/…` means `docs/src/content/docs/…`.

---

## Key takeaways for ekabuild

1. **casita's tree model is almost exactly NAR's.** A canonical `casita.directory.v1` holds only names, file BLAKE3, size and the executable bit, plus symlink targets inline. It has no timestamps, owners or xattrs (`crates/casita/src/encode.rs:9-19`). A Nix store path maps onto it losslessly, and casita already imports NARs with Nix-exact measurement:
   - NAR SHA-256, plus SHA-512, SHA-1 and MD5
   - the flat, text and git CA hash methods
   - reference scanning for 32-character Nix base32 hash needles (`crates/casita/src/nar.rs:27-90`)
   - the encoder is cachix's own `nix-archive` crate
2. **What casita lacks is a Nix store layer.** It does not register store paths, references, deriver, signatures or CA info (`crates/casita/src/nar.rs:1-6`). It has no public NAR export stream; the encoder only feeds hashers (`nar/stream.rs:895-950`). NAR facts are local cache entries, not portable or synced. Cachix appears to be building this layer privately: the benchmarks repeatedly reference **"Obrador"**, a Casita-backed Nix store with `obrador-nix` and a `.so` store plugin (`benchmarks/small-blob-pins.md:106-160`, `benchmarks/obrador-reads.md`). It is not public. **Ask the maintainers about it first.**
3. **Storage:**
   - files are cut into FastCDC chunks (fastcdc v5 crate, `v2020` algorithm, default normalization) with an average of 256 KiB, a minimum of 128 KiB and a maximum of 512 KiB
   - each chunk is zstd level 3, packed into immutable 4 MiB packs locally or 16 MiB on S3
   - BLAKE3 everywhere, with chunk verification on read and Bao proofs (16 KiB blocks) for verified range reads
   - files under 128 KiB, which is most of a Nix store, are one chunk and get **whole-file dedup only**
4. **Measured on real Nix data** (`benchmarks/reports/2026-09-16-chunk-slicing/README.md`). Rebuilding a NixOS generation (1,763 path pairs, 14.6 GiB):
   - the production 256 KiB chunker stored **10.6 %** of the rebuilt bytes as new data
   - 8 KiB exact chunks stored 9.1 %
   - a sampled "slicing" encoder stored 7.0 %
   - for hash-only rebuilds, slicing beats 256 KiB chunks by 4× to 300×
   The maintainers rejected slicing as a *storage* format but adopted it as the **SSH wire format**. A rebuilt closure then moved 8× fewer bytes (65.5 MB vs 525.7 MB).
5. **Metadata engine risk is high.** casita uses a pinned pre-release `turso = "=0.9.0-pre.9"` with `experimental_multiprocess_wal(true)` (`crates/casita/src/sqlite.rs:166-175`), schema v6 with no migrations, and a single global revision compare-and-swap per commit. An open PR (#69) documents **lost commits when a stock SQLite client touches the live DB**.
6. **GC and retention are well engineered but not Nix-shaped.**
   - What exists: named roots in the DB, durable pins with a crash-safe journal, process-owned reader pins, online mark/sweep, and disk-pressure auto-GC at 80 %/75 %.
   - Missing: indirect and runtime roots, referrer queries, per-path delete, keep-derivations semantics, and incremental GC.
   - A crashed writer **leaks a durable staging pin forever** unless someone releases it by token.
7. **Materialization is the weakest part for a Nix daemon.**
   - `checkout` is a full decompress-and-copy every time (no reflinks, no hardlinks, no incremental update) and does not set Nix-canonical modes or mtimes.
   - The casita-fs FUSE layer clearly targets Nix inputs (mtime=1, modes 0444/0555, content-shared inodes, forever caches). But a first read costs about 3.5 ms per file to open a blob, and it is not `allow_other`.
8. **Sync verifies at the destination and dedups at chunk level** for local and S3 repositories, with sliced delta transfer over SSH. But SSH is pull-only, there are **no signatures**, no HTTP serving (Git aside), and Casitar is uncompressed. casita complements `nix copy` rather than replacing binary-cache substitution.
9. **Maturity.** The project is pre-release:
   - not on crates.io (only a `0.0.0-placeholder`), Apache-2.0, MSRV 1.94.1
   - about 193 k lines of Rust, about 248 commits since publication on 2026-09-27, and 9 contributors, mostly `domenkozar` and `pveierland`
   - very active, with large internal refactors still open
   **Recommendation (inference):** borrow the design and interoperate at the object-format level. Do not embed casita as the daemon's store backend now. Revisit once Obrador or a stable release exists.

---

## 1. Object model and identity

### Identities

- **Digest.** Every digest is 32 bytes of BLAKE3. The text form is `blake3-<unpadded URL-safe base64>`, and physical paths use hex (`docs/reference/identifiers.md`).
- **Object key.** An `ObjectKey` is `<namespace>:<base64 native ID>`. Namespaces match `label(.label)*.vN`, at most 64 bytes, and native IDs are at most 128 bytes (`docs/reference/identifiers.md`).
- **Object record.** Each `ObjectRecord` holds the key, a payload `BlobId` (BLAKE3 of the full plaintext payload), the payload size, and **sorted, unique forward links** produced by the format verifier (`docs/reference/object-formats.md`; `crates/casita/src/object.rs:496-553`). The links drive retention, sync and GC.

### Built-in namespaces

These come from `docs/reference/object-formats.md`.

| Namespace | Native ID | Links |
|---|---|---|
| `casita.blob.v1` | BLAKE3(bytes) | none |
| `casita.directory.v1` | BLAKE3(canonical dir encoding) | child blobs + child dirs (symlinks are inline, not links) |
| `casita.linked.v1` | BLAKE3(canonical payload) | explicit sorted key set + opaque body (`crates/casita/src/linked.rs:1-16`) |
| `ipld.raw.v1` / `ipld.linked.v1` | CIDv1 with a BLAKE3 multihash | CID set |
| `git.{sha1,sha256}.{blob,tree,commit,tag}.v1`, `git.view.v1` | Git OID (SHA-1 with collision detection) | Git edges |

Custom namespaces need an `ObjectFormat` verifier registered via `FormatRegistry::new` (experimental). A destination needs the same verifier to accept the objects; an unknown namespace is rejected on sync (`crates/casita/src/format.rs:505-516`).

### Canonical directory encoding

The encoding is **frozen** (`crates/casita/src/encode.rs:1-70`):

```
u64le entry_count
per entry, sorted by raw name bytes:
  u8 tag (0 dir, 1 file, 2 symlink); u64le name_len; name
  dir:     32B digest; u64le recursive_entry_count
  file:    32B digest; u64le size; u8 executable (0|1)
  symlink: u64le target_len; target
```

- **Names** are 1–255 bytes with no `/` or NUL, and `.` and `..` are rejected. **Symlink targets** are at most 4,095 bytes (`crates/casita/src/path.rs:8-32`).
- **Ordering** is by raw bytes, the same as NAR. The executable bit is the only mode bit. Timestamps, owners, ACLs and xattrs are excluded (`docs/concepts/directory-storage.md`).
- The **recursive descendant count** is part of the identity, a verifiable Merkle edge (`crates/casita/src/node.rs:11-20`).
- BLAKE3 is used **without domain separation**: a blob and a directory may share a digest, and only the namespace in the key disambiguates them.

**(inference)** Nix NAR semantics map 1:1:
- regular file, with or without executable → `File{exec}`
- directory → `Directory`
- symlink → `Symlink`

NAR also sorts by raw bytes. There is no hardlink identity in either format. A store path whose root is a single file or symlink is handled through `Node::File` or `Node::Symlink` roots. Over IPC this uses a one-entry directory "envelope" named `root` (`docs/integrations/ipc.md:226-254`).

### Application metadata

`Repository::get/scan/commit` provide a namespaced KV store, `metadata_records`. Limits are 4 KiB keys, 1 MiB values and 4,096 changes per commit, and a commit can update **roots and records atomically, conditional on expected values** (`crates/casita/src/api.rs:660-760`). Values do not retain objects. The S3 profile rejects records (`metadata/s3wal.rs:1585-1587`).

**(inference)** The pieces are there to model Nix:
- the narinfo-equivalent goes in `casita.linked.v1` objects or a custom format, with references as strong links and the deriver kept weakly in the body (the pattern maintainers recommended in issue #80)
- path-validity and referrer indexes go in `metadata_records`

---

## 2. Chunking, dedup, packs, compression, reads

### Chunking

- **Algorithm.** casita uses `fastcdc::v2020::AsyncStreamCDC::new(src, min, avg, max)` (`crates/casita/src/blob/chunked/writer.rs:92-98,179`). The crate is `fastcdc = "5"` (`crates/casita/Cargo.toml`). `with_level` is never called, so the crate's **default normalization** applies (Level 1 in fastcdc's v2020 API; this level is my reading of the crate, not stated in casita).
- **Sizes.**
  - average `DEFAULT_AVG_CHUNK_SIZE = 256 KiB` (`crates/casita/src/blob/chunked.rs:51-52`)
  - min = avg/2 = 128 KiB and max = avg×2 = 512 KiB, clamped and rounded to even sizes (`writer.rs:90-98`)
  - hard ceiling `MAX_CHUNK_SIZE = 16 MiB` for chunks arriving over sync (`crates/casita/src/wire.rs:12`)
- **FastCDC 3 vs 5 comparison.** Correctness passed for both, but **no timing result** was obtained because the host was busy (`benchmarks/reports/2026-09-11-fastcdc5-comparison.md`).
- **Small files.** A stream shorter than `min` (128 KiB) is one chunk and never enters the chunker (`writer.rs:109-130`). For single-chunk blobs, **chunk ID = blob ID** and the manifest is omitted. The empty blob keeps an empty manifest (`crates/casita/src/blob/chunked.rs:20-27`). Multi-chunk blobs store a manifest of `u64 count` plus 40-byte rows (digest and size) (`crates/casita/src/wire.rs:26-30`). Large manifests and Bao outboards become paged copy-on-write trees with 4 KiB leaves and fan-out 64 (`crates/casita/src/blob/chunked/pages.rs:1-30`).
- **Dedup is exact.** Equal blobs dedup whole, and equal chunks dedup across blobs. Chunk settings do not affect `BlobId` or `ObjectKey`, so repositories with different chunking interoperate (`docs/concepts/deduplication.md`).

### Compression

- Each chunk is compressed on its own with **zstd at `DEFAULT_COMPRESSION_LEVEL` (3)** (`crates/casita/src/blob/chunked/upload.rs:92-95`; `crates/casita/src/compression.rs:14-35`). There is **no pack-level or cross-chunk compression and no dictionary**.
- Decompression is capped before digest verification: avg×4 or 16 MiB (`crates/casita/src/blob/chunked.rs:790-800`).

### Packs

- **The local profile is packed.** `Repository::local` → `ChunkedBlobStore::local_packed_with_catalog`, using object_store `LocalFileSystem::with_fsync(true)` (`crates/casita/src/repository/open.rs:22-23,77-82`; `crates/casita/src/blob/chunked.rs:527-546`). The layout table in `docs/reference/local-repository.md` (loose `chunks/b3/…`) is out of date.
- **Pack sizes.** Packs target 4 MiB locally (`DEFAULT_LOCAL_PACK_TARGET_SIZE`) and 16 MiB on S3 (`crates/casita/src/blob/pack.rs:116-121`).
- **Pack format** (`pack.rs:132-134,540-645`):
  - body: concatenated zstd chunk frames
  - footer: `u64 count`, then rows of (32-byte ChunkId, u64 offset, u64 framed_len, u64 uncompressed_len)
  - trailer: `u64 footer_len` + magic `casitac1`
  - each pack is named by BLAKE3 of its full bytes, at `packs/b3/<xx>/<hex>`
  The footer can be rebuilt from a 16-byte tail read.
- **Catalog.** Packs and manifests are inventoried by a content-addressed **catalog** whose root reference is committed in the same SQLite transaction as the objects (`payload_catalog_ref`). The catalog takes three forms:
  - an inline base
  - a checkpoint plus delta runs
  - a sharded map (magics `casitap1/2`, `casitid1`, `casitas3`, and others; `crates/casita/src/blob/pack/delta.rs:1-35`; `pack/shard.rs:12-21`)
- **`blob/pack/delta.rs` is not a content delta.** It encodes exact catalog/index mutations plus "GC delta" tombstone bitmaps (`pack.rs:8-11`; `delta.rs:1-8`). casita has no content-delta storage.
- **Sidecars.** Bao root outboards are packed into ≤64 KiB `casitab1` packs with a radix index (`crates/casita/src/blob/pack/sidecars.rs:1-11`; `benchmarks/nar-import.md` "Packed Bao roots").
- **Compaction.** Collection rewrites a pack once at least 50 % of it is dead (`DEFAULT_PACK_COMPACTION_DEAD_PERCENT`, `pack.rs:125-127`).

### Read path

| Mode | Guarantee |
|---|---|
| Chunked read | Each chunk's BLAKE3 is checked after decompression, before its bytes are returned (`docs/concepts/verification.md`). |
| Unseeked complete sequential read | The whole `BlobId` is also checked at EOF. A seek or early stop skips this check. |
| `open_verified` / `cat --verified` | Bao (`bao-tree` 0.17) authenticates each byte against the BlobId before returning it. Fails if the outboard is missing. |
| Bare single-chunk blob | Decompressed eagerly and hash-checked (`crates/casita/src/blob/chunked.rs:755-800`). |

- **Bao blocks.** The block size is 16 KiB (`BlockSize::from_chunk_log(4)`, `crates/casita/src/verified.rs:34-37`). Outboards are generated at write time for blobs larger than one block (`writer.rs:146-163,438-445`).
- **"Planned reads."** `blob/pack/planned_reads.rs` is a **test-only prototype** (`:1-2`).
- **Caches.** The production read cache is a process-local compressed-chunk cache: `DEFAULT_PACK_CACHE_CAPACITY` 64 MiB (`pack.rs:123`), plus adaptive decoded-chunk reuse capped at 2 MiB per reader and 32 MiB per process (`CHANGELOG.md`).
- **Cache headers.** On object stores, content objects carry `Cache-Control: immutable` (`crates/casita/src/blob/chunked.rs:63,96-130`).

### Measured dedup and throughput

**Nix data** (`benchmarks/reports/2026-09-16-chunk-slicing/README.md`). The "exact" rows model today's backend without pack or catalog overhead.

| Corpus | exact/256 KiB (production) | exact/8 KiB | slices/1 KiB/4 |
|---|---:|---:|---:|
| 6 hash-only rebuilt packages (51.3 MiB) | 2.65 % new bytes | 0.86 % | 0.21 % |
| NixOS gen 149→150, 1,763 pairs (14.6 GiB) | 10.56 % | 9.12 % | 7.01 % |
| …same-layout pairs (8.38 GiB) | 4.34 % | 1.59 % | 1.04 % |
| …upgrades (2.6 GiB) | 23.9 % | 23.9 % | 18.5 % |

- **Method caveat.** Each pair is compared only against its own counterpart, so cross-package matches are not counted.
- **Recommendation.** The report suggests 8 KiB exact chunks (1.2× better over the closure, 2.7× better on same-layout pairs, at about 10× the index entries) and pack-level compression as the cheap wins. Neither is implemented at HEAD.
- **Throughput.** The general end-to-end baseline is `benchmarks/baselines/2026-08-29-45699f8-linux-x86_64.md`: Ryzen 7840S, btrfs with zstd, and small corpora (128 MiB of large files, 40 MiB mixed, 8 MiB small). Warm results:
  - casita cold-import: 136 MiB/s large, 110 MiB/s mixed
  - unchanged re-import: 2.8 GiB/s (served from the ingest cache)
  - edited-import: 244 MiB/s large
  - Git and tar+zstd are faster in several rows

  **(inference)** These numbers are too small and too old to predict `/nix/store` scale. No benchmark imports a real full `/nix/store`.
- **NAR intake.** `benchmarks/nar-import.md` reports correctness and fsync counts only, with no throughput claim. Journal syncs per 256-file NAR fell from 269 to 25 after concurrent staging, with 16 file stages in flight (`nar/stream.rs:11-15`).

---

## 3. NAR support

**What exists** (`crates/casita/src/nar.rs`, `nar/stream.rs`, `nar/store.rs`, `importers/nar.rs`):

- **`NarImport::new(reader)`** streams one canonical NAR into the store as a native tree.
  - Decoding uses `nix-archive` 0.6 (cachix's crate) on a dedicated thread, at most 16 per process (`importers/nar.rs:20-33`).
  - Non-canonical input and trailing bytes are rejected.
  - Limits: depth at most 64 and at most 1,000,000 nodes (`nar/stream.rs:7-8`). **(inference)** Very deep `node_modules` trees could exceed depth 64.
  - Children are published before parents, in batches. No temporary NAR is written (`nar/stream.rs:679-745`; `benchmarks/nar-import.md`).
- **`FilesystemNarImport::new(path)`** imports a filesystem tree (dir, file or symlink root) through the ordinary importer and its ingest cache. It then measures with `ensure_nar`, which needs **one re-read and re-encode** of stored content on first intake (`importers/nar.rs:48-150`).
- **Measured facts** (`NarRequirements`, `nar.rs:27-90`):
  - canonical NAR SHA-256 (always) and NAR size
  - optional (method ∈ {Nar, Flat, Text, Git}) × (algorithm ∈ {MD5, SHA-1 with collision detection, SHA-256, SHA-512})
  - Git hashing follows `nix hash path --mode git`
  - **reference needles**: 32-byte Nix base32 hash parts, scanned across the whole NAR byte stream exactly as Nix does (`nar.rs:62-70`; `CHANGELOG.md:80-85`)
- **`nar/store.rs` is not a Nix store model.** It is a private cache of "associations" (measured facts keyed by `casita-tree-v1/nar-v1/verifier-v2/` + the canonical encoding of the root node), kept in the `verification_facts` table.
  - It has an invalidation generation, quarantine on conflict, and a payload "witness" for fast availability checks (`nar/store.rs:1-30`; `nar.rs:299-310`).
  - Entries are "not an application metadata namespace, a portable object, or a GC root". `lookup_nar`, `ensure_nar`, `scrub_nar` and `prune_nar_associations` reuse or refresh them.
- **Reproducing the hash.** The NAR SHA-256 is recomputed from stored content (`measure_tree`, `nar/stream.rs:895-950`) with the same `nix_archive::nar::Encoder`. Because the tree model is NAR-complete, **a byte-identical NAR re-serialization is possible.** The benchmarks confirm it: "All exported NARs match and Nix store verification passes" in Obrador (`benchmarks/small-blob-pins.md:120`).

**What is missing for a Nix local store** (fact unless marked):

- **No public NAR export stream.** The encoder writes only into a hashing `Measurement` sink (`nar/stream.rs:905-917`). **(inference)** It would be trivial to expose.
- **No store-path registry.** casita has no ValidPaths, Refs, DerivationOutputs, deriver, `ca` field, signatures, `registrationTime`, or ultimate flag (`nar.rs:3`: "do not register Nix paths").
- No reverse references (referrers). There is no edge table (§5).
- No hash rewriting for CA self-references, no `.drv` parsing, and no optimise-store hardlinking. **(inference)** These are daemon concerns anyway.
- **NAR facts are local only:** never synced and never in Casitar.

---

## 4. Metadata and concurrency

### Turso

- **Version.** `turso = "=0.9.0-pre.9"` (`crates/casita/Cargo.toml:63`). crates.io now has 0.9.0-pre.10, and the latest stable is 0.8.4.
- **Opening the DB.** `TursoDb::open` opens with `Builder::new_local(path).experimental_multiprocess_wal(true)`, using the `experimental_win_iocp` IO backend on Windows (`crates/casita/src/sqlite.rs:158-202`, verified at `:166-175`). MVCC is off (`sqlite.rs:12-16`).
- **Writer connection.** One writer connection per process behind a tokio mutex, run in `spawn_blocking`. Transactions use `Immediate`, with `synchronous=FULL` and a 30 s busy timeout. Readers are `query_only` deferred snapshots from a pool of 8 (`sqlite.rs:31-33,177-326,430-441`).
- **Serialization.** Writes are serialized across processes by Turso's WAL lock. **Logically, every commit compares and swaps one whole-repository `revision`** and fails with `StaleRevision` otherwise (`crates/casita/src/metadata/sqlite.rs:989-1002`). Publication retries up to 32 times or 30 s (`crates/casita/src/repository/publication.rs:58-86`).
- **Schema v6** (`sqlite.rs:75-128`):
  - `repository_state(revision, generation, payload_catalog_ref)`
  - `objects(namespace, native_id, payload, payload_size, record, created_generation, validated)`, with links zstd-compressed inside `record`
  - `named_roots`
  - `metadata_records`
  - `verification_facts`
  - `ingest_cache(dev, ino, size, mtime, ctime → blob)`
  
  Any other `user_version` is rejected without modification. **There are no migrations**, and future changes require an offline migration (`docs/reference/local-repository.md`).
- **Known hazard: open PR #69.** If a stock SQLite client such as DB Browser attaches to a live repository, it can checkpoint stale state and unlink the WAL. Turso keeps its index in `-tshm`, not `-shm`. The result is **lost commits** and missing pack indexes. The proposed fix uses byte-range locks that refuse to open while any foreign reader is attached. It was still open at HEAD (`gh pr view 69`).
- **Other open issues.** Issue #33 (Windows deadlock on the Turso write lock) is closed.

### Publication protocol

This is the path from "payload written" to "object visible" (`crates/casita/src/repository/mutation.rs:235-274,1163-1503`; `repository/publication.rs:380-472`; `blob/publication.rs:14-96`):

1. `mutation_session()` runs the disk-pressure hook, then registers a **durable Staging pin** in the pin ledger.
2. Every chunk, blob or storage object is **pin-protected before any I/O** (`metadata/pins.rs:1-6`).
3. At publish:
   - Protect the staged keys and link targets.
   - Take a pinned snapshot and check root expectations.
   - Verify the formats and complete closures.
   - Flush and seal the partial pack, producing a durable `PreparedCatalog`.
4. One SQLite transaction inserts objects, applies root changes, validates the new roots' closures and sets `payload_catalog_ref`. It then commits, or aborts the candidate catalog.

**Durability:**
- Packs go through `LocalFileSystem::with_fsync(true)`.
- Catalog objects are written to a temp file, then `sync_all`, rename, and fsync of each directory up to the root (`crates/casita/src/blob/local_durability.rs:300-505`).
- `durable_rename.rs:17-25` renames only. On Unix, callers fsync the parent chain; on Windows, the file is flushed.
- **macOS:** `synchronous=FULL` reaches only the drive cache. The **deletion barrier** (`crates/casita/src/blob/deletion_barrier.rs:1-106`) runs `F_FULLFSYNC` before each deletion batch, so a deletion cannot survive the loss of the commit that allowed it (`docs/reference/local-repository.md`).

**Crash tests:**
- `crates/casita/src/blob/crash_tests.rs` kills a child process at recorded checkpoints: pack put, temp file, file sync, rename, directory sync, state insert, root change, before and after commit, and catalog migration. It then reopens and audits: visible roots must be complete and acknowledged data must survive.
- These tests model **process death only, not power loss or torn writes** (`docs/reference/local-repository.md`).
- `spill.rs` moves oversized mark sets and queues into temporary Turso DBs under `spill/`. They run with `synchronous=OFF`, are protected by lock files, and are swept at open (`crates/casita/src/spill.rs:1-25`).

**S3 WAL.** This is the experimental profile.
- **State.** `<prefix>/state` is a `cachix/s3wal` log: a checkpoint plus a cumulative delta tail. A reopen needs about 2 GETs, and a checkpoint is written every 9th mutation (`crates/casita/src/metadata/s3wal.rs:1-7`). Shards target 8 MiB for objects and 256 KiB for roots (`s3wal_shard.rs:46-50`).
- **Commits.** A commit is a conditional manifest append. Up to 12 attempts are made, and indeterminate outcomes are reconciled (`s3wal.rs:1686-1970`).
- **Storage requirements.** Conditional create, ETags and read-after-write consistency (`docs/guides/s3-maintenance.md`).
- **Pins** are a single ledger object updated with a conditional PUT.
- **Multi-owner model** (`docs/guides/s3-multi-owner.md`): one collector, prefix-separated owners, and pins that do not expire.
- **Churn.** The S3 WAL backend was just rewritten: PR #121 replaced wal3 and Chroma with s3wal (2026-12-17).

### Multi-process semantics

- Concurrent importers, import during GC, and readers during GC are all supported and tested:
  - `crates/casita/tests/turso_multiprocess.rs` (8 writer processes)
  - `tests/online_holds_contention.rs`
- **Single collector.** `gc.lock` is an OS file lock that serializes collectors **and repository open/initialization** (`crates/casita/src/coordination.rs:1-75`; `repository/open.rs:56`). **(inference)** A process opening the store waits while another process holds `gc.lock`.
- **GC can return `Busy`** if pins change during marking (`repository/publication.rs:256-274`). `try_collect` never blocks.
- **The pin journal needs `RENAME_EXCHANGE`/`RENAME_SWAP`** and fails explicitly without it (`docs/local-pin-journal.md:51-56`).
- **No live backup.** You must quiesce, copy the whole root, then run `fsck`.

**(inference) Consequences for a daemon:**
- One global revision compare-and-swap means every path registration from parallel builds conflicts and retries. casita batches heavily to compensate (`max_batch_objects` 4,096). Nix's per-row SQLite writes have no such hotspot.
- If ekabuild embedded casita, the daemon would be the only process opening the repository, so the multi-process WAL is not strictly needed. But casita still pins Turso; it has no `rusqlite` backend. A custom `MetadataStore` is possible only through the experimental trait.

---

## 5. Roots, pins, readers, GC

Sources: `docs/concepts/roots-and-retention.md`, `docs/concepts/garbage-collection.md`, `docs/local-pin-journal.md`, `crates/casita/src/repository/collection.rs`, `crates/casita/src/metadata/pins*`.

### Named roots

- A named root is a DB row: name → ObjectKey. Names are hierarchical, at most 1,024 bytes with segments of at most 255, and support prefix queries (`crates/casita/src/object.rs:22-24`; `metadata.rs:508`).
- **Atomic changes.** `set_root` verifies the **complete closure** before publishing. `compare_and_set_root` / `MetadataCheck::Root` provide compare-and-swap (`docs/reference/rust-api.md`; `crates/casita/src/metadata/sqlite.rs:1322-1391`).
- **Retention policy:** Permanent or Evictable, where Evictable roots carry an LRU `touch_root` timestamp in `metadata_records` (`crates/casita/src/repository/root_policy.rs:19-31,260-290`).
- **Workspace roots** are just a `workspaces/<uuid>/` prefix from the `.casita` marker, with no liveness check (`cli/commands/workspace.rs:17-85`).

### Pins

- **What a pin is.** A `DataPin` has a scope (`Snapshot{generation}`, `Closures`, `Staging` or `Metadata`) and protects resources: blobs, chunks, storage objects, objects and catalogs (`crates/casita/src/metadata/pins.rs:24-139`).
- **Local ledger.** `casita.sqlite.online-pins` is a checksummed append journal with checkpoint exchange, and group commit shares one fsync across up to 64 operations (`docs/local-pin-journal.md`; `metadata/pins/persistent.rs:134-145,357-391`).
- **Lifetimes:**
  - **Reader pins** (Snapshot/Closures) are owned by the process and proven live by a kernel lock on `.reader-<token>.lock`. They are released automatically when the process dies (`metadata/pins/persistent/readers.rs:1-4,104-133`).
  - **Staging pins and explicit `retention_hold` pins are durable and never expire.** They must be released by exact token. `tests/retained_process_pins.rs:236-245` releases a dead child's pin by hand. **(inference)** A daemon must own a reaper.
- **Snapshot pins retain everything created at or before the pinned generation** (`crates/casita/src/collection.rs:1544-1569`). One long-lived reader therefore holds back all older garbage.

### GC

- **Sequence** (`docs/reference/local-repository.md` "Collection order"; `repository/collection.rs:184-277,946-982`):
  1. Take `gc.lock` and the ledger token.
  2. Mark named-root closures plus pin scopes in one snapshot.
  3. Mark live payloads, then chunks.
  4. Commit the logical prune under a prune fence. This also prunes the ingest cache and facts.
  5. Claim deletions, delete manifests, then chunks.
  6. Tombstone dead pack entries, and rewrite packs that are at least 50 % dead. `vacuum` forces all deferred reclamation.
- **Ordering guarantee.** Logical prune always precedes physical delete. A failed delete leaks space, never correctness.
- **ENOSPC.** If the prune commit fails for lack of space, already-proven-stale payloads are deleted first and the commit is retried (`collection.rs:608-670`).
- **Not incremental.** Every pass marks from all roots. **(inference)** This comes from the code structure; there is no remembered set or generational scheme apart from snapshot generations.
- **Grace periods.** None locally.
- **Dry run:** `preview_collection` / `gc --dry-run`.
- **Auto-GC on disk pressure.** At mutation start, if disk usage is at least 80 % it tries a non-blocking collection. If usage is still at least 75 %, it evicts LRU **evictable** roots and vacuums. A 60 s cooldown applies, and zero free bytes always triggers (`docs/reference/local-repository.md`; `repository/open.rs:305-398`).
- **fsck** (`repository/integrity.rs`) classifies findings as corrupt or collectible and can repair from a replica (`--source`).
- **Graph storage.** Edges are forward links inside records, up to about 1 M per object. There is **no edge table and no reverse index**. A `validated` column caches closure-complete witnesses (`metadata/closure.rs`).

### Mapping to Nix

| Nix concept | casita equivalent | Gap |
|---|---|---|
| `/nix/var/nix/gcroots` symlinks | named roots (DB rows) | **(inference)** The daemon must translate symlink roots into named roots, or add a root source. |
| Indirect roots (`gcroots/auto` → user symlinks) | none | Missing: no "root valid while external symlink exists" check. |
| Temp roots (per-client file + lock) | process-owned reader pins (kernel-lock liveness) | Close match for reads. Writers' Staging pins are durable and leak on crash. |
| Runtime roots (`/proc` scan) | none | Missing. **(inference)** A daemon could feed scanned paths in as short-lived pins. |
| References / closure | forward links | Present. **(inference)** Model a store-path object linking content + reference objects. |
| Referrers (`queryReferrers`) | none | Missing; needs an app-maintained `metadata_records` index. |
| keep-outputs | **(inference)** drv object → output links | Modelable, but forces outputs to be retained, not optionally. |
| keep-derivations | **(inference)** output → drv link | Awkward: it would change output identity. Better handled as a daemon-side root policy. |
| min-free / max-free | 80 %/75 % thresholds at mutation start | Partial: percent-based, no byte targets, no background loop. |
| `nix-store --delete <path>` | remove root, then full GC | Missing: no targeted delete. |
| `nix-collect-garbage --max-freed` | none | Missing. |

---

## 6. Materialization

### `checkout`

Sources: `crates/casita/src/filesystem/checkout.rs`, `filesystem/root.rs`, `repository/read.rs:240-285`.

- **Copy only.** Every file is `open_read` then `tokio::io::copy`, i.e. decompress and write (`crates/casita/src/filesystem/checkout.rs:395`, verified). There is no FICLONE, clonefile, copy_file_range or hardlink. **(inference)** Reflinks are impossible anyway because storage is zstd-compressed packs.
- **Containment and atomicity.** cap-std `openat`/`openat2 RESOLVE_BENEATH`, no-follow. The tree is staged in a sibling `.casita-checkout-<pid>-<seq>` directory and then renamed into place (`checkout.rs:23-36,189-280`; `root.rs:10-16,124-134,365-376`).
- **No incremental update.** The target must be absent or empty (`checkout.rs:206-216`).
- **Modes and timestamps.**
  - Files are created `0o777` or `0o666`, minus the umask (`filesystem/root.rs:131`).
  - **No mtime, owner or chmod normalization, and no fsync** (`repository/read.rs:237-238`).
  - **(inference)** A Nix store needs 0444/0555, mtime=1 and root ownership afterwards.
- **Concurrency.** Up to 16 files are written concurrently. Directories and symlinks are created sequentially, and the file list is held in memory (`checkout.rs:81-172`).
- `filesystem/cache.rs` is the *ingest* cache, not a materialization cache.
- **Benchmark.** Cold checkout of the 128 MiB large-files corpus: 0.289 s, about 438 MiB/s. Small files (4,096): 0.191 s (`benchmarks/baselines/2026-08-29-45699f8-linux-x86_64.md`). Shared-host variance was large: 0.26 s to 5.3 s (`benchmarks/EXPERIMENTS.md:34-36`).

### casita-fs FUSE (Linux)

- **Implementation.** `fuse-backend-rs` 0.14, pure Rust with no libfuse (`crates/casita-fs/Cargo.toml:37-38`). It mounts via `CAP_SYS_ADMIN` or `fusermount3`. The `StoreFs` trait is intended for reuse by virtio-fs "for VM builders" (`crates/casita-fs/src/fuse/mod.rs:3-6`).
- **Read-only.** Writes return EROFS.
- **Kernel caching:**
  - init flags `ASYNC_READ`, `DO_READDIRPLUS`, `PARALLEL_DIROPS`, `CACHE_SYMLINKS`
  - entry, attribute and **negative** timeouts of about 10 years
  - `KEEP_CACHE` on files and `CACHE_DIR` on directories
  - no passthrough or writeback; `ZERO_MESSAGE_OPEN` is listed as future work (`mod.rs:47,283-341,419-421,487-496`)
- **Attributes.** Directories 0555, files 0555/0444, symlinks 0777, `nlink` 1, uid/gid of the mounting user, **atime/mtime/ctime = 1**. A code comment says "Nix exposes store mtimes one second after the Unix epoch" (`mod.rs:249-279`, verified).
- **Inodes.** Assigned by content key, so identical content shares one inode and the page cache holds it once. They are never freed, and long-lived mounts must be retired periodically (`mod.rs:99-135`).
- **mmap** works through the page cache.
- **Reads.** The blob opens lazily, then `block_on` seeks and copies under a per-handle mutex (`mod.rs:424-465`).
- **Naming:**
  - `FilesystemView::new(content, BTreeMap<name, Node>)` serves **arbitrary chosen names** at the mount root, e.g. `<hash>-name` (`crates/casita-fs/src/fuse/view.rs:187-213`). This view is static.
  - The dynamic `InputRegistry` adds and removes roots live, but with **generated** names (`{generation}-{index}`). Its design is to bind-mount individual leased entries into a sandbox (`fuse/inputs.rs:1-41`; `mod.rs:160-162`).
- **Access.** **Not `allow_other`**: only the mounting uid can read (`mod.rs:153-156`, verified). The comments target bubblewrap and Nix-style builds ("a nix process that runs a thousand derivations", `fuse/listings.rs:6-8`).
- **Performance** (`benchmarks/reports/2026-09-10-filesystem-transports/README.md`, `read-costs.md`; Ryzen 7840S, times in ms, first pass / repeat):

| Workload | Host | FUSE |
|---|---:|---:|
| stat 2,057 files | 19.9 / 19.6 | 63.6 / 19.6 |
| read 2,055 small files | 30.7 / 30.4 | **16,357.6** / 69.5 |
| read 64 MiB ×3 | 192.5 / 190.9 | 273.8 / 191.3 |
| mmap 64 MiB ×3 | 91.0 / 89.9 | 110.2 / 111.2 |

- **Breakdown.** After a pin-leak fix, the first small-file pass is 7.9–14.1 s, dominated by `open_blob` at about 3.4–3.8 ms per file (durable reader-pin admission). With one shared retained reader it drops to about 80 ms. Warm open/close: 46 ms on FUSE vs 15.7 ms on the host (`read-costs.md`).
- **Security.** The reports call this "not an IPC authentication or full security audit".

### FSKit (macOS)

- **Status.** Requires macOS 26 or later, uses ad-hoc signing, and notarization is still a release gate. fuser and FUSE-T support were removed. Mounts are per-repository at a `.casita-native-*` path with `views/<name>` entries added through `publish_root`, and it refuses to run as root (`crates/casita-fs/README.md`; `crates/casita-fs/src/darwin/native_mount.rs:31-174`).
- **Performance.** Native first launch of a binary takes 761 ms vs 170 ms on the host, or 249 ms with reader reuse (`benchmarks/reports/2026-09-18-native-fskit-first-launch/README.md`).

**(inference)** For build sandboxes:
- A FUSE `/nix/store` view with chosen names is close: `FilesystemView` already does static named roots.
- Needed changes:
  - dynamic *chosen* names
  - `allow_other`, or uid-matched namespaces for nixbld users
  - removing the per-open durable-pin cost
- Configure-style workloads that open thousands of small headers would currently be much slower than on a local disk.
- Runtime use (`/run/current-system`) through FUSE adds a daemon to the boot path.
- A pragmatic hybrid: materialize hot paths with checkout plus normalization, and keep FUSE for lazy and remote inputs.

---

## 7. Sync

Sources: `crates/casita/src/sync/{mod.rs,ssh.rs,sliced.rs,wire.rs}`, `docs/concepts/sync.md`, `docs/guides/sync.md`.

### What moves and how

- **Units.** Sync moves `ObjectRecord`s plus payloads for the forward closure of the selected objects or roots. Selecting a root installs the same name at the destination.
- **Per payload** (`ensure_payload`, `crates/casita/src/sync/mod.rs:2464-2645`), the steps are tried in order:
  1. skip if the destination already has it
  2. **chunk negotiation**: the destination asks its own store for `missing_chunks` and fetches only those, still compressed. This needs a chunk-capable source, which **local and S3 are, SSH is not**.
  3. sliced frames over SSH, or else the whole plaintext stream
- **Finding what's missing.** There are no have/want sets and no Bloom filters. The **receiver** drives a breadth-first walk in batches of 256, compares source and destination records, skips identical ones, and prunes below already-verified closures with `--incremental` (`mod.rs:36,1703-1885`). Over SSH, `OP_DISCOVER` returns closure records plus volunteered payloads, bounded to 64 objects or 4 MiB (`ssh.rs:1827-1897`).
- **Sliced delta over SSH** (`crates/casita/src/sync/sliced.rs:1-25`):
  - The receiver names the (held, wanted) root pairs.
  - The server pairs files by path and indexes sampled 1 KiB CDC chunks of the held file.
  - It emits copy and literal tokens, with literals compressed by zstd.
  - This needs the **source to also hold the base**. Nothing is stored in sliced form.

### Verification and trust

- **Destination checks:**
  - each chunk's BLAKE3 after a capped decompression
  - each manifest's assembled BlobId before it becomes visible (`crates/casita/src/blob/chunked.rs:1486-1609`)
  - each streamed or sliced payload against its record's BlobId
  - each record is re-derived with the destination's own format verifier (`repository/mutation.rs:845-880`) and must equal the source record
- **Roots** publish only after the whole closure verifies, in one final mutation (`sync/mod.rs:2178`). Intermediate batches stay durable but unrooted.
- **Trust model.** The source is trusted only for *which* root key a name maps to. **No content signatures exist anywhere.** Authentication is delegated to OpenSSH or S3 credentials (`docs/concepts/verification.md`; `docs/concepts/responsibilities.md`).

### Transports

- **SSH.**
  - The client runs `ssh -T … host casita __ssh-source --repository-base64 …`. The remote must have the `casita` CLI and serves `Repository::local` over stdio (`ssh.rs:333-358`).
  - **Pull only:** SSH cannot be a destination (`docs/guides/sync.md:103-107`).
  - Framing is binary with a 4 MiB request cap, pipelined requests, and magic `casita-ssh-source-v3\0`.
  - The protocol version must match exactly, with no capability negotiation (`ssh.rs:47-82,443-450`).
- **S3 (experimental).**
  - Layout: `<prefix>/state` (s3wal) plus `<prefix>/payloads` (packs, catalog shards, Bao) (`repository/open.rs:215-281`).
  - Readers must write pins.
  - **There is no HTTP read mode** except the experimental Git smart-HTTP server. **(inference)** A plain HTTP client like a binary-cache client can't safely read this layout: compaction rewrites packs and it would race GC.
- **Casitar** (`crates/casita/src/casitar.rs:31-44`; `docs/design/casitar.md`):
  - Layout: `casitar1` magic, then the sorted root keys, payload frames (BlobId, size, raw plaintext) in BlobId order, record frames in key order, and an end marker with strict EOF.
  - Properties: deterministic, whole-payload dedup within the archive, **uncompressed, unchunked and unsigned**. Export must plan and sort the full closure.
  - Import verifies the exact closure and publishes the roots atomically.
  - **(inference)** It is closer to `nix-store --export` of a closure than to `.nar.xz`.

### Measured transfer

`benchmarks/reports/2026-09-16-chunk-slicing/README.md`:
- **Single hash-only rebuilt package.** icu4c (38.2 MiB): cold 14.3 MiB vs rebuild 5.0 KiB on the wire. Hash-only rebuilds move 40× to 3,000× fewer bytes.
- **Rebuilt NixOS closure.** 349 paths, 1.40 GiB, over 20 Mbit at 50 ms RTT:

| Phase | Down | Requests | Copied | Literal | Wall |
|---|---:|---:|---:|---:|---:|
| cold | 525.7 MB | 179 | 0 | 1.50 GB | 258 s |
| rebuild | 65.5 MB | 134 | 903 MB | 157.5 MB | 54 s |

- **Batch size.** Gains flatten past 16 MiB payload batches (`sync/mod.rs:41-47`).
- **Gaps.** No report measures network savings from chunk negotiation on the local or S3 paths. `benchmarks/REMOTE_SYNC.md` is a proposal with no data.

### Relevance to Nix substitution and `nix copy`

**(inference)**
- **Complement, not replace.**
  - For trusted machine-to-machine copies (builders ↔ daemon, CI fleets) where both sides run casita, SSH sliced pull plus destination verification beats `nix copy`'s full NAR stream by a wide margin on rebuilds.
  - For public substitution, Nix needs anonymous HTTP, narinfo, ed25519 signatures and per-path addressing. casita has none of these.
  - A casita-native "signed root key" scheme could authenticate an entire closure with one signature over a Merkle root, which is better than per-path narinfo signatures. But it would be new protocol work.
- **To serve a binary cache from casita data**, build:
  - an HTTP frontend
  - NAR streaming from trees (deterministic, so the NarHash matches)
  - a store-path index
  - narinfo generation and signing
  - optional compression (or `Compression: none` to keep `FileHash` stable)

---

## 8. Embedding

- **Crate status.** Not published: crates.io has `casita 0.0.0-placeholder`. Depend on it by git rev. License Apache-2.0. MSRV `rust-version = "1.94.1"`, edition 2024 (`crates/casita/Cargo.toml`).
- **Platforms.** Linux, macOS and Windows for the core (`README.md`). casita-fs: Linux FUSE, and macOS FSKit (requires macOS 26 or later).
- **Supported API** (`docs/reference/rust-api.md`). A non-generic `Repository` handle offers:
  - open: `local`, `memory`, and `s3` (experimental)
  - `import` through the `Importer` trait, with Blob, Copy, Filesystem, Tar, Casitar, Git, Nar and FilesystemNar importers
  - `checkout`, `object` / `open` / `open_verified`
  - `retained_reader`, `metadata_reader`
  - `get` / `scan` / `commit` (app records plus root compare-and-swap)
  - `set_root` / `compare_and_set_root` / `remove_root` and retention policy
  - `export_casitar`, `collect` / `try_collect` / `vacuum` / `fsck` / `flush`
  
  Errors carry `ErrorKind` + `RetryDisposition`. The runtime is Tokio; the library needs only a current-thread runtime.
- **Experimental API** (`casita::experimental`, `docs/reference/experimental-rust-api.md`):
  - backend traits: `BlobStore`, `BlobGc`, `BlobSync`, `MetadataStore`
  - `ObjectFormat` / `FormatRegistry`, `MutationSession` (`stage_linked`, `publish_closures`, `rotate`)
  - `RepositoryProfile`, `CombinedBlobStore` (near/far tiers) and `RepairingBlobStore`
  
  **Open PRs are still reshaping these interfaces:**
  - #115: separate publication, pack lifecycle and traversal
  - #116: share typed payload catalogs
  - #119: one metadata capability declaration
  - #120: require explicit blob proofs, scoped reads and pinned writes
- **IPC.** `casita ipc` is JSON-RPC 2.0 over NDJSON on a Unix socket at `/tmp/casita/cargo-<hash>.sock`. Methods: `artifact.import`, `artifact.restore`, `artifact.checkout`. Importers include `nar` and `filesystem_nar`. Only one service per repository (`docs/integrations/ipc.md`). **(inference)** It is aimed at build-tool artifact caching (Cargo), not at serving as a store protocol.
- **Dependencies of note:**
  - `turso =0.9.0-pre.9` (pre-release)
  - `s3wal` pinned by git rev (cachix)
  - `nix-archive 0.6` (cachix, created 2026-08)
  - `fastcdc 5`, `zstd 0.14`, `bao-tree 0.17` + `iroh-io`, `object_store 0.14`, `cap-std 4`, `imbl`
  - optional: `gix` 0.90, `oci-client`, `aws-sdk-s3 =1.165.0`
  
  `object_store` is used even for the local filesystem. **(inference)** That adds per-read async overhead compared with direct `pread`.
- **Maturity and pace:**
  - `README.md` warns: "Casita is pre-release software. Public Rust and CLI interfaces may change".
  - `SECURITY.md`: no supported release lines and best-effort fixes on `main`.
  - Published on 2026-09-27 as one squashed initial commit; internal benchmark history goes back to 2026-08.
  - Commits per month: 44 (Sep), 64 (Oct), 20 (Nov), 120 (Dec).
  - About 122 PRs and only 5 issues, 2 of them open (#80 weak links, #107 S3 publication cost).
  - Contributors: domenkozar 163, pveierland 47, jratliff79 17, plus others.
  - 112 stars. The only GitHub release is `fskit-native 0.1.0`.
  - The code carries very extensive test and benchmark discipline: crash matrices, fuzzing, and correctness gates on every benchmark.

---

## 9. Fit assessment

### (a) Embed casita directly as the daemon's store backend

**Strengths:**
- a NAR-isomorphic tree model, NAR import with Nix-exact hashing and reference scanning
- verified reads and Bao range proofs
- crash-tested publication and online GC with reader protection
- chunk dedup plus FUSE work that already anticipates Nix (mtime 1, sandbox bind-mounts)
- the same vendor as Cachix, and an apparent private Nix store built on it (Obrador)

**Gaps.** You would build the whole Nix layer yourself:
- path registry, referrers, deriver, signatures and CA fields
- NAR export
- indirect and runtime roots, per-path delete, keep-outputs/derivations policy
- byte-based min-free/max-free
- materialization with Nix modes, plus hardlink/reflink-friendly checkout or a production-grade FUSE path

**Risks:**
- pre-release Turso and its multi-process WAL, with a documented corruption hazard (PR #69)
- schema with no migrations
- a global revision compare-and-swap hot spot
- durable pins that leak on crash
- `gc.lock` blocking open
- unstable experimental traits, and a crate not on crates.io
- **dedup on Nix data is modest at the 256 KiB default:** about 89 % of a rebuild generation's bytes are reused against the previous generation. **(inference)** That is close to what file-level dedup (`nix-store --optimise`) plus compression would already give. The chunk-size tuning the maintainers recommend (8 KiB) is not done.
- a FUSE first-read latency of about 3.5 ms per file

**Verdict (inference):** not now. Re-evaluate once Obrador's shape is known, Turso is stable (or a rusqlite `MetadataStore` exists), and the experimental API settles.

### (b) Borrow the design

Worth copying:
- BLAKE3 Merkle tree identity whose encoding is NAR-equivalent (the frozen encoding in §1)
- single-chunk elision with chunk ID = blob ID
- immutable content-addressed packs with tail footers, plus a catalog root committed in the same DB transaction as metadata
- **pin-before-I/O plus logical-prune-before-physical-delete** ordering
- process-owned reader pins via kernel locks, as temp roots done right
- macOS `F_FULLFSYNC` deletion barrier
- crash-point matrix testing
- NAR association cache, keyed by tree identity, that avoids re-hashing
- reference scanning fused into NAR encoding
- sliced delta transfer for rebuilt closures
- FUSE attributes and caching choices

Change these when copying:
- smaller exact chunks (8–16 KiB) or pack-level compression for Nix data
- a per-path DB model without a global revision compare-and-swap
- a byte-budget GC
- crash-reaped writer pins

### (c) Interoperate with casita repositories

- Publish Nix store paths as casita objects: trees + a `casita.linked.v1` (or custom-namespace) store-path object linking the tree and its reference objects, with narinfo fields in the body.
- Then `casita sync` or Casitar can move closures between ekabuild and casita repositories with destination verification and sliced deltas.
- **Requirements:** agreeing on the store-path namespace with cachix (ideally adopting theirs from Obrador), and a NAR export on whichever side serves Nix clients.
- **Low risk, high option value.**

### Open questions for the casita maintainers

1. What is Obrador, will it be published, and which store-path object format and namespace does it use? Is it a Nix `Store` plugin (the `.so`)?
2. Are there plans for a public NAR export stream (the encoder exists) and for syncing NAR associations?
3. Is the default chunk size going to drop toward 8 KiB, or pack-level zstd arrive, given the 2026-09-16 Nix-closure findings?
4. What is the stability timeline for Turso multi-process WAL, and would they accept a rusqlite or plain-SQLite `MetadataStore`? Will PR #69 (foreign SQLite readers) merge?
5. Is there a plan for schema migrations before 1.0?
6. How should a host daemon reap durable Staging and retention pins left by crashed clients? Is an owner-liveness hook planned?
7. Is the global revision compare-and-swap expected to scale to many concurrent small publishers, such as parallel build output registration?
8. FUSE:
   - Can `FilesystemView` / `InputRegistry` support dynamic *chosen* names (`<hash>-name`) and `allow_other`?
   - Is the roughly 3.5 ms first-open cost (durable reader-pin admission) slated to go away?
9. Is incremental or targeted GC, such as "delete this root's exclusive closure", on the roadmap? Are byte-based min/max-free targets?
10. Is there a signing or attestation story for root keys, so a casita repository could serve as an authenticated substituter? Is there an HTTP read profile?
11. Will push over SSH (destination side) be supported?
12. Are the NAR intake limits (depth 64, 1 M nodes) configurable?
