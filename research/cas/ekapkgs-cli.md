# ekapkgs-cli: content-addressed store and Nix integration

- **Subject:** github.com/ekala-project/ekapkgs-cli
- **Commit analysed:** `532cc424ba396a8499f15f1d5896e3aa266444cf` ("Log to stderr and honor -v/-q", 2026-12-15), from the local checkout `/home/jon/projects/ekapkgs-cli`. All files were read from git objects (`git show 532cc424:<path>`), because the checkout's working tree changed HEAD while I was reading it.
- **Also read:** a shallow clone at `e16b198dd5bb…` (its parent). The only difference is a logging/CLI change in 10 files. I compared tree hashes: `crates/ekapkgs-serve/src/{storage,api}`, `crates/ekapkgs-nix`, `crates/ekapkgs-protocol`, `proto/`, `spec/`, `docs/`, and the client CAS files are identical. Line numbers cited below are valid for both commits, except `CHANGELOG.md`, which is cited at 532cc424.
- **Method:** I only read the source (with `git show`, `grep`, and `git log` on the local history, 270 commits). I did not build, run, or test anything, and made no network calls.
- **Legend:** **[F]** = fact taken from code or docs at the cited line. **[I]** = my own inference or estimate.
- Citations use the form `crates/<crate>/src/<file>:LINE` (for example `crates/ekapkgs-serve/src/storage/castore.rs:1647`). `castore.rs` means `crates/ekapkgs-serve/src/storage/castore.rs` unless another path is given.

---

## Key takeaways for ekabuild

1. **This is a store for a binary-cache server, not a chunked local store.** [F] The chunked store lives only in `ekapkgs-serve`. The client's `/nix/store` stays an ordinary unpacked store. Chunks pulled by the client go into a separate, uncompressed cache (`~/.cache/ekapkgs/castore`, `crates/ekapkgs/src/chunk_store.rs:7-10`). Paths reach the store by rebuilding a NAR, writing it to a temporary `file://` binary cache, and running `nix copy --from file://… --stdin --no-recursive`, which sends it through the C++ daemon (`crates/ekapkgs-nix/src/store.rs:112-130`). Nothing in ekapkgs shows how to *materialize* a store from chunks. ekabuild has to design that part itself.
2. **The data model is a solid starting point once a few defects are fixed.** [F] It uses blake3 file digests (blake3 of the whole content), FastCDC v2020 chunks of 16/64/256 KiB, per-chunk zstd level 3, chunks under 1 KiB appended to self-verifying pack files, and a protobuf Merkle tree whose directory digest is blake3 of the prost encoding. [I] Fix these before reusing it: names and symlink targets are UTF-8 `string`, so NARs with non-UTF-8 names are rejected; directories are not validated as canonical; `size` counts only direct entries; and chunk files are never fsynced.
3. **The server never checks a NAR against its narinfo.** [F] Ingest computes sha256 only to fill a placeholder narinfo (`castore.rs:2747-2784`). When the narinfo was uploaded first, it is kept unchanged and never compared with the NAR (`castore.rs:1725-1744`). Serving does not verify either. The client's own sha256 check only understands `sha256:<hex>` (`crates/ekapkgs/src/cas_pull.rs:248-258`), which is not the format real Nix narinfos carry. [I] A daemon must verify `narHash` when it ingests (AddToStoreNar requires it anyway) and keep it, so that rebuilt NARs can be checked cheaply.
4. **The SQLite lessons carry over directly.** WAL growth while readers are active, the missing close-time checkpoint, startup scans that ran past systemd timeouts, a background `quick_check` gated by a clean-shutdown flag, recovering by copying rows into a fresh database, small blobs moved out of SQLite into packs, `WITHOUT ROWID` for blob-keyed tables, and lazy reader connections with small caches. Each one is a mistake made in production and documented (§4, §10).
5. **The ingest pattern is right, but the code has holes.** [F] Chunk bytes are written outside any transaction. Rows are committed in one short transaction under the single writer lock, and reused chunks are re-checked inside that transaction to guard against GC. [I] Remaining gaps: chunk files are not fsynced, a GC delete can race a re-write of the same chunk file, orphaned chunk files are never swept, directory rows are never collected, and pack space is never compacted (§5).
6. **GC computes references instead of counting them, and it is not closure-aware.** [F] A `path_files(path, file)` table plus an index on `file_chunks.chunk_digest` lets the server find unreferenced files and chunks when it evicts a path (`castore.rs:1236-1340`). Eviction is plain LRU over paths. Unlike the filesystem backend, it ignores Nix references (compare `crates/ekapkgs-serve/src/gc.rs:224-246` with `gc.rs:424-524`). [I] A daemon's root-based GC fits a mark/sweep or epoch-refcount scheme over chunks better. The `path_files` reverse index is the reusable idea.
7. **The negotiation protocol: the path-level RPC is the useful idea, and chunk-level negotiation is broken.** [F] One `Negotiate` gRPC call sends want/have hashes and returns narinfo-like entries plus a dependency-ordered batch plan. `NegotiateChunks` describes the client's chunks with a bloom filter at about 1% false-positive rate. Chunks that hit a false positive are silently left out of the response. The client then fails to rebuild those paths and skips them, with no repair request (`cas_pull.rs:183-191`, `crates/ekapkgs/src/prefetch.rs:184-186`). [I] For any large path that almost always happens once the client cache holds more than 1,000 chunks. The server also ignores the client's path-level `have` set when working out which chunks the client has.
8. **Every Nix interaction is a subprocess call.** [F] ekapkgs runs `nix path-info --json`, `nix-store --dump`, `nix copy --from file://`, `nix daemon --stdio --force-untrusted --process-ops` (lease), `nix-collect-garbage`, `nix store optimise|verify`, and evaluation through `nix` or `iets`. It has no Rust implementation of the worker protocol. A Rust `nix-daemon` must keep the behaviours listed in §8 working for ekapkgs to keep working.
9. **Signing:** [F] It produces standard Nix ed25519 narinfo signatures. The fingerprint code normalizes any hash format to `sha256:<nix32>` (`crates/ekapkgs-serve/src/signing.rs:51-146`), which is worth reusing. A CA-and-certificate scheme with k-of-n thresholds exists in the protocol and on the server, but the client never verifies it (`trust_roots` is always empty: `crates/ekapkgs/src/negotiate.rs:35,77,103`). Real trust still comes from Nix's `Sig:` checks during `nix copy`.
10. **Licensing is unclear.** [F] `Cargo.toml` declares `license = "MPL-2.0"` under `[workspace.package]`, but no member crate inherits it and the repository has no LICENSE file. Commits are authored by "Jonathan Ringer". Get confirmation from the copyright holder before copying code (§11).

---

## 0. What ekapkgs-cli is (brief)

[F] It is a Rust workspace with two main binaries (`AGENTS.md:3`, `docs/agents/project-structure.md`):

- **`ekapkgs`** is the client. It wraps `nix` and pushes and pulls caches. It also has many unrelated features, mentioned here only in passing: a `system` replacement for nixos-rebuild, a `home` replacement for home-manager, `env` directory environments, `search`, `closure sbom/diff/docker`, `template`, `registry`, `deploy`, `lease` (lending a builder over iroh), `fuse` (serving `/usr/lib` sonames), `substituter` (a local proxy), and `wtf`.
- **`ekapkgs-serve`** is the cache server. It serves gRPC and HTTP on one port and has three storage backends: `filesystem`, `nix-store`, and `castore`. The `s3.rs` file exists, but `storage/mod.rs:1-4` never declares the module, so it is not compiled.

Crates relevant to this report: `ekapkgs-protocol` (prost/tonic types and certificate verification), `ekapkgs-nix` (NAR codec, decomposition, bloom filter, nix CLI wrappers), `ekapkgs-serve`, and `ekapkgs`.

---

## 1. CAS data model

### 1.1 Protobuf types (`proto/ekapkgs/v1/castore.proto`)

| Message | Fields | Notes |
|---|---|---|
| `B3Digest` (5-7) | `bytes digest` (32 bytes) | Wrapped in its own message instead of raw `bytes` |
| `ChunkMeta` (10-13) | `B3Digest digest; uint64 size` | |
| `CaNode` (16-22) | `oneof {CaDirectoryNode, CaFileNode, CaSymlinkNode}` | The node carries no name |
| `CaDirectoryNode` (24-28) | `digest; uint64 size` | `size` is the number of **direct** child entries (26-27) |
| `CaFileNode` (30-34) | `digest; size; bool executable` | `digest` is blake3 of the whole file |
| `CaSymlinkNode` (36-38) | `string target` | UTF-8 only |
| `CaDirectoryEntry` (41-44) | `string name; CaNode node` | UTF-8 only |
| `CaDirectory` (47-49) | `repeated CaDirectoryEntry entries` | One list, in NAR order |
| `CaPathMapping` (52-55) | `store_path_hash; root_node` | |
| `FileChunkMapping` (96-99) | `file_digest; repeated ChunkMeta chunks` | Gives the order of chunks in a file |

### 1.2 Digests and mappings

- **Chunk digest:** [F] `blake3(chunk_bytes)` (`castore.rs:1582`, `crates/ekapkgs-nix/src/decompose.rs:83`).
- **File digest:** [F] blake3 of the whole file content, computed incrementally while chunking (`castore.rs:2683-2694`, `decompose.rs:79-99`). An empty file has digest `blake3("")` and no `file_chunks` rows (`decompose.rs:101`).
- **Directory digest:** [F] `blake3(CaDirectory.encode_to_vec())` (prost encoding) over entries in NAR order (`castore.rs:2720-2733`, `decompose.rs:148-153`). It is verified each time a directory is loaded from SQLite (`castore.rs:1554-1562`).
- **Symlinks:** [F] stored inline in the tree (`castore.rs:2712-2718`).
- **Path root:** [F] `cas_paths.root_node` holds the prost-encoded `CaNode` (`castore.rs:1988`, schema at `castore.rs:3857-3869`).
- **File to chunks:** [F] the `file_chunks(file_digest, chunk_index, chunk_digest, chunk_size)` table, primary key `(file_digest, chunk_index)`, `WITHOUT ROWID` (`castore.rs:3881-3887`).
- **Path to files:** [F] `path_files(path_hash, file_digest)`, used only by GC (`castore.rs:3892-3896`).

### 1.3 Comparison with tvix/snix castore

[I] The code never mentions tvix or snix (`git grep` finds nothing). The design is clearly similar: a blake3 Merkle tree, protobuf directories, a `ChunkMeta` name. The schema itself is shaped differently. The tvix column below reflects tvix's `castore.proto` as I remember it, not a fresh reading of current snix.

| Aspect | tvix/snix castore | ekapkgs |
|---|---|---|
| Directory layout | Three typed lists (`directories`, `files`, `symlinks`). The name is stored inside each node. | One `entries` list of `{name, CaNode}` |
| Names and targets | `bytes` | `string`. The NAR parser rejects non-UTF-8 names (`crates/ekapkgs-nix/src/nar.rs:302-304`) |
| `DirectoryNode.size` | Recursive descendant count, used for inode allocation | Count of direct entries only |
| Canonical form | Directories are validated: names sorted and unique, no `.`/`..`/`/`/NUL | Names are checked (`nar.rs:390-397`). Sorting and uniqueness are **not** checked. The writer re-sorts on output (`nar.rs:583-584`). |
| Blob identity | blake3 of the content, with optional chunking behind `BlobService.Stat` and BAO verified streaming | blake3 of the content (**the same file digest as a tvix blob**). Chunks are recorded explicitly in `file_chunks` and on the wire in `FileChunkMapping`. No BAO; chunks are checked one at a time. |
| Path metadata | A `PathInfo` proto (node, references, narinfo) | Columns in SQLite (§3.3). No `PathInfo` message. |
| Digest encoding | Raw `bytes` | `B3Digest` wrapper message |

[I] Consequence: file digests are interchangeable with tvix blob digests, but directory and root digests are not.

---

## 2. Chunking, packs, compression, on-disk layout

### 2.1 FastCDC

- [F] The crate is `fastcdc = "3"`, using the `v2020` variant. Parameters are `CHUNK_MIN` 16 KiB, `CHUNK_AVG` 64 KiB and `CHUNK_MAX` 256 KiB (`castore.rs:41-43`). The same values are duplicated, with a comment saying they "must match the server", in `decompose.rs:18-21`. Normalization is the crate default.
- [F] The server ingests a stream with `StreamCDC` (`castore.rs:2686`). The client-side and test decomposition uses the in-memory `FastCDC`. A test asserts both produce identical cut points (`castore.rs:5091`, `stream_chunking_matches_in_memory_fastcdc`).
- [I] Files are chunked independently, so there are no cross-file chunks. Any file smaller than 16 KiB is exactly one chunk. As a result, the number of chunk files on disk roughly equals the number of unique files of 1 KiB or more, about the same number of inodes as the store itself.

### 2.2 Inline/pack threshold and pack format (`crates/ekapkgs-serve/src/storage/pack.rs`)

- [F] Chunks smaller than `INLINE_THRESHOLD` = 1 KiB (`castore.rs:46`) go into append-only packs. In practice these are files under 1 KiB and some file tails.
- [F] File format (`pack.rs:7-21`, `pack.rs:30-36`): the header `EKPACK01` (8 bytes), then records of `digest[32] | len u32 LE | data`. `RECORD_OVERHEAD` is 36 bytes. Pack data is **not compressed**.
- [F] The current pack rotates at 1 GiB and is `sync_data`'d when it rotates (`pack.rs:95-106`). Each process start opens a fresh pack with id = max existing id + 1, so nothing is ever appended after a possibly torn tail (`pack.rs:58-75`).
- [F] Every read checks the stored digest, the length, and `blake3(data)`. A damaged or torn record reads as a missing chunk rather than an error (`pack.rs:147-180`).
- [F] Writers must call `PackStore::sync()` before committing any row that points into a pack (`pack.rs:86-89`). `commit_ingest` and `store_chunk` do this (`castore.rs:1429`, `castore.rs:1747`).
- [F] Packs are never rewritten. GC and concurrent duplicate appends leave dead bytes, and there is no compaction (`docs/agents/server-storage.md:30`, `docs/agents/server-storage.md:69`).

### 2.3 Chunk files and compression

- [F] Chunks of 1 KiB or more are stored at `chunks/{hex[0..4]}/{hex}.chunk` (`castore.rs:1413-1419`), which allows up to 65,536 subdirectories.
- [F] Each chunk is compressed with `zstd::bulk::compress` at `chunk_level`, default 3 (`castore.rs:56`, `castore.rs:1526-1531`), with no dictionary. If compression does not make the chunk smaller, it is stored raw and `zstd_level` is NULL (`castore.rs:1628-1637`).
- [F] Writes go to a temporary file followed by `persist` (rename), with **no fsync** (`castore.rs:1639-1641`). No `sync_all` or `sync_data` call exists for chunk files anywhere in `castore.rs`.
- [F] Reads decompress with `zstd::bulk::decompress(…, CHUNK_MAX*2)` and do **not** check blake3 for file chunks (`castore.rs:754-775`). Only pack records are verified on read.
- [F] Configuration under `[compression]` (`crates/ekapkgs-serve/src/config.rs:145-190`):

  | Key | Default | Meaning |
  |---|---|---|
  | `compress_chunks` | true | Compress chunks on disk |
  | `chunk_level` | 3 | zstd level for chunks |
  | `compress_nars` | false | Serve `.nar.zst` and advertise `Compression: zstd` |
  | `enable` | true | HTTP zstd middleware |
  | `level` | 3 | HTTP compression level |
  | `long_distance_matching` | true | LDM for NAR responses |
  | `window_log` | 0 (auto) | Capped at 25 for NARs and 23 for other responses (`crates/ekapkgs-serve/src/compression.rs:25-28`) |
  | `max_ldm_encoders` | 4 | About 40 MiB each |

- [F] The documentation says `compress_nars` makes "FileHash/FileSize reflect the compressed output" (`config.rs:170-172`). The code only rewrites the URL and the compression field (`castore.rs:2025-2030`). `file_hash` is always empty for castore narinfos (`castore.rs:2088`).
- [F] Recompression tool: `ekapkgs-serve compress-chunks <path> [-j N] [--dry-run]` (`crates/ekapkgs-serve/src/main.rs:91-106`, `main.rs:760-1015`). It is offline, refuses databases older than schema v2 (`main.rs:784`), recompresses every chunk whose `zstd_level` is not NULL and not 3, commits the DB update, and **then** renames the files (`main.rs:930-966`).
- [F] How compression evolved (from git history):
  - zstd-1 with small chunks inline in SQLite (7587d4d)
  - a zstd-9 rayon pool with zstd-1 overflow and background recompression (e9d2bf9)
  - **simplified back to a single inline zstd-3** (e8aedb5: "eliminates pool management, overflow tracking, and background recompression complexity")

  The deprecated per-level statistics fields remain in `negotiate.proto:134-137`.

### 2.4 On-disk layout (`docs/agents/server-storage.md:15-21`)

```
{root}/chunks/{hex[0..4]}/{hex}.chunk   chunks of 1 KiB or more, zstd-3 or raw
{root}/packs/pack-NNNNNN.dat            chunks under 1 KiB, raw, self-verifying records
{root}/castore.db (+ -wal, -shm)        SQLite metadata
{root}/castore.db.recover-from          present while a background copy is pending
{root}/castore.db.needs-recovery        written when quick_check finds corruption
{root}/spool/                           queued upload bodies (O_TMPFILE)
```

---

## 3. NAR round-trip

### 3.1 Decomposition (`crates/ekapkgs-nix/src/nar.rs`, `castore.rs`)

- [F] `parse_nar_stream(reader, visitor)` (`nar.rs:254-261`) is a pull parser. It calls the `NarVisitor` trait from the bottom of the tree up (`nar.rs:229-246`):
  - `regular(executable, len, &mut dyn Read)`: unread bytes are skipped, and the length is enforced (`nar.rs:355-368`)
  - `symlink(target)`
  - `directory(Vec<(name, Node)>)`
- [F] Limits and checks:
  - tokens, names and symlink targets are limited to 64 KiB (`nar.rs:221`)
  - nesting deeper than 256 is rejected (`nar.rs:225`, `nar.rs:323-326`)
  - padding must be zeros (`nar.rs:283`)
  - names that are empty, `.`, `..`, or contain `/` or NUL are rejected (`nar.rs:390-397`)
  - **sort order and duplicate names are not checked**
  - a regular file without a `contents` field is accepted (`nar.rs:371`)
- [F] The server visitor `CasIngest` (`castore.rs:2667-2745`) streams file contents through `StreamCDC` and stages each chunk with `stage_chunk` (`castore.rs:1581-1612`). That function writes the chunk to a pack or chunk file at once, outside any transaction, and records only a row in `IngestRows` (`castore.rs:2652-2664`). Memory use per upload is bounded by one chunk plus the rows.
- [F] `HashingReader` wraps the stream and computes sha256 and size (`castore.rs:2749-2784`). Bytes after the root object are read and hashed but **not stored** (`castore.rs:2472-2474`). [I] A NAR with trailing bytes therefore gets a placeholder `NarHash` that a rebuilt NAR can never match.

### 3.2 Reassembly (`write_nar_streaming`)

- [F] `write_nar_streaming(w, root, &dyn ChunkReader)` (`nar.rs:516-607`) walks the `CaNode` tree. It loads directories through the `ChunkReader` and **sorts entries by name** (`nar.rs:583-584`). It writes the length prefix from `CaFileNode.size` and then streams the chunks (`nar.rs:561-567`).
- [F] The server streams chunks one at a time through a 256 KiB `BufWriter`, optionally wrapped in a zstd encoder (`castore.rs:2387-2415`, `castore.rs:2518-2548`).
- [F] The framing writes discard I/O errors (`let _ = w.write_all`, `nar.rs:469-478`). Only errors from the chunk payload writes and the final flush are returned.

**Is the output byte-identical?** [I] Yes for canonical NARs, meaning sorted and unique entries and an explicit `contents` field, which is what Nix itself produces. Not for:

- unsorted input (it is accepted, then re-sorted on output),
- a regular file without `contents` (`contents` is always written),
- trailing bytes,
- non-UTF-8 names (rejected at ingest).

**Is the NAR hash verified?**

- Server: [F] never, neither at ingest nor when serving. When the narinfo is uploaded first, `commit_ingest` keeps its `NarHash` and does not compare it with the computed hash (`castore.rs:1725-1728`).
- Client: [F] the CAS pull computes sha256 and compares hex only when `NarHash` starts with `sha256:`. Any other prefix is accepted without a check (`cas_pull.rs:248-258`). [I] `cache push` copies `NarHash` from `nix path-info --json` (`crates/ekapkgs/src/commands/cache.rs:643-682`). Modern Nix emits SRI there (the check is skipped) and older Nix emits nix32 (the check always fails and the client falls back). The check that actually catches corruption is Nix's own `NarHash` verification during `nix copy`.

### 3.3 Where narinfo metadata is stored

[F] `cas_paths` (`castore.rs:3857-3869`):

| Column | Content |
|---|---|
| `hash` | Primary key |
| `store_path` | |
| `nar_hash` | Kept exactly as uploaded |
| `nar_size` | |
| `root_node` | Prost `CaNode` |
| `references_` | Basenames joined by spaces |
| `signatures` | Joined by newlines |
| `ca` | Empty string means none |
| `deriver` | Empty string means none |
| `added_at` | |
| `last_access` | |

- [F] `FileHash` and `FileSize` are **not stored**. URLs are synthesized as `nar/{hash}.nar` (or `.nar.zst`) (`castore.rs:2084-2100`).
- [F] Every write is an `INSERT OR REPLACE`, which also resets `last_access` (`castore.rs:2001-2018`).
- [F] Batch lookup uses `IN (…)` in batches of 500 (`castore.rs:2110-2195`).
- [F] `cache push` never sends `Deriver`: its `PathInfo` struct has no deriver field (`cache.rs:648-692`). The client-side narinfo builder doesn't write one either (`crates/ekapkgs/src/download.rs:328-363`).

### 3.4 The "NAR before narinfo" placeholder flow

[F] What `ekapkgs cache push` does for each path (`cache.rs:626-718`):

1. `HEAD {hash}.narinfo`. If it returns success, the path is skipped as `AlreadyExists` (636-640).
2. Run `nix path-info --json` (643-660).
3. Stream `nix-store --dump` to `PUT /nar/{hash}.nar` (695, `cache.rs:827-840`).
4. `PUT {hash}.narinfo` (697-712).

[F] What the server does in step 3: `commit_ingest` inserts a **placeholder** narinfo (`castore.rs:1729-1743`) with:

- `store_path: ""`
- no references, deriver, CA or signatures
- `NarHash` and `FileHash` set to `sha256:<hex>` of the uploaded bytes

Step 4 then runs `put_narinfo`, which finds the row and replaces the metadata while keeping the root node (`castore.rs:2430-2434`).

[F] The reverse order also works: a narinfo uploaded first is stored with an empty root `CaNode {node: None}` (`castore.rs:2435-2441`), and the later NAR commit keeps that narinfo (`castore.rs:1727-1728`).

[I] Failure modes in this flow:

- Between steps 3 and 4, and **permanently if step 4 fails**, `has_narinfo` returns true. Compat `GET /{hash}.narinfo` serves the placeholder with an empty `StorePath:`, and Nix rejects it.
- The push client's `HEAD` check then reports the path as already present, so re-running push never repairs it.
- The served narinfo text is cached with `max-age=86400` and in an in-process LRU of 8,192 entries that is never invalidated. The only cache operation is an insert (`crates/ekapkgs-serve/src/api/compat.rs:462`). So the placeholder text, and narinfos for paths GC has since evicted, can keep being served.
- When the narinfo arrives first, the path is advertised although `get_nar` fails ("CaNode has no node variant", `nar.rs:535`).

---

## 4. Metadata DB (SQLite, schema v2)

### 4.1 Schema (`castore.rs:3851-3903`, `SCHEMA_VERSION = 2` at `castore.rs:64`)

| Table | Key | Notes |
|---|---|---|
| `_meta(key, value)` | `key` | `schema_version`, `clean_shutdown` |
| `cas_paths` | `hash TEXT` | Rowid table, see §3.3 |
| `chunks` | `digest BLOB`, `WITHOUT ROWID` | `size`, `ref_count` (**unused**, defaults to 1), `zstd_level`, `disk_size`, `pack_id`, `pack_offset` |
| `file_chunks` | `(file_digest, chunk_index)`, `WITHOUT ROWID` | `chunk_digest`, `chunk_size` |
| `directories` | `digest BLOB` | Serialized `CaDirectory`. Never deleted. |
| `path_files` | `(path_hash, file_digest)`, `WITHOUT ROWID` | Used for GC reference checks |

[F] The GC-only indexes are `path_files(file_digest)`, `file_chunks(chunk_digest)` and `cas_paths(last_access)` (`castore.rs:3282-3285`). They are created in `open_db`, not in `create_tables`, so recovery can drop them while it copies rows and rebuild them afterwards (`castore.rs:3063-3081`, `castore.rs:3340-3372`).

### 4.2 Connections and concurrency

- **Writer:** [F] a single `Mutex<Connection>` (`castore.rs:301`). Pragmas (`castore.rs:2881-2884`): `WAL`, `synchronous=FULL`, `foreign_keys=ON`, `busy_timeout=5000`, a 64 MiB cache, `mmap_size=1 GiB`, `journal_size_limit=64 MiB`.
- **Readers:** [F] a lazily opened pool sized to the core count, clamped to 4..16 (`castore.rs:391-394`). Readers open read-only with `query_only`, a 16 MiB cache, a 1 GiB mmap and `synchronous=NORMAL` (`castore.rs:2792-2802`). `acquire_reader` takes the first free slot in pool order and blocks on slot 0 if all are busy (`castore.rs:718-726`). Readers idle for 5 minutes are closed (`castore.rs:886`, `castore.rs:253-266`).
- **In-memory helpers:**
  - [F] Chunk and path bloom filters at 0.1% false-positive rate (`castore.rs:2221`, `castore.rs:2257`). They are bypassed until the background warmup finishes (`castore.rs:2297-2329`), and an incomplete filter is never installed (`castore.rs:2203-2207`).
  - [F] A directory LRU of 4,096 entries (`castore.rs:109-151`).
  - [F] Statistics cached for 5 minutes (`castore.rs:282`).
- **Write-lock scope:** [F] only `commit_ingest`, `evict_path`, `update_access`, `store_chunk` and narinfo writes take it. Chunking, compression and network reads do not (`docs/agents/server-storage.md:67`). Narinfo PUTs are additionally bounded by a semaphore of 16 (`crates/ekapkgs-serve/src/api/upload.rs:139`).

### 4.3 WAL handling: lessons (`docs/agents/server-storage.md:47-56`, commits 9fdeb5b, c487f0c)

- [F] **WAL growth.** SQLite's automatic checkpoints are PASSIVE, so they cannot reset the WAL while readers hold snapshots. Under steady read traffic the WAL grew to "several GB".
  - Fix: `journal_size_limit` set to 64 MiB, plus `wal_checkpoint(TRUNCATE)` every 5 minutes that waits at most 250 ms for readers (`castore.rs:872-929`). It warns if the WAL exceeds 1 GiB.
  - GC also runs a PASSIVE checkpoint on every interval (`crates/ekapkgs-serve/src/gc.rs:200`).
- [F] **No checkpoint at close.** Background threads hold `Arc`s, so the backend is never dropped and SQLite never runs its close-time checkpoint. The WAL survived every restart and kept growing. The next startup had to read all of it before sending READY, ran past systemd's `TimeoutStartSec`, was killed, left the database unclean, and every restart did more work.
  - Fixes:
    - `CastoreBackend::shutdown` interrupts the integrity check and pooled readers, writes the clean flag, and runs `TRUNCATE` with up to 10 s of waiting (`castore.rs:970-1015`).
    - `checkpoint_leftover_wal` runs at startup, before any reader exists (`castore.rs:2830-2852`).
    - systemd receives `EXTEND_TIMEOUT_USEC` every 10 s until READY (`docs/agents/server-storage.md:56`).
- [F] **Startup must never scan.** Startup checks use `EXISTS` instead of `COUNT(*)` (`castore.rs:3926-3938`). The only remaining slow steps are reading a large WAL and building missing indexes, and both are logged (`docs/agents/server-storage.md:106`).

### 4.4 Clean shutdown, integrity check, recovery

- [F] `_meta.clean_shutdown` is set to 0 when the database opens (`castore.rs:3101`) and to 1 at shutdown, but only after integrity has been verified (`castore.rs:699-709`).
- [F] After an unclean shutdown, `PRAGMA quick_check` runs in the background on a read-only connection that can be interrupted, while the server keeps serving (`castore.rs:512-555`). If it finds corruption it writes `castore.db.needs-recovery` and exits with status 75 (`castore.rs:534-545`, `castore.rs:2875`).
- [F] On the next start, `open_db` sees the marker and calls `replace_with_fresh_db` (`castore.rs:3010-3019`, `castore.rs:2948-2974`), which:
  - renames the database to `*.corrupt-<ts>`,
  - creates an empty v2 database,
  - records the source in `castore.db.recover-from`,
  - copies readable rows back in a background thread with `spawn_recovery`.
- [F] The copy (`castore.rs:3374-3846`):
  - batches of 5,000 rows, `INSERT OR IGNORE`
  - gives up on a table after 100 consecutive read errors (`castore.rs:3398-3401`)
  - resumes after a restart
  - checks packed chunks before appending them again
  - runs with GC indexes dropped, a 512 MiB writer cache and `synchronous=NORMAL` (`castore.rs:3350-3356`)
  - keeps blooms bypassed so recovered rows are served at once
  - sets `path_files_ready=false`, which blocks GC
- [F] **Schema migration** uses the same path. A v1 database is brought up to the last v1 column layout, checkpointed, renamed to `*.v1-<ts>`, and copied into a fresh v2 database, with inline chunk data appended to packs (`castore.rs:3037-3055`). A database with a **newer** schema is refused (`castore.rs:3030-3036`). Offline tools call `require_current_schema` (`castore.rs:3914-3922`).
- [F] **Backfill.** If `path_files` is empty but `cas_paths` is not, a background thread fills it in batches of 1,000 by walking the trees (`castore.rs:609-692`). GC stays deferred until it finishes (`gc.rs:207-216`).

[I] For ekabuild: copying into a fresh database is a reasonable pattern for both corruption and migration, because the server stays available. It only works because the cache can be rebuilt. A daemon's ValidPaths database is authoritative and cannot be "partially populated", so it needs real migrations plus backups. The pattern does fit a *derived* chunk-index database.

---

## 5. Garbage collection

- **Access tracking.** [F] Handlers call `GcTracker::record_access`, which sends to an unbounded channel. Events are flushed every 500 events or every interval (`gc.rs:143-189`). `update_access` deduplicates and rounds timestamps down to the hour (`castore.rs:1022-1043`).
- **Trigger.** [F] Every `gc_interval_secs` (default 300) GC compares `SUM(chunks.size)` with `max_size`. That sum is **logical uncompressed bytes of unique chunks**. It excludes compression, SQLite, dead pack bytes and orphan files, and it requires a full scan of the `chunks` table (`gc.rs:202-205`, `castore.rs:1046-1052`). GC then evicts down to `target_size` (default 80% of max).
- **Policy.** [F] Pure LRU over `cas_paths ORDER BY last_access` (`castore.rs:1396-1409`, `gc.rs:224-246`). It does **not** respect Nix references, whereas the filesystem backend's `run_gc` only evicts paths that no retained path references (`gc.rs:419-524`). [I] So the CAS backend can drop a dependency and keep its dependent, leaving closures in the cache incomplete.
- **Eviction** (`evict_path`, `castore.rs:1236-1340`), all inside one write transaction:
  1. read the path's `path_files` rows
  2. delete its `cas_paths` and `path_files` rows
  3. for each file, if `NOT EXISTS path_files WHERE file_digest=?`, collect its chunks and delete its `file_chunks` rows
  4. for each collected chunk, if `NOT EXISTS file_chunks WHERE chunk_digest=?`, delete the `chunks` row and `remove_file` the chunk file
  5. commit

  [F] So references are computed by query, not counted. The `ref_count` column is dead. `directories` rows are never deleted (`castore.rs:1234-1235`). Packed chunks lose their row, but their bytes stay in the pack.
- **Race with concurrent uploads.** [F] `stage_chunk` records chunks it saw as existing in `existing_chunks`. `commit_ingest` re-checks `chunk_row_exists` inside its transaction and fails the upload if GC removed one ("retry the upload", `castore.rs:1658-1667`). Tested in `commit_fails_when_reused_chunk_was_collected` (`castore.rs:5176`). A chunk with no row is written fresh, replacing any orphan file (`castore.rs:1617-1643`, test at `castore.rs:5191`).
- **Gaps** [I], from reading the code; I did not reproduce them:
  1. *Delete-versus-rewrite race on chunk files.*
     - Upload A finds no row for chunk X and writes `chunks/X`.
     - Upload B commits a row for X.
     - GC evicts B's path, deletes the row for X and removes `chunks/X`.
     - A commits its row with `INSERT OR IGNORE`, so the row now points at a file that no longer exists.

     It needs an aggressive GC pass to evict a freshly added path, but nothing prevents it. Packs are immune because every append has its own offset.
  2. `evict_path` removes files **before** `tx.commit()` (`castore.rs:1330-1337`). If the commit fails, the rows survive and the files are gone.
  3. Orphan chunk files left by failed uploads, and chunks uploaded through `PUT /cas/chunk` that no file references (§6.6), are never swept. There is no mark/sweep over the filesystem.
  4. Dead pack bytes are never compacted, and `directories` grows without bound.
  5. The served-narinfo LRU is not invalidated on eviction (§3.4).

---

## 6. Negotiation protocol

### 6.1 `Negotiate` (gRPC, `proto/ekapkgs/v1/negotiate.proto:8-64`, server at `crates/ekapkgs-serve/src/api/negotiate.rs:29-230`)

- [F] Request fields: `want` and `have` store-path hashes (want capped at 10k, `negotiate.rs:36`), `accept_compression`, `trust_roots`, `supports_cas`, `target_hash`, `expand_closure`.
- [F] Response fields: `available: PathManifestEntry[]` (a narinfo equivalent plus delta fields, `proto/ekapkgs/v1/manifest.proto:13-37`), `unavailable`, certificate chains, a threshold policy, `download_plan`, size totals, and `ca_path_mappings` (root nodes).
- [F] `expand_closure` runs a breadth-first search over narinfo references on the server, one `get_narinfo` per path, capped at 50k paths (`negotiate.rs:781-832`).
- [F] The server **ignores** `target_hash` (critical-path prioritization), `accept_compression` and `trust_roots`. None of them are read anywhere in `crates/ekapkgs-serve`.
- [F] Every narinfo is re-signed with the server key on each request (`negotiate.rs:82-91`), and certificate signatures are added (`negotiate.rs:133-148`).
- [F] gRPC messages are capped at 64 MiB in each direction (`crates/ekapkgs-serve/src/main.rs:1318-1319`).

### 6.2 Topologically sorted download plan

- [F] `build_download_plan` (`negotiate.rs:839-917`) repeatedly gathers paths whose references are all already "resolved" into a batch. Paths left over are dumped into one final batch.
- [I] The resolved check does not skip **self-references** (`negotiate.rs:857-863`), and self-references are common in Nix. Such paths never become resolved and always end up in the final dump batch. References to paths that are neither wanted nor available have the same effect.
- [F] The ordering matters little in practice. The HTTP tier downloads batch by batch but then imports everything with **one** `nix copy` at the end (`crates/ekapkgs/src/download.rs:53-120`), and Nix imports in reference order itself.

### 6.3 `NegotiateChunks`, bloom filter and false positives

- [F] Client side (`crates/ekapkgs/src/negotiate.rs:118-164`): the client sends **every** digest in its local chunk cache. Up to 1,000 digests go as an exact list. Above that it sends a bloom filter built with `BloomFilter::new(n)`, about 9.6 bits per item and k around 7, for roughly 1% false-positive rate (`crates/ekapkgs-nix/src/bloom.rs:31-43`).
- [F] Bloom implementation: double hashing using bytes 0..8 and 8..16 of the blake3 digest, with h2 forced odd (`bloom.rs:114-119`). The server accepts filters up to 16 MiB, takes `num_hashes` from the client, and caps `have_chunks` at 500k entries and `want` and `have` at 10k each (`crates/ekapkgs-serve/src/api/negotiate.rs:243-281`).
- [F] The server walks each wanted tree (`castore.rs:818-846`, `castore.rs:1862-1965`), running one SQLite query per unique file. It returns:
  - root nodes,
  - **all** directories and **all** file-to-chunk mappings for the wanted paths, whether or not the client already has them,
  - `missing_chunks` = chunks for which `have.contains()` is false, each with URL `cas/chunk/{hex}` (`negotiate.rs:340-359`).
- [F] Concurrency is limited by a semaphore of 8 (`negotiate.rs:263`).
- [F] **False positives are not handled.** A chunk the client lacks that hits a bloom false positive is left out of `missing_chunks`. Rebuilding that path then fails with "missing chunk", and the client logs a warning and **skips the path** (`cas_pull.rs:183-191`). If at least one path was rebuilt, `cas_pull` returns `Ok(true)` and `import_with_fallback` does **not** try the next tier for the skipped paths (`prefetch.rs:173-194`). [I] Nix will later substitute those paths through the normal substituter, so it costs performance rather than correctness. Still, for a path with about 3,000 missing chunks (around 200 MB) the chance of getting through cleanly is 0.99^3000, which is about zero. Once the client cache exceeds 1,000 chunks, large paths essentially never succeed over CAS. A one-line fix would be a second request, or direct `GET /cas/chunk/{hex}` calls, for chunks that turn out to be missing.
- [F] **Path-level `have` is unused for chunks.** In `negotiate_chunks`, `req.have` only feeds the size check (`negotiate.rs:251`). The server never infers that a client holding path P already has P's chunks. That is impossible anyway, because the client's local store is not chunk-indexed.

### 6.4 Tiers and fallback (`crates/ekapkgs/src/prefetch.rs:163-219`, `docs/agents/server-storage.md:95-102`)

[F] The client tries these in order:

1. CAS chunks: the `NegotiateChunks` RPC, then one HTTP GET per missing chunk, 8 in parallel by default.
2. The `StreamNars` gRPC server stream, which sends 64 KiB `NarChunk` messages in dependency order (`proto/ekapkgs/v1/negotiate.proto:71-82`).
3. HTTP GET per NAR.

[F] Delta transfers use a zstd dictionary built from a `have` path with the same package name (`negotiate.rs:921-1110`). [I] They are probably broken on the client: `apply_delta` runs `nix-store --dump /nix/store/{base_hash}` with no name part (`download.rs:369-375`). That path does not exist on disk, so the client always falls back to the full NAR.

### 6.5 Compat layer (standard Nix binary-cache HTTP)

[F] One axum router serves both gRPC and HTTP (`main.rs:476-512`):

- `/nix-cache-info` returns `WantMassQuery: 1` and `Priority` (`compat.rs:115-122`)
- `GET /{hash}.narinfo` (plus `?json`, and `.ls` listings)
- `GET /nar/{hash}.nar[.zst]` with Range support, streamed from chunks
- `PUT` for narinfo and NAR
- `GET` and `PUT` for `/cas/chunk/{b3hex}`
- `/log`, `/serve` and `/metrics`

Narinfos are re-signed on every miss of the text cache (`compat.rs:405-416`).

### 6.6 Push side

- [F] The `PushNegotiate` RPC returns the chunks the server is missing (`negotiate.rs:534-592`), and `PUT /cas/chunk/{hex}` stores verified chunks (`crates/ekapkgs-serve/src/api/chunks.rs:36-82`).
- [F] No RPC **commits a path from a chunk tree**. `push_negotiate` ignores `root_node` and `directories`. The integration test uploads the missing chunks and **then the full NAR anyway** (`crates/ekapkgs-integration-tests/src/integration.rs:2048-2076`). The production `cache push` never calls `PushNegotiate`. It streams the whole NAR (`cache.rs:827-840`). So uploads are never deduplicated on the wire.

### 6.7 Estimated benefit over the "~3N request" narinfo protocol (`README.md:20-23`)

All of the following is [I]. The numbers are rough. Assume an N-path closure, closure depth D, round-trip time RTT, Nix defaults of `http-connections = 25` with HTTP/2 multiplexing, and ekapkgs's default `max_parallel_downloads = 8` (`crates/ekapkgs/src/config.rs:141-143`).

- **Metadata.** Nix fetches narinfos breadth-first, one level of the closure at a time, so discovery costs about D round-trips, plus N/25 for NAR requests. ekapkgs `Negotiate` costs 1 round-trip, or a few with `expand_closure`. With N=1000, D=20 and RTT=50 ms, that saves roughly 1 to 3 s. On a LAN the saving is negligible.
  - Offsetting cost: before negotiating, the client runs `partition_local`. When any path is missing, that spawns **one `nix path-info` process per path** (`crates/ekapkgs-nix/src/store.rs:89-100`). At about 10 to 30 ms per spawn, 1,000 paths cost 10 to 30 s, which can exceed the network saving.
- **Transfer.**
  - *Tier 2* is one gRPC stream: a single connection, no per-NAR request overhead, and no parallelism.
  - *Tier 1* sends **one GET per missing chunk**. 1 GiB of new data is about 16k requests, against roughly 2,000 for Nix with N=1000. With 8 in flight and 64 KiB each, throughput is capped at about 8 × 64 KiB / RTT, which is around 10 MiB/s at 50 ms. Tier 1 trades many more requests for fewer bytes, and pays off only when the local chunk cache already overlaps heavily, for example when re-pulling a slightly changed version.
  - On a *first* pull the cache is empty, so tier 1 brings no savings and the metadata adds overhead.
- **Overall.** The single-round-trip metadata phase is real. The chunk tier needs batched chunk requests (packs or multi-range) to pay off, and a "have" set that covers what is in `/nix/store`, not just what earlier CAS pulls downloaded.

---

## 7. Client side

- **`chunk_store.rs` is a local chunk cache, separate from the store.** [F] It lives at `~/.cache/ekapkgs/castore/` (`chunk_store.rs:1-31`):
  - chunks are stored raw, one file each, with no compression, no packs and no fsync (`chunk_store.rs:76-94`)
  - SQLite tables `chunks`, `file_chunks`, `directories` and `cas_paths` (`chunk_store.rs:474-499`)
  - the cache is capped at 10 GiB, evicting down to 80% (`cas_pull.rs:234-241`)
  - eviction deletes `file_chunks` rows only when the evicted path was **the last `cas_paths` row** (`chunk_store.rs:390-405`). [I] In practice chunks are almost never freed until the cache is nearly empty.
- **How `cas_pull.rs` gets paths into `/nix/store`** [F] (`cas_pull.rs:20-244`):
  1. Run `NegotiateChunks`.
  2. Index the directories and file mappings from the response.
  3. Download the missing chunks in parallel and check each one's blake3. All results are **collected into memory** before being stored (74-129).
  4. If any download fails, return and fall back to the next tier.
  5. Rebuild each NAR **fully in memory** with `write_nar_streaming` into a `Vec` (183-193), check its hash (§3.2), and write it to `tempdir/nar/…` together with a narinfo built from the `PathManifestEntry`.
  6. Run `nix copy --from file://tempdir --stdin --no-recursive` (225, `crates/ekapkgs-nix/src/store.rs:112-130`). C++ Nix then parses the narinfos, checks signatures against `trusted-public-keys`, checks `NarHash`, and imports through the daemon (AddToStoreNar, or a direct local-store add when run as root).
  7. Record the root nodes so their chunks count as "have" next time.
- **The local store is never chunked.** [F] The `/nix/store` that ekapkgs manages stays a normal store (`store optimise` simply wraps `nix store optimise`, `crates/ekapkgs/src/commands/store.rs:53-58`). Chunks exist only in the cache, so [I] data pulled through CAS sits on disk twice: in `/nix/store` and in the cache.
- **`store_path_index.rs`** [F] is unrelated to the CAS. It is a JSON map from package name to store path (saved as `store-paths.db`), used by `home`/`system` to resolve packages quickly (`crates/ekapkgs/src/store_path_index.rs:1-90`).
- **`fuse.rs`** [F] mounts a read-only `/usr/lib` containing sonames from a soname index (`docs/agents/cmd-fuse.md:21-35`):
  - on `open()` it calls `negotiate_closure` and then `import_with_fallback` to fetch the **whole package closure** into `/nix/store` (`crates/ekapkgs/src/commands/fuse.rs:298-380`)
  - a per-store-hash lock prevents duplicate downloads
  - `read()` uses `read_at` on the real `/nix/store` file (`fuse.rs:498-519`)

  It does not serve files from chunks on demand.
- **`store gc/optimize/verify`** [F] are thin wrappers around `nix-collect-garbage [-d|--delete-older-than]`, `nix store optimise` and `nix store verify [--all] [--repair] [--sigs-needed]` (`crates/ekapkgs/src/commands/store.rs:22-77`).
- **`substituter`** [F] is a local HTTP proxy implementing the binary-cache protocol for Nix. It batches narinfo queries into `Negotiate` calls (`crates/ekapkgs/src/commands/substituter.rs:1-11`). [I] For ekabuild this is the most realistic way to integrate: the daemon would substitute from ekapkgs-serve without speaking gRPC itself.

---

## 8. Nix integration

### 8.1 How ekapkgs talks to Nix

[F] Only through subprocesses. There is no worker-protocol client or server in Rust:

- `NixCommand` runs `nix ARGS` or `iets nix ARGS` (`crates/ekapkgs-nix/src/command.rs:61-76`), with `--log-format internal-json` for the build monitor (`command.rs:171`).
- **iets routing** (`docs/agents/iets.md:8-109`, `crates/ekapkgs-nix/src/iets.rs:113-133`): `eval`, `build`, `derivation show`, `search`, `print-dev-env`, `develop`, `fmt` and `flake prefetch-inputs` go to iets, but only for local flakes, without certain flags, and, for commands that build, only when the local daemon socket exists (`iets.rs:347-356`, which reads `NIX_DAEMON_SOCKET_PATH` or the default socket). iets is run as a subprocess and never linked, because the library is LGPL-2.1+ and never frees memory (`docs/agents/iets.md:4-6`).
- **Server `nix-store` backend** (`crates/ekapkgs-serve/src/storage/nix_store.rs:42-119`): runs `nix path-info --json /nix/store/{hash}` for metadata and `nix-store --dump <path>` for NARs, buffered entirely in memory. [I] It passes a hash-only path. Nix's `StorePath` parser requires `hash-name`, so lookups probably always fail. No integration test covers this backend.
- **`lease`** (CHANGELOG at 532cc424, lines 11-14): tunnels the worker protocol **unparsed**, byte for byte, over iroh QUIC streams (`crates/ekapkgs/src/commands/lease/wire.rs:1-7`). The lending machine runs `nix --extra-experimental-features "nix-command daemon-trust-override mounted-ssh-store" daemon --stdio --force-untrusted --process-ops` (`lease/grant.rs:40-75`). The borrower exposes a Unix socket that Nix uses as a `unix://` builder (`lease/connect.rs:1-5`).

### 8.2 Every place ekapkgs depends on C++ Nix behaviour

A Rust daemon or CLI has to preserve each of these.

| Dependency | Where | Notes |
|---|---|---|
| `nix path-info --json` returns a **map** keyed by path, with camelCase fields `narHash`, `narSize`, `references`, `signatures`, `ca`, `deriver`, `closureSize` (`-S`) | `ekapkgs-nix/src/store.rs:17-51`, `cache.rs:643-660`, `nix_store.rs:12-60` | The output changed from an array to a map (commit fd13936). The `narHash` format (SRI or nix32) flows into narinfos and fingerprints. |
| `nix path-info p1 p2 …` exits non-zero if **any** path is missing | `ekapkgs-nix/src/store.rs:60-103` | Used to split paths into have and want |
| `nix-store --dump <path>` produces a canonical NAR on stdout | `cache.rs:839`, `nix_store.rs:109`, `download.rs:371` | Push, server backend, delta base |
| `nix copy --from file://DIR --stdin --no-recursive` | `ekapkgs-nix/src/store.rs:112-130` | Relies on Nix reading a local binary cache (`nix-cache-info`, `*.narinfo`, `nar/…`), narinfo parsing, signature policy (`require-sigs`, `trusted-public-keys`), `NarHash`/`NarSize` checks, and the daemon's AddToStoreNar |
| The narinfo text format, and Nix accepting SRI, `sha256:hex` and nix32 hashes | `storage/mod.rs:24-105`, `download.rs:328-363` | Narinfos written for import omit `Deriver`, and omit `FileHash` when empty |
| Signature fingerprint `1;path;sha256:<nix32>;narSize;sorted,full,refs` | `crates/ekapkgs-serve/src/signing.rs:51-74` | |
| `nix daemon --stdio --force-untrusted --process-ops`, the `daemon-trust-override` and `mounted-ssh-store` features, `unix://` builders | `lease/grant.rs:40-75` | A Rust daemon needs `--stdio`, a forced-untrusted mode, and process-ops semantics |
| Location of the daemon socket | `iets.rs:347-356` | `NIX_DAEMON_SOCKET_PATH` or `$NIX_STATE_DIR/daemon-socket/socket` |
| `--log-format internal-json` `@nix` records | `command.rs:163-171`, `docs/agents/iets.md:15-17` | Drives `BuildMonitor` |
| `nix-collect-garbage`, `nix store optimise`, `nix store verify` | `commands/store.rs` | |
| Evaluation, flakes, profiles, `nix-prefetch-url`, `nix hash to-sri`, `nix-locate` | various | Not storage-related |

---

## 9. Signing

- **Standard Nix signatures.** [F] `NarInfoSigner` loads a `name:base64(secret)` key, signs the canonical fingerprint, and **replaces** any earlier signature under the same key name (`crates/ekapkgs-serve/src/signing.rs:9-103`). `normalize_hash` turns SRI, hex, base64 or nix32 into `algo:nix32` (`signing.rs:112-163`). Narinfos are signed when pushed (`crates/ekapkgs-serve/src/api/upload.rs:118-126`) and re-signed whenever served (compat and `Negotiate`). [I] The server therefore signs (store path, narHash, refs) triples that a token holder supplied and that it never checked against the stored NAR (§3.2).
- **Certificate scheme.** [F] Messages are defined in `proto/ekapkgs/v1/signing.proto:4-52` and verification in `crates/ekapkgs-protocol/src/signing.rs`:
  - a CA ed25519 key signs a `SigningCertificate` (name, 32-byte pubkey, `not_before`/`not_after`, issuer); the signed payload is `name || pk || nb LE || na LE || issuer` (`signing.rs:44-53`)
  - `verify_chain` checks the issuer against trusted roots, the validity window and the issuer signature. `intermediates` are ignored (56-116).
  - `verify_threshold` requires k distinct authorized certificates (145-196)
  - the server attaches `cert_signatures` and the chains to `Negotiate` responses (`crates/ekapkgs-serve/src/api/negotiate.rs:122-162`)
  - CLI commands: `generate-ca` and `issue-cert` (`main.rs:592-680`)
- **Key rotation and Nix compatibility.** [F] Rotation is supposed to work by trusting the CA and swapping short-lived certificates without changing client configuration (`docs/agents/protocol.md:15`). Nix knows nothing about certificates, so plain `Sig:` lines are always produced as well. [F] The ekapkgs client **never verifies** certificates and always sends an empty `trust_roots` (`crates/ekapkgs/src/negotiate.rs:35,77,103`). Real trust rests on Nix's `trusted-public-keys` during `nix copy`. [I] The certificate payload has no length prefixes and no domain-separation string. That is minor because the 32-byte key has a fixed size, but worth fixing if the scheme is reused.

---

## 10. Lessons and gaps

### 10.1 Problems already hit and fixed (CHANGELOG at 532cc424 lines 116-145, commit messages, `docs/agents/server-storage.md`)

| Problem | Fix | Relevance to a daemon-local block store [I] |
|---|---|---|
| WAL grew to several GB because readers block PASSIVE checkpoints | `journal_size_limit`, a TRUNCATE every 5 minutes with a 250 ms wait, closing idle readers (c487f0c) | **High.** The daemon database has the same reader/writer mix. |
| No checkpoint at close (Arcs keep the backend alive), so the WAL kept growing and slow starts tripped the systemd timeout | Explicit `shutdown()` checkpoint, a startup checkpoint before readers exist, `EXTEND_TIMEOUT_USEC` (9fdeb5b) | **High** |
| Startup scans (`quick_check`, `COUNT(*)`, eager connection pool, index builds) were killed by systemd | A clean-shutdown flag, background `quick_check`, `EXISTS`, lazy readers, logging every step (ce99795, e3ee8c2) | **High** |
| Corrupt database | Exit status 75, move the file aside, copy salvageable rows into a fresh database in the background and resume after restarts (fcca00d, c487f0c) | Medium. Fine for a derived index, not for ValidPaths. |
| Small chunk data stored in SQLite dominated the database | Move it to self-verifying packs; `WITHOUT ROWID` (c487f0c) | **High.** Keep blobs out of SQLite. |
| Directory blobs stored as files under `dirs/` | Move them into SQLite (9dacfd4, `castore.rs:3994-4028`) | Medium |
| GC walked every tree to find references | A `path_files` reverse index with background backfill, GC held off until it is ready (ab72e6c, ce99795) | **High** |
| Uploads held whole NARs, peak RSS 10.4 GiB | Streaming ingest with rows staged until one short commit; RSS fell to 84 MiB (96fee3b) | **High.** AddToStoreNar must stream the same way. |
| glibc malloc kept freed upload buffers (14 GiB in production) | jemalloc with background purge threads | Medium |
| Per-connection page caches and mmaps inflated RSS | 16 MiB reader caches, count mapped pages as Pss | Low or medium |
| Compression complexity (zstd-9 pool, overflow, recompression) | Back to a single zstd-3 inline (e8aedb5) | **High.** Start simple. |
| Queued uploads left unread, the client TCP window closed, `TCP_USER_TIMEOUT` dropped the connection | Spool queued bodies to `O_TMPFILE`, a separate upload timeout, client retries (08bc6f5) | Medium. This is about backpressure on daemon connections. |
| Narinfo PUT answered 408 although the write later succeeded | Uploads get their own timeout, and the logs say a write in progress still completes | Medium. Timeouts must not misreport the outcome. |
| `nix path-info --json` changed from an array to a map; `nix copy` rejected narinfos without FileHash | Updated parsing and added FileHash (fd13936) | A sign of how fragile CLI scraping is |

### 10.2 Open gaps found in the code (not documented as known)

1. The server never checks the NAR against narinfo `NarHash`. The client check only understands `sha256:<hex>` (§3.2).
2. Placeholder or narinfo-only rows are served as valid narinfos. Push never repairs them, and the narinfo LRU is never invalidated (§3.4).
3. Chunk files are not fsynced before the rows pointing at them commit, even with `synchronous=FULL` (§2.3).
4. GC can race a re-write of the same chunk file. It removes files before commit, never sweeps orphans or `directories`, and never compacts packs (§5).
5. CAS GC is LRU and ignores closures. Its size trigger uses logical bytes, not bytes on disk (§5).
6. Bloom false positives silently drop chunks with no repair, and partial success hides the skipped paths (§6.3).
7. The download plan mishandles self-references. `target_hash`, `accept_compression` and `trust_roots` are ignored (§6.1-6.2).
8. Non-UTF-8 names and targets cannot be ingested. Unsorted or duplicate entries are accepted and change on round-trip (§1.3, §3.2).
9. The client cache duplicates data already in `/nix/store`, never compresses, effectively never evicts, and buffers whole NARs and all downloaded chunks in RAM (§7).
10. Upload-side deduplication (PushNegotiate plus chunk PUT) is incomplete: no commit-from-tree step exists (§6.6).
11. Delta base lookup and the `nix-store` backend use hash-only `/nix/store/{hash}` paths and probably fail (§6.4, §8.1).
12. The Quint specs (`spec/ekapkgs.qnt`, 3,480 lines; `spec/ekapkgs_crash.qnt`, 790 lines) model **CLI state**: generations, rollback, profiles, manifests, and `flake update-diff` crash safety (`spec/ekapkgs_crash.qnt:1-10`). The CAS appears only as abstract sets (`casChunks`, `remoteCasChunks`, `spec/ekapkgs.qnt:202-206`) that `cachePull` unions into (`spec/ekapkgs.qnt:524-566`). No invariant covers chunk-store integrity, GC safety, WAL handling, or ingest/GC races. The invariants (`spec/ekapkgs.qnt:2041-2138`, `safetyInvariant` at 2422) concern generations and profile paths being present in the store.

---

## 11. Fit assessment for ekabuild

### 11.1 Can be reused almost directly (license permitting)

- **`crates/ekapkgs-nix/src/nar.rs` streaming parser and visitor** (about 400 lines). The `NarVisitor` trait plus `parse_nar_stream` is a good fit for a daemon's AddToStoreNar or ingest path. It needs: byte names, checks for sorted and unique entries, error propagation in the writer, and rejection (or preservation) of trailing data. An existing Rust NAR crate may be an alternative.
- **`crates/ekapkgs-serve/src/storage/pack.rs`** (about 300 lines). A small, correct, self-verifying append-only pack design. Its rule of a new pack on every start is a neat way to tolerate torn tails. It needs compaction and possibly compression.
- **`crates/ekapkgs-serve/src/signing.rs` `fingerprint` / `normalize_hash` / `nix32_encode`.** Directly useful for verifying narinfo and path-info signatures in the daemon.
- **`crates/ekapkgs-nix/src/bloom.rs`.** Trivial. Use it only for advisory, non-correctness filters.
- **The SQLite operations playbook in `castore.rs`:** the WAL management functions, the shutdown and startup checkpoints, the background `quick_check`, the `WITHOUT ROWID` choices, and the reader pool. This is a pattern to copy rather than code to import.

### 11.2 Can be adapted

- **`proto/ekapkgs/v1/castore.proto`** as a starting point for ekabuild's own Merkle schema. Change names and targets to `bytes`, define canonical validation, decide what `size` means, and consider BAO or verified streaming. Keeping `file digest = blake3(content)` preserves compatibility with tvix and snix blob digests.
- **The `negotiate.proto` `Negotiate` RPC shape** (want/have to manifest plus plan), for a substitution side channel between ekabuild daemons and an ekapkgs-serve. The `substituter` proxy approach (§7) lets Nix and ekabuild use it without any change to the worker protocol.
- **The ingest structure:** stage data outside the transaction, commit rows in one short transaction, re-validate reused chunks at commit. Add fsync, or packs for everything, and a GC epoch or lease so that freshly staged chunks cannot be collected.

### 11.3 Learn from it, don't reuse it

- **`castore.rs` as a whole** (5.2k lines). It is tightly bound to the cache server: LRU GC, placeholder narinfos, re-signing, recovery by row copy.
- **The client `chunk_store.rs` and `cas_pull.rs`.** A duplicate cache beside an unchunked store is exactly what ekabuild wants to avoid.
- **The chunk-level `NegotiateChunks` protocol.** It is lossy without a repair step and sends one GET per chunk. A daemon-local block store could advertise its real chunk inventory (all of `/nix/store`) or reconcile sets, and fetch packed ranges.

### 11.4 Design implications of a daemon-local block store (my synthesis) [I]

1. ekapkgs keeps two stores: the store Nix sees (plain files) and the CAS (on a server or in a client cache). ekabuild wants one store. It must decide how to present `/nix/store` (a materialized copy with chunks as the backing for dedup and NAR serving, or a FUSE/composefs/erofs view). ekapkgs has nothing on this point.
2. The daemon already holds the authoritative `narHash` and `narSize` for every valid path. Verify on ingest, then trust or spot-check rebuilt NARs for `NarFromPath` and `nix-store --dump`. ekapkgs never closes this loop on the server.
3. Daemon GC is driven by roots. Reuse the `path_files`-style reverse index for "which files or chunks does this path pin". Then choose either refcounts with crash-safe epochs or a mark/sweep that also covers orphan files and packs, and plan pack compaction from the start.
4. ekapkgs depends on C++ Nix only through stable CLI and protocol surfaces (§8.2). If ekabuild's daemon is a drop-in for `nix-daemon` (socket protocol, AddToStoreNar, `--stdio`, untrusted mode), ekapkgs keeps working unchanged. Its `nix copy --from file://` import path is a convenient end-to-end test of that.

### 11.5 Licensing

- [F] `Cargo.toml` sets `[workspace.package] license = "MPL-2.0"`, and `docs/agents/project-structure.md` also says MPL-2.0.
- [F] Member crates do not declare `license.workspace = true` (their `Cargo.toml` files have no `license` key), and the tree contains no LICENSE or COPYING file (checked with `git ls-tree -r` at 532cc424).
- [F] Commits are authored by "Jonathan Ringer".
- [I] MPL-2.0 is file-level copyleft: copied files must stay MPL, while new files in ekabuild can use any license. Because no license text ships with the code, get explicit confirmation or an added LICENSE file from the copyright holder before copying code, or before relicensing if the owners are the same.
