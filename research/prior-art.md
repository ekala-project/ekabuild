# Prior art: Rust Nix daemons and chunked/block CAS for Nix stores

_Research date: 2026-12-21. Scope: prior art relevant to ekabuild, a Rust rewrite of `nix-daemon` with a block/chunk content-addressed local store. casita and ekapkgs-cli are covered in separate reports and are deliberately not analysed here._

Conventions:
- **[inference]** marks my own conclusions or extrapolations that no source states directly.
- **[unverified]** marks claims I could not check against code or primary docs.
- Code facts come from shallow clones under `/tmp/ekabuild-src/prior-art/{snix,attic,harmonia}`. The clone heads were snix `a05e4a25` (2026-12-16), attic `7a19204d` (2026-07-06) and harmonia `f97ec1c2` (2026-12-20). Everything else comes from `gh` metadata, crates.io, or project docs and blogs listed in [Sources](#sources).

---

## Key takeaways for ekabuild

1. **No Rust project is yet a complete drop-in `nix-daemon` with builds plus a local `/nix/store` and GC.** The nearest pieces are scattered:
   - **harmonia** (MIT): a full protocol client, a server framework, a Nix-schema SQLite DB crate, and a Nix-compatible GC. Its daemon implements only 5 read operations.
   - **snix** (GPL-3.0): a castore-backed daemon that ingests and serves NARs. `BuildPaths` is a no-op, `BuildDerivation` and `QueryMissing` are unimplemented, `AddToStore` (op 7) is missing, and there is no GC.
   - So ekabuild would be the first to combine a worker-protocol server, a builder, GC and CAS storage in one Rust daemon **[inference]**.
2. **Most reusable code for the protocol and legacy store is harmonia's crate family**, licensed MIT (`harmonia-protocol` is `EUPL-1.2 OR MIT`):
   - `harmonia-protocol`: wire types, handshake, framed streams, a server dispatch loop for all ops, and a client with ~32 ops. Minimum protocol 1.37, i.e. Nix ≥ 2.24.
   - `harmonia-store-db`: rusqlite, exact `db.sqlite` schema, read and write.
   - `harmonia-store-gc`: honours `gc.lock`, temp roots and `gc-socket`, and is safe next to a running `nix-daemon`.
   - Also `harmonia-file-nar`, `-store-path`, `-store-derivation`, `-store-ref-scan`, `-utils-signature`.
   - Caveat: none of these are published on crates.io, so they are git dependencies only.
3. **snix's `castore` is the best-developed design for per-file CAS of Nix store objects, but treat it as design input rather than a dependency.** The data model:
   - BLAKE3 Merkle `Directory` protobuf messages; files are addressed by the BLAKE3 of their raw contents.
   - Since the 2026 Blob/Chunk split, each file blob is FastCDC-chunked (avg 256 KiB, min 128 KiB, max 512 KiB). `BlobMeta` lists the chunk digests and each chunk is stored zstd-compressed.
   - The NAR SHA-256 and size are computed once at ingest and stored in `PathInfo`. NARs are re-rendered on demand by a seekable renderer.
   - Licensing: the crates are GPL-3.0, the protos are MIT, and `castore.proto` is `OSL-3.0 OR MIT OR Apache-2.0`. ekabuild can **adopt the wire/data formats** without GPL obligations, but cannot reuse the code without them.
4. **Two chunking schools exist, and the trade-off is real.**
   - *Whole-NAR CDC* (attic 64/128/256 KiB; ncps 16/64/256 KiB; nix-casync and spongix via desync): simple, ignores file boundaries, and keeps reassembly cheap for HTTP caches.
   - *Per-file plus CDC within files* (snix): gives file-level identity. That enables FUSE/composefs materialisation, partial substitution and page-cache sharing.
   - For a **local daemon that must present `/nix/store`**, per-file identity is close to mandatory. Use CDC only inside large files, for transfer and storage dedup **[inference]**.
5. **Reported dedup numbers are modest on caches but large on long-lived multi-version stores.**
   - ncps: −22% on 60k NARs.
   - edef/flokli on cache.nixos.org: about −25% for dedup plus zstd in a first attempt.
   - attic: 5 Zoom rebuilds went from 800 MiB to 210 MiB.
   - Replit with tvix-store: 6 TB down to 1.2 TB.
   - The biggest remaining loss is files that differ only in embedded store-path hashes. Store-path masking or reference stripping is discussed (snix #241, attic #5) but implemented nowhere.
6. **Lix is not rewriting the daemon in Rust. It is replacing the *protocol*.**
   - Cap'n Proto RPC over KJ, shipped as the experimental `rpc-sockets` feature in 2.96. Lix plans to "remove support for the legacy protocols" once RPC stabilises.
   - Lix 2.94 already dropped daemon protocols older than Lix 2.18. It also removed CA, impure and dynamic derivations and `fetchClosure`.
   - Lix adds Rust incrementally via zngur.
   - Consequence: **Lix clients may stop speaking the classic worker protocol to the daemon in the medium term**. ekabuild must decide whether to support Lix-RPC or only CppNix clients **[inference]**.
7. **The best Linux mechanisms for presenting a deduplicated store at near-native speed are kernel-level rather than FUSE data paths.**
   - **composefs**: an EROFS metadata image plus overlayfs data-only lowers, with fs-verity on a content-addressed object directory. It gives shared page cache and native read speed, and is used by OSTree, bootc and podman. There is a Rust crate (`composefs-rs`, MIT/Apache).
   - **EROFS**: chunk-based files, `device=` blobs, file-backed mounts, and new `inode_share` page-cache sharing.
   - **FUSE passthrough** (Linux ≥ 6.9): reads go directly to a backing file, but the server must be privileged.
   - **Reflinks** (XFS, btrfs, ZFS block cloning): file-level dedup inside a real `/nix/store`.
   - FUSE with userspace data reads (what snix/Replit use) works but is measurably slower. Replit says caching "mostly mitigates" this.
8. **Pragmatic layering seen in the wild** is Nix's experimental `local-overlay` store: a read-only CAS-backed lower layer (snix FUSE mount plus snix nix-daemon) under a writable upper `/nix/store`. It suggests a migration path where ekabuild serves the CAS as a lower layer before owning the whole store **[inference]**.
9. **Tooling worth borrowing for development**:
   - `numtide/nix-wire` (MIT): record, replay, decode and script worker-protocol sessions. Ideal for conformance testing against CppNix.
   - Tweag `nix-remote` (MIT): a serde-declarative protocol with a byte-exact round-trip proxy.
   - snix's daemon-protocol docs on snix.dev: the best written spec of the worker protocol.
10. **Pitfalls others hit**:
    - gRPC 4 MiB message limits on huge directories (snix #235).
    - Chunk/NAR refcount rows stuck in "pending" or with permanently non-zero `holders_count`, and GC wedging on missing chunks (attic #64, #66, #361).
    - Many small chunk reads on high-latency backends (ncps recommends whole-file serving there).
    - The BlobService abstraction had to be split into BlobStore and ChunkStore after the fact (snix, ~80 changes).
    - Changing chunk parameters destroys dedup continuity, as the attic docs warn.
    - eBPF uprobes corrupt mmap-served NARs, so read with `read()` rather than `mmap` (harmonia 3.2).

---

## Comparison table

| Project | Lang | Licence | Worker protocol | Chunking scheme | Hash | Storage backend | Materialisation | Maturity / last activity |
|---|---|---|---|---|---|---|---|---|
| **snix** (castore/store/nix-daemon/build) | Rust | GPL-3.0; protos MIT | **Server** (subset, v1.37; ≥1.10 accepted) via `nix-compat` | Per-file; FastCDC inside files (avg 256 KiB); small files are one chunk | BLAKE3 (blobs, chunks, dirs); SHA-256 NAR hash stored | Chunks: object_store (file/S3/GCS/…) zstd per chunk. BlobMeta: object_store. Dirs: redb/object_store/bigtable. PathInfo: redb/bigtable/nix-http/grpc. Composable cache/priority/race tiers | FUSE, virtiofs, or bwrap/OCI inputs via FUSE; local-overlay lower | Active (2026-12-16); alpha/beta; Replit uses the tvix predecessor in production |
| **tvix** (TVL depot) | Rust | GPL-3.0 [unverified] | (store parts moved to snix) | — | — | `simstore` only | — | Eval-focused; mirror pushed 2026-12-08 |
| **Lix** | C++ (+Rust via zngur) | LGPL-2.1 [unverified] | Classic protocol (≥ Lix 2.18 era) plus experimental Cap'n Proto `rpc-sockets` | None (NAR / hardlink optimise as Nix) | SHA-256 | SQLite + `/nix/store` | Real FS | 2.96 (2026-10-13), active |
| **attic** | Rust | Apache-2.0 | None (client links libnixstore via `cxx`) | FastCDC over whole uncompressed NAR; 64/128/256 KiB; NARs < 128 KiB not chunked | SHA-256 (uncompressed chunk, NAR) | S3 or local; SQLite/PostgreSQL (sea-orm) | Server reassembles NAR over HTTP | Widely used; "early prototype" disclaimer; last commit 2026-07 |
| **harmonia** | Rust | MIT (`harmonia-protocol`: EUPL-1.2 OR MIT) | Client (~32 ops) + server framework; `harmonia-daemon` implements 5 read ops; min 1.37 | None | SHA-256 | Real `/nix/store` + reads `db.sqlite` directly | Real FS (serves NARs over HTTP) | v3.3.0 (2026-09), very active |
| **gorgon `nix-daemon` crate** | Rust | [unverified] | Client + `DaemonProtocolAdapter` server; protocol 1.35 (Nix 2.15+) | — | — | — | — | 0.1.1 (2024-07); fork mibmo/nix-daemon 2026-01 |
| **Tweag `nix-remote`** | Rust | MIT | Both ends, serde-declarative; protocol 34 only | — | — | — | — | Learning project; last push 2025-07 |
| **numtide `nix-wire`** | Rust | MIT | Recorder, decoder, replay, scripting | — | — | — | — | Active (2026-12-21) |
| **numtide `iets`** | Rust | LGPL-2.1 | Client only (daemon, ssh-ng, grpc) | — | — | No local store | — | Active, 347★ |
| **sui / sui-daemon** (pleme-io) | Rust | MIT | Claims a worker-protocol server [unverified] | — | — | SeaORM/SQLite | — | 2★, bold claims; treat with caution |
| **medium** (manic-systems) | Rust | EUPL-1.2 | "Server and client" per crates.io [unverified] | — | — | — | — | 0.1.0 (2026-12-16); repo URL 404 |
| **noxi-daemon**; **sirius** | Rust | GPL-3.0; MIT | Server attempts | — | — | — | — | Hobby / stale (sirius last pushed 2022) |
| **determinate-nixd** | Rust? [unverified] | Proprietary binary [unverified] | None: wraps and supervises upstream `nix-daemon` | — | — | — | — | Commercial, active |
| **nix-grpc-store** (Mic92) | C++ plugin | MIT | Tunnels the daemon protocol over gRPC + batched RPCs | zstd stream across NAR batches | — | Remote nix-daemon | — | "Stable" (2026) |
| **nix-casync** | Go | — | No (HTTP cache) | casync/desync rolling hash on whole NAR | SHA-512/256 (desync default) [unverified] | caibx index + zstd chunk store | NAR reassembly | Archived 2023 |
| **spongix** (IOHK) | Go | Apache-2.0 | No | desync on NAR | as desync | S3/local | NAR reassembly | Maintained-ish (2026-06) |
| **ncps** | Go | MIT | No (proxy cache) | Experimental CDC on decompressed NAR; 16/64/256 KiB; zstd per chunk | BLAKE3 (chunks) | Local/S3; SQLite/PG/MySQL | NAR reassembly | Active (v0.9+) |
| **nix-serve-ng** | Haskell | BSD-ish | No (links libstore) | — | — | Real store | — | Maintained (2026-04) |
| **nix-snapshotter** | Go | MIT | No (uses nix CLI) | — | — | Host `/nix/store` | Bind-mount store paths into containerd rootfs | Active (2026-02) |
| **composefs / composefs-rs** | C / Rust | Apache/GPL / MIT-or-Apache | — | Per-file (no chunking) | fs-verity SHA-256 Merkle | Object dir on ext4/xfs/btrfs | EROFS metadata + overlayfs redirect; shared page cache | Production (OSTree/bootc/podman) |
| **EROFS** | Kernel C | GPL-2.0 | — | Fixed-size chunk-based files (5.15+); compressed-extent dedup | Optional fingerprint xattr | Image + `device=` blobs; file-backed | Native kernel FS; `inode_share` page-cache sharing | Mainline |
| **Cachix Rust crates** (`nix-archive`, `nix-narinfo`, `nix-derivation`) | Rust | Apache-2.0 | — | — | SHA-256 NAR, git hashing | — | — | Published 2026 |

---

## 1. snix (and tvix)

**Links:** canonical https://git.snix.dev/snix/snix (Forgejo, Gerrit at cl.snix.dev), site https://snix.dev. Predecessor tvix lives at https://code.tvl.fyi/tree/tvix, mirrored at github.com/tvlfyi/tvix.

**Licence:**
- All crates are GPL-3.0-only (`snix/LICENSE`, crates.io placeholders `snix-castore`/`nix-compat` 0.0.0-pre).
- Protobuf definitions are MIT so that third parties can implement the protocols freely.
- `castore.proto` carries `SPDX: OSL-3.0 OR MIT OR Apache-2.0`.
- Crates are **not published** on crates.io beyond name reservations (2025-03-16), so consumption means git dependencies.

**Activity and maturity:**
- Very active. The last commit was 2026-12-16 and the latest status post is dated 2026-11-30.
- Funded by NLnet (NGI0 Core "Snix-Store_Builder"). Secunet sponsored the binary-cache work.
- Self-described as not production-stable. APIs and the composition config are "subject to larger, breaking and unannounced changes".
- Deployed for their own CI cache (`cache.snix.dev`) and a fetch-through mirror of cache.nixos.org (`nixos.snix.store`).

**History:**
- Snix was announced on 2025-03-16 as a community fork of tvix, after friction over TVL monorepo workflows.
- The current tvix tree at TVL contains only `eval`, `glue`, `nix-compat`, `serde`, `cli` and a `simstore`. The castore, store and build components now live **only in snix** (from the tvlfyi/tvix top-level listing).

### 1.1 castore: data model

Source: `snix/castore/protos/castore.proto`.

- `Directory { repeated DirectoryEntry directories; repeated FileEntry files; repeated SymlinkEntry symlinks }`.
  - Names are unique across all three lists and sorted lexicographically.
- `DirectoryEntry { name, digest (BLAKE3 of the child Directory's canonical protobuf), size }`.
  - `size` counts child elements recursively and is used for inode numbering.
- `FileEntry { name, digest (BLAKE3 of raw file contents), size, executable }`.
- `SymlinkEntry { name, target }`.
- **No permissions, owners, mtimes or xattrs.** This matches the NAR model.
- "Why not git?" (`web/.../castore/why-not-git.md`): git's tree format is fragile binary, SHA-1 based, and its blob hash includes a `blob <len>\0` header. BLAKE3 of raw bytes lets other networks (iroh/IPFS) fetch by the same key, and BLAKE3/bao allows verified streaming.

### 1.2 castore: BlobStore, ChunkStore and chunking (implemented)

The 2026 "Blob/ChunkService split" took about 80 changes. The issue text was:

> previously calling `.chunks()` unnecessarily often … `open_read()` handing out an `AsyncRead` … doesn't compose well.

The resulting layers:
- **`ChunkStore`** (`rpc_chunkstore.proto`): `StatChunk`, `GetChunk` (streamed), `PutChunk` (streamed; the server returns the BLAKE3).
  - Backends: memory, object_store, grpc, plus `cache`/`priority`/`race` combinators.
  - `ObjectStoreChunkStore` writes each chunk **zstd-compressed** at `chunks/b3/<first-2-bytes-hex>/<digest-hex>` (`chunkstore/object_store.rs`).
- **`BlobStore`** (`rpc_blobstore.proto`): `StatBlob`, `GetBlob` and `PutBlob` operate on `BlobMeta { repeated ChunkMeta { digest, size } }`, keyed by the BLAKE3 of the **whole blob**.
  - Backends: memory, object_store, grpc, plus combinators.
  - A redb blobstore backend is still open (#250).
- **`ChunkingBlobEngine`** (`blob_engine/chunking/mod.rs`) composes the two:
  - **Write path:** `fastcdc::v2020::AsyncStreamCDC(min=avg/2, avg=256 KiB, max=avg*2)`, upload concurrency 32, while hashing the whole blob with BLAKE3 in parallel (`blobstore/blob_writer.rs`).
  - **Read path:** if `size_hint < avg/2`, it first tries `chunk_store.get(blob_digest)`. A small blob is a single chunk whose digest equals the blob digest. Otherwise it fetches `BlobMeta` and streams chunks with fetch concurrency 32.
- **Verified streaming:** the docs describe BLAKE3/bao "logical 1 KiB blocks vs physical chunks" with `bao_shift`. The protocol doc says the bao format is "still a bit in flux", so it is **not implemented**. Today each chunk is verified by its own BLAKE3, and the whole blob only after full read **[inference from code]**.
- **Open issues relevant to ekabuild:**
  - #247: readahead and bytes-in-flight control.
  - #238: concurrent blob ingestion during filesystem import.
  - #241: mask store paths to increase dedup (idea only).
  - #235: Directories larger than the gRPC 4 MiB message limit fail.
  - #243: whether the DirectoryService/PathInfoService abstractions are worth it.

### 1.3 castore: DirectoryService

- Backends: `redb` (local default `/var/lib/snix-castore/directories.redb`), `objectstore`, `bigtable` (feature-gated), `grpc`, and the cache/priority/race combinators.
- The older `sled` backends are gone (no references in the tree).
- Directory graphs are validated for order: `order_validator.rs` and `directory_graph.rs` enforce leaves-to-root upload and root-to-leaves download.
- Local defaults for `snix store daemon` (`castore/src/utils.rs`, `store/src/utils.rs`):
  - blobs and chunks: `objectstore+file:/var/lib/snix-castore/blobs`
  - directories: `redb:/var/lib/snix-castore/directories.redb`
  - pathinfo: `redb:/var/lib/snix-store/pathinfo.redb`

### 1.4 store: PathInfoService, NAR handling and nar-bridge

- `PathInfo { Entry root node; references; NARInfo { nar_size, nar_sha256, signatures, reference_names, deriver, ca } }` (`store/protos/pathinfo.proto`).
  - The PathInfoService RPC is `Get(by_output_hash)`, `Put`, `CalculateNAR(Entry)` and `List`.
- Backends: `redb`, `bigtable`, `grpc`, `lru`, `nix` (Nix HTTP binary cache as a source, "castore-infused"), and `keyfile-signing` (a signing wrapper), plus combinators.
- **NAR ingestion:** NAR bytes are parsed by `nix_compat::nar::reader` and streamed into the BlobEngine and DirectoryService. SHA-256 and size are computed in the same pass (`ingest_nar_and_hash`). The NAR hash and size are then **persisted in PathInfo** and never recomputed on reads.
- **`NarCalculationService`** handles locally produced trees such as build outputs and imports. It renders the NAR into a SHA-256 sink (`nar/narcalculationservice/mod.rs`).
- **NAR rendering:**
  - `simple` renderer.
  - **`seekable`** renderer: prefetches the directory closure and precomputes the literal NAR framing as "segments", with file contents as holes that reference BLAKE3 blobs. This enables HTTP range requests on NARs without storing them.
- **nar-bridge:** an HTTP binary-cache front end (axum) over PathInfo, castore and the NAR renderer. It supports both upload (PUT NAR/narinfo) and download.
- **"Snix-flavoured binary cache protocol":** a narinfo `URL: nar/snix-castore/<urlsafe-b64 protobuf root node>?narsize=N` with `Compression: none` (content-negotiated compression on the wire).
  - Stock Nix still works.
  - Snix-aware clients skip the NAR and fetch only missing castore nodes, then verify by recomputing the NAR hash locally.
  - Lazy or partial substitution would need a new signature scheme over the root node, which they declare out of scope.

### 1.5 FUSE and virtiofs mount

- `castore/src/fs/{fuse,virtiofs.rs,inodes.rs,inode_tracker.rs}` provide a read-only `SnixStoreFs` built on **fuse-backend-rs** (from the Cloud Hypervisor/Nydus ecosystem), plus a vhost-user **virtiofs** daemon.
- **Inode dedup:** "Things pointing to the same contents get the same inodes": identical files, directories and symlinks share inode numbers store-wide. This gives page-cache sharing within the mount for identical files.
- `attr_timeout` and `entry_timeout` are `Duration::MAX`, which is safe because the content is immutable.
- No FUSE passthrough. All data flows through userspace `BlobReader`, which decompresses zstd chunks. There is no `--list-root` by default because `/nix/store` is huge.
- **Replit production use (tvix-store, 2025-03-06):**
  - A per-container persistent Nix store disk was replaced by `tvix-store mount` (FUSE) on the container-manager VM.
  - Size went from **6 TB to 1.2 TB**. The post claims a "90%" cost reduction and also mentions an earlier 20 TB figure, which is inconsistent.
  - "File operations through the FUSE filesystem are slower … basic FUSE caching mostly mitigates this issue."

### 1.6 nix-compat crate

Path: `snix/nix-compat`. It has no I/O-heavy dependencies beyond tokio and is feature-gated. Modules:
- `nar` (sync and async reader and writer)
- `narinfo` (parse, render, signatures, fingerprint)
- `store_path` (nixbase32, validation, `build_ca_path`, `build_output_path`)
- `derivation` (ATerm parse/serialize, hash-modulo, output path calculation; recently hardened types)
- `nixhash` (`NixHash`, `CAHash`, SRI/nix32/base16/base64)
- `aterm`, `derived_path`, `realisation`, `structured_attrs` (`NIX_ATTRS_{JSON,SH}_FILE`), `flakeref`, `nix_http`, `log`
- **`wire`** (de/serialisation with a derive macro in `nix-compat-derive`, `ProtocolVersion`)
- **`nix_daemon`** (`worker_protocol.rs` opcodes 1–47, handshake, `framing`, `handler.rs` server loop with the `NixDaemonIO` trait)

Server handshake: advertises **1.37**, rejects clients below **1.10**, and picks `min(server, client)`. Worker-protocol "features" (1.38+) are not done (#251).

### 1.7 snix nix-daemon (worker-protocol server over castore)

`snix/nix-daemon/src/lib.rs` implements `NixDaemonIO` over `PathInfoService`, `BlobEngine`, `DirectoryService` and a `BuildScheduler`.

| Op | Status |
|---|---|
| IsValidPath, QueryPathInfo, QueryPathFromHashPart, QueryValidPaths, QueryValidDerivers | Implemented (PathInfo lookup by hash digest) |
| AddToStoreNar (all version branches <21, 21–22, ≥23), AddMultipleToStore | Implemented: ingest NAR into castore, verify NAR hash, size and CA path, then `put` PathInfo |
| NarFromPath | Implemented (renders the NAR from castore) |
| QueryReferrers, QueryRealisation | **Stub returning an empty list** (so `local-overlay` GC/optimise do not fail) |
| AddTempRoot, AddIndirectRoot | Accepted with a warning; **no GC roots** |
| BuildPaths | **No-op returning success** |
| BuildPathsWithResults, BuildDerivation, QueryMissing, QueryDerivationOutputMap | Return "not implemented" |
| AddToStore (7), AddTextToStore, CollectGarbage, FindRoots, AddSignatures, Verify/Optimise, etc. | Unhandled, so the connection errors |

- The 2025-03-21 blog post says this covers "all of the operations required to operate as a lower layer in nix's overlay store".
- The 2026-11 update says "More operations are still needed" for Nix or Lix to act as an evaluator front end over snix build.
- **Mapping idea worth copying:** the daemon is a thin adapter. Store-path validity is a PathInfo lookup. NAR in becomes a castore ingest. NAR out becomes a castore render. The protocol layer never touches a real `/nix/store`.

### 1.8 Build component (snix-build)

- A `BuildService` trait with backends:
  - **OCI** (generates a runtime spec and runs `runc`; youki is under evaluation in #157).
  - **bubblewrap** (rootless; KVM passthrough so `vmTools.runInLinuxVM` works; builds the stdenv bootstrap, firefox and the kernel).
  - **gRPC** client and server (`build/protos/rpc_build.proto`), plus dummy.
- **Nix-agnostic `BuildRequest`:**
  - Inputs are castore root nodes placed under `inputs_dir`, mounted via the castore FUSE.
  - Plus `command_args`, env, `outputs` paths, scratch paths and constraints.
  - The builder does not know about store paths.
  - Reference scanning is proposed as generic `refscan_needles` returning indices (`docs/.../reference-scanning.md`). snix uses Wu-Manber for multi-pattern scanning (`castore/src/refscan.rs`).
- Since 2026 it has a real scheduler with concurrent builds sized by CPU count.
- **Known problems:**
  - Builds fail if the user has auxiliary groups (#211).
  - Ingestion fails on outputs with restricted permissions (#156).
  - Fixed-output derivations fail in the OCI builder (#155).
  - Symlinks can appear "broken" during ingestion from the FUSE store.
- Motivation for content-addressed build inputs: avoiding "frankenbuilds" on remote builders, and SLSA provenance.

### 1.9 What ekabuild can reuse from snix, and what only to learn

- **Reuse (licence-safe):** the protobuf data model (`castore.proto` is OSL/MIT/Apache, the RPC protos are MIT). Adopting it would make ekabuild wire-compatible with snix stores and nar-bridge.
- **Reuse (GPL-3.0, only if ekabuild is GPL-compatible):**
  - `nix-compat`, the most complete Rust Nix-formats crate.
  - The seekable NAR renderer, the castore FUSE/virtiofs filesystem, and store composition.
- **Learn from:**
  - The BlobStore/ChunkStore split (design it in from day one).
  - Inode dedup in FUSE.
  - The castore-infused narinfo URL trick.
  - Caching the NAR hash in PathInfo.
  - The leaves-to-root directory upload ordering.
  - "Small blob = single chunk with the same digest".
- **Pitfalls:**
  - FUSE data-path overhead.
  - Protobuf/gRPC message-size limits for large directories.
  - No GC story yet.
  - Every chunk is zstd-compressed, so decompression is on the hot read path.
  - Many tiny chunk files on local disk (two-level fan-out only).

---

## 2. Lix

**Links:** https://git.lix.systems/lix-project/lix (GitHub mirror lix-project/lix), blog https://lix.systems/blog/. **Licence:** LGPL-2.1, inherited from CppNix **[unverified]**. **Activity:** 2.96 "Bingsu" was released 2026-10-13; a 2.96.1 is planned. Releases come roughly every six months.

Daemon, protocol and store timeline:

| Release | Relevant changes |
|---|---|
| 2.93 (2025-05) | Continued integrating the KJ (Cap'n Proto) async runtime, replacing the bespoke event loop. |
| 2.94 (2025-11-18) | **Removed daemon protocols before Lix 2.18** (local socket and `ssh-ng`). Legacy `ssh://` is kept for Nix 2.3 clients. Reason: "Maintaining these older protocols required too much effort and lacked test coverage." Cap'n Proto schemas shipped for **build hooks and logging**; the build-remote hook is now a Cap'n Proto RPC server, so multiple hooks can wait concurrently. Removed **impure and dynamic derivations**. Builds always get a **delegated cgroup tree**; `uid-range` requires cgroups. FODs are isolated with **Pasta** (CVE-2025-46416). Build dir moved to `/nix/var/nix/builds` (CVE-2025-46415). Uploads moved from xz to zstd (4.4 GB NAR: 77 s to 18 s, about 18% larger). |
| 2.95 (2026-03-25) | Linux daemons use **socket activation with instanced `nix-daemon@.service` units (one daemon per connection)** instead of one global daemon. Internal support for multiple daemon sockets speaking different protocols. Caches moved to `/var/cache/nix`. Sandbox startup up to 80% faster (no technical details given). `rust-monocrate` added, with all shared libs merged into one. **CA derivations were already removed**, so `fetchClosure` was dropped too. |
| 2.96 (2026-10-13) | **Experimental Cap'n Proto RPC daemon protocol** behind `rpc-sockets`. "We hope to ship a stable RPC-based daemon in one of the upcoming releases", including remote builds, and they then plan to "remove support for the legacy protocols". `ssh://` store URIs are deprecated and to be removed in 2.97. `ssh-ng` reaches parity and is stricter: untrusted users cannot copy unsigned outputs. Rust interop via **zngur**; the REPL (rustyline), remote-builder config and hash conversion are now Rust. |

**Is there a daemon rewrite?** Not a rewrite in Rust. Lix is re-plumbing the existing C++ daemon onto KJ and Cap'n Proto, and adding Rust for new and isolated parts.

**Implications for ekabuild:**
- **Client compatibility:** Lix clients currently still speak the classic protocol to the local socket. Once RPC is stabilised and the legacy protocol removed, Lix clients would need ekabuild to speak Lix's capnp schema **[inference]**.
  - The schemas live in the Lix repo (LGPL), but a schema is an interface. Reimplementing it is a licensing question to check.
- **Feature divergence:** CppNix still has CA derivations, dynamic derivations and protocol 1.38+ "features". Lix removed them. A daemon serving both must negotiate down carefully.
- **Ideas worth taking:** per-connection socket-activated daemon processes give isolation and per-connection cgroups. Delegated cgroups per build and Pasta for FOD networking are also worth matching.

---

## 3. attic

**Link:** https://github.com/zhaofengli/attic, docs at https://docs.attic.rs. **Licence:** Apache-2.0. **Activity:** last commit 2026-07-06 (sea-orm 2.0 migration). The tracker has many open bugs, so it is maintenance-mode-ish **[inference]**. **Maturity:** widely deployed self-hosted cache, though the tutorial still says "early prototype … might even be required to reset the entire database".

**Design:**
- Multi-tenant HTTP cache. The server (`atticd`) is in Rust (axum), with sea-orm over SQLite or PostgreSQL. Storage is local or S3.
- The client (`attic push`) uses **libnixstore C++ bindings via `cxx`** (`attic/src/nix_store/bindings`) and does not speak the worker protocol.
- **Global dedup on two levels: NAR and chunk.**
  - Tenants ("caches") hold only path metadata (store path, references, deriver, signatures). Global NAR and chunk stores are "context-free".
  - Uploading an already-known NAR requires proof of possession by default (`require-proof-of-possession`), so a client cannot claim a NAR it does not have.
- **Chunking:**
  - FastCDC over the **entire uncompressed NAR stream** (`fastcdc` 4.0.1).
  - Defaults: `nar-size-threshold = 128 KiB`, `min = 64 KiB`, `avg = 128 KiB`, `max = 256 KiB`.
  - Chunk identity is the **SHA-256 of the uncompressed chunk**. Each chunk is then compressed (default zstd; also brotli, xz, none) and its file hash and size are recorded.
  - The NAR is reassembled server-side by streaming chunks.
  - Changing the parameters means "it will be difficult to reuse existing chunks … dedup ratio will suffer for a while".
- **Why whole-NAR rather than per-file** (FAQ):
  - Big NARs (VSCode, Zoom) have thousands of small files.
  - Fetching thousands of objects to reassemble a NAR from S3 is uneconomical.
  - Whole-NAR CDC lumps small files together into larger chunks.
  - The author also wanted reassembly to work in Cloudflare Workers.
- **Why not strip store references:** it makes NAR assembly no longer a simple concatenation, and gains are small because many files also differ in build-id or version strings (issue #5).
- **Reported dedup:**
  - 5 Zoom store paths (~500 MiB each uncompressed), FastCDC avg **5 MB**: about **800 MiB down to 210 MiB** (0.25×).
  - Small version bumps such as `llvm-13.0.0-lib` to `13.0.1` also dedupe (no numbers given).
- **GC in three phases:**
  1. Per-cache retention removes metadata mappings.
  2. Orphan NARs are removed.
  3. Orphan chunks are deleted from storage.
  - Refcounts use `holders_count` plus "pending upload" states.

**Known issues (from the GitHub tracker):**
- Rows stuck in "pending upload" (#64) or with a permanently positive `holders_count` (#66).
- GC stuck when chunk files are already missing (#361).
- No corruption detection, and `atticadm` cannot yet delete bad chunks (#155).
- "Bad NAR Hash or Size" on large files over 270 MB (#290).
- DB pool timeouts (#24, #117), S3 resiliency (#261), no S3 connection reuse (#142), 100% CPU (#377).
- Requests for chunked download APIs (#365) and chunked push (#287).

**For ekabuild:**
- **Learn from:**
  - Refcount and GC state machines need crash-safety. Prefer mark-and-sweep or reachability over counters.
  - A chunking-parameter change is effectively a format migration.
  - Use the uncompressed chunk hash as identity.
  - Proof of possession is needed for multi-tenant dedup.
- **Reuse:** little directly. Attic's chunking is NAR-stream-based and server-side, but its `fastcdc` usage pattern and schema ideas transfer.

---

## 4. harmonia

**Link:** https://github.com/nix-community/harmonia. **Licence:**
- MIT, Copyright Helsinki Systems GmbH.
- `harmonia-protocol` is `EUPL-1.2 OR MIT`, derived from griff/**Nix.rs** at commit f5d129b.

**Activity:** very active, mainly Jörg Thalheim (Mic92), last commit 2026-12-20. Releases: v3.0.0 (2026-02), v3.1.0 (2026-04), v3.2.0 (2026-08), v3.3.0 (2026-09). None of the crates are on crates.io.

**Evolution:**
- **≤ 2.x:** an HTTP binary cache serving the local `/nix/store` by talking to `nix-daemon` through a Rust worker-protocol client.
- **3.0.0:** "Rust-based nix daemon replacing C++ nix-daemon"; `harmonia-daemon` was introduced together with the NixOS option `services.harmonia-dev.daemon.enable`.
  - In practice it is a **read-only metadata daemon** for harmonia-cache. `harmonia-daemon/src/handler.rs` implements only `is_valid_path`, `query_path_info`, `query_path_from_hash_part`, `query_realisation` and `query_valid_paths`; everything else falls through to `DaemonError::unimplemented`.
  - 3.0.0 dropped protocol versions below **1.37** (Nix ≥ 2.24).
- **3.1.0:** harmonia-cache **no longer talks to any daemon**. It reads `db.sqlite` (and its WAL) directly via `harmonia-store-db`, which "halves narinfo latency".
- **3.2.0:**
  - The NAR dumper switched from `mmap` to chunked `read()` because eBPF uprobes (for example parca-agent) patch breakpoint bytes into every mapping of a probed inode. That produced NARs that fail signature verification.
  - zstd is on by default.
  - Ranged NAR responses now return 206.
- **3.3.0:** **`harmonia-gc`**, a drop-in replacement for `nix-collect-garbage`.
  - Loads the reference graph once and computes the live set as a closure, then deletes in parallel.
  - A dry run over ~30k dead paths takes about 1 s instead of about 20 s.
  - Takes the same `gc.lock`, honours temp-root files, and **serves the `gc-socket`** builders use to protect new paths mid-GC, so it is safe alongside a running nix-daemon.
  - Formally verified pool logic appears as `pool.dfy` (Dafny) in `harmonia-store-remote`.

**Crate map** (hnix-store layering: pure → format/DB → protocol → apps; see `docs/architecture/harmonia-store-structure.md`):
- **Pure:** `store-path`, `store-content-address`, `store-derivation`, `store-aterm`, `store-path-info`, `store-nar-info`, `store-build-result`, `store-ref-scan`.
- **File:** `file-core`, `file-nar`.
- **DB:** `store-db` (rusqlite; "schema matches Nix's db.sqlite exactly"). It covers ValidPaths, Refs, DerivationOutputs and Realisations, plus `register_valid_path`, `invalidate_path`, `update_signatures`, `register_realisation` and `maybe_vacuum`.
- **Protocol:** `protocol` and `protocol-derive`.
  - The server `Builder::serve_connection` dispatches **every** op to a `DaemonStore` trait, with defaults returning "unimplemented".
  - The client in `store-remote` covers about 32 ops: AddToStore, AddToStoreNar, AddMultipleToStore, BuildPaths, BuildPathsWithResults, BuildDerivation, QueryMissing, CollectGarbage, FindRoots, OptimiseStore, VerifyStore, AddSignatures, Register/QueryRealisation, AddBuildLog, AddPermRoot, and others.
- **Apps:** `cache`, `daemon`, `client` (stub), `ssh-store` (stub), `store-gc`.
- **Utils:** `io` (wire padding, async byte streams), `hash`, `base-encoding`, `signature` (ed25519).

**For ekabuild (highest reuse value):**
- Build the server on `harmonia-protocol`'s `DaemonStore` trait. Use `harmonia-store-db` for a Nix-compatible SQLite DB, which matters for interoperating with existing `/nix/var/nix/db` and tools.
- Use `harmonia-store-gc` as the GC reference or base, and `harmonia-file-nar` plus `store-ref-scan` for NAR and reference scanning.
- **Pitfalls:**
  - No crates.io releases, so pin git revisions.
  - Minimum protocol 1.37 excludes Nix < 2.24, which is probably fine.
  - The daemon side is far from complete: there is no build, AddToStore or locking logic.

---

## 5. Other Rust worker-protocol implementations

| Project | What it is | Ops coverage / status |
|---|---|---|
| **gorgon `nix-daemon` crate** (codeberg.org/gorgon/gorgon; fork github.com/mibmo/nix-daemon) | "A library for talking directly to the Nix Daemon". `Store` trait plus `nix::DaemonStore` client and `DaemonProtocolAdapter` to **serve** a custom `Store`. | Protocol 1.35 (Nix 2.15+), with Nix 2.3 (1.21) planned. Trait includes `build_paths`, `build_paths_with_results`, `query_missing`, `set_options`, etc. v0.1.1 from 2024-07; fork updated 2026-01. Licence not checked. |
| **Tweag `nix-remote`** (github.com/tweag/nix-remote-rust, MIT) | Declarative serde model with a custom `TaggedSerde` derive for opcode-tagged unions. Framed data is modelled as a 2⁶⁴-tuple hack. Tested with a byte-exact logging proxy. Used by tweag/remote-execution-nix, which sends Nix remote builds to the Bazel REAPI. | Both ends, but **protocol 34 only**. Covers ops such as IsValidPath, QueryReferrers, AddToStore, BuildPaths, EnsurePath, AddTempRoot, FindRoots "and another dozen or so". A learning project; "API needs a lot of polish". |
| **numtide `nix-wire`** (MIT, 2026) | Interposes on the daemon socket, records `.nixwire` sessions with ns timestamps, decodes, replays, gathers stats, and has `.nwscript` scripting with expect assertions. Includes a wire-protocol spec doc. | Not a daemon, but **ideal for ekabuild conformance tests**: record CppNix sessions, replay against ekabuild, diff. |
| **numtide `iets`** (LGPL-2.1, 2026, 347★) | Rust Nix *client*: evaluator, fetchers, build front end. Claims 2–2.7× faster eval than Nix 2.36 on one core. | Client of nix-daemon, `ssh-ng://` and `grpc://`. "No nix-daemon implementation". Relevant as a future ekabuild client. |
| **snix `nix-compat::nix_daemon`** | See §1.6–1.7. | Server subset. |
| **harmonia-protocol** | See §4. | Full dispatch plus client. |
| **sui / sui-daemon** (pleme-io, MIT) | "Rust-native Nix replacement … daemon mode (worker protocol)". SeaORM/SQLite store. | 2★, sweeping production-ready claims **[unverified]**. Don't rely on it. |
| **medium** (manic-systems, EUPL-1.2) | crates.io description: "Nix worker protocol server and client in pure Rust", v0.1.0 (2026-12-16). | No README; repository URL 404s. **[unverified]** |
| **noxi-daemon** (SINGH-RAJVEER, GPL-3.0); **NickCao/sirius** (MIT, 2021–22) | Hobby daemon attempts. | Minimal; sirius is stale. |
| **determinate-nixd** (Determinate Systems) | Public docs only. It **wraps** the upstream `nix-daemon`: socket-activated `determinate-nixd daemon` starts `nix-daemon` as a child and collects its JSON logs. Adds automatic GC (keeps ≥ 30 GB / 5–20% free, with an "urgent" mode below 5%), macOS Keychain certs, a native Linux builder on macOS, FlakeHub login/OIDC, post-build events consumed by Magic Nix Cache, and `fix hashes`. | Not a protocol reimplementation. Source not public **[unverified]**. Useful as a **UX checklist** for daemon-side automation. |
| **nix-grpc-store** (Mic92, MIT, C++ plugin) | Worker protocol tunnelled over gRPC/HTTP2 with mTLS, plus batched path-info and pipelined NAR RPCs. `nix copy` is 5.5× faster than ssh-ng over WAN, and it includes a build-farm scheduler. | Shows the classic protocol's round-trip costs. The latency doc is worth reading when designing ekabuild's remote transport. |
| **hnix-store** (Haskell) | Remote client plus DB; harmonia copies its layering. | Reference only. |

**Takeaway:** for a server, harmonia-protocol (MIT) or nix-compat (GPL) are the only maintained, non-trivial bases. Neither has a complete op set. Plan to write AddToStore, build ops, the GC ops and the newer 1.38+ "features" negotiation yourself.

---

## 6. Chunked and alternative distribution/storage for Nix

### 6.1 casync family: nix-casync, spongix, desync
- **nix-casync** (flokli, Go, archived 2023-01): an HTTP binary cache that chunks each uploaded NAR with desync (casync rolling hash).
  - Stores a `caibx` index per NAR plus a zstd chunk store, and reassembles NARs on GET.
  - Compression is deliberately left out of the interface; HTTP `Content-Encoding` handles it.
  - Planned ideas included client-side chunk substitution and LAN chunk-store discovery that "requires zero trust".
  - No dedup numbers published. It argues per-file hashing "would still bust deduplication on trivial differences".
- **spongix** (IOHK, Go, Apache-2.0): a Nix cache proxy built on desync. Still receiving pushes (2026-06).
- **desync** (BSD-3, active): a Go casync implementation with chunk stores on S3, HTTP or local disk, and seeding from local files.
- **Lesson:** CDC on whole NARs is easy to bolt onto HTTP caches but gives no file identity.

### 6.2 ncps (kalbasit, Go, MIT, active)
- A Nix binary cache **proxy** with local caching and signing. Storage is local or S3; the DB is SQLite, PostgreSQL or MySQL; Redis provides locks for HA.
- **CDC is experimental** (`cache.cdc`, default off): FastCDC **16/64/256 KiB** over **decompressed** NARs, BLAKE3 chunk hashing and per-chunk zstd. `migrate-nar-to-chunks` and `migrate-chunks-to-nar` convert in both directions, verified against NarHash.
- **Reported:** on about 60k NARs the footprint went from **161 GB to 125 GB (−22.1%)**, with a 47.7% chunk hit rate.
  - The author's blog says CDC on compressed NARs "barely works". Decompress, chunk, then recompress gives 115 GB versus 140 GB, with about 3% overhead for per-chunk compression.
- **Operational warning from its docs:** CDC's many small random reads hurt on high-latency or spinning-disk or network-FS backends, so whole-file serving is preferred there. HA mode requires CDC or in-flight staging.

### 6.3 cache.nixos.org analysis (NixOS long-term S3 cache working group, 2023)
- Method: edef and flokli streamed decompressed NARs from release store-path lists through FastCDC per blob, while tuning parameters.
- **First result: dedup plus zstd gave about a 25% reduction**, using a small chunk size.
- Trade-off noted: smaller chunks dedupe better but increase metadata and break zstd's window.
- This work fed into tvix/snix castore and the bigtable backends **[inference]**.

### 6.4 nix-snapshotter (pdtpartners, Go, MIT)
- A containerd snapshotter whose image layers reference Nix store paths. Packages come from the host Nix store (substituted or built) and are **bind-mounted** into container rootfs. It also provides a CRI image service so Kubernetes pods can use store-path images.
- Relevance: one way to *present* store paths to sandboxes without copying them (per-path bind mounts). ekabuild's build sandbox could do the same from a materialised CAS **[inference]**.

### 6.5 composefs or EROFS-based Nix stores
- No mainstream Nix project uses composefs for `/nix/store` yet (GitHub search found nothing beyond hobby repos).
- EROFS is used for **read-only image stores**: NixOS image tooling can build erofs `/nix/store` images, for example a dm-verity erofs `/nix/store` in A/B image setups such as fsrv-xyz/nixos-ab **[inference: niche]**.
- See §7 for the mechanism assessment.

### 6.6 IPFS and Nix, git hashing, RFC 133
- Obsidian Systems' IPFS × Nix work (NLnet-funded around 2020; `obsidiansystems/ipfs-nix-guide`) produced **RFC 0133 "Git hashing and Git-hashing-based remote stores"**, merged 2023-07-12.
- Upstream Nix ships the **`git-hashing`** experimental feature, which lets CA store objects be hashed with git's algorithm (confirmed in the local checkout at `src/libutil/experimental-features.cc`).
- Cachix's `nix-archive` crate also implements `nix hash path --mode git`.
- **Relevance:** git-tree hashing gives per-file and per-directory Merkle identity *inside Nix's own CA model*. A CAS-backed daemon could store git-hashed CA objects natively without a NAR round-trip.
  - But SHA-1 and SHA-256 git hashing are not BLAKE3, and adoption is tiny **[inference]**.
- snix rejects git's format (§1.1) but plans iroh (BLAKE3) interop.

### 6.7 Cachix public offerings beyond casita
These are Rust, Apache-2.0, published on crates.io in 2026:
- **`nix-archive`**: byte-exact NAR encode/decode, allocation-free streaming, SHA-256, **streaming reference scanning**, git hashing, and symlink-swap-safe restoration.
- **`nix-narinfo`**: narinfo parsing and validation.
- **`nix-derivation`**: derivation parse, hash and store-path construction.
- **`s3wal`**: a write-ahead log on S3.

These are **permissively licensed alternatives to GPL nix-compat** for formats. Casita itself is covered in a separate report.

### 6.8 nix-serve-ng (Arista, Haskell)
A drop-in replacement for nix-serve that links Nix's C++ libstore via FFI. It is fast, but irrelevant to storage design and listed only for completeness.

### 6.9 Hard-link and reflink dedup in the Nix ecosystem
- **`nix-store --optimise` / `auto-optimise-store`:** hashes files and hardlinks them to `/nix/store/.links/<nix32-sha256>`.
  - Loads `.links` inodes into memory to skip already-linked files (`src/libstore/optimise-store.cc`).
  - Open upstream issues cover incremental optimisation (#9450) and skipping already-linked paths (#16458).
  - Hardlinks share inodes, and therefore metadata such as mtime and permissions. Ext4 link-count limits apply.
- **Reflinks:** upstream Nix uses `copy_file_range`, which is CoW on btrfs and XFS, when copying outputs (`derivation-builder-impl.cc`: "copyRecursive below will use reflinking"). There is **no reflink-based optimise mode upstream**; a test issue covers a read-only store still allowing reflinks (#5513).
- External block-level dedup tools (duperemove, bees on btrfs) are used ad hoc **[inference: community practice, not verified here]**.

---

## 7. Linux and OS options for presenting a chunked store as `/nix/store`

The requirements are near-native read and exec performance for builds and runtime, shared page cache across identical files, immutability and integrity, and cheap adding and removing of store paths.

| Mechanism | How dedup is presented | Read perf | Page-cache sharing | Dynamic add/remove | Privilege / kernel | Fit |
|---|---|---|---|---|---|---|
| **FUSE (userspace data)**, e.g. snix, Replit | Daemon serves reads from the CAS (chunk lookup, zstd decode) | Slower. Every cache miss is a userspace round-trip; mitigated by infinite TTLs and the page cache | Within one mount if inodes are deduped (snix does this) | Trivial (lookup-driven) | Unprivileged FUSE possible | Good for lazy and remote stores, weak for hot local builds |
| **FUSE passthrough** (Linux 6.9+, `FOPEN_PASSTHROUGH` + backing id) | On open, daemon hands the kernel a fd to a **materialised local file**; reads, writes and mmap go directly to it | Near-native for data; metadata still round-trips (cacheable) | Through the backing file's page cache, shared across opens of the same backing file | Trivial | **Privileged server only** (for now); READDIR passthrough patches in flight (2026) | Strong if blobs are materialised as whole files in a local CAS dir **[inference]** |
| **virtiofs** (snix vhost-user daemon) | Same as FUSE but to a VM guest; DAX can map host page cache | Good with DAX | Host page cache via DAX | Trivial | VM required | For microVM build sandboxes |
| **composefs** (EROFS metadata image + overlayfs data-only lowers + fs-verity) | Image holds metadata plus `trusted.overlay.redirect` to **content-addressed backing files** in an object dir on ext4/xfs/btrfs | **Native.** Overlayfs passes reads to the backing file | **Yes.** Identical objects are the same backing inode, so one page cache across all mounts | Images are immutable, so adding a path means a new image or mount. Per-path or per-closure images vs. one global image is a design problem | Kernel ≥ 6.5 for data-only lowers, ≥ 6.6 for overlay verity **[from memory, verify]**; root or user-ns | **Best fit for runtime and builds with file-level dedup.** Rust crate `composefs-rs` (MIT/Apache) |
| **EROFS chunk-based files** (5.15+), `device=` blobs, file-backed mounts, **`inode_share`** | Files split into **fixed-size** chunks indexed into blob devices; images can share blobs. `inode_share` shares page cache across inodes with identical fingerprint xattr within a `domain_id` | Native kernel FS | Via shared blobs, or `inode_share` (experimental Kconfig `EROFS_FS_PAGE_CACHE_SHARE`; Nydus PR cites Linux 7.0+ **[unverified version]**; 16–49% memory savings in patch benchmarks) | Immutable images | Mount privileges; `inode_share` incompatible with fscache on-demand mode | Sub-file dedup at kernel level, but **fixed-size** chunks, not CDC |
| **EROFS over fscache (on-demand)** (Nydus) | Lazy pull: kernel asks userspace for missing blob ranges | Native after fetch | Per blob | Immutable | Privileged daemon | Lazy remote substitution model **[inference]** |
| **Reflinks** (XFS `reflink=1`, btrfs, bcachefs, ZFS block cloning OpenZFS ≥ 2.2) | Real files in a real `/nix/store`; extents shared with a CAS dir via `FICLONE`/`copy_file_range`. Dedup at block granularity (`FIDEDUPERANGE` for after-the-fact dedup) | **Native** (it is just files) | **No.** Reflinked files are distinct inodes with separate page cache | Trivial (normal files) | Needs a CoW filesystem | Easiest drop-in, but disk-only dedup. CDC boundaries aren't block-aligned, so only whole-file or block-aligned chunks can be cloned **[inference]**. ZFS block cloning had a 2.2.x corruption bug and was default-disabled for a while; bcachefs left mainline **[from memory, verify]** |
| **Hardlinks** (`nix-store --optimise`) | Real files linked to `.links/` | Native | **Yes** (same inode) | Trivial | Any FS | Whole-file only; shared inode metadata; link-count limits |
| **Overlay `local-overlay` store** (Nix experimental) | Read-only lower (any of the above) + writable upper `/nix/store` | Native for the upper; lower depends on mechanism | Depends on lower | Upper only | overlayfs | Migration path. snix uses it today |

**Assessment for ekabuild** **[inference throughout]**:
- **Logical model:** use per-file blobs, which compose naturally with composefs, FUSE passthrough, hardlinks and reflinks. Add CDC chunking inside large files for storage and transfer.
- **Local hot path:** keep whole-file blob objects materialised in a CAS directory, at least for recently or frequently used blobs. Chunks are the cold, compressed, remote tier.
- **Presenting `/nix/store`:**
  - **Kernels ≥ 6.6 with root:** composefs-style per-store-path (or per-closure) EROFS metadata plus overlay redirects into the CAS dir. This gives native reads, shared page cache and fs-verity integrity.
  - **Fallback:** hardlink or reflink materialisation into a plain `/nix/store` for maximum compatibility, for example with tools that `stat` `/nix/store` directly.
  - **Lazy and remote:** FUSE with passthrough for materialised blobs, and userspace reads only for not-yet-fetched data.
- **Open design problem:** composefs mounts are immutable. Mapping thousands of store paths means either one mount per store path (mount-table scale and namespace propagation costs) or periodically rebuilt aggregated images. FUSE avoids this but costs CPU.

---

## 8. Cross-cutting lessons and pitfalls

1. **Design BlobStore and ChunkStore as separate layers from day one** (snix's refactor). The chunk store is dumb (digest → bytes). Blob metadata (digest → chunk list) is separate. A composition layer adds caching and tiering.
2. **The chunk identity is the hash of uncompressed bytes**, as in attic, snix and ncps. Compress per chunk for storage, and keep the codec out of the identity.
3. **Chunk parameters are part of the format.** Changing them resets dedup continuity (attic docs). Version them.
4. **Small-object overhead:**
   - snix stores small files as a single chunk with digest equal to the blob digest.
   - attic skips chunking for NARs under 128 KiB.
   - ncps warns about many small reads on high-latency backends.
   - Plan packing (pack files or segment logs) for the local disk **[inference]**.
5. **Cache the NAR SHA-256 and size at ingest.** Nix clients need them for `QueryPathInfo`, and recomputing means re-rendering the whole NAR (snix `PathInfo.nar_sha256`; harmonia reads them from `db.sqlite`).
6. **Seekable NAR rendering** (snix segments) gives HTTP range and `NarFromPath` without storing NARs.
7. **GC must be crash-safe and cooperate with builders.** Use harmonia-gc semantics (`gc.lock`, temp roots, `gc-socket`) for compatibility. Avoid attic-style counters that can stick.
8. **Store-path masking for dedup** (snix #241, attic #5) is the unrealised big win for rebuild churn. It is hard because NAR assembly and hash verification need byte-exact reconstruction, and because self-references are hash-dependent.
9. **Protocol compatibility targets are moving:**
   - CppNix ≥ 2.24 means protocol 1.37+, with 1.38+ "features".
   - Lix is moving to Cap'n Proto RPC.
   - harmonia and snix both chose 1.37 as the floor.
10. **Message-size limits:** if using gRPC or protobuf, stream large directories or chunk Directory messages (snix #235: >4 MiB Directory).
11. **Don't `mmap` store files to serve NARs** (harmonia 3.2: eBPF uprobes patch pages, giving corrupt NARs).

---

## Sources

**snix and tvix**
- Repo and docs (cloned): https://git.snix.dev/snix/snix. Files cited: `snix/castore/protos/*.proto`, `castore/src/blob_engine/chunking/mod.rs`, `castore/src/blobstore/blob_writer.rs`, `castore/src/chunkstore/object_store.rs`, `castore/src/fs/mod.rs`, `store/src/nar/*`, `nix-compat/src/nix_daemon/{handler,worker_protocol}.rs`, `nix-daemon/src/lib.rs`, `web/content/**`
- Blog "Snix November 2026 Status Update": https://snix.dev/blog/ (2026-11-30, in repo `web/content/blog/2026-11-30-update`)
- "Snix as lower Nix Overlay Store" (2025-03-21), "Announcing Snix" (2025-03-16): in repo `web/content/blog/`
- Docs: blobstore chunking, blobstore protocol, why-not-git, store composition, snix-flavoured binary cache protocol, build protocol, reference scanning, local-overlay guide: https://snix.dev/docs/
- Issues: https://git.snix.dev/snix/snix/issues (#93, #155, #156, #157, #162, #211, #235, #238, #241, #243, #247, #250, #251)
- Replit, "tvix-store" (2025-03-06): https://frontier.replit.com/tvix-store/
- tvix mirror: https://github.com/tvlfyi/tvix

**Lix**
- 2.94 release: https://lix.systems/blog/2025-11-18-lix-2.94-release/
- 2.95 release: https://lix.systems/blog/2026-03-25-lix-2.95-release/
- 2.96 release: https://lix.systems/blog/2026-10-13-lix-2.96-release/
- Blog index: https://lix.systems/blog/
- Codebase overview wiki: https://wiki.lix.systems/books/lix-contributors/page/codebase-overview

**attic**
- Repo (cloned): https://github.com/zhaofengli/attic (`book/src/faqs.md`, `book/src/admin-guide/chunking.md`, `server/src/config-template.toml`, `server/src/api/v1/upload_path.rs`)
- Issue #5, "Deduplication Strategies": https://github.com/zhaofengli/attic/issues/5. Other issues: #24, #64, #66, #117, #142, #155, #261, #287, #290, #361, #365, #377
- Zoom dedup numbers: https://discourse.nixos.org/t/introducing-attic-a-self-hostable-nix-binary-cache-server/24343/22

**harmonia**
- Repo (cloned): https://github.com/nix-community/harmonia (`docs/architecture/harmonia-store-structure.md`, `harmonia-daemon/src/handler.rs`, `harmonia-protocol/src/lib.rs`, `harmonia-store-db/README.md`, `harmonia-store-gc/src/lib.rs`)
- Releases v3.0.0–v3.3.0: https://github.com/nix-community/harmonia/releases
- Nix.rs (origin of harmonia-protocol): https://github.com/griff/Nix.rs

**Other worker-protocol implementations**
- gorgon nix-daemon: https://codeberg.org/gorgon/gorgon and https://docs.rs/nix-daemon/latest/nix_daemon/. Fork: https://github.com/mibmo/nix-daemon
- Tweag, "Re-implementing the Nix protocol in Rust" (2024-04-25): https://www.tweag.io/blog/2024-04-25-nix-protocol-in-rust/. Code: https://github.com/tweag/nix-remote-rust
- numtide nix-wire: https://github.com/numtide/nix-wire. numtide iets: https://github.com/numtide/iets
- pleme-io sui: https://github.com/pleme-io/sui. medium: https://crates.io/crates/medium. noxi: https://github.com/SINGH-RAJVEER/noxios. sirius: https://github.com/NickCao/sirius
- Determinate Nixd docs: https://docs.determinate.systems/determinate-nix/determinate-nixd/
- nix-grpc-store: https://github.com/Mic92/nix-grpc-store
- Worker protocol replacement discussion: https://discourse.nixos.org/t/a-proposal-for-replacing-the-nix-worker-protocol/20926

**Chunked distribution and storage**
- nix-casync intro: https://flokli.de/posts/2021-12-10-nix-casync-intro/. Repo: https://github.com/flokli/nix-casync
- Tvix store protocol (2022): https://flokli.de/posts/2022-06-30-store-protocol/
- spongix: https://github.com/input-output-hk/spongix. desync: https://github.com/folbricht/desync. casync: https://github.com/systemd/casync
- ncps: https://github.com/kalbasit/ncps (`config.example.yaml`). v0.9 announcement: https://discourse.nixos.org/t/ncps-v0-9-content-defined-chunking-cdc-and-performance-overhaul/75569. Blog: https://wael.nasreddine.com/nixos/cdc-why-decompression-worth-co
- Long-term S3 cache minutes #5 (2023-11-21): https://discourse.nixos.org/t/2023-11-21-re-long-term-s3-cache-solutions-meeting-minutes-5/35822
- nix-snapshotter: https://github.com/pdtpartners/nix-snapshotter
- nix-serve-ng: https://github.com/aristanetworks/nix-serve-ng
- RFC 0133: https://github.com/NixOS/rfcs/pull/133. IPFS × Nix guide: https://github.com/obsidiansystems/ipfs-nix-guide
- Cachix crates: https://github.com/cachix/nix-archive, https://crates.io/crates/nix-narinfo, https://crates.io/crates/nix-derivation
- Upstream Nix (local checkout `/home/jon/projects/nix`): `src/libstore/optimise-store.cc`, `src/libstore/build/derivation-builder-impl.cc`, `src/libutil/unix/file-descriptor.cc`, `src/libutil/experimental-features.cc`. Issues: https://github.com/NixOS/nix/issues/5513, /9450, /16458

**Linux mechanisms**
- composefs: https://github.com/composefs/composefs. composefs-rs: https://github.com/composefs/composefs-rs
- EROFS kernel docs: https://docs.kernel.org/filesystems/erofs.html. erofs-utils: https://github.com/erofs/erofs-utils
- EROFS page-cache sharing patch series: https://ratatoskr.run/lkml/2026/01/338128/t. Nydus inode_share PR: https://github.com/PKizzle/nydus/pull/50
- FUSE passthrough in 6.9: https://www.phoronix.com/news/Linux-6.9-FUSE-Passthrough. READDIR passthrough series: https://ratatoskr.run/fuse-devel/2026/05/12525594/t
- FastCDC paper: https://www.usenix.org/conference/atc16/technical-sessions/presentation/xia. BLAKE3/bao: https://github.com/oconnor663/bao, https://github.com/n0-computer/bao-tree
