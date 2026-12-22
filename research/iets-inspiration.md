# iets as inspiration for cutting evaluation load

*Compiled 2026-12-21. This is research only. The source is numtide/iets `main` @ `7a2de43a07df79a7b7763826710e6c68b23dbb24` (2026-12-15, VERSION 0.4.1). It was read from a shallow clone in `/tmp/ekabuild-src/iets/`; nothing was built or run. The earlier extracts in `/tmp/ekb-iets-src/` match this commit. This report builds on [eval-store-load.md](eval-store-load.md) (§4–§6 there) and does not repeat it.*

**Conventions.**
- `iets:path:line` cites the clone. `nix:` cites upstream 2.37 (`/home/jon/projects/nix`).
- **[I]** marks an inference; **[M-iets]** marks a number iets publishes but that was not re-measured here.
- **U** = helps unmodified CppNix clients, **D** = DetNix, **C** = needs a cooperating client (iets or a patched evaluator).

**Licence.** iets is **LGPL-2.1-or-later** (`iets:Cargo.toml:4`, `iets:COPYING`; README says "like Nix", `iets:README.md:187-192`). Some of its files are copied from Nix. `proto/nix_remote.proto` is vendored verbatim from Mic92/nix-grpc-store @ `b67b3697` under **MIT** (`iets:proto/nix_remote.proto:1-2`). ekabuild (MIT/Apache-2.0) may take ideas, formats and the MIT proto, but no iets Rust code.

---

## 0. Summary

1. **iets's big lever is client-side and cannot be reproduced by a daemon.** It evaluates with zero store writes: `.drv`s stay in memory and sources become *virtual* store paths. A **tracing cache** then replays a whole command's result after re-validating its read set:
   - a NixOS `drvPath` hit takes 0.028 s, against 5.1 s for warm Nix 2.34.8 [M-iets];
   - a warm `build` asks the daemon about **one or two root paths**.

   No daemon-side cache can see attribute paths or the evaluator's read set. iets itself measured a shared "attr → drvPath" cache and **rejected it** (`iets:docs/explanation/history.md:346-358`).
2. **Where iets does touch the daemon, the cost is ingest throughput, and it says so.** A cold NixOS upload of 4,184 paths took 1.89 s in one `AddMultipleToStore` against a C++ daemon. That is longer than the evaluation itself (1.48 s). iets traces it to **0.3–0.5 ms per path of per-path SQLite registration**, and found no client-side change that helped (`iets:docs/explanation/transports.md:33,47-49`; `history.md:276-294`). This is the strongest outside evidence yet for eval-store-load §4.3 (group commit) and §6 #5 (parallel `AddMultipleToStore`).
3. **Blob identity already matches.** iets names every file by plain `blake3(bytes)` (`iets:src/treestore/pack.rs:31-35`). That is exactly the ekacas blob digest (substitution-protocol §3.6). Its trees, however, are a flat per-input index with no directory digests, and its packs are LZ4. Blob-level interop is free; tree-level interop needs a shared directory encoding.
4. **The best co-design target is a batched tree-manifest upload**, `AddTrees`, that iets's plan can emit without re-reading files (§4c). A **directory-digest reference** would make the ~400 nixpkgs-subtree source paths of a NixOS eval metadata-only. It should live in the MIT nix-grpc-store proto (or a sibling service), not in an iets-only protocol.
5. **"Treestore sharing" mostly exists already, without a new API.**
   - iets reads `/nix/store` first when the daemon says a locked input is valid.
   - It also asks the daemon to *substitute* a locked input (`QueryValidPaths` with `substitute=true`) before fetching it itself (`iets:src/source/remote.rs:1-4,517-541`).
   - So ekabuild can serve iets's sources from its CAS by making that substitute query hit a local CAS tier. Sharing pack files is a later, optional step (§4b).
6. **Lazy "valid but unmaterialised" source paths are unsafe for unmodified clients** (§4d). C++ clients read `/nix/store` directly, and a missing file can silently turn `pathExists` false and change a derivation. Keep "valid ⇒ real files". Get laziness from "CAS-resident but not valid" plus instant local substitution, or from an `EnsurePath`-style materialise op for cooperating clients.

---

## 1. Architecture

### 1.1 The evaluator

- **Pipeline.** Lexer and parser produce a per-file AST arena. `compile` turns it into IR, resolving every variable to `Local{depth,index}` or `WithVar` and merging attribute paths. A tree-walking evaluator runs over the IR, with no bytecode VM (`iets:ARCHITECTURE.md:55-63`; `iets:docs/explanation/evaluation.md:8-23`).
- **Values.** Each value is an 8-byte tagged `Word` with a 3-bit tag. It can be a 61-bit immediate int, a pointer, one of three thunk shapes, `THUNK_MAP` (a `mapAttrs` entry that is a descriptor plus an index, with **no thunk object**), a lambda, or an immediate (`evaluation.md:46-70`).
  - Attribute sets are sorted by symbol id. `//` with a left side of eight or more entries yields an **`AttrsUnion`** of up to 8 leaves, merged through a loser tree, rather than a copy (`evaluation.md:100-111`).
  - Strings are interned by a 64-bit content hash and share their bytes (`:113-124`).
- **Laziness.** A thunk is two words and is overwritten in place, which is graph reduction (`evaluation.md:25-44`).
- **String context.** Three kinds: `Opaque(path)`, `DrvDeep(drv)` and `Built{drv,output}`. `derivationStrict` turns context into `inputDrvs`/`inputSrcs` (`evaluation.md:76-83`).
- **Memory.** There is one bump arena per worker and **nothing is ever freed**: object layout, not a collector, bounds peak memory (`evaluation.md:137-156`). `eval-jobs` restarts workers at `--max-memory-size`. ATerm text is dropped unless something reads it back (`:126-135`).
- **Parallelism is automatic.** Stackful fibers migrate across worker threads with work-stealing deques. A thunk is claimed by a CAS on its state word (payload → `BLACKHOLE(claimer)` → empty), and losers park on a side table sharded by address (`evaluation.md:162-214`). Speculative helpers never write cells and defer effects (`trace`, warnings, IFD builds) to the demand path, which keeps results deterministic (`:233-336`). Gains flatten past about 6 workers because the demand path follows one dependency chain (`:216-231`).

### 1.2 Caches: what is keyed how, and where it lives

All caches live under `~/.cache/iets`, one file per entry, staged and then renamed, with lock-free readers, CRC over key and content, and a TTL sweep (`iets:docs/explanation/caching.md:3-108`).

| Cache | Key | Granularity | What a hit skips |
|---|---|---|---|
| **IR** (`ir/`) | build id, file path, system, store dir, `pure-eval`, lint levels, **source** (`caching.md:11,126-133`; `iets:src/compile/cache.rs:192`) | per imported file, only via `import` | parse + compile: 229 ms vs 696 ms for the 3,500 files of nixos-server [M-iets] (`caching.md:112-116`) |
| **Tracing** (`trace/`) | hash of the *command*: build id, subcommand, expression or file **path**, `--arg`, `-A`, search path, system, store dir… (`caching.md:271-285`; `iets:src/trace/key.rs:1-31`) | **per command invocation** | the whole evaluation. The result replays stdout, root drv paths, `drvs` and `sources` for a `build` (`caching.md:291-306`) |
| **Input store** (`inputs/`) | store path implied by the lock's `narHash` | per fetched tree | fetching and unpacking. Not a cache: it is where the input lives (§1.3) |
| `revs/`, `refs/`, `valid-paths/` | archive URL → narHash; forge API URL → commit; `/nix/store` path + inode/ctime/size → verified hash | per URL / per path | network round trips; re-hashing `/nix/store` content when no daemon is reachable (`caching.md:417-429`; `iets:src/source/valid_paths.rs:1-4`) |

**The tracing cache's invalidation model** is the main idea worth knowing, even though a daemon cannot host it.
- Every primop that looks at the world records an **observation** (`iets:src/trace/mod.rs:96-160`; table at `caching.md:164-174`):
  - a file's size, mtime, ctime, dev, ino and sha256;
  - a directory listing's hash;
  - a path's kind;
  - a copied tree's NAR hash, plus a cheap **stat hash** (`lstat` only) used before any re-dump;
  - an env var, stored as a keyed hash;
  - an SCM query and its output.
- **Validation** re-checks the observations in parallel, and the lowest-indexed failure names the cause (`caching.md:249-266`).
- **Store immutability does most of the work.** A tree in the input store is *one* observation, its name, because the name is its NAR hash (`caching.md:443-447`). A `path:/nix/store/…-source` input costs two syscalls instead of 54k `lstat`s (`:225-230`). A fetched store path is recorded as "kind only" after a validity check: "a valid path does not change, and the garbage collector deletes what it invalidates" (`:238-241`). Build outputs are not observations at all (`:232-236`).
- **Measured** [M-iets] on nixos-server: 5,340 observations, a 1.1 MB read set, a hit in 0.04 s against 1.92 s for a full eval, and ~3% recording overhead at 1 worker (`caching.md:308-322`).

**What iets does *not* have:** a per-attribute cache in the style of Nix's flake eval cache. The tracing key is per command, so `-A a` and `-A b` are different entries. A **published, signed "attr A of source S → drvPath" index** was measured at 4.5 MB for 80k jobs and not built: a local trace hit is 0.03 s and a full NixOS eval is ~1 s (`history.md:346-358`).

### 1.3 Sources without copies

- **Input store** (`iets:src/treestore/mod.rs:1-33`, `pack.rs:1-14`):
  - Each fetched input is one index file, `inputs/<store-path-basename>`. It holds the verified NAR hash and size, then every member's name, mode, size and **blake3** (`iets:src/fetch/spool.rs:965-995`).
  - File bytes live in immutable, self-indexed **packs** under `inputs/packs/`: 256-entry fanout, LZ4 when that makes the object smaller, files ≥64 MiB streamed uncompressed. The design is taken from Mic92's nix-tarmac (`pack.rs:1-14,37-52`).
  - **Whole-file objects only, with no CDC.** iets *had* a CDC object store and a builder daemon and **removed both** (`history.md:337-344`).
- **Trust is self-verification.** `put` exists only with the expected hash (`mod.rs:347-372`). The NAR SHA-256 is computed on one thread while blobs are hashed, compressed and packed on up to eight others. A mismatch discards the still-temporary pack (`mod.rs:468-538`, esp. `:487-505`). Readers never re-hash, because the name is the hash (`caching.md:400-406`).
- **Measured** [M-iets]: a second nixpkgs revision 200 commits later costs **4–5 MiB** of new objects, against 247 MiB for a spool. Indexing a full revision takes 7.7 s and 94 MB peak, against 13.5 s and 382 MB unpacked (`caching.md:410-415`).
- **Lookup order for a locked input** (`iets:src/source/remote.rs:1-4`):
  1. `/nix/store` if the path is there *and* valid;
  2. the input store;
  3. ask the daemon to **substitute** it (`QueryValidPaths(substitute=true)`, `remote.rs:517-541`);
  4. fetch it itself.

  Validity comes from **one batched `QueryValidPaths`** covering this path plus every other lock input already on disk (`remote.rs:376-456`). With no daemon, iets hashes the content itself, cached in `valid-paths/` (`remote.rs:436-500`).
- **Virtual store paths.** `"${./x}"`, `builtins.path`, `filterSource` and a flake's own tree compute the **real CA store path** by NAR-hashing in-process (SHA-256), and **write nothing** (`iets:src/builtins/store_hooks.rs:760-866`).
  - The path is recorded in `ev.known` with its origin: a local dir plus filter, a spool tree plus subpath, or memory. Later reads of `/nix/store/<that>/…` are redirected to the origin (`store_hooks.rs:49-94`).
  - A whole spool tree reuses the index's NAR hash (`:797-805`). **A subtree of a spool tree is re-hashed from the packs** (`:806-813`), because the index has no per-directory digests.
  - Local trees record a `Tree` observation, so a trace hit skips the hashing (`:814-852`).
  - The hash is memoised per process (`src_to_store`, `:767-769,865`).

  So iets's "lazy store path" means *computed path, deferred upload*, not deferred hashing.

### 1.4 `.drv` generation and hashing

- `derivationStrict` builds the `Derivation`, computes `hashDerivationModulo` through `ModuloInputs`, and memoises it per drv path in a process-wide `DrvHashCache` (`iets:src/builtins/derivation.rs:812-944`; `iets:src/store/drv.rs:134-136,1018-1160`). It mirrors `drvHashes` in `nix:src/libstore/derivations.cc`.
- The ATerm is **rendered into the hasher** and kept only when something will read it: instantiation, the tracing cache, build, `--dump-drvs` or IFD (`derivation.rs:893-912`). Otherwise it is re-rendered later from the forced attrs (`derivation.rs:44-80`, `materialize`). This saved 331 MB on outpaths (`evaluation.md:126-132`).
- **No `.drv` is written during evaluation.** A `.drv` read during eval is answered from memory (`store_hooks.rs:76-86`). Foreign `.drv`s are read straight from `/nix/store` (`iets:src/remote/plan.rs:373-389`).
- **There is no persistent modulo cache.** Every run recomputes hashes for its whole graph. That is cheap next to evaluation **[I]**.

---

## 2. Store interaction

### 2.1 During evaluation: almost nothing

- **Locked inputs.** At most one batched `QueryValidPaths` per run, plus a `substitute=true` query for an input that is not on disk (§1.3).
- **`references_of`** (`QueryPathInfo`) for a store path given with context, prefetched on a thread and memoised (`iets:src/store/locate.rs:53-95`).
- **IFD.** Builds go through the build dispatcher. Helper fibers that are *certain* to be needed start IFD builds early and in parallel over up to 8 connections, and the build the demand path waits on goes first (`evaluation.md:338-374`).
- **No** `AddTempRoot`, `IsValidPath` or `AddToStore` per drv or per source. Compare ~20k round trips for a warm CppNix NixOS eval (eval-store-load §0).

### 2.2 At build time: plan → query → upload → build

1. **Plan** (`iets:src/remote/plan.rs:145-160,396-420`): the post-order closure of root drvs, plus sources ordered so that a `toFile` text comes after the sources it references.
2. **Top-down missing query** (`plan.rs:175-240`, `missing_top_down`):
   - Ask about the roots. A valid path "answers for its closure", because the daemon guarantees valid ⇒ references valid.
   - Descend singly for `TOP_DOWN_LEVELS = 2`, then ask about everything left in one call.
   - A warm store answers in one or two tiny calls: 248–336 bytes instead of 62 KB for hello (`transports.md:37-43`). Against farm.numtide.com a cache hit fell from 34.6 s to 0.246 s, because that farm's large `QueryValidPaths` is slow (`transports.md:136-148`).
3. **Resolve and hash** only the missing sources, on a thread pool, reusing eval-time NAR hashes when the filter is the same (`plan.rs:111-124,280-320,361-366`). It re-checks that a source still hashes to its path (`:323-344`). It **pre-hashes ATerms** (text sha256 + NAR sha256) in parallel, so the connection only writes bytes (`plan.rs:51-109`).
4. **Upload**: one `AddMultipleToStore` (44) in registration order, references before referrers (`iets:src/build/upload.rs:175-212`; `iets:src/remote/worker/mod.rs:1085-1113`). An incremental `StreamUpload` serves `eval-jobs` and walks only the not-yet-registered part of the closure per batch (`upload.rs:1-14,214-330`).
5. **Build**: `BuildPathsWithResults` (46), one request per *ready set*. Per-drv requests were 7–10× slower, because each starts a daemon worker (`transports.md:8-13`; `history.md:285-288`).

**Worker-protocol client details** (`iets:src/remote/worker/mod.rs`):
- It needs protocol ≥1.35 (`iets:docs/reference/divergences.md:743-752`).
- It pipelines `AddTempRoot` in chunks of 512, with ≤64 unread replies queued behind the next query (`mod.rs:115-123`).
- It never uses ops 7, 49 or 50.

**Tried and removed:** connection pools, multiple uploaders, upload batches of 32 or 256, and submitting builds while uploading. "None paid … the daemon registers paths one SQLite transaction at a time, at 0.3–0.5 ms per path" (`history.md:276-294`).

**No daemon:**
- Evaluation works with none, and validity falls back to hashing.
- IFD and builds go to `ssh-ng://` or `grpc://` builders, with outputs copied into `~/.cache/iets/outputs` and their closure fetched lazily (`caching.md:454-482`).
- GC roots that cannot be registered produce a warning (`caching.md:524-525`).

### 2.3 The gRPC proto

- **Who serves it.** Mic92's **nix-grpc-store**. The server hands the `Connect` tunnel to `nix::daemon::processConnection`, i.e. C++ libstore (`proto:136-140`). iets is a pure client by policy: "Its daemon is somebody else's daemon, which is the point" (`iets:ARCHITECTURE.md:51-53`). iets vendors the proto verbatim, so it is compatible by construction at `b67b3697`.
- **Shape** (`proto:141-150,310-312`):
  - `NixRemote{Connect, QueryValidPaths, AddMultipleToStore, QueryPathInfos, FetchNars, BuildDerivation, QueryMissing, StoreInfo, GetBuildLog}`
  - `Scheduler{Schedule, WorkerSession}`, a Want/Assigned/Expect/Done placement protocol.
  - **Payloads are worker-protocol serialisations** inside zstd streams: `ValidPathInfo` 1.16, `BasicDerivation`, `BuildResult` (`proto:25-28,42-43,53-70,111-117`). One zstd stream across all paths of an upload: 490 KB against 2.66 MB over the worker protocol for cold hello (`transports.md:112-117`).
  - There is **no tree, blob or manifest RPC**.
- **Could ekabuild serve it natively? Yes [I].**
  - `Connect` is a byte tunnel into ekabuild's own worker-protocol engine.
  - The batch RPCs reuse the same codecs.
  - `Scheduler` maps onto the orchestrator's placement layer ([orchestrator.md](orchestrator.md)).
  - Cost: tonic/prost (MIT), TLS and OIDC/mTLS auth, and tracking an upstream proto that has already changed incompatibly once (`BuildPaths` dropped, `history.md:203-213`).
  - Benefit: iets, and CppNix with the nix-grpc-store plugin, talk to ekabuild with no extra code, and it gives extensions a cleaner home than new worker opcodes.

---

## 3. Measurable wins (all [M-iets])

| What | iets | Reference | Source |
|---|---|---|---|
| nixos-server eval, warm page cache | 0.824 s (1 worker), 0.437 s (4) | Nix 2.36.0 `nix-instantiate`: 2.134 s (2.6× / 4.9×) | `iets:bench/results/nixos-server.md` |
| nixos-plasma | 1.284 s / 0.554 s | 3.467 s (2.7× / 6.3×) | `nixos-plasma.md` |
| nixos-server, cold page cache | 1.385 s / 0.674 s | 2.754 s (2.0× / 4.1×) | `nixos-server-cold.md` |
| Peak RSS, nixos-server, 1 worker | 659 MB | 690 MB | `evaluation.md:145-150` |
| Peak RSS, nixpkgs outpaths | 7.2 GB (one process) | 4.8 GB per nix-eval-jobs worker, restarted | same |
| Tracing-cache hit, NixOS `drvPath` | 0.028 s | 5.1 s (Nix 2.34.8, warm flake eval cache) | `caching.md:330-337` |
| `eval-jobs` release-small, 4 workers | 0.29 s | nix-eval-jobs 0.68 s | `caching.md:138-143` |
| NAR hash of nixpkgs (212 MB) | 665 ms | `nix hash path` 1,665 ms | `transports.md:181` |
| Cold upload, nixos-server (C++ daemon) | 4,184 paths, 40.4 MB, **1.89 s** in one op | eval itself 1.48 s | `transports.md:33` |
| Warm build check | 2 ops / ~300 B | CppNix ~20k round trips (eval-store-load §2) | `transports.md:37-43` |

- **Benchmark caveats.**
  - The eval benchmarks are `nix-instantiate --eval --strict`, which sets `readOnlyMode` (`nix:src/nix/nix-instantiate/nix-instantiate.cc:166-167`), and `iets --no-cache` (`iets:bench/run.nu:64-69`).
  - So the ratios are **pure evaluator speed, with no daemon traffic on either side and no IR cache**.
  - Real `nix build` gaps are larger by the ~1 s (Linux) to ~20 s (macOS) of per-drv IPC in eval-store-load §2.3 **[I]**.
  - The host was a Ryzen 9 7950X3D with nixpkgs `a831408e`, on 2026-12-05 (`iets:bench/results/env.txt`).
- **Why it is faster** (from the docs, not profiled here):
  - IR with resolved scopes;
  - 8-byte words, `THUNK_MAP` and `AttrsUnion`, which together took outpaths from 13.3 GB to 7.1 GB of arena;
  - string dedup;
  - no GC;
  - fiber-parallel forcing;
  - no store round trips inside `derivationStrict`.

---

## 4. Ideas for ekabuild

### (a) A daemon-side persistent "eval-adjacent" cache

| Variant | Verdict | Who | Impact | Effort |
|---|---|---|---|---|
| `drvPath` for (flake lock hash, attr path) | **Don't.** The daemon never sees attr paths or the evaluator's read set from a CppNix client, and CppNix already keeps exactly this client-side (`eval-cache-v6`; eval-store-load row o). For iets, a 0.03 s local trace hit beats any socket lookup, and iets rejected the shared variant (`history.md:346-358`). The only niche is sharing among CI runners on one host **[I]**, and the read-set model makes cross-user sharing unsound for impure inputs | — | ~0 | M |
| `.drv` text → path, so that `AddToStore` of an existing drv is O(1) | **Already implied** by eval-store-load §4.4: a text path is `f(name, sha256(text), refs)`, ~2 µs for 4 KB. Keep validity in memory and reply without any write. **New from iets:** pre-hash in parallel on the *client* (`plan.rs:72-109`). The daemon equivalent is to parallelise text-path hashing across an `AddMultipleToStore` batch | U, D, C | M (cold evals) | S |
| Persistent `drvPath → hashDerivationModulo / output paths` | Useful to the **daemon itself**: verifying input-addressed outputs of uploaded drvs (§5), `QueryDerivationOutputMap`, and CA resolution. iets keeps it only in memory (`drv.rs:134`) | internal | L–M | S |
| **(tree root → narHash)** per ingestion method | Keep, as in eval-store-load §4.1. It is the enabler for (c) | C | enabler | S |

### (b) Treestore sharing: ekabuild's CAS as iets's input store

**Alignment check.**
- **Same blob identity.** iets uses `blake3(file bytes)` (`pack.rs:33-35`), and so does ekacas (substitution-protocol §3.6).
- **Different everything else.**
  - iets has a flat per-input index with no directory digests; ekacas uses casita `directory.v1`.
  - iets stores LZ4 whole files; ekacas uses zstd chunks and FastCDC for large files. A blob id still equals the BLAKE3 of the whole file, and a single-chunk blob's chunk id equals its blob id.

**Levels, cheapest first:**

1. **B0, zero API (U-level effort, helps C today).**
   - iets already prefers `/nix/store` when the daemon says a locked input is valid, and already asks the daemon to *substitute* a missing locked input before fetching (`remote.rs:517-541`).
   - If ekabuild's local CAS tier (cold paths, previous nixpkgs revisions) satisfies `QueryValidPaths(substitute=true)` by materialising from blobs, iets stops keeping its own copy of anything ekabuild has.
   - If a CAS-aware substituter (substitution-protocol) can build a *new* nixpkgs revision from the previous one plus ~5 MiB of new blobs, iets's input fetch becomes a delta download done by the daemon.
   - **Effort: none beyond the planned cold tier and substituter.**
   - **Caveat:** order matters. iets checks its own input store *before* asking the daemon (`remote.rs:1-4`), so this only helps users who start with an empty iets cache or who opt in (see B2).
2. **B1, registration instead of pack sharing (C).**
   - iets's `treestore::put` gets a daemon backend: after a verified fetch, upload the tree to ekabuild as a fixed-output source with the lock's `narHash` via (c), and drop the local pack.
   - Any user may add CA paths, so no trust is needed; the daemon re-verifies.
   - From then on B0 applies. Disk saving: one copy instead of iets packs + `/nix/store` + CAS.
   - Cost: the tree is materialised into `/nix/store`. That costs ~92k inode creations for nixpkgs **[I]** unless it lands in the cold tier (§4d).
3. **B2, read-only CAS access for cold trees (C).** An op `OpenTree(storePath | narHash)` returns the manifest (the entries plus blob ids) and a read channel. Options:
   - **Blob RPC** over the socket. Simple, costs a copy per read, and is too slow for eval's ~3.5k file reads only if RTT dominates: 3.5k × 20 µs ≈ 70 ms **[I]**.
   - **`SCM_RIGHTS` pack fds** plus an MIT `ekacas` reader crate that iets (LGPL) may depend on, so the client mmaps and decompresses itself.
   - **World-readable immutable packs** at a fixed path, with no socket at all.

   **Security:**
   - Everything in a *valid* path is already world-readable in `/nix/store`, so exposing it leaks nothing.
   - But packs also hold blobs of in-flight uploads, failed builds and GC-dead paths until compaction. Pack-level fd or mmap sharing therefore needs **"public" packs that contain only blobs of valid paths**, or per-blob checks.
   - Expose only through an `O_RDONLY` fd, never a writable mapping.
   - It also leaks existence: "does someone have blob X?" (eval-store-load §3.4).

   **Format coupling:** iets would read ekabuild's pack format, so that format must be versioned and documented in `ekacas`.
   - **Impact:** disk and fetch savings for iets users on an ekabuild host. Eval speed is roughly neutral, since iets already reads packs with one `pread` (`mod.rs:122-132`).
   - **Effort:** M–L. **Do this only after B0 and B1, and only if numtide wants it.**

### (c) Negotiated tree-manifest upload, co-designed with iets's plan

**Fit.**
- iets's `Object::Source` already carries `nar_hash` and `nar_size` (`plan.rs:26-33`).
- For spool trees it also has every member's blake3 in the index, so it can emit a manifest **without reading file bytes**.
- For local trees (`Src::Fs`) it reads every byte for the NAR hash anyway (`store_hooks.rs:840-843`), so it can feed BLAKE3 in the same pass. That is ~+0.05 s per 200 MB [M, eval-store-load §2.1].

**Proposed `AddTrees` (batch-native; one request/response pair, then blobs):**

```
→ AddTrees { paths: [ { name, ca = "fixed:r:sha256:<narHash>", narSize, refs,
                        root: Tree { entries in NAR order: (relpath, type, exec, size, blake3 | symlink target) }
                             | DirRef { directory.v1 digest, optional subpath } } ] }
← Missing  { blake3 set, deduplicated across all paths in the batch }
→ Blobs    { one zstd stream of (blake3, len, bytes) }
← Result   { per path: ValidPathInfo | error }
```

**Daemon side:**
1. Verify each blob's BLAKE3 as it streams in.
2. Build the Merkle directory objects itself.
3. Find `(root, nar) → (narHash, narSize)` in the cache, or recompute SHA-256 by rendering the NAR from the CAS (~2 GB/s).
4. Compare with the client's `ca` and register in one group commit.
5. **Never trust the client's root or narHash.**

**`DirRef` is the iets-inspired twist.**
- The 413 paths the local daemon lacked for nixos-server were **nixpkgs subtrees** that no local eval had copied yet: 23.2 MB, 1.67 s (`transports.md:35,43-45`).
- Each is a subdirectory of a tree the daemon already holds. If the client can name it as "directory D of tree T", the upload is ~100 bytes per path and the daemon does a hash lookup.
- For that, iets needs per-directory digests in its index (casita `directory.v1`), or a reference like "subpath `pkgs/foo` of the tree whose narHash is H". The second needs **no new client hashing**, because the daemon resolves H through its root index **[I]**.

**Where it lives.**
- Prefer a **new service next to `NixRemote`** in the MIT proto, proposed to Mic92 and numtide, or a feature-negotiated worker op (`ekabuild-trees`) for socket clients.
- iets keeps one upload abstraction (`build::backend::Backend`, `upload.rs:13-14`), so either transport works.
- **Ordering:** `AddTrees` objects and `.drv`s must commit in one batch with intra-batch references allowed. iets already orders references first (`upload.rs:175-212`).

**Impact:**
- Cold NixOS upload: 40 MB → a few MB, dominated by `.drv` text.
- nixpkgs bump with the registry pin: 212 MB NAR → ~5 MB of changed blobs [M-iets ratio, `caching.md:410-413`].
- Subtree paths: ~0 bytes.

**Effort:** M (spec, fuzzing, two implementations). It **needs numtide buy-in**. iets's history shows they remove features that do not measurably pay, so bring numbers.

### (d) Lazy materialisation: valid but unmaterialised sources

**Safety for unmodified clients: not safe as a general mode.**
- A CppNix daemon client is a `LocalFSStore` and reads `/nix/store` directly:
  - store accessors, with `requireValidPath` in pure eval (eval-store-load row m);
  - `readDerivation` of input `.drv`s;
  - `nix-store --dump` in some flows;
  - and every non-Nix program.
- A valid-but-absent path produces ENOENT, or worse, **`builtins.pathExists` returns false and the evaluation silently produces a different derivation**. Cold `.drv`s referenced by hot ones can be read without any daemon call in between.
- iets's own caches also assume a valid path is present and immutable until GC: a trace hit only re-stats its kind (`caching.md:238-241`). **Demoting a valid path to cold in place breaks that assumption.**

**What is safe:**
1. **Not valid, but CAS-resident** (design-space §2's cold tier):
   - `QueryValidPaths` says missing.
   - `substitute=true` or a build materialises instantly from the CAS.
   - An unmodified client that re-adds the path pays only the socket (streaming dedup, eval-store-load §4.1).
   - This keeps "valid ⇒ real files". **Recommended. U, D, C.**
2. **Remote-only builds** (orchestrator): sources uploaded for a build placed on another executor can stay in the CAS and **never be registered locally**. Register them only when a local consumer appears. **C and U, low risk.**
3. **Per-connection opt-in for cooperating clients:**
   - The client negotiates `ekabuild-cold-ok` and promises to call a materialise op before reading. Plain `EnsurePath` (op 10) is the natural spelling, since for a valid path it is a no-op today.
   - Paths it adds may then be valid-cold, *provided* no non-cooperating connection has been told they are valid. The first `IsValidPath`, `QueryPathInfo` or `AddTempRoot` from such a connection forces materialisation before the reply.
   - Two holes remain: direct reads by path from non-daemon processes, and `.drv` closure reads. Keep it **off by default**.
   - **Impact:** avoids the ~92k-inode write of the nixpkgs tree when it is only a build input on a remote executor. Small otherwise **[I]**.
4. **Filesystem-level lazy fill** (FUSE, or fanotify pre-content events): valid-and-readable on demand. It is still not free, because the directory skeleton must exist. This belongs with the composefs/FUSE options in design-space.

### (e) Other ideas worth taking

1. **Top-down validity is free for ekabuild to support.** iets relies on "valid ⇒ references valid" to answer a whole closure from 1–2 root queries.
   - ekabuild must guarantee that invariant across crashes (prefix-consistent group commit, eval-store-load §4.3).
   - It must also make tiny `QueryValidPaths` calls cheap. **U, C. S.**
2. **Group commit, now with outside numbers.** 0.3–0.5 ms per path on the C++ daemon is the cold-upload floor for every client. A 4,184-path upload should drop from 1.89 s to ~0.2–0.4 s with parallel ingest and one commit **[I]**. That would make a cold iets build of a NixOS system eval-bound again. **U, D, C. M.**
3. **Cross-path compression on remote transports.** One zstd stream across all paths of a batch gave 5.4× fewer bytes (`transports.md:115-117`). Use it for ekabuild↔ekabuild ssh and peer transfer; the worker protocol has none.
4. **Batch-native everything.** iets asks validity for *all* lock inputs on disk in its first query (`remote.rs:445-456`) and builds per ready set. Size the ekabuild fast paths for 10³–10⁴ paths per op rather than per-op latency alone.
5. **IFD priority hint.** iets knows which IFD build blocks the demand path (`evaluation.md:369-374`). A negotiated per-build priority field, or a "blocking eval" flag on `BuildPathsWithResults`, lets ekabuild's global scheduler pre-empt for it (eval-store-load §4.7). **C. S.**
6. **Verify everything iets sends.** iets relies on the daemon to reject a wrong `fixed:r` NAR (`plan.rs:323-328`), and its `.drv`s come from an independent evaluator (§5). For untrusted clients, ekabuild should check input-addressed output paths of uploaded drvs against `hashDerivationModulo` on ingest **[I]**: C++ checks only at build time. **U, C. M.**
7. **The store-immutability contract is load-bearing for client caches.** Both iets (`caching.md:225-241`) and CppNix's fetcher cache assume a valid path's bytes never change.
   - ekabuild's repair, optimise (reflink, not hardlink) and cold demotion must preserve that.
   - Demotion must invalidate first, or it must go through a filesystem that keeps the path readable.
8. **A flat index is a cautionary tale.** Without directory digests, iets re-hashes every subtree copy from the packs (`store_hooks.rs:806-813`). ekabuild's Merkle directories plus the `(root → narHash)` cache let it answer "what is the store path of subtree S of tree T" without reading bytes. It could expose this as a cooperating-client query **[I]**.

---

## 5. Risks

- **A young, fast-moving partner.**
  - iets is 0.4.1, two to three months old, and calls itself "LLM-ware … the insides of the project are not 100% understood by me" (`README.md:118-136`).
  - Its library never frees memory (`README.md:110-111`).
  - It removes subsystems readily: its builder daemon, its CDC store, the scheduling flags (`history.md`).
  - **Mitigation:** define every interface in terms of ekabuild/ekacas formats (plain-BLAKE3 blobs, `directory.v1`, worker-protocol `ValidPathInfo`) and in the MIT proto. Never depend on iets's pack or index format, which has its own version byte and changes at will. Anything built for iets should also serve a patched CppNix or another evaluator.
- **Licence.** LGPL-2.1+ code must not enter ekabuild. Reading it for ideas is fine; port nothing line by line. The MIT proto is reusable. An MIT/Apache `ekacas` crate can be consumed *by* iets, because a permissive crate can go into LGPL; the reverse cannot.
- **Semantic divergence from CppNix.** iets documents divergences (`iets:docs/reference/divergences.md`), e.g. non-UTF-8 `builder`/`system`/env names (`:148-182`) and parallel-eval call depth (`:283-291`).
  - Parity on NixOS `drvPath`s is its first goal (`ARCHITECTURE.md:29-31`).
  - **For the daemon, divergence cannot corrupt the store as long as CA paths are verified.** It can produce different drv paths (cache misses) or invalid input-addressed output paths, which is why (e)6 matters.
- **Ecosystem split.** Extensions only iets speaks create a two-tier client story. Keep every iets-facing win also reachable by unmodified clients through a daemon-only path (streaming dedup, group commit), and treat C features as accelerators.
- **Proto ownership.** nix-grpc-store is Mic92's, and its API has already changed incompatibly once (`history.md:203-213`). Serving it means tracking it. Propose `AddTrees` upstream rather than forking.
- **Security of shared CAS reads** (B2): existence side channels and staging-blob exposure, as discussed above.

---

## 6. Prioritised recommendations

| # | Recommendation | Who | Impact | Effort |
|---|---|---|---|---|
| 1 | **Parallel `AddMultipleToStore` + group commit**, with refs allowed within a batch, plus fast `QueryValidPaths` for both tiny and 10⁴-path queries. iets's measured 0.3–0.5 ms/path C++ floor is the target to beat (§2.2, §4e2) | U, D, C | **High**: a cold iets NixOS upload 1.89 s → ~0.3 s [I]; the same path serves `nix copy` | M (already §4.3 / #5 in eval-store-load) |
| 2 | **Cold CAS tier answers `QueryValidPaths(substitute=true)`** and `EnsurePath` instantly. iets already asks this for locked inputs (§4b B0, §4d-1) | U, D, C | Medium–high: no source re-fetch or re-copy of trees ekabuild has seen | Low on top of the planned cold tier |
| 3 | **Keep "valid ⇒ real files"**: no general valid-but-cold mode; remote-only uploads stay unregistered (§4d) | U | Avoids silent eval divergence | — |
| 4 | **Serve nix-grpc-store `NixRemote` natively** (worker codecs + tunnel), with `Scheduler` mapped to the orchestrator (§2.3) | C (iets, CppNix + plugin) | Medium: one zstd stream per upload; a home for extensions | M |
| 5 | **Propose `AddTrees` with `DirRef`** to numtide and Mic92 (§4c), backed by `(root → narHash)` and `directory.v1` | C | High for iets: nixpkgs bump ~212 MB → ~5 MB; subtree sources ~0 B | M + partner buy-in |
| 6 | **Verify uploaded drvs** (input-addressed outputs vs `hashDerivationModulo`), and keep a persistent modulo/output-map cache for that (§4a, §4e6) | U, C | Safety with independent evaluators | M |
| 7 | **IFD priority hint** on build requests from eval connections (§4e5) | C (D/U via heuristics) | Medium for IFD-heavy code | S once the scheduler exists |
| 8 | **Daemon-backed `treestore` (B1), then optionally read-only pack sharing (B2)**, only if numtide wants it | C | Disk: one copy instead of three; eval speed neutral | M–L |
| — | **Don't** build a daemon-side attr → drvPath eval cache (§4a). The win is client-side tracing, which a daemon cannot host | | | |

**Suggested next step (not done; no contact made):** once #1 exists, benchmark iets `build --no-build` of nixos-server against ekabuild versus the C++ daemon, reproducing `transports.md:33-35`. Bring those numbers to a numtide proposal for #5.

---

## Sources

**iets @ `7a2de43a`:**
- `README.md`, `ARCHITECTURE.md`, `Cargo.toml`, `COPYING`, `VERSION`.
- `docs/explanation/{evaluation,caching,transports,history}.md`, `docs/reference/{divergences,builders}.md`.
- `bench/run.nu`, `bench/results/{env.txt,nixos-*.md}`.
- `src/treestore/{mod,pack}.rs`, `src/fetch/spool.rs`, `src/builtins/{store_hooks,derivation}.rs`.
- `src/store/{drv,locate}.rs`, `src/source/{remote,valid_paths}.rs`.
- `src/remote/{plan.rs,worker/mod.rs}`, `src/build/upload.rs`.
- `src/trace/{key,mod}.rs`, `src/compile/cache.rs`.
- `proto/nix_remote.proto` (MIT, nix-grpc-store `b67b3697`).

**Upstream Nix:** `src/nix/nix-instantiate/nix-instantiate.cc:166-167`.

**ekabuild:** [eval-store-load.md](eval-store-load.md), [substitution-protocol.md](substitution-protocol.md) §3.6/§5, [rust-stack.md](rust-stack.md), [cas/design-space.md](cas/design-space.md) §2, [orchestrator.md](orchestrator.md).
