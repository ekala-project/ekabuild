# M4 design: cheap updates

*Proposed 2026-12-24. Inputs: `research/README.md` (Decisions 3, 5–9, 19–22), `research/architecture-roadmap.md` §2.5 and §5 (M4 row), `research/substitution-protocol.md` (cited as **SP §n**), `research/cas/{casita,ekapkgs-cli,design-space}.md`, `research/experiments/{dedup-results,materialisation}.md`, `docs/m1-design.md` (CAS objects, packs, reclamation), `docs/concerns.md`, the code in `crates/ekacas`, `crates/ekabuild-store/src/{objects,compact.rs}` and `crates/ekabuild-subst`, ekapkgs-cli at `c87de4a` (`../ekapkgs-cli`) and casita (`../casita`). This is a design only; nothing here is implemented. Every point that needs the user is marked **DECISION NEEDED**, and §11 collects them.*

## 0. Summary

- **What M4 adds.** It adds a chunk-granular, signed, static-hostable substitution protocol ("ekacas cache v1"). Clients use it to fetch only the CAS objects they lack, ingest them straight into the CAS, verify the signed `NarHash`, then materialise.
- **Other deliverables:**
  - `ekabuild push`;
  - an opt-in HTTP cache endpoint in `ekabuildd`;
  - a **cold tier** of GC'd paths that can be re-materialised without any download;
  - the adoption plan for ekapkgs-serve.
- **What does not change:**
  - `/nix/store` still behaves exactly as upstream (Decision 3);
  - the worker protocol is unchanged;
  - stock Nix clients keep working against the same caches.
- **Main finding: the roadmap's "≥5× below NAR" target cannot be reached with chunking alone on the measured channel bumps.** CDC 16K gives 1.4× daily (91 vs 130 MiB) and 2.1× weekly (855 vs 1797 MiB). Only the E1 system update reached 7×. The rest of the gap is in hash-only rebuilds, which differ by tens of bytes per binary. §1 and §7 therefore propose splitting the milestone:
  - **M4a** delivers the protocol at chunk granularity;
  - **M4b** adds publisher-computed `zstd --patch-from` deltas, gated by a measurement.

## 1. Scope and exit criteria

**In scope (M4a):**
- the ekacas cache v1 formats (§2);
- the client in ekabuildd (§5);
- `ekabuild push` to `file://` and HTTP caches (§4);
- the ekabuildd HTTP cache endpoint, which lets another local ekabuild act as a cache (§5.5);
- the cold tier (§6);
- the ekapkgs-serve adoption PR (§3).

**Out of scope:**
- the iroh/peer protocol and server-side have-root pruning (M6);
- casita-style sliced deltas (M6);
- bao outboards: not needed, because every object is ≤ 64 KiB (§2.4);
- `nix copy --from` run by a C++ client, which downloads NARs itself (SP §1);
- S3 SigV4 upload (§4.3).

**Measured quantities.** All measurements reuse the channel-bump closures of `research/experiments/results/bump-channel/` (R-7d, R-2d, R-1d and R0; `paths-*.txt`, `closure-*.json.gz`, `scripts/pkgs.nix`). The new harness `conformance/bench/update-delta/` works in three steps:
1. **Fixture (network, once).** Substitute the four closures from cache.nixos.org into a scratch chroot store, as in the original experiment. Then run `ekabuild push --nar` for each closure into one `file://` fixture cache. The fixture is reused offline afterwards.
2. **Serve.** A bench HTTP server (Rust, in the bench crate) serves the fixture with `Range` support. It counts response body bytes and requests per class: narinfo, manifest, listing, pack, NAR.
3. **Run.** For each pair (daily R-1d→R0, daily-b R-2d→R-1d, weekly R-7d→R0), start a fresh relocated ekabuildd, realise closure A, then realise closure B, and record the bytes and requests for B only. Run three configurations:
   - **stock**: CAS substitution off (`cas-substitution = false`), and the C++ daemon as a cross-check;
   - **cas**: M4a;
   - **cas+delta**: M4b.

**Exit criteria.** **DECISION NEEDED (D1)**, because the roadmap's exit criterion is not attainable as written:

| Criterion | How measured | M4a target | M4b target |
|---|---|---|---|
| **Transfer ≈ blob delta** | cas bytes for B versus the `dedup-measure` cdc16 prediction (91 / 111 / 855 MiB) | ≤ 1.10 × prediction, plus metadata ≤ 3% | — |
| **Weekly (mass rebuild) vs stock** | stock bytes / cas bytes | ≥ 2.0× (measured prediction: 2.1×) | **≥ 5×** (needs deltas for the 672 hash-only rebuilds; §7) |
| **Daily vs stock** | same | ≥ 1.3× | ≥ 2× (firefox point releases really rewrite libxul) |
| **System update (E1-like)** | replay system-32 → system-33 from `results/{g32,new33}` | **≥ 5×** (measured 7×) | — |
| **Rollback** | §6.3: GC a generation, then realise it with `substituters = ""` | 0 network bytes; within the budget | — |
| **Fallback** | the same runs against a stock-only cache, and per-path failure injection | byte-identical to stock; no failed realisations | — |

Options for D1:
- (a) keep "≥5× daily and weekly" as the M4 gate, which makes deltas part of M4 and the gate risky;
- (b) the split targets above;
- (c) drop numeric targets and gate on "≈ blob delta" only.

**Recommendation: (b).** M4a ships the measurable protocol win. M4b is entered only if its experiment (§7) shows that `--patch-from` takes the weekly rebuild subset below ~150 MiB.

## 2. Formats: ekacas cache v1

All formats are frozen once published, with golden vectors (§9). New format code lives in `ekacas` (MIT/Apache, shared with ekapkgs-serve).

### 2.1 Objects and identities (unchanged from M1)

Objects are `chunk`, `directory` (`directory.v1`) and `blob-index` (`blob.v1`, stored under the blob digest), all identified by plain BLAKE3 (Decision 19). Chunking is FastCDC v2020 at 4/16/64 KiB above a 64 KiB threshold (`ekacas::chunking`). **Every object except large directories is ≤ 64 KiB**, so the cache needs no "standalone blob" objects, and therefore no seekable-zstd blobs and no bao (this simplifies SP §4.3–4.6 and §3.7). Text form: lowercase hex.

### 2.2 Packs: one format for local and wire

**DECISION NEEDED (D2): reuse the local pack format (`EKBPACK1` header plus `EKOB` records, `crates/ekabuild-store/src/objects/mod.rs`) unchanged as the wire pack.**

- Published packs carry `pack_id = 0`. They are named `cas/v1/p/<blake3(pack bytes)>.ekbp` and are immutable.
- A record is self-verifying: kind, digest, codec, `raw_len` and `stored_len`, plus `check` for blob indexes.
- **Benefits:**
  - push and fetch copy records **byte for byte**, with no recompression on either side;
  - the client appends verified records verbatim to its active pack;
  - `scan_pack` already parses and verifies the format;
  - a live ekabuild's own sealed packs can be served by range as they are (§5.5).
- **Footer.** Publishers append no footer; cache GC tools scan records sequentially.
- **Code move.** The record codec (`objects/format.rs`, `objects/codec.rs`) moves into a new `ekacas::pack` module (format only, no IO policy), so that ekapkgs-serve can use it.
- **Alternative:** SP §4.5's `EKACASP1` (varints and a footer). It saves ~6 bytes per record but needs transcoding everywhere.
- **Recommendation:** reuse the local format.

### 2.3 Path manifest (`cas/v1/m/<hashpart>.ekm`)

There is one manifest per store path, carrying everything a CAS client needs, so it replaces the narinfo GET. **DECISION NEEDED (D3): a custom frozen binary encoding (`ekm.v1`) in `ekacas`, rather than protobuf (SP §4.4).** A strict hand-written decoder with hard bounds is simpler to make canonical and DoS-safe, and needs no `protoc`. ekapkgs-serve's gRPC can carry it as `bytes`. Recommendation: custom binary.

The file is one zstd frame with the content size set. Its decompressed content is:

```
"EKM1" | u32le flags (0)
-- statement: what signatures cover (§2.5) --
str  store_path                 (u32le len + bytes; full path)
[32] nar_hash                   (SHA-256)
u64  nar_size
u32  n; n × str references      (full paths, sorted, unique)
str  deriver                    ("" = none)
str  ca                         ("" = none)
node root                       (u8 kind: 0 file → [32] digest, u64 size, u8 exec;
                                 1 dir → [32] digest, u64 recursive count; 2 symlink → str target)
u32  n; n × str sigs            (stock "name:base64", over the "1;" fingerprint)
u32  n; n × str cas_sigs        (over the "ekacas-1;" fingerprint)
-- tree: authenticated through root (Merkle) --
u32  n; n × (u32 len, directory.v1 bytes)       every directory of the path, root first, each once
u32  n; n × ([32] blob digest, u32 len, blob.v1) every blob index of the path
-- layout: unauthenticated hints, rewritable without the key --
u32  n; n × str pack_url        (relative to the cache root)
u32  n; n × (u8 kind, [32] digest, u32 pack, u64 offset, u32 record_len)   sorted by (kind, digest)
```

- **Bounds,** checked before allocation:
  - ≤ 64 MiB compressed and ≤ 512 MiB decompressed (from the frame's content size);
  - every count ≤ the remaining bytes divided by the minimum entry size;
  - strings ≤ 4096 bytes (store paths ≤ 211);
  - Σ file sizes in the tree ≤ `nar_size`;
  - directory depth < 64 and NAR name rules, as `ekacas::Directory::decode` already enforces.
- **Locations** cover every chunk and blob index of the path. Directories are inline, so a client can diff the whole tree after one GET.
- **Size.** About 45 bytes per location. E1's 96 new paths come to roughly 0.45 MB of trees plus 0.1 MB of locations, compressed (SP §2.3).

### 2.4 Static cache layout

Everything is plain GET and `Range` GET, served from any static host, S3/R2 or `file://`:

```
nix-cache-info                  stock + "CASLayout: v1"          (stock Nix ignores unknown keys, SP §3.5)
<hashpart>.narinfo              stock + CASRoot / CASManifest / CASSig (§2.6)
nar/<filehash>.nar.<ext>        stock NAR (optional, D9)
cas/v1/config.json              {"format":"ekacas-cache-v1","digest":"blake3","directory":"directory.v1",
                                 "blob_index":"blob.v1","pack":"EKBPACK1",
                                 "chunker":{"algo":"fastcdc-v2020","min":4096,"avg":16384,"max":65536,"threshold":65536}}
cas/v1/m/<hashpart>.ekm         manifest (§2.3); Cache-Control: max-age=300
cas/v1/p/<blake3>.ekbp          pack; immutable; Cache-Control: max-age=31536000, immutable
cas/v1/r/<hashpart>.ekc         closure listing of a pushed root: zstd frame of "EKC1" + sorted store-path
                                base names, one per line; unsigned hint (SP §4.7)
```

**Range requests:**
- one range per request (S3 accepts no multipart ranges);
- the response must be `206` with an exact `Content-Range`;
- a `200` with the full body is accepted only for packs ≤ 8 MiB; otherwise the source is marked non-ranging and its paths fall back to NARs;
- no `Content-Encoding` on packs (§10, R5).

**Chunker mismatch.** A cache whose `config.json` has a different chunker still works (identities do not depend on chunking); it just dedups worse. The client logs a warning.

**Publication order:** packs, then manifest, then NAR, then narinfo, then listing. A visible narinfo or manifest therefore implies complete objects (SP §7.2).

### 2.5 `CASSig` and its relation to `Sig` and `trusted-public-keys`

```
CASRoot text:  dir:<hex>:<count> | file:<hex>:<size>:<0|1> | symlink:<hex of target bytes>
fingerprint:   ekacas-1;<storePath>;sha256:<nix32 narHash>;<narSize>;<refs, full paths, sorted, comma-joined>;<CASRoot>
CASSig:        <keyname>:<base64 ed25519(fingerprint)>      (same syntax as Sig; repeatable)
```

How the two signatures relate:
- The **same ed25519 keys** as `Sig` are used, and they are checked against **the same `trusted-public-keys`**. Operators configure nothing new. The `ekacas-1;` prefix keeps the two fingerprints apart: a stock fingerprint begins `1;/`.
- The narHash is normalised to `sha256:<nix32>`, as ekapkgs-serve's `signing.rs` and `ekabuild-subst::signing` already do.
- **CASRoot is a pure function of the NAR.** Anyone holding the NAR can recompute it and re-sign, and a cache can rewrite layouts without the key.

**The commit decision never depends on `CASSig`** (SP §3.4). A path becomes valid only if both hold:
- `sha256(render_nar(tree)) == nar_hash`;
- that `nar_hash` is trusted exactly as today: a `Sig` valid under `trusted-public-keys`, a verified CA, or a trusted client with `require-sigs = false`.

`CASSig` only decides **how early** bad data is caught:

| Level | Condition | Behaviour |
|---|---|---|
| A (bound) | a `CASSig` valid under `trusted-public-keys` | the tree is authenticated before any object is fetched; objects may come from any configured CAS source; a bad object demotes its source |
| B (hint) | no valid `CASSig` | objects come only from that cache; bytes fetched are capped at `nar_size`; narHash is checked at the end; on a mismatch, fall back to the NAR and mark the manifest bad for 1 h |

`cas-binding-keys` (indexer keys, SP §3.4) waits until an indexer exists (M6).

### 2.6 Discovery and stock-client compatibility

- **narinfo fields:**
  - `CASRoot: <CASRoot text>`
  - `CASManifest: cas/v1/m/<hashpart>.ekm`
  - `CASSig: …`

  Stock Nix's parser skips unknown keys (`nix:src/libstore/nar-info.cc:50-96`, SP §3.5). `ekabuild-subst::NarInfo::extra` already keeps them, and drops them on print.
- **Order of lookups.** When `nix-cache-info` advertises `CASLayout: v1`, the client GETs the **manifest first** (one request instead of two). A 404 falls back to the narinfo, and so to stock behaviour.
- **Cache invariant:** narinfo present ⇒ manifest present, so a single 404 is authoritative.
- **Closure listings.** For a requested top-level path, the client first tries `cas/v1/r/<hashpart>.ekc`. On a hit, it fetches every listed manifest it lacks in parallel: discovery in 2 RTTs instead of the closure's depth in RTTs.

### 2.7 narHash preserved end to end

1. The manifest statement is checked against `Sig` (`1;` fingerprint), exactly like a narinfo.
2. Every object is checked on arrival:
   - decompress with a cap of `raw_len`;
   - check BLAKE3 against the digest;
   - check that the kind matches the request;
   - for a blob index, check that its `total_size` equals the file node's size in the authenticated tree.
3. Each blob is verified against its digest while it is read (`BlobVerifier`, `ekacas::blob`).
4. **The path is committed only by `Store::adopt_tree`** (§5.3). It renders the NAR from the CAS tree into SHA-256 while the materialiser writes the same tree into staging. It compares both the hash and the size with the signed statement **before** the staging `rename` and the durable "valid" write. On a mismatch, staging is dropped, nothing is registered, and the path falls back to a NAR.
5. Pushes and ekapkgs-serve ingest apply the same check, rendering and verifying before a narinfo or manifest becomes visible. This closes ekapkgs's unverified-ingest gap (`research/cas/ekapkgs-cli.md` takeaway 3).

## 3. Compatibility with ekapkgs-cli and casita

### 3.1 Facts

| Aspect | ekacas v1 | ekapkgs-serve castore (`c87de4a`) | casita |
|---|---|---|---|
| Blob digest | BLAKE3(content) | same | same |
| Chunker | FastCDC 4/16/64 KiB, threshold 64 KiB | FastCDC 16/64/256 KiB (`castore.rs:41-43`) | 256 KiB average |
| Directory | `directory.v1` | prost `CaDirectory`, UTF-8 names, direct-entry `size` | `directory.v1` (identical bytes) |
| Packs | `EKBPACK1`/`EKOB`, zstd per record | `EKPACK01`, raw, < 1 KiB only; other chunks are files | own packs, footer |
| Signatures | `Sig` + `CASSig` | `Sig` (sign on serve); unused certificate scheme | none |
| Have/want | client diffs manifests; no sketches | `Negotiate` (path level) + `NegotiateChunks` (Bloom, repaired in PR #64) | receiver-driven walk |

Consequences:
- Blob digests interoperate.
- Chunk digests match only for files ≤ 16 KiB; above that, chunk digests differ.
- ekapkgs directory digests never match.
- So "ekapkgs-serve adopts ekacas" means **re-encoding its castore**, not just adding routes.

### 3.2 What ekapkgs-serve must change

**DECISION NEEDED (D4): how ekapkgs-serve adopts ekacas.** Every option is a PR to `../ekapkgs-cli` that changes its on-disk format, its wire format, or both.

| Option | What | Cost |
|---|---|---|
| (a) Migrate in place | re-chunk every blob > 64 KiB and re-encode directories inside the existing castore schema | touches every row; old and new formats are mixed during migration |
| (b) Dual store | keep the old castore and add an ekacas store, written on every ingest | double the disk; two GCs |
| **(c) New `ekacas` backend plus a one-shot migration** | a new `storage/ekacas.rs` backend built on `ekacas` (formats, packs, manifests); the old `castore` backend stays readable for the migration only | one full pass over the cache; the cleanest end state |
| (d) No change | publish with `ekabuild push` into a static dir or ekabuildd's endpoint, and leave ekapkgs-serve as a NAR cache | loses ekapkgs-serve's tokens, upload queue, GC, metrics and sign-on-serve |

**Recommendation: (c).** Concretely, the PR to ekapkgs-cli would:

1. **Depend on `ekacas`.** How the crate is shared needs a decision, because ekabuild is not yet a git repository (**DECISION NEEDED (D5)**):
   - publish `ekacas` to crates.io once v1 freezes (recommended);
   - a git dependency on a public ekabuild repo;
   - a vendored copy.

   Use a path dependency for local development in the meantime.
2. **Add the `ekacas` backend** (`crates/ekapkgs-serve/src/storage/ekacas.rs`):
   - **Schema:** `paths` (statement fields, root node, cached manifest layout), `objects(kind, digest → pack, offset, record_len) WITHOUT ROWID`, and `path_objects` (its existing `path_files` idea, for GC).
   - **Storage:** packs under `{root}/cas/v1/p/`, sealed before any manifest references them.
   - **Ingest:** a NAR upload is decomposed with `ekacas`, **verified against the narinfo `NarHash`**, then committed.
   - **NAR serving:** NARs are rendered from the CAS, as today.
3. **Routes:**
   - the static `/cas/v1/{config.json,m/*,p/*,r/*}` routes: manifests generated and cached, packs served with `Range` via tower-http `ServeFile`;
   - narinfos gain `CASRoot`/`CASManifest`/`CASSig`, and **CASSig is signed on serve**, like Sig today;
   - `nix-cache-info` gains `CASLayout: v1`.
4. **Push endpoints** (token auth as today):
   - `POST /cas/v1/push/missing`: body is (u8 kind, [32] digest) × n, n ≤ 1M; the reply is the missing subset in the same encoding (an exact have-list, upload direction only);
   - `PUT /cas/v1/push/pack`: an `EKBPACK1` body; every record is verified and appended;
   - `PUT /cas/v1/push/path/<hashpart>`: an `ekm.v1` manifest with an empty layout; the server checks every object, renders and verifies narHash, checks `Sig` when it requires signatures, then publishes. This is `PushManifest → Missing → pack → Commit` from SP §7.1.
5. **Migration:** `ekapkgs-serve migrate-castore --to ekacas [-j N]` renders each `cas_paths` NAR from the old castore (existing code), ingests it into the new backend, and verifies narHash. The old store is removed only after the run succeeds. It is resumable by path.
6. **Deprecations on the ekacas backend:**
   - `NegotiateChunks` and `PushNegotiate` answer `unavailable`;
   - `/cas/chunk/*` and `/delta/*` return 404;
   - `Negotiate` keeps its path-level role, with `ca_path_mappings` empty.

   The ekapkgs client's `cas_pull` then falls back to NARs (to be confirmed by the interop test, §9).
7. **The ekapkgs client** (`cas_pull.rs`, `chunk_store.rs`): **DECISION NEEDED (D6)**. Options:
   - retire chunked pull in favour of ekabuildd, keeping NAR pull for stock-daemon machines (recommended for M4);
   - port it to manifests using `ekacas`, so machines with a stock daemon also benefit (later).

### 3.3 casita

Interoperability is format-level only (Decision 5: no engagement):
- blob and directory digests are identical, so trees can be compared;
- casita chunks (256 KiB average) and packs are not interchangeable;
- a casita repository could become a level B object source in M6;
- no casita code is used, and its slicing idea goes to M6 (§7).

## 4. `ekabuild push`

### 4.1 Architecture

**DECISION NEEDED (D7): where push reads from.** Options:
- (a) a new feature-negotiated worker op that streams `EKOB` records out of the daemon;
- (b) reading the daemon's state dir directly as the daemon user;
- **(c) a standalone CLI** that asks the daemon for metadata over the ordinary worker protocol (`QueryPathInfo`, using `ekabuild-wire` as a client), dumps the paths from the **store dir**, and decomposes them in-process with `ekacas` and the `ekabuild-store` object code (with an in-memory index).

**Recommendation: (c).**
- It needs no new protocol.
- It keeps keys and credentials in the user's process.
- It works on machines running a stock nix-daemon (CI, Hydra-like builders) and over `ssh-ng`.
- The cost is re-chunking only the *new* paths, at 1.2–1.6 GiB/s with 24 threads (`materialisation.md`).

(a) becomes the M6 peer data plane.

### 4.2 Algorithm

`ekabuild push [--to URL] [--key FILE…] [--nar | --no-nar] [--listing] [-j N] <paths|installables>`:

1. **Closure.** Compute the closure (`QueryPathInfo` recursively), then drop paths the cache already has. A manifest `HEAD` per path, run in parallel, decides; a 404 means push.
2. **Learn the cache's objects:**
   - an ekapkgs-serve or ekabuildd target answers `POST /cas/v1/push/missing` exactly;
   - for a static target, use the union of the objects named in the manifests of cache-present paths in the closure (typically the previous generation) and the local push journal `~/.cache/ekabuild/push/<cache-id>.sqlite` (objects uploaded before). False "missing" answers only duplicate bytes; they never break correctness.
3. **Decompose and verify.** Decompose each new path (dump → `ekacas`, with SHA-256 in the same pass) and **compare narHash and narSize with the path info**. Abort that path on a mismatch.
4. **Upload:**
   1. new objects, packed in closure order (references first, then tree order), into 16–64 MiB packs;
   2. manifests;
   3. NARs, if `--nar`;
   4. narinfos, in topological order;
   5. listings for the given roots, if `--listing` (the default for installables).

   A narinfo or manifest is the commit point (§2.4).
5. **Sign.** With `--key`, add `Sig` (if absent for that key) and `CASSig`. Existing `Sig`s from the path info are copied as they are.
6. **Resume.** Packs are content-named and idempotent, so a rerun skips what exists.

### 4.3 Targets

| Target | Protocol |
|---|---|
| `file:///dir` | static layout; writes go to temp files, are fsynced, then renamed |
| `http(s)://` ekapkgs-serve or ekabuildd | the push endpoints of §3.2 |
| S3/R2 | push to `file://` staging, then `aws s3 sync` / `rclone`, which works because the layout is static and content-named |

**DECISION NEEDED (D8): native S3 upload in M4?** `aws-sigv4` is in the cargo cache, but its dependency tree is not checked. Recommendation: not in M4; document the sync route.

**DECISION NEEDED (D9): keep NARs in CAS caches?** Recommendation: `--nar` by default, so stock clients keep working (Decision 1 spirit). `--no-nar` writes no narinfos either, giving an ekabuild-only cache that stock Nix sees as empty rather than broken.

## 5. Client side in ekabuildd

### 5.1 Sources and priority

The order of sources is:
1. the **cold tier** (§6), at priority 0;
2. the configured substituters in upstream order (`Priority`, then config order). The existing narinfo/manifest lookups already go to all caches concurrently (`substituter.rs`).

**DECISION NEEDED (D10): prefer a CAS cache over a stock cache?** With `cas-prefer-chunked = true`, if a lower-priority CAS cache has a trusted statement with **the same narHash** as the stock cache that would win, the CAS cache serves the path. The content is identical by construction, so only cost changes. Recommendation: on by default. Options: off (strict upstream order), or on.

Objects for a level-A path may come from any CAS source that holds them; the trust decision comes from the statement's signer.

### 5.2 Plan and parallel fetch

This is SP §6, adapted. It lives in a new module, `ekabuild-subst/src/cas/`.

1. **Discover.** Fetch the listing and manifests for the paths to substitute that are neither valid nor cold-available. Verify `Sig`/`CASSig`, then the Merkle tree and the bounds (§8).
2. **Diff.** Look up every chunk and blob index of every manifest in the local index (`ObjectStore::contains`, a batched SQLite `IN` query). Everything present, including retained dead objects, is pinned under an `IngestLease` (`objects/store.rs`), so compaction cannot drop it.
3. **Fetch.** A daemon-global `CasFetcher`:
   - keys requests by (kind, digest), deduplicated across paths and sessions;
   - sorts needed records by (pack URL, offset);
   - **coalesces** a gap ≤ 64 KiB into the same run, with runs capped at 8 MiB;
   - issues one `Range` GET per run, over HTTP/2 through `ekabuild-subst::transfer` (its retries and timeouts);
   - orders work by requested-path class, then by deepest-first in references (SP §6);
   - limits concurrency with `cas-fetch-connections` (default 32 runs in flight daemon-wide, 16 per host).
4. **Ingest straight into the CAS.** Each verified record is appended **verbatim** to the local active pack, with no recompression. The pack is fsynced and the index rows committed every 64 MiB or every 2 s. This uses the existing `prepare_commit_set`/`commit` ordering, so a crash loses at most the unsynced tail, and the plan is recomputed on restart: the CAS is the journal.
5. **Commit each path** once its objects are present and its references are valid, through `Store::adopt_tree` (§5.3). Paths are batched as in concern 91 (one pack sync, one `syncfs` pair, one durable write).
6. **Fallback, per path,** to `Substituter::fetch_into` (the stock NAR) in any of these cases:
   - no manifest;
   - the manifest fails validation;
   - an object cannot be fetched from any allowed source after retries;
   - the source does not support ranges;
   - narHash mismatch.

   Objects already fetched stay; they are content-addressed.

### 5.3 Store API (ekabuild-store)

- `Store::path_manifest(&StorePath) -> PathManifest`: the tree walk plus blob indexes. Push uses it with an in-memory index, and the ekabuildd endpoint (§5.5) uses it.
- `ObjectStore::ingest_records(&[RawRecord]) -> Result<CommitSet>`: verify the records, append them verbatim, and leave them pending.
- `Store::adopt_tree(info: &ValidPathInfo, root: &Node) -> Result<()>`:
  1. check that every object is present under the lease;
  2. materialise into staging while hashing the rendered NAR;
  3. compare the hash with `info.nar_hash`/`nar_size`;
  4. register cas-only, publish by `rename`, and make the path valid in the batch commit.

  It reuses `materialise.rs` and `render.rs`. A mismatch aborts staging, so no row remains.
- **CASSigs** of substituted paths are kept in a new table `path_cas_sigs(path_id, sig)`, so ekabuildd can re-serve them (§5.5).

### 5.4 `max-substitution-jobs` (Decision 22)

- The daemon-wide `max-substitution-jobs` semaphore still counts **paths in download**, as today. A client's value can only lower its share.
- A CAS path holds its slot from the first object request until its last object arrives. Commit and materialisation do not hold a slot, as for NARs (concern 92), so a deep closure cannot deadlock.
- Object-level parallelism is limited separately by `cas-fetch-connections`. This setting is daemon-wide only, and clients cannot override it, like the `cas-*` settings of M1.
- `QueryMissing.downloadSize`: **DECISION NEEDED (D11)**. Options:
  - stock `FileSize`;
  - the deduplicated compressed bytes, which are cheap once manifests have been fetched (and for CAS caches, the manifest *is* the metadata lookup).

  Recommendation: deduplicated bytes. `nix build --dry-run` then shows the real cost; for paths from stock caches it is unchanged.

### 5.5 Local-substituter semantics: another ekabuild as a cache

- **ekabuildd HTTP endpoint** (opt-in: `cas-serve-listen = 127.0.0.1:8081`, `cas-serve-secret-key-file`, `cas-serve-push-token-file`). It serves the §2.4 layout synthesised from its own DB:
  - narinfos and manifests generated on request; Sig and CASSig are signed on serve when a key is configured, otherwise the stored sigs are passed through;
  - **its own sealed packs by range**, which is possible because the wire pack format is the local one (D2); the active pack is sealed before a manifest names it;
  - NARs rendered on the fly;
  - optionally the push endpoints, so a CI builder can `ekabuild push` to it.
  - delta packs pushed to `push/delta-pack` (M7c) are kept in `<state>/delta-packs/` and collected with CAS compaction once every delta in a pack has a base or target the CAS no longer keeps (live or retained); `cas-serve-delta-max-size` (default 0: no cap) additionally evicts the least recently served packs. A pack being served is never removed mid-response (concern 199).

  Another machine then just sets `substituters = http://host:8081`. Compaction can delete a pack named in a manifest the client already holds; the client re-fetches the manifest once on a 404.
- **Same host, another state dir** (a second instance or a chroot store): `ekacas+file:///path/to/state` opens that store's DB and packs **read-only** and is treated like a binary cache. Its signatures are checked, unless the substituter is marked trusted.
- Upstream's `local`/`daemon` substituter URIs keep their current status (concern 69).

## 6. Cold tier and retention

### 6.1 What exists

The CAS is a second copy of the store dir (Decision 3). GC deletes a path's row and tree. Its objects are kept by the dead-root journal (`cas_dead_roots`) for `cas-retention-period = 14d` / `cas-retention-max-size = 4G` (`docs/m1-design.md`). **Updates therefore already dedup against previous generations**, both live and recently GC'd, with no change. What is missing is the *metadata*: a GC'd path cannot be re-materialised without a cache.

### 6.2 Design

- **Migration** (ekabuild-store v3). A new table, `cold_paths(base_name PK, nar_hash, nar_size, root node, deriver, ca, sigs, cas_sigs, refs TEXT, ultimate, died_at)`. It is filled by the existing `paths` delete trigger (concern 81) **only for deletions by GC liveness** (`DeleteDead`, `maxFreed`), **not for `nix-store --delete`** (`DeleteSpecific`): an explicit delete stays a delete. The objects of an explicitly deleted path are still retained for dedup.
- **Pruning.** Rows are pruned in the same pass and order that prunes `cas_dead_roots`. A cold row exists only while every object of its root is retained.
- **Never valid** (Decision 3 clarification):
  - `QueryValidPaths`, `IsValidPath` and GC never see cold rows;
  - nothing in the store dir changes;
  - `bytesFreed` keeps its upstream meaning.
- **Substitution from the cold tier.** Cold rows are answered by `QuerySubstitutablePathInfos`/`QueryMissing` as substitutable, with `downloadSize = 0`. `EnsurePath`/`BuildPaths` realise them through `adopt_tree`: references first (each from the cold tier or a cache), narHash re-verified (this catches CAS rot), then materialise.
  - **No signature check:** the path was valid in this very store before.
  - **The client's `substitute` setting is honoured:** with `substitute = false`, the cold tier is not used.
  - **Decision 31:** the cold tier is used only when substitution would run anyway: the client allows `substitute` **and** at least one substituter is configured. It is then the highest-priority source. With `substituters = ""`, behaviour is exactly upstream's (a realise after GC rebuilds or fails).
  - If objects are missing (retention ran between the query and the realisation), the path continues through the normal caches. A CAS cache then fetches only the missing objects.
- **DECISION NEEDED (D12): the cold tier's default.**
  - **on** (recommended), limited to GC by liveness as above;
  - **off** (`cas-cold-tier = false`);
  - on for `DeleteSpecific` too.

  The risk is a conformance divergence: an upstream test that GCs and then expects a *rebuild*. The gate runs the suite with defaults; any test that diverges becomes a concern, and the setting is the escape hatch.

### 6.3 Rollback budget

| Case | Network | Wall time (reference machine, ext4, `materialisation.md`) |
|---|---|---|
| Previous generation still rooted (the normal `--rollback`) | 0 | 0: nothing to do |
| Previous generation GC'd, within retention; update-sized difference (~100 paths, ~0.5 GiB logical) | **0** | **≤ 2 s** durable (measured ~1 s) |
| Whole 10.5 GiB closure cold | **0** | **≤ 35 s** durable (measured 10–33 s, writeback-bound) |
| Beyond retention | only the missing objects, from a CAS cache | as a substitution |

**Measurement.** In the §1 harness: realise R-7d, then R0; drop R-7d's root; `nix-collect-garbage`; realise the R-7d closure with a substituter configured (Decision 31; e.g. one that counts requests). Assert success and 0 fetches, and record the wall time. Then repeat with `cas-retention-max-size` below the delta to exercise the partial path.

**Defaults.** Keep 14d/4G: the weekly compressed delta is 0.9–1.8 GiB, so 4G holds about two weeks. Note in the docs that rollback reach is bounded by `cas-retention-max-size`.

## 7. Byte-level deltas: M4b, not M6

The roadmap puts `zstd --patch-from` and casita slicing in M6 and M7, but the M4 exit target depends on them. On the weekly bump, the 672 hash-only rebuilds still cost 535 MiB with CDC16. Their files differ in tens of bytes (`probe-weekly.txt`: `cc1` differs in 24 bytes). casita measured 40–3000× for hash-only rebuilds with slicing.

**DECISION NEEDED (D13).** Options:
- **(a) M4b: static, publisher-computed `--patch-from` deltas, gated by an experiment** (recommended);
- (b) everything in M6, and M4 ships with the M4a targets only;
- (c) casita-style on-the-fly slicing in M4. This needs a server holding the base, so it cannot be served statically. It stays in M6 for peers.

**M4b design (if (a)):**
1. **Experiment first** (`research/experiments/delta-measure/`, offline, on the existing bump store). For each new blob > 64 KiB in B, pick a base in A:
   - the same relative file path in the same-`name-version` path (rebuilds);
   - otherwise the same `pname` (version changes).

   Then measure `zstd -19 --long=31 --patch-from=base` sizes. **Go criterion:** weekly total ≤ 360 MiB (5× below 1797), and the rebuild subset ≤ 150 MiB.
2. **New object kind `delta` (4):**
   - content: `[32] base blob digest | [32] target blob digest | zstd frame (patch-from)`;
   - stored under BLAKE3 of its bytes, in packs;
   - listed in an optional manifest section `u32 n; n × ([32] target, [32] base, u32 pack, u64 offset, u32 len)` behind a manifest flag bit. Old decoders reject unknown flags, so this is part of v1 from the start, with the section empty in M4a.
3. **Client.** If the client holds the base blob and the delta is smaller than the target's missing chunks:
   - fetch the delta;
   - decode it against the base read from the CAS (cap: base and target ≤ 512 MiB, window ≤ 2^31);
   - **verify BLAKE3(output) equals the target blob digest**;
   - re-chunk it locally into chunks plus a blob index.

   Deltas never touch trust.
4. **Push.** `ekabuild push --deltas` finds bases among the paths the cache already holds, and publishes a delta only when it is < 50% of the target's new-chunk bytes.

## 8. Security

- **Trust model.**
  - *Identity:* every object is BLAKE3-addressed and verified on arrival.
  - *Path binding:* the path → tree binding is authenticated at level A by `CASSig`, otherwise only at commit.
  - *Commit:* commit requires the stock narHash trust (§2.5). A malicious cache can waste bandwidth (level B: at most `nar_size` per path, then fallback) and time, but **cannot get content committed** that a stock client would reject.
- **Malicious or buggy caches.**
  - A lying listing only causes extra or missing manifest GETs.
  - A lying layout yields objects that fail verification: the source is demoted after 3 failures per session, and level B paths fall back.
  - A lying blob index is bounded by the file size in the authenticated tree and caught by `BlobVerifier`.
  - A stale manifest (pack 404) is re-fetched once, then falls back.
  - Packs are append-only on our side, and records with a wrong kind are rejected.
- **Resource bounds.**
  - manifest ≤ 64 MiB compressed / 512 MiB raw;
  - listing ≤ 16 MiB;
  - every decompression capped at the declared `raw_len`, which is itself ≤ 64 KiB except directories (≤ the manifest bound);
  - range runs ≤ 8 MiB;
  - `Content-Range` must match the request;
  - per-plan bytes ≤ Σ `nar_size` of its paths × 1.1;
  - staged bytes count against a `cas-min-free` disk guard (default 1 GiB free), below which the plan falls back to streaming NARs;
  - leases time out after 1 h without progress.
- **Privacy.** Static fetches reveal which objects a client lacks, much as NAR fetches reveal paths. No have-sets are ever uploaded on pull. Push `missing` queries go only to authenticated push targets.
- **Push side.**
  - Servers verify every record, re-render narHash and check `Sig` under their policy before publishing.
  - Tokens are as in ekapkgs-serve today.
  - Signing keys never reach the daemon (D7).
- **Cold tier.** It only restores paths this store had already validated, and narHash is re-checked.

## 9. Test plan

1. **Golden vectors** (`crates/ekacas/tests/golden_cache.rs`), all byte-exact with strict-decoder rejection cases:
   - `ekm.v1` encode/decode;
   - CASRoot text;
   - the `ekacas-1;` fingerprint and an ed25519 `CASSig` from a fixed-seed key;
   - an `EKBPACK1` publish pack;
   - the `EKC1` listing;
   - `config.json`;
   - the M4b `delta` object.
2. **Property and fuzz tests:**
   - manifest round-trip;
   - truncated or over-bound inputs never allocate beyond the caps;
   - `cargo fuzz` targets for the manifest and pack decoders.
3. **Fake HTTP cache** (`crates/ekabuild-subst/tests/cas_cache.rs`). This extends the existing hand-written server in `tests/http_cache.rs`, which already has `Partial`, `Stall` and `Cut` replies. Cases:
   - happy path;
   - coalesced ranges;
   - a `200` instead of `206`;
   - wrong `Content-Range`;
   - a corrupt record;
   - a wrong-kind record;
   - a lying blob index;
   - a stale manifest (pack 404, then re-fetch);
   - level B narHash mismatch, then NAR fallback;
   - a missing `CASSig`;
   - a mixed CAS and stock closure;
   - `cas-prefer-chunked`;
   - a crash mid-fetch and resume (kill the child; `powerloss`-style);
   - dedup of one digest across two concurrent sessions;
   - `max-substitution-jobs = 1` on a deep chain (no deadlock).
4. **Store tests:**
   - `adopt_tree` rejects a narHash mismatch and leaves no row and no staging;
   - verbatim record ingest survives the crash loop (extend `tests/powerloss.rs`);
   - cold rows are created by `DeleteDead` only and are pruned with their dead roots;
   - compaction never drops leased objects.
5. **Conformance:** the upstream suite against ekabuildd with defaults (cold tier on) must stay at 214/26/4 with no unexpected results, and the control run at 218/26/0. A module VM test covers substitute → GC → realise with a substituter configured (Decision 31; with none, the realise rebuilds as upstream).
6. **Interop with ekapkgs-serve,** built offline from `../ekapkgs-cli`. Its `target/debug/ekapkgs-serve` from 2026-12-21 shows the dependencies are cached; to check with `cargo build --offline -p ekapkgs-serve`. The test is `conformance/interop/ekapkgs.sh`:
   - stock NAR substitution from today's castore;
   - after the D4 PR: `ekabuild push` to it, ekabuildd CAS substitution from it, and `migrate-castore` of a seeded store;
   - the old ekapkgs client falling back to NARs;
   - stock `nix copy --from` against the same server.

   Before the PR lands, only the first item runs.
7. **Update-delta benchmark** (§1): `nix run .#bench-update-delta`. The fixture needs network once and later runs are offline. It reports stock, cas and cas+delta bytes, requests and wall time per pair, plus the rollback case. It is not a check, because of timings, but the byte counts are deterministic and asserted against the §1 targets.

## 10. Work packages

| WP | Content | Files | Depends on |
|---|---|---|---|
| WP1 | Formats: `ekacas::{pack (moved from ekabuild-store), manifest, fingerprint, listing, layout}`; golden vectors; fuzz targets | `crates/ekacas/src/{pack,manifest,fingerprint,listing,layout}.rs`, `crates/ekabuild-store/src/objects/{format,codec}.rs` (re-export) | — |
| WP2 | Store: `path_manifest`, `ingest_records`, `adopt_tree`, `path_cas_sigs`; migration v3 (`cold_paths`, trigger split for DeleteDead/DeleteSpecific) | `crates/ekabuild-store/src/{manifest.rs,adopt.rs,objects/store.rs,compact.rs}`, `crates/ekabuild-db/src/schema.rs` | WP1 |
| WP3 | Client: CAS cache detection, manifest and listing fetch, trust levels, diff, `CasFetcher` (coalescing, ranges, dedup), fallback; a `CasSink` trait beside `NarSink` | `crates/ekabuild-subst/src/cas/{mod,plan,fetch,ranges,trust}.rs`, `sink.rs`, `substituter.rs` (seam) | WP1 |
| WP4 | Daemon integration: `CasSink` on the store, cold-tier source, priority (`cas-prefer-chunked`), `QueryMissing` sizes, settings (`cas-substitution`, `cas-fetch-connections`, `cas-cold-tier`, `cas-min-free`) | `crates/ekabuildd/src/{subst,gc}.rs`, `crates/ekabuild-config/src/settings.rs` | WP2, WP3 |
| WP5 | `ekabuild` CLI: `push` (worker-protocol client, decompose, missing, upload, sign, journal) | new `crates/ekabuild-cli` (bin `ekabuild`) | WP1, WP2 |
| WP6 | ekabuildd HTTP endpoint (serve plus push endpoints) and the `ekacas+file://` source | `crates/ekabuildd/src/cache_http.rs`, `crates/ekabuild-subst/src/cas/local.rs` | WP2, WP4 |
| WP7 | Tests and the update-delta benchmark; ekapkgs interop script | `crates/*/tests`, `conformance/bench/update-delta/`, `conformance/interop/` | WP3–WP6 |
| WP8 | ekapkgs-serve adoption PR (D4–D6) | `../ekapkgs-cli`: `crates/ekapkgs-serve/src/{storage/ekacas.rs,api/cas_v1.rs,main.rs}`, `proto/` deprecations | WP1 frozen, D5 |
| WP9 | M4b: delta experiment, then `delta` objects in push and client | `research/experiments/delta-measure/`, `crates/ekacas/src/delta.rs`, WP3/WP5 files | WP7, D13 |

**Order of work:**
1. WP1 freezes the formats.
2. WP2 and WP3 run in parallel; WP5 can start after WP2's `path_manifest`.
3. WP4.
4. WP6 and WP7. The fixture cache needs WP5; the fake-cache tests only need WP1 and WP2.
5. WP8, in parallel once WP1 is frozen and published.
6. WP9 after M4a meets its gate.

**Risks:**

| # | Risk | Mitigation |
|---|---|---|
| R1 | The ≥5× target is not met even with deltas (real version bumps) | D1 targets per scenario; the M4b go/no-go experiment |
| R2 | Cold tier diverges from upstream tests (a GC followed by an expected rebuild) | D12: `DeleteSpecific` excluded; the setting; the conformance gate |
| R3 | Very large paths (texlive, firmware): manifest size, 100k+ locations | 64 MiB cap; overflow falls back to the NAR for that path; measure the largest paths in the fixture |
| R4 | Linear reference chains commit one level at a time (concern 96) | batch commits of ready paths (§5.2 step 5); the benchmark tracks wall time |
| R5 | CDNs and S3 with `Range` (partial caching, `Content-Encoding`) | `Content-Range` checks, the non-ranging fallback; test on R2 later (SP Q7) |
| R6 | ekapkgs migration cost and downtime | resumable `migrate-castore`; the old backend stays served until the switch |
| R7 | Retention pressure: objects of a large weekly delta exceed 4G | documented reach; the rollback measurement with a small max-size |
| R8 | Compaction racing a long plan | leases (existing), the 1 h lease timeout, re-plan on a missing object at commit |
| R9 | Sharing `ekacas` across repos before ekabuild is published | D5 |

## 11. Decisions needed

| # | Question | Recommendation |
|---|---|---|
| D1 | M4 exit targets | Split: M4a ≈ blob delta, ≥2× weekly, ≥1.3× daily, ≥5× E1; M4b ≥5× weekly with deltas |
| D2 | Wire pack format | Reuse the local `EKBPACK1`/`EKOB` verbatim (move the codec into `ekacas`) |
| D3 | Manifest encoding | Custom frozen binary `ekm.v1` in `ekacas` (no protobuf) |
| D4 | ekapkgs-serve adoption | (c) a new `ekacas` backend, a one-shot migration, the old chunk RPCs deprecated; a PR to ekapkgs-cli |
| D5 | How `ekacas` is shared | crates.io once v1 freezes; a path dependency meanwhile |
| D6 | ekapkgs client chunked pull | Retire for M4 (falls back to NARs); port to manifests later |
| D7 | Push architecture | A standalone CLI over the worker protocol and the store dir |
| D8 | Native S3 upload | Not in M4; `file://` plus `aws s3 sync`/`rclone` |
| D9 | NARs in CAS caches | Keep by default (`--nar`); `--no-nar` gives an ekabuild-only cache |
| D10 | CAS versus stock cache preference | `cas-prefer-chunked = true` (same narHash only) |
| D11 | `QueryMissing.downloadSize` | Deduplicated bytes |
| D12 | Cold tier default | On, GC by liveness only, honouring `substitute` |
| D13 | Byte-level deltas | M4b: static `--patch-from` deltas behind an experiment; slicing stays in M6 |
