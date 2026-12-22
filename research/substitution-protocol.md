# Chunk-aware substitution for ekabuild

*Design written 2026-12-21. Nothing is implemented. Inputs: [README Decisions](README.md#decisions-2026-12-21), [cas/design-space.md](cas/design-space.md), [experiments/dedup-results.md](experiments/dedup-results.md), [cas/ekapkgs-cli.md](cas/ekapkgs-cli.md), [cas/casita.md](cas/casita.md), [prior-art.md](prior-art.md), [upstream/nixos-nix-store-daemon.md](upstream/nixos-nix-store-daemon.md), [orchestrator.md](orchestrator.md) §4.2, the NixOS/nix checkout (`/home/jon/projects/nix`), ekapkgs-cli at `c87de4a` (includes the PR #64 fix, commit `f07bd89`), and snix in `/tmp/ekabuild-src/prior-art/snix`.*

**Legend.**
- **[F]** fact from code or docs at the cited place.
- **[M]** measured on this machine for this document (method in §2.1).
- **[I]** inference or estimate.
- **[rec]** recommendation, i.e. judgement.

---

## 0. Design in one page

> **Revised after real channel-bump measurements (2026-12-22, [dedup-results § Channel bumps](experiments/dedup-results.md)):** on real nixpkgs bumps, whole-file dedup saved ~nothing over stock NAR downloads (daily 130→132 MiB, weekly 1797→1801 MiB), while CDC 16K gave 91 and 855 MiB. **Chunks inside file blobs (FastCDC 4/16/64 KiB above a size threshold) must therefore be in v1**, not v2. The original point 1 is kept below for context.

1. **Unit of transfer: the file blob in v1, chunks only inside large blobs in v2.** For the measured update, whole-file dedup already gets 31 MiB versus about 220 MiB of NARs. CDC adds nothing measurable there ([dedup-results, Update deltas](experiments/dedup-results.md#update-deltas-what-an-update-costs-when-the-previous-generation-is-present)).
2. **Have/want: the receiver computes the missing set from trees** (option (a), §2). The cache publishes a signed per-path **manifest**: narinfo fields, root node, the full directory tree, and blob locations. The daemon compares it with its local blob index. This works from static S3/R2 hosting, is exact, and needs no Bloom filter. An optional server adds **have-root hints**, which prune the trees and stream a pack on the fly (option (c)). That saves round trips but never changes the semantics.
3. **Trust: the safety invariant stays exactly Nix's.** A path is committed only if its rendered NAR matches a `NarHash` signed by a key in `trusted-public-keys` (or the path is CA). A new, domain-separated **`CASSig`** over `(path, narHash, narSize, refs, root node)`, made with the *same* key, lets the daemon authenticate trees and blobs **before and during** the download. Stock Nix ignores the new narinfo fields; this was checked in `nar-info.cc`.
4. **Wire: content-addressed objects on plain HTTP GET** (blobs, packs, manifests, optional bao outboards), with `Range` requests into immutable packs. Small objects published together are packed together, so an update's new small files are clustered. gRPC/iroh (ekapkgs-serve, ekabuild peers) carry the **same objects and the same pack stream format**.
5. **Fallback is per path.** If a path has no manifest, a fetch fails, or verification fails, the daemon fetches that path as a stock NAR from the same or another substituter. Unmodified C++ clients only see the ordinary substitution behaviour of the worker protocol.

---

## 1. Requirements

| # | Requirement | Consequence |
|---|---|---|
| R1 | **Unmodified C++ clients are unaffected.** The daemon substitutes on their behalf through `BuildPaths`, `EnsurePath`, `QueryMissing`, `QuerySubstitutablePathInfos`, and `QueryValidPaths(substitute=true)` | The worker protocol does not change. Progress is reported through the existing `actSubstitute`/`actCopyPath`/`actFileTransfer` activities. `downloadSize` from `QueryMissing` may report the *deduplicated* estimate [rec] |
| R2 | **Fall back to stock caches** (narinfo + NAR), per path, and mix them with CAS caches in one closure | Treat CAS as an attribute of a substituter and of a path, not as a separate mode |
| R3 | **Resumability** after a crash, network loss, or daemon restart | Use content-addressed staging: verified objects persist and the missing set is recomputed. Large blobs resume at a verified offset (§3.7) |
| R4 | **Early verification.** Reject bad data before the whole closure (or a whole large path) has arrived | Authenticate manifests at once (signature + Merkle), check every object on arrival, use bao for large blobs |
| R5 | **Parallelism.** Many objects in flight, several sources, decoding in parallel | Use a daemon-global fetch scheduler keyed by object digest. Content can come from any source, because trust is attached to the path, not to the source |
| R6 | **Minimal round trips** | Keep the static case to about 3 RTTs for a whole update (§2.3) and the server case to 2 |
| R7 | **Works from static object storage** | No server-side computation is required. A server is an accelerator |
| R8 | **One object model** across caches, ekapkgs-serve, and ekabuild peers ([orchestrator §4.2](orchestrator.md#42-ekabuildekabuild-protocol-new)) | Same digests, directory encoding, manifest, and pack format everywhere |

Out of scope: `nix copy --from <cache>` run by a C++ client. The *client* downloads NARs itself and hands them to the daemon with `AddToStoreNar`/`AddMultipleToStore`. ekabuild still deduplicates on disk but cannot save wire bytes there [I]. `nix build`, `nixos-rebuild`, and `nix-store -r` substitute inside the daemon and benefit. An `ekabuild fetch` CLI covers the `nix copy --from` use case.

---

## 2. The have/want problem at file and chunk granularity

### 2.1 Workload numbers

E1 is the real update system-32 → system-33 from [dedup-results](experiments/dedup-results.md). Raw data is in `experiments/results/{g32,new33,delta}.txt`.

For this document I re-walked the 96 new paths and the 1722 system-32 paths [M]:
- The tool was a throwaway Python script run from stdin, reading `/nix/store` read-only.
- It encodes every directory in casita's frozen `directory.v1` layout ([casita.md §1](cas/casita.md#canonical-directory-encoding)), with 32-byte digests.
- SHA-256 stands in for BLAKE3; identity and sizes are the same.

| Quantity | Value | Source |
|---|---|---|
| Closure (union) | 1818 paths, 240k regular files, 92k dirs, 82k symlinks, 10.5 GiB | [F] `results/delta.txt` |
| Unique file blobs in system-32 | 210,547 | [F] |
| CDC-64K chunks in the closure | 355k items, 312k unique | [F] |
| New paths | 96 paths: 3,222 files, 1,173 dirs, 24,395 symlinks, 525 MiB | [F] |
| Files in new paths whose content already exists in system-32 | 1,289 of 3,222 | [M] |
| **Missing unique blobs** | **1,925 blobs, 76.9 MiB raw, ~31 MiB zstd-3** | [M], matches [F] |
| … under 1 KiB / 16 KiB / 64 KiB | 549 / 1,421 / 1,830 blobs (0.2 / 4.3 / 15.8 MiB) | [M] |
| … 64 KiB and over | **95 blobs holding 61 MiB (79% of bytes)**. 13 blobs ≥ 1 MiB hold 39 MiB; the largest is 9.9 MB | [M] |
| New chunks at CDC-64K (instead of blobs) | 2,600 chunks, 72 MiB raw, ~30 MiB zstd | [F] (312,105 − 309,505) |
| **Trees of the 96 new paths** (all directories, with symlinks inline) | **3.58 MB raw, 449 KB zstd-3**, 374 KB zstd-19 | [M] |
| New-path directories identical to a system-32 directory | 669 of 1,173. Pruning them leaves **0.88 MB raw** (~110 KB zstd [I]) | [M] |

Observations:
- The trees are dominated by symlink farms: 24k symlinks, most of them in `system-path`/`etc`-style paths [I].
- The missing set is small in bytes but large in object count. This is why packing matters (§4.5).

### 2.2 Options

**(a) The server sends trees; the client computes the missing set.**
- The client fetches a manifest (tree + blob locations) for each wanted path that is not valid locally.
- It looks up every file digest in its local blob index (an indexed SQLite table or an in-memory set; 3k lookups take milliseconds [I]).
- It fetches only what is missing.
- The result is exact, the client reveals nothing about itself, the server does no work, and the scheme works from S3.
- Cost: the client always downloads the full trees of new paths, including subtrees it already holds.

**(b) The client sends "have" sets, exact or as a sketch.**
- The client does not know which of its objects are relevant, so it must describe its **whole** store:
  - an exact list of blobs or chunks, or
  - a Bloom/xor filter, which is lossy and needs a repair round.
- ekapkgs did this and silently dropped paths until PR #64 added the repair step ([ekapkgs-cli.md §6.3](cas/ekapkgs-cli.md#63-negotiatechunks-bloom-filter-and-false-positives); fix in `f07bd89`).
- The server must still send the trees, because the client needs them to materialise the path. So (b) adds upload bytes and server CPU on top of (a) and saves nothing.
- It also leaks the client's inventory and cannot run on static hosting.

**(c) Hybrid: have-roots or have-paths hint, plus a per-tree diff.**
- The client names store paths it holds, ideally just the previous generation's root ("I have `…-nixos-system-32`").
- The server expands that to an implied blob set from its own manifests, then:
  1. sends trees **pruned** at directories the client implicitly holds;
  2. optionally streams the missing blobs in the same response.
- The hint can be incomplete or wrong (for example, the client GC'd something). Correctness still comes from the client re-running (a) on what it received, and fetching anything it lacks.
- It needs a server, and the server needs manifests for the hinted paths.

### 2.3 Quantified comparison for E1 (RTT 50 ms, 100 Mbit/s)

| | Upload | Download (metadata) | Download (data) | Round trips | Static OK |
|---|---|---|---|---|---|
| Stock Nix | ~0 | 96 narinfos, ~0.1 MB | ~220 MiB of NARs | D′ narinfo levels + 1 | yes |
| **(a) static** | ~0 | 36 KB closure listing + ~0.45 MB trees + ~0.1 MB statements/sigs + ~0.03 MB locators ≈ **0.6 MB** [I from M] | **~31 MiB** | **3**: listing → manifests → objects. Without a listing: D′ + 2 | **yes** |
| (b) exact have | 6.7 MB (210k blob ids) or 9.9 MB (312k chunk ids), and that covers this closure only. A whole 77k-path store is several times larger [I] | + trees, 0.45 MB | ~31 MiB | 2 | no |
| (b) Bloom at 1% | 0.25–0.37 MB for this closure; ~10 MB or more for a whole store [I] | + trees | ~31 MiB + repair (~1% of 2,600 chunks ⇒ a second round almost certain) | 2–3 | no |
| **(c) have-root hint** | one path (~100 B), or 1722 × 20 B = 34 KB of path hashes | **~0.11 MB** pruned trees + statements [I from M] | ~31 MiB in one stream | **2** | no (optional server) |

Time at 100 Mbit/s: stock ≈ 18 s of transfer, (a)/(c) ≈ 2.6 s. The RTT difference between (a) and (c) is about 50–100 ms; metadata is about 2% of the data in (a) [I].

Request counts for the data in (a):
- 95 large objects fetched with GET.
- 1,830 small objects:
  - with per-push packs and range coalescing: tens to low hundreds of range GETs [I], see §4.5;
  - without packs: 1,830 GETs. Over HTTP/2 with about 100 streams that is about 20 waves, roughly 1 s at 50 ms, which is tolerable [I].

### 2.4 Recommendation [rec]

- **Normative protocol: (a).** It is the only option that works from static storage, and it is already exact.
- **(c) is an optional server extension** with identical semantics, for latency-bound links and pack-on-the-fly.
- **(b) is not used for correctness anywhere.** Sketches stay where [orchestrator §3.2](orchestrator.md#32-representations-compared) puts them: byte-weighted *affinity estimation* (hash-threshold samples), never "what to send".

Granularity:
- **v1 is file-blob granular.** It captures essentially all of E1.
- **v2 adds chunk lists for large blobs only** (≥ 1 MiB by default, tunable). In E1, 13 blobs hold half the missing bytes. For rebuild-heavy updates (E2), CDC-16K saves ~15% and CDC-64K ~10% of compressed bytes versus whole-file (304 → 259 / 273 MiB, [F]).
- Small files are never chunked (an ekapkgs `CHUNK_MIN` of 16 KiB makes them single chunks anyway).

Inline tiny blobs (≤ 256 B [rec, tunable]) in the manifest. Their locator would cost as much as the data.

---

## 3. Trust and signing

### 3.1 What stock signatures cover

- [F] The fingerprint is `"1;" + storePath + ";" + narHash(nix32, prefixed) + ";" + narSize + ";" + refs joined by ","` (`nix/src/libstore/path-info.cc:50-56`).
- [F] CA paths skip the signature check (`checkSignatures` returns `maxSigs`, `path-info.cc:125-131`).
- The NAR's SHA-256 is the only content commitment. Checking it needs the whole NAR, which is upstream's #13339 and #16698 ([upstream §4.6](upstream/nixos-nix-store-daemon.md#46-substitution-and-binary-cache-protocol)).

### 3.2 Option T1: verify narHash after reassembly, with no new signature

How it works:
- The manifest's tree, locations, and root are unauthenticated hints.
- Every object is still checked against its BLAKE3 digest. That catches corruption, but not a lying tree.
- After all blobs of a path are present, render the NAR (deterministically from the tree, [design-space §3](cas/design-space.md#3-object-model)), hash it, and compare with the stock-signed `NarHash`.

Properties:
- **Pro:** It works with any existing cache key and with third-party indexers of `cache.nixos.org`. It is exactly how the snix-flavoured nar-bridge protocol works ([prior-art §1.4](prior-art.md#14-store-pathinfoservice-nar-handling-and-nar-bridge)).
- **Con:** A malicious or buggy mirror can make the client fetch attacker-chosen blobs. That costs bandwidth, up to narSize per path, plus a late failure. Nothing bad is committed, but detection comes at the end of the path. That is acceptable for small paths and poor for a 2 GiB path.

### 3.3 Option T2: a signed binding store path → BLAKE3 root (+ narHash)

- The publisher signs a second fingerprint that adds the root node.
- After fetching the manifest, the daemon verifies the signature and recomputes the Merkle root from the inline directories. The **whole tree is then authenticated before any blob is fetched**.
- Each blob is authenticated on arrival by its digest, and large blobs incrementally with bao (§3.7).
- **Pro:** Early, fine-grained detection. It enables multi-source fetching from untrusted peers and LAN neighbours, because a blob for a signed tree can come from anyone.
- **Con:** It needs publisher cooperation (the signing key), or a separate indexer key.

### 3.4 Recommendation: keep the invariant, add trust levels [rec]

**Commit invariant (unchanged from Nix):** a path becomes valid or cas-only only if:
- it is CA and its content address verifies, **or**
- `sha256(render_nar(tree)) == NarHash`, where `NarHash` carries a signature valid under `trusted-public-keys`, or the client is trusted and `require-sigs = false`.

The daemon always computes narHash during the commit pass. It is SHA-256 over 525 MiB for E1: well under a second with SHA-NI [I]. It is fused with the materialisation write ([design-space §3](cas/design-space.md#3-object-model)).

The CAS signature only decides **how early** problems are caught, never **what** is committed:

| Level | Condition | Behaviour |
|---|---|---|
| **A: bound** | `CASSig` valid under `trusted-public-keys`, or under a key listed in the new `cas-binding-keys` setting | Tree trusted up front. Blobs verified on arrival. Multi-source fetching allowed. Bad data is attributed to the source, which is then demoted |
| **B: hint** | No valid `CASSig` (for example an indexer of a cache whose key we don't hold) | Fetch from that substituter's sources only. Cap bytes at narSize. Verify narHash at the end. On mismatch, fall back to the NAR for this path and blacklist the manifest |

Notes on `cas-binding-keys` and key reuse:
- `cas-binding-keys` exists so you can run your own indexer over `cache.nixos.org` without that cache's key. A binding key can never make an untrusted narHash acceptable.
- The same ed25519 key signs both fingerprints. They cannot be confused, because the CAS fingerprint starts `ekacas-1;` and a stock one starts `1;/`.
- Operators need no new `trusted-public-keys` entry [rec]. ekapkgs's `signing.rs` normaliser ([ekapkgs-cli.md §9](cas/ekapkgs-cli.md#9-signing)) produces the `sha256:<nix32>` form both fingerprints use.

### 3.5 narinfo extension

New fields, with an example:

```
StorePath: /nix/store/…-foo
URL: nar/….nar.zst            # stock fields unchanged; NAR kept for fallback
…
Sig: cache.example.org-1:…     # stock, over "1;…"
CASRoot: d:blake3-<b64url>:4711          # root node: d:<digest>:<recursive count> | f:<digest>:<size>:<0|1> | l:<target hex>
CASManifest: cas/v1/m/<hashpart>.ekm     # relative URL, like URL:
CASSig: cache.example.org-1:<base64>     # ed25519 over the CAS fingerprint
```

The CAS fingerprint:

```
ekacas-1;<storePath>;<narHash sha256:nix32>;<narSize>;<refs, sorted, full, comma-joined>;<CASRoot value>
```

Compatibility evidence:
- [F] Stock Nix's narinfo parser is an `if`/`else if` chain over known names with no final `else`. Unknown field names are skipped (`nix/src/libstore/nar-info.cc:50-96`).
- [F] `nix-cache-info` likewise ignores unknown keys (`binary-cache-store.cc:60-78`). So `CASLayout: v1` can be advertised there.

Why a separate `CASSig` field instead of a second `Sig:` line [rec]:
- A stock client would try to verify it against the `1;` fingerprint, fail, and just not count it, so it would be harmless.
- But it would clutter `nix path-info --sigs` and `nix store verify`, and confuse operators.

Future:
- If JSON narinfo ([#11898](https://github.com/NixOS/nix/issues/11898)) or RFC 196 lands, carry the same three values as JSON members.
- Advertise the capability through RFC 196's feature list.

### 3.6 The manifest's signed statement

- The manifest (§4.4) repeats all narinfo fields and both signature kinds. A CAS-aware client therefore needs **only the manifest**, not the narinfo: one GET per path instead of two.
- The signature covers the *statement* (the fingerprint fields). Locations are not covered, so a cache can compact packs and rewrite manifests **without the signing key** (§7.3). This matters for operators who keep keys offline.
- The tree is covered transitively through the root digest. Chunk lists (v2) are **not** covered. Chunking parameters therefore never enter trust, and re-chunking needs no re-signing. Chunk lists are authenticated by per-chunk digests plus the blob digest or bao (§3.7).

Directory and digest format [rec, revisits design-space §3]:
- **Blobs** use plain `BLAKE3(content)`. That is the same digest as snix, ekapkgs, and casita, which enables blob interop with all three.
- **Directories** use casita's frozen `directory.v1` byte encoding with plain BLAKE3. That makes directory digests identical to casita's too.
- design-space §3 recommended domain-separated hashing. It is unnecessary here, because every reference in our formats is *typed* (`d:`/`f:` nodes), so a blob/directory digest collision cannot be misinterpreted. Interop wins. This is open question Q1.

### 3.7 bao / BLAKE3 verified streaming for large blobs

- A blob digest is a BLAKE3 root. A bao outboard (the BLAKE3 tree's interior hashes) authenticates any byte range against that root ([prior-art §1.2](prior-art.md#12-castore-blobstore-chunkstore-and-chunking-implemented), casita `verified.rs`).
- [rec] Use 16 KiB chunk groups, the same as casita (`BlockSize::from_chunk_log(4)`, [casita.md §2](cas/casita.md#2-chunking-dedup-packs-compression-reads)). The outboard costs 64 B per 16 KiB, or **0.39%** of the blob.
- [rec] Publish an outboard `cas/v1/o/<hex>.obao` only for blobs ≥ 16 MiB, and fetch it only when needed:
  - **Resume:** keep the verified prefix of a partially downloaded large blob across restarts.
  - **Multi-source:** fetch different ranges from different peers and verify each one independently.
  - **Early abort:** stop at the first bad 16 KiB group, not after gigabytes.
  - Below 16 MiB, verifying the whole blob at the end wastes at most 16 MiB on failure, which is not worth an extra object. In E1 no blob qualified (largest 9.9 MB, [M]).
- v2 chunk lists combine with this: each chunk checks its own digest. The reassembled blob is then checked either by bao (streaming) or by its final digest.
- Upstream maintainers point at bao for #13339 ([upstream §4.6](upstream/nixos-nix-store-daemon.md#46-substitution-and-binary-cache-protocol)). snix has not implemented it [F]. casita has, with `bao-tree` 0.17 [F]. That crate is MIT/Apache, which fits ekabuild's licence [I: check before use].

### 3.8 Resource bounds (anti-DoS)

Reject a manifest before fetching anything if any of these fail:
- size ≤ 64 MiB;
- directory depth < 256 and names ≤ 255 bytes, sorted and unique (NAR rules, [README A.6](README.md#a-compatibility-must-match-from-day-one));
- **Σ file sizes ≤ narSize**. narSize is signed at level A, or fixed by the narinfo at level B.

Decompress every object with a cap equal to its declared raw length (casita does the same). Per substituter, abort after N verification failures.

---

## 4. Wire design

### 4.1 Transports

| Transport | Use | Notes |
|---|---|---|
| **HTTP/1.1, /2, /3 with plain GET + `Range`** | **Normative.** Static S3/R2/GCS buckets, CDNs, `file://`, any server | Cacheable. HTTP/2 multiplexing gives the parallelism. S3 accepts **one range per GET**, so no multipart ranges [I: AWS docs from memory, verify]; coalesce instead (§4.5). HTTP/3 only where the CDN offers it |
| gRPC (tonic) | ekapkgs-serve `Negotiate` + new `FetchObjects` server stream | Same objects and pack stream format. Messages are capped (64 MiB in ekapkgs [F]), so stream packs in parts of 4 MiB or less |
| iroh QUIC / ssh stdio | `ekabuild-peer/1` ([orchestrator §4.2](orchestrator.md#42-ekabuildekabuild-protocol-new)) | Same objects. One QUIC stream per pack stream gives per-stream flow control and no head-of-line blocking |

### 4.2 Object kinds

All digests are 32-byte BLAKE3. Text form is lowercase hex in object keys and `blake3-<b64url>` in narinfo, following casita's `identifiers.md`.

| Kind | Identity | Content |
|---|---|---|
| Blob | `BLAKE3(file bytes)` | Regular-file contents. The executable bit lives in the directory entry |
| Directory | `BLAKE3(directory.v1 encoding)` | Sorted entries: dir (digest, recursive count), file (digest, size, exec), symlink (target inline) |
| Chunk (v2) | `BLAKE3(chunk bytes)` | FastCDC v2020 piece of a large blob. A single-chunk blob's chunk id equals its blob id (snix/casita convention) |
| Chunk list (v2) | `BLAKE3(encoding)` | `u64 count` + (digest, u64 size) rows. This is casita's manifest format ([casita.md §2](cas/casita.md#2-chunking-dedup-packs-compression-reads)) |
| Outboard | keyed by blob digest | bao outboard, 16 KiB groups |
| Manifest | keyed by store-path hash part | §4.4 |
| Pack | `BLAKE3(pack bytes)` | §4.5 |

### 4.3 Static layout (under the cache root, next to stock files)

```
nix-cache-info                 + "CASLayout: v1"  (ignored by stock Nix)
<hashpart>.narinfo             stock + CASRoot/CASManifest/CASSig (§3.5)
nar/<filehash>.nar.zst         stock NAR; keep it for stock clients and fallback
cas/v1/config                  chunker params, inline threshold, pack/bao params, dictionary ids (JSON)
cas/v1/m/<hashpart>.ekm        per-path manifest; rewritten only by compaction
cas/v1/b/<hex>.<codec>         standalone blob ≥ 64 KiB; zstd, seekable multi-frame
cas/v1/k/<hex>.pack            immutable pack of small blobs / chunks (+ v2 chunk lists)
cas/v1/o/<hex>.obao            bao outboard (blobs ≥ 16 MiB)
cas/v1/c/<hex>.cl              chunk list for blobs ≥ 1 MiB (v2)
cas/v1/r/<hashpart>.ekc        optional closure listing for roots (§4.7)
cas/v1/index/…                 RFC 195-style path index (§4.7)
```

Notes:
- The codec appears in blob keys. Recompressing at another level therefore writes a *new* key, never different bytes under an old URL. This is the lesson of upstream PR #4464 and its revert ([upstream §4.6](upstream/nixos-nix-store-daemon.md#46-substitution-and-binary-cache-protocol)).
- Clients follow the locations in the manifest. They never assume a layout, apart from the one well-known manifest key (§4.7).

### 4.4 Manifest format (`.ekm`)

The manifest is a protobuf envelope compressed with zstd. Canonical bytes appear only where they are hashed or signed, so canonical protobuf is never needed.

```proto
message PathManifest {            // package ekacas.v1
  uint32 version = 1;
  // --- statement (covered by Sig/CASSig via fingerprints, §3.5) ---
  string store_path = 2;  string nar_hash = 3;  uint64 nar_size = 4;
  repeated string references = 5;  string deriver = 6;  string ca = 7;
  bytes  root_node = 8;           // canonical node encoding (same as CASRoot)
  repeated string sigs = 9;       // stock "1;" sigs
  repeated string cas_sigs = 10;  // "ekacas-1;" sigs
  // --- tree (authenticated through root_node) ---
  repeated bytes directories = 11;  // directory.v1 encodings, root first, each once
  // --- layout (unauthenticated hints; rewritable) ---
  repeated bytes packs = 12;        // pack digests referenced below (index = small int)
  repeated BlobLoc blobs = 13;      // one per distinct blob in the tree, sorted by digest
}
message BlobLoc {
  bytes digest = 1;
  oneof where {
    bytes inline = 2;                                     // ≤ 256 B raw
    PackRef packed = 3;                                   // in a pack
    string object = 4;                                    // e.g. "b/<hex>.zst"
  }
  string chunk_list = 5;  string outboard = 6;            // v2 / bao, optional
  repeated Delta deltas = 7;                              // v3, optional
}
message PackRef { uint32 pack = 1; uint64 offset = 2; uint32 stored_len = 3; }
```

Sizes:
- About 10 bytes per `PackRef`. All 3,037 distinct blobs of E1's new paths would add about 30 KB [I].
- The digest is repeated from the tree. That keeps lookups simple and costs about 1.5% before compression [I].

Very large paths (texlive, linux-firmware, big symlink farms):
- Above 8 MiB of directories, the manifest may list only the root.
- Directories then come in a pack (`kind = dir`), which lets the client prune subtrees it holds. The pack is fetched by range like any other object [rec].

### 4.5 Packs, batching, and range requests

The pack format is shared by stored packs, server pack-on-the-fly, and peer streams. It evolves ekapkgs `EKPACK01`, which is `digest | len | data`, uncompressed ([ekapkgs-cli.md §2.2](cas/ekapkgs-cli.md#22-inlinepack-threshold-and-pack-format-cratesekapkgs-servesrcstoragepackrs)):

```
"EKACASP1"                                    magic
repeated record:
  u8 kind (blob|chunk|dir|chunklist|outboard)  u8 codec (raw|zstd|zstd-dict<id>)
  [32] digest   varint raw_len   varint stored_len   stored bytes
stored packs only: footer = sorted (digest, offset) index, u64 footer_len, "EKACASF1"
```

- Every record is self-verifying: decompress with a cap of `raw_len`, then check BLAKE3 against `digest`.
- Streams can omit the footer.
- A stored pack is named by the BLAKE3 of its bytes, as in casita.

**Packing policy at publish time [rec]:**
- Blobs and chunks under 64 KiB go into packs. Larger blobs become standalone objects.
- Each push writes **its own new small objects into new packs, ordered by closure (references first) and then by tree order**. This is the property that makes updates cheap: a daily update's new small files were mostly introduced by a few pushes, so they sit in a few contiguous pack regions [I].
- Target 16–64 MiB per pack. casita uses 16 MiB on S3 and found gains flatten beyond 16 MiB batches ([casita.md §7](cas/casita.md#measured-transfer)).

**Client range coalescing:**
- Sort needed records by (pack, offset).
- Merge neighbours when the gap is below a threshold. Default 64 KiB [rec]: fetching a gap byte is cheaper than an extra request at most RTT × bandwidth products.
- Issue one `Range` GET per merged run. Bytes in gaps that the client turns out to need, or that verify, are kept opportunistically.

**Server pack-on-the-fly:**
- `FetchObjects{digests}` returns a pack stream in the requested order, for the server variant (§4.8) and for peers.
- This is what ekapkgs lacked. It made one GET per chunk ([ekapkgs-cli.md §6.7](cas/ekapkgs-cli.md#67-estimated-benefit-over-the-3n-request-narinfo-protocol-readmemd20-23)).

### 4.6 Compression framing

| Object | Framing | Why |
|---|---|---|
| Packed small objects | **One zstd-3 frame per record** in v1 | Independently decodable and verifiable, so any record can be range-fetched. It matches the measurements (per-object zstd-3), and ekapkgs's "back to simple zstd-3" lesson [F] |
| Small objects, later | Optional **trained dictionary** per cache (`zstd-dict<id>`, published at `cas/v1/config`) | Per-object zstd is weak on tiny files. Measure first (Q4). A dictionary keeps random access; pack-level frames would not |
| Standalone blobs | **Seekable zstd**: independent frames of 1 MiB raw, plus a seek table | Resume and parallel ranges at frame boundaries. Concatenated zstd frames are a valid stream, so ekapkgs-serve can serve a blob by concatenating its chunk frames (§5.1) |
| Chunks (v2) | One frame per chunk | Same as ekapkgs and casita |
| Manifests | One zstd frame for the whole object | Small and fetched whole. 8:1 measured on trees [M] |

Use HTTP `Content-Encoding` only for manifests on a server. Stored objects are already compressed, so a CDN must not recompress them, or ranges break.

### 4.7 Index and discovery (avoid per-path probing)

Discovering which paths are missing is the latency problem; transfer is the bandwidth problem. Ordered by preference:

1. **Closure listing for roots:** `cas/v1/r/<hashpart>.ekc`.
   - The publisher writes one for every pushed root (system toplevels, CI jobs). It lists the hash parts of the whole closure: 1818 × 20 B = 36 KB.
   - The daemon intersects the listing with its valid and cas-only paths and fetches the remaining manifests in parallel. Discovery takes **2 RTTs**, whatever the depth.
   - The listing is unsigned and only a hint. Each manifest is verified on its own, and a lie can only cause extra or missing fetches. A missing path falls back to the walk in item 2.
2. **Manifest walk.**
   - Manifests sit at a well-known key: `cas/v1/m/<hashpart>.ekm`, advertised by `CASLayout: v1`.
   - The daemon fetches the manifest for each missing reference, level by level (D′ RTTs), as stock Nix does with narinfos.
   - On a 404 it tries `<hashpart>.narinfo`: a stock-only path means fallback.
3. **RFC 195 index (HLSSI).**
   - Consume it for membership across many substituters, so the daemon does not probe O(paths × caches) ([upstream rec 12](upstream/nixos-nix-store-daemon.md#1-top-recommendations-most-valuable-findings)).
   - Serve the same index from `ekabuild push` caches.
   - Invariant [rec]: in a `CASLayout: v1` cache, **narinfo present ⇒ manifest present** (§7.2), so the index needs no CAS bit.

### 4.8 Optional server: negotiate and stream

The server variant evolves ekapkgs `Negotiate`:

```
Negotiate{want_roots|want_paths, have_roots, have_paths, expand_closure, target_hash, accept_codecs}
  → {manifests (trees pruned below directories implied by have_*), unavailable, plan}
FetchObjects{digests, priority}  → stream PackRecord      // pack-on-the-fly
```

- The client still runs §2.2(a) on the response. Pruned subtrees are looked up locally; if one is missing, the client asks for those directories by digest.
- Nothing in this RPC needs a Bloom filter. `NegotiateChunks` is deprecated.
- `target_hash` gets a real meaning: the server orders the stream by the client's priority classes. ekapkgs ignored the field [F].

---

## 5. Reuse and interop

### 5.1 ekapkgs-serve (the user owns it)

Licensing:
- [F] All 271 commits are by Jonathan Ringer. The workspace declares MPL-2.0 but ships no LICENSE file ([ekapkgs-cli.md §11.5](cas/ekapkgs-cli.md#115-licensing)).
- [rec] Extract the shared pieces into one crate, `ekacas` (formats, pack, manifest, fingerprints, NAR render/parse), **dual-licensed MIT/Apache-2.0** and used by both ekabuild and ekapkgs. The sole author can relicense.

| ekapkgs piece | Fate |
|---|---|
| Blob digest = BLAKE3(content); FastCDC v2020 16/64/256 KiB; per-chunk zstd-3 | **Keep.** Adopt these as ekabuild's v2 chunker parameters unless the benchmark in Q2 says otherwise. Then the server's existing chunks are already v2 chunks |
| `castore.proto` `CaDirectory` (UTF-8 `string`, prost-encoded digest) | **Replace** with `directory.v1` bytes: raw names, a recursive count, digests that match casita. Migration re-encodes the `directories` rows and recomputes digests. Blobs and chunks are untouched |
| `cas_paths`, `file_chunks`, `path_files` | Back the manifest generator directly. Large blob → chunk list comes from `file_chunks` |
| `pack.rs` (`EKPACK01`) | Evolve into `EKACASP1`: kinds, codec, varints, footer. Keep the rule "new pack on every start". Add compaction |
| `Negotiate` (want/have/expand_closure/target_hash → manifest + plan) | Keep the shape; return `PathManifest` (§4.8). Fix the plan's self-reference bug ([ekapkgs-cli.md §6.2](cas/ekapkgs-cli.md#62-topologically-sorted-download-plan)) |
| `NegotiateChunks` + Bloom (now repaired by `f07bd89`) | Deprecate in favour of manifests + `FetchObjects` |
| `PushNegotiate` (no commit-from-tree) | Becomes `PushManifest → Missing → pack upload → Commit` (§7.1), which closes the gap in [ekapkgs-cli.md §6.6](cas/ekapkgs-cli.md#66-push-side) |
| `/cas/chunk/{hex}` GET/PUT | Keep for compatibility. Add the static `cas/v1/…` routes, synthesised from SQLite. A blob is the concatenation of its chunk frames (§4.6) |
| `signing.rs` (`fingerprint`, `normalize_hash`) | Reuse, and add the `ekacas-1;` fingerprint. The certificate/threshold scheme stays optional and can later carry `CASSig` |
| Client `chunk_store.rs`/`cas_pull.rs` | Retire in favour of the ekabuild daemon, or keep as a fallback for stock-daemon machines that writes into `file://` and imports with `nix copy` |

With these changes, ekapkgs-serve **is** a CAS-aware cache by this protocol, both over HTTP and over gRPC.

### 5.2 ekabuild ↔ ekabuild peers

How this design maps onto [orchestrator §4.2](orchestrator.md#42-ekabuildekabuild-protocol-new):

| orchestrator §4.2 message | This design |
|---|---|
| `Hello{chunker_params, hash_algos, …}` | Same content as `cas/v1/config`. A parameter mismatch degrades to blob granularity |
| `Negotiate{root digests or paths}` → `Missing{chunk, blob, dir ids}` | **The receiver computes Missing from manifests (option a).** When pushing, the sender sends `PathManifest`s and the receiver replies with Missing. When pulling, the receiver fetches manifests and computes it itself. No sketches |
| `ChunkPush` stream | `EKACASP1` pack stream |
| `FetchFrom{peer, ids}` | `FetchObjects` against a third peer. Safe at trust level A, because the tree is already authenticated |
| `PathCommit{path, narHash, narSize, refs, ca, sigs, root_digest}` | The statement section of `PathManifest`, so the same commit invariant (§3.4) |
| `InventorySnapshot` chunk sample | Unchanged. It is used for affinity only |

Peer-signed outputs ([orchestrator §4.3](orchestrator.md#43-discovery-trust-and-signing)) carry both `Sig` and `CASSig` made with the builder key, so copy-back is level A.

### 5.3 snix and casita

- **Blobs** are interchangeable with both: plain `BLAKE3(content)` [F, prior-art §1.1, casita.md §1].
- **casita directories** are byte-identical if `directory.v1` is adopted (§3.6). casita has no signatures ([casita.md §7](cas/casita.md#verification-and-trust)), so a casita repository can only be a level B source.
- **snix.** Directories are protobuf (MIT protos), so convert and re-hash them. nar-bridge narinfos carry `URL: nar/snix-castore/<b64 root node>` ([F] `snix/nar-bridge/src/nar.rs:260`).
  - A snix-aware mode could read that URL as a level B manifest source, fetching directories and blobs over snix's gRPC.
  - It is low priority [rec], and is only design interop because the snix code is GPL.

---

## 6. Client algorithm (daemon side)

Trigger: a C++ client sends `BuildPaths`/`EnsurePath`/`QueryMissing` and the goal graph needs paths P that are neither valid nor cas-only.

```
plan(P):
 1  roots := P ∪ build inputs needing substitution; tag each path with a priority class
      (0 = input of a derivation ready to build / explicitly requested, 1 = rest of closure)
 2  discover (parallel across substituters, ordered by substituter priority as in Nix):
      RFC195 index / closure listing (§4.7) → candidate set M (missing locally)
      for m in M: GET manifest (or narinfo → fallback marker); verify CASSig/Sig → level A|B
      follow references not valid/cas-only/known → repeat (only when there is no listing)
 3  pin: add M to this session's in-memory temp roots; open a staging lease L
 4  diff: for each manifest, validate tree (Merkle, §3.8 bounds); for each BlobLoc:
        present in local CAS (any tier) → pin under L; else → need
      v2: need large blob → GET chunk list → chunks present locally → pin; else need
 5  fetch: global scheduler, deduped by digest across all sessions:
        - largest standalone objects first (long-pole), interleaved with coalesced pack ranges
        - class 0 before class 1; at most N connections per source, PSI/bandwidth-aware
        - any source holding the digest may serve it (level A); level B: only that cache
      each object: cap-decompress → BLAKE3 check → write to staging pack, fdatasync in batches
 6  commit, per path, as soon as its blobs are present and its references are committed:
        render NAR stream from CAS → SHA-256 == NarHash ? (fused with materialisation)
        one short transaction for a batch of ready paths (Determinate pattern)
 7  materialise (hot) or leave cas-only (prefetch/old generation), per design-space §2;
      reflink or copy_file_range from an existing materialised file when a blob is hot
 8  release the lease and the temp roots that the client does not hold
```

**Fallback, per path [rec].** The daemon fetches the stock NAR for path p (same substituter first, then the next by priority) and ingests it through the normal `AddToStoreNar` pipeline when any of these happens:
- no `CASManifest`;
- manifest 404;
- a manifest or tree fails validation;
- an object cannot be fetched after retries from every allowed source;
- narHash mismatch at commit.

Blobs already fetched for p stay in staging (they are content-addressed and harmless) and become collectable when L ends. A level-B narHash mismatch marks that manifest bad for this cache, for a TTL.

**Resumability.**
- Staged objects are durable before they count as present (fsync, then index row).
- After a crash, `plan` runs again from step 1. Step 4 finds what is already staged, so only the remainder is fetched.
- Partially downloaded standalone blobs keep a bao-verified or frame-verified prefix (§3.7).
- No separate download journal is needed: the CAS is the journal.

**GC and temp-root interaction.**
- *Path level.* Paths in M are temp-rooted for the session, as upstream substitution goals do. C++ clients' `AddTempRoot`s and the GC socket protocol are honoured as before ([design-space §5](cas/design-space.md#5-crash-safety-and-gc)).
- *Object level.* The staging lease L pins (i) every staged object and (ii) every local object that step 4 counted as present. This includes blobs of cas-only old generations that the CAS retention policy might otherwise evict mid-plan.
- The chunk sweep skips anything pinned by a live lease and any object younger than the oldest lease (epoch rule).
- At commit, the transaction re-checks that every referenced object exists, as in ekapkgs's `commit_ingest` re-check [F]. If one is missing, it returns to step 4 for that path rather than failing.

**Worker-protocol surface.**
- `QuerySubstitutablePathInfos`/`QueryMissing` answer from manifests or narinfos. `downloadSize` may be the deduplicated estimate from step 4 (cheap once manifests are fetched) or the stock `FileSize` [rec: configurable; default stock until step 4 has run, so `QueryMissing` does no extra I/O].
- Errors and progress go through the normal `STDERR_*` activities.

**Multiple substituters.**
- The trust decision for p comes from the substituter whose signature validates p.
- Objects for p may come from any configured CAS source, including LAN peers, at level A. This is the "zero-trust LAN chunk discovery" that nix-casync wanted ([prior-art §6.1](prior-art.md#61-casync-family-nix-casync-spongix-desync)).

---

## 7. Publishing side

### 7.1 `ekabuild push <installables> --to <cache>`

1. Compute the closure, minus paths already in the cache (index, listing, or a HEAD on manifests).
2. **Learn the cache's inventory cheaply** with the same implied-set trick (§2.2c):
   - fetch manifests of cache-present paths in the closure (and optionally of the previous root);
   - every blob they name is present, so skip it.
   - Small duplicates of blobs present elsewhere in the cache are acceptable. Large blobs are idempotent by key: a HEAD before PUT costs one request.
   - A publisher may also keep a local mirror of the cache's blob set.
3. Build manifests from the local CAS. ekabuild already has trees, blob digests, chunk lists, narHash and signatures, so there is no NAR round-trip.
4. Upload, in this order:
   1. standalone blobs, outboards, and chunk lists, largest first (as Nix 2.35 uploads NARs, [upstream §3](upstream/nixos-nix-store-daemon.md#3-what-upstream-already-landed-224--237-pre-store-and-daemon-only));
   2. new packs, closure-ordered;
   3. manifests;
   4. stock NARs (if the cache keeps them for stock clients);
   5. **narinfos last, in topological order.** The narinfo is the commit point;
   6. finally the closure listing and an index update.
5. Server targets (ekapkgs-serve, peers) use `PushManifest → Missing → pack stream → Commit`. The server re-renders and verifies narHash before it serves the path, which closes ekapkgs's old unverified-ingest gap.

Signing:
- The pusher signs `Sig` and `CASSig` when it holds the key.
- A sign-on-serve cache (ekapkgs-style) signs both at ingest, after verification.

**Where `nix copy --to s3://…` fits.** A stock client writing to a bucket produces only NARs, and ekabuild cannot intercept it [I]. Options:
- the indexer in §7.4;
- a `post-build-hook` running `ekabuild push`;
- pushing through an ekapkgs-serve endpoint, which decomposes on ingest.

### 7.2 Publication invariants

- Objects → manifest → narinfo, so a visible narinfo implies a complete CAS path.
- Deletion runs in reverse order (§7.3).
- Manifests are rewritten only to change the layout section. The statement section is byte-identical, so the signatures carry over.

### 7.3 GC of a static cache

Run by an offline job holding list/delete credentials, with no signing key needed:
1. **Roots.** A retention policy over narinfos: per-root closures, age, or keep-N generations. Keep closures complete; ekapkgs's LRU ignored references [F].
2. **Mark.** Read the retained manifests and collect blob, chunk, outboard, and pack digests.
3. **Sweep.** Delete unmarked standalone objects older than a **grace period** (default 48 h [rec]), longer than any push or any client plan. Delete in order: narinfo, then manifest, then objects.
4. **Compact packs** that are ≥ 50% dead (casita's threshold):
   - copy live records into a new pack;
   - rewrite the affected manifests' layout sections;
   - delete the old pack after the grace period, which also exceeds the manifest `Cache-Control` TTL.

A client holding a stale manifest gets a 404 on the old pack. It re-fetches the manifest (cache-busting) and retries once before falling back.

### 7.4 Migrating existing NAR caches

| Approach | How | Fits |
|---|---|---|
| **Cache-side indexer** [rec for caches you don't control] | A job near the bucket (cheap egress) streams new NARs, decomposes them, verifies narHash, and writes `cas/v1/…` objects, manifests, and listings into the same or a side bucket. It signs `CASSig` with an **indexer key**, so clients list it in `cas-binding-keys` for level A, and otherwise get level B. NARs and narinfos stay untouched. This is the same shape as ncps's `migrate-nar-to-chunks` ([prior-art §6.2](prior-art.md#62-ncps-kalbasit-go-mit-active)) | `cache.nixos.org` mirrors, company caches with stock pushers |
| In-place for owned caches | Run `ekabuild push --reindex` over existing narinfos. It adds the `CAS*` fields to narinfos, which is harmless for stock clients (§3.5) | ekapkgs caches, S3 caches you sign |
| Lazy decomposition on first fetch | A proxy (ekapkgs-serve or ekabuild serving HTTP) fetches the NAR the first time a path is requested, decomposes it, and serves CAS objects to later clients. The first client pays the full NAR | LAN/CI proxies in front of slow uplinks |
| Client-only | Without a CAS cache the daemon substitutes NARs and decomposes them locally. That saves disk, not wire | Always available |

[I] Indexer cost for `cache.nixos.org` scales with the number of new paths per channel bump, which is not measured here. A real bump is the open measurement in [dedup-results caveats](experiments/dedup-results.md#update-deltas-what-an-update-costs-when-the-previous-generation-is-present). An indexer could start with the closures of NixOS release channels.

---

## 8. Open questions and phased plan

### 8.1 Open questions

| # | Question | How to settle it |
|---|---|---|
| Q1 | Use plain BLAKE3 + casita `directory.v1` (interop) or domain-separated hashing (the design-space rec)? | Decide before v1 freezes; this design argues for interop (§3.6) |
| Q2 | Chunker parameters: ekapkgs 16/64/256 for continuity, or 8–32K averages (casita report, E2)? | Benchmark E2 and a real channel bump. The parameters are permanent per cache ([attic lesson](prior-art.md#3-attic)) |
| Q3 | Thresholds: inline (256 B), packed vs standalone (64 KiB), chunk lists (1 MiB), outboards (16 MiB), coalesce gap (64 KiB) | Replay E1/E2 traces against a simulated S3 with real RTTs |
| Q4 | Do dictionary-compressed small objects pay off? | Measure on E1's 1,830 small blobs |
| Q5 | Does a real weekly bump (stdenv rebuild) behave like E1 or E2? | Measure a channel bump; network access needs approval |
| Q6 | Privacy of have-hints in (c): they reveal a client's generation | Only send them to authenticated or own servers; the static path reveals nothing beyond requests |
| Q7 | CDN behaviour for `Range` on large packs (partial caching, R2/CloudFront limits) | Test on R2 and CloudFront |
| Q8 | Upstreaming: propose `CASRoot`/`CASSig` as a JSON-narinfo or RFC 196 extension alongside bao (#13339)? | After v1 proves out |
| Q9 | Should `downloadSize` report deduplicated bytes by default? It changes `nix build --dry-run` output | User preference |

### 8.2 Phases

**v1: file-level (the E1 win, ~7× fewer bytes).**
- `ekacas` crate: `directory.v1`, `PathManifest`, `EKACASP1`, fingerprints, NAR render/parse.
- Narinfo fields `CASRoot`/`CASManifest`/`CASSig`, and the `cas-binding-keys` setting.
- Static layout: blobs, per-push packs, manifests, closure listings.
- `ekabuild push`, `ekabuild fetch`, and the static-cache GC.
- The daemon algorithm in §6, with per-path NAR fallback, staging leases, and commit-time narHash.
- ekapkgs-serve serves the static `cas/v1` routes from its castore. Directory encoding migration.
- Exit criterion: the E1 replay transfers ≤ 35 MiB total in ≤ 4 RTT + transfer time, and falls back cleanly against a stock-only cache.

**v2: chunk-level and servers.**
- Chunk lists for large blobs (≥ 1 MiB), chunks in packs, and chunker parameters agreed via `config`/`Hello`.
- bao outboards for blobs ≥ 16 MiB, with multi-source and resumable range fetching.
- The `Negotiate` (have-roots) + `FetchObjects` server; deprecate `NegotiateChunks`.
- `ekabuild-peer/1` data plane (orchestrator phase (b)).
- Pack compaction, the RFC 195 index client and server, and the cache-side indexer.
- Exit criterion: E2 replay ≈ CDC-16K numbers (~259 MiB vs 304 MiB whole-file).

**v3: deltas for hash-only rebuilds.**
- **Static:** publishers precompute `zstd --patch-from` deltas for (previous version's same-named file → new blob) pairs and list them in `BlobLoc.deltas`. Clients holding the base fetch the delta. This extends the idea of ekapkgs's whole-NAR `delta_base`, which is broken on the client today ([ekapkgs-cli.md §6.4](cas/ekapkgs-cli.md#64-tiers-and-fallback-cratesekapkgssrcprefetchrs163-219-docsagentsserver-storagemd95-102)).
- **Peers:** casita-style sliced deltas computed on the fly, 4–300× better on hash-only rebuilds and 8× on a rebuilt closure ([casita.md §7](cas/casita.md#measured-transfer)), as a codec under `FetchObjects`.
- Every delta output is verified against the target blob digest, so deltas never touch trust.
- Reference masking enters only if the staging mass-rebuild measurement justifies it ([design-space §3](cas/design-space.md#3-object-model)).
- A niche stock-cache trick [I]: caches that publish `Compression: none` NARs plus `.ls` listings (with `narOffset`) allow per-file `Range` fetches with no cache changes. Since `.ls` has no content hashes, reuse must be guessed (same name and size as the previous version) and confirmed by narHash. Not for `cache.nixos.org`, which compresses NARs.
