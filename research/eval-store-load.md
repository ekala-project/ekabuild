# Evaluator load on the daemon

*Compiled 2026-12-21. This is research only. Code was read in upstream Nix 2.37.0 (`/home/jon/projects/nix`, `2984107c`), Determinate nix-src (`/tmp/ekabuild-src/nix-src`, `1064a644`) and numtide iets (fetched read-only via `gh api`, `main` @ 2026-12-20).*

**Conventions.** In citations, `src/…` paths are upstream and `det:src/…` paths are Determinate. **[M]** marks a local measurement on this machine. **[I]** marks an inference. Everything else is from code or a cited source.

---

## 0. Summary

1. **On Linux, the evaluator's load on the daemon is dominated by two things:**
   - **`.drv` writes on a cold eval.** One `AddToStore` per derivation, each a file plus a SQLite transaction.
   - **Large source-tree imports.** A NAR streamed over the socket is extracted to a temp tree in `/nix/store` even when the result already exists.

   Per-op IPC latency comes third. **[M]** It is ~46 µs per op on this machine, against ~1 ms on macOS in [PR #15546](https://github.com/NixOS/nix/pull/15546).

2. **A warm eval of a NixOS system against an unmodified upstream client costs ~2 round trips per derivation.** That is `AddTempRoot` + `IsValidPath` in `writeDerivation`, `src/libstore/derivations.cc:127-130`.
   - **[M]** This machine's current system has **9,987 `.drv`s** (39 MB of ATerm, 3.9 KB average) and 975 non-drv sources in its closure.
   - So a warm eval is ~20k round trips, and a cold eval ~30k round trips plus 9,987 path registrations.

3. **A read-only eval barely touches the daemon.** **[M]** `nix eval --read-only` of a whole NixOS toplevel with lazy trees made **~9 worker ops** in 2.96 s (§2.1). Everything else is writes. So *the daemon's eval-time job is almost entirely ingest*: drvs, `toFile` texts, and source trees.

4. **Lazy trees** (Determinate: virtual random paths; upstream 2.37: hash-but-don't-copy) remove most source copies, but not all.
   - **[M]** This system's closure still contains the **whole nixpkgs tree** (212 MB NAR, 53,848 files, 37,896 dirs). The only reason is that `etc-nix-registry.json` references `nixpkgs.outPath`.
   - Any configuration that pins `nix.registry`/`nixPath` to the flake pays the full copy on the first eval of each nixpkgs revision.

5. **What ekabuild can do for *unmodified* clients:**
   - a fast, near-allocation-free validity/temp-root path;
   - implementing Determinate ops 49/50 (DetNix batches drv validity checks through them);
   - ordered group commit instead of a transaction per drv;
   - **streaming NAR ingest that never extracts to a temp tree**, which dedups per file into the CAS and writes nothing when the path or its files already exist.

6. **A negotiated "tree manifest" upload** (BLAKE3 per file, send only missing blobs) needs a cooperating client.
   - **iets is the natural partner.** It already keeps fetched inputs as BLAKE3-named files in local packs, and already uploads everything at build time in one `AddMultipleToStore` (§5).
   - A patched CppNix would need far more invasive changes.

---

## 1. What evaluation asks of the store

### 1.1 Call graph, by operation

The worker ops below are what an upstream 2.37 `RemoteStore` client sends (`src/libstore/remote-store.cc`). Granularity is per call. Determinate differences are noted.

| # | Eval action | Code | Worker ops (opcode) | Granularity | Notes |
|---|---|---|---|---|---|
| a | **`derivationStrict` writes a `.drv`** | `src/libexpr/primops.cc:1909-1910` → `Store::writeDerivation` `src/libstore/derivations.cc:119-144` | `AddTempRoot` (11) + `IsValidPath` (1). If missing: `AddToStore` (7) with `text:sha256`, framed flat bytes (`remote-store.cc:352-366`) | **per derivation**, serial, on the eval thread | `--read-only` skips all of it (`computeStorePath`). The daemon temp-roots the result (`remote-store.cc:364-365`). `IsValidPath` positives are *not* cached client-side (`store-api.cc:564-571`) |
| a′ | Same in **Determinate** | `det:src/libexpr/primops.cc:1997` → `AsyncPathWriter` `det:src/libstore/async-path-writer.cc:96-142,195-238` | Per *batch*: `AddTempRoots` (49) + `QueryPathInfos` (50). Then **per missing drv**: `AddToStore` (7) | batched validity; per-drv writes on a background thread | Batched `addMultipleToStore` is `#if 0`'d because it needs a NAR hash (`:170-193`). Falls back to per-path op 26 if the daemon lacks op 50 (`det:src/libstore/store-api.cc:724-740`) |
| b | **`builtins.toFile`** | `src/libexpr/primops.cc:2749,2774-2789` | `AddToStore` (7) text. **No validity check first**, so the content is always sent | per call | DetNix routes it through the async writer (`det:…/primops.cc:2907`) |
| c | **Path literal coerced to string** (`"${./foo.patch}"`, `src = ./.`) | `EvalState::copyPathToStore` `src/libexpr/eval.cc:2722-2741` → `fetchToStore2` `src/libfetchers/fetch-to-store.cc:45-149` | **Cache hit** (fingerprint → hash in `~/.cache/nix/fetcher-cache`): `AddTempRoot` + `IsValidPath` (`:70-88`). **Miss**: `AddToStore` (7) `fixed:r:sha256`, a **client-side NAR of the whole tree** streamed framed (`store-api.cc:195-215` → `remote-store.cc:352-366`), then `QueryPathInfo` (26) to learn the hash (`fetch-to-store.cc:123-124`, "FIXME") | per distinct source path, memoised in-process (`:55-61`) | Paths inside a fetched input have a fingerprint (input rev + subpath), so they hit the cache from the second eval on. Paths in a *dirty* git tree get a fingerprint that hashes every dirty file (`src/libfetchers/git.cc:1203-1218`). Plain non-git `path:` trees and filtered copies have none |
| d | **`builtins.path`/`filterSource`/`lib.fileset`/`cleanSource`** (a filter) | `src/libexpr/primops.cc:2896-2948` | With `sha256`: `IsValidPath`, and copy only if missing (`:2930`). **Without**: always a full NAR via `AddToStore` (7) + `QueryPathInfo` (26), because a filter makes it uncacheable (`fetch-to-store.cc:57,65`) | per call, **every eval** | The worst case for big filtered `src = ./.` trees in user flakes |
| e | **Flake input fetch** (git/github/tarball) | `Input::getAccessor` `src/libfetchers/fetchers.cc:338-365`; `mountInput` `src/libexpr/paths.cc:88-115` | Locked input with `narHash`: `AddTempRoot` + **`EnsurePath` (10)**, which may *substitute from a binary cache via the daemon*. Then `QueryPathInfo` (26). Otherwise the fetch is **client-side** (git into `~/.cache/nix/gitv3`, tarballs into the tarball cache) and, without lazy trees, ends in `fetchToStore` (row c) | per input | Upstream 2.37 mounts the input and only *hashes* it (`FetchMode::DryRun`). DetNix mounts it at `StorePath::random` and doesn't hash at all unless a `narHash` is needed (`det:src/libexpr/paths.cc:77-117`) |
| f | **Lazy path used in a derivation / `toString`** | `ensureLazyPathCopied` `src/libexpr/paths.cc:50-86` (called from `primops.cc:63,173,508,1809,2761`); DetNix `devirtualize` `det:src/libexpr/paths.cc:25-59` | Same as row c with `FetchMode::Copy`: `AddTempRoot` + `IsValidPath`, or a full NAR `AddToStore` (7) | per input tree actually referenced | Copies are serial ("TODO: This could be done in parallel", `paths.cc:84`) |
| g | **`path:` flake input** (e.g. the registry's `path:/nix/store/…-source`) | upstream `src/libfetchers/path.cc:151-174`; DetNix `det:src/libfetchers/path.cc:155-168` | Upstream: `AddTempRoot` + `IsValidPath`. Unless the path is a valid store path named `source`, it is copied as a **full NAR every time** via `addToStoreFromDump`, then `QueryPathInfo`. DetNix: `AddTempRoot` + `QueryPathInfo` only; never copies at mount | per input | |
| h | **Fetcher store-path cache** (`fetchurl`, `fetchTarball` file downloads) | `src/libfetchers/cache.cc:136-141`, `tarball.cc:32-97` | Hit: `AddTempRoot` + `IsValidPath`. Miss: download client-side, then `AddToStoreNar` (39) (`tarball.cc:88`) | per URL | |
| i | **IFD** (`import`/`readFile` of a built output) | `EvalState::realiseContext` `src/libexpr/primops.cc:67-153` | `IsValidPath` per context element (`:73-75`). `BuildPaths` (9) **synchronous, blocks eval**. `QueryDerivationOutputMap` (41) per drv (`resolveDerivedPath`). `copyClosure` if `buildStore≠store`. `allowClosure` → `computeFSClosure` → **`QueryPathInfo` per path in the output closure** | per IFD site, serial | Builds during eval are the classic serialisation point. Each IFD stalls the evaluator for a full build round trip |
| j | **`builtins.storePath`** | `src/libexpr/primops.cc:2006-2030` | `EnsurePath` (10), which may substitute | per call | impure only |
| k | **`builtins.fetchClosure`** | `src/libexpr/primops/fetchClosure.cc:20-110` | `AddTempRoot` + `IsValidPath`. If missing: `copyClosure` from a binary cache into the daemon: `QueryValidPaths` (31) + `AddMultipleToStore` (44) or per-path `AddToStoreNar` (39). Then `QueryPathInfo` | per call | NARs are downloaded **client-side** and pushed through the socket |
| l | **`readFile` of a store path with context** | `src/libexpr/primops.cc:2173-2186` | `QueryPathInfo` (26) for references | per call | |
| m | **Store-path file reads** (`import /nix/store/…`) in pure mode | `LocalStoreAccessor::requireStoreObject` `src/libstore/local-fs-store.cc:52-56`, installed with `requireValidPath = pureEval` `src/libexpr/eval.cc:266-286` | `IsValidPath` per access, uncached for positives (`store-api.cc:564-571`) **[I]** | per file access to a non-mounted store path | Mounted inputs (rows e/f) bypass this, so it is rare in flake evals (**[M]** §2.1) |
| n | **Flake registry** | `src/libfetchers/registry.cc:150-155` | `AddIndirectRoot` (12) for `~/.cache/nix/flake-registry.json`'s store copy, plus row h for the download | per process | |
| o | **Eval cache hit** | `src/libexpr/eval-cache.cc:645-651,817-826` | `AddTempRoot` + `IsValidPath` on the cached `drvPath`. If missing, a re-eval | per cached attribute | |
| p | **Connection setup** | `remote-store.cc:137` | handshake + `SetOptions` (19) | per pooled connection | DetNix with `eval-cores > 1` opens several |
| q | **Build after eval** (`nix build`) | `src/libcmd/installables.cc:636` | `QueryMissing` (40), `BuildPathsWithResults` (46), `AddIndirectRoot`/perm roots | per command | Not eval, but the same session |

### 1.2 What the C++ daemon does with an `AddToStore` (op 7)

This shows where ekabuild can win without touching the client.

- **Every source copy is a full NAR stream with no up-front "do you have it?".** The client can't ask, because without the fingerprint cache it doesn't know the hash. `RemoteStore::addCAToStore` (`remote-store.cc:339-367`) sends `name, camStr, refs, repair`, then a framed dump.
- **`LocalStore::addToStoreFromDump`** (`src/libstore/local-store.cc:1227-1439`):
  - It buffers up to **`nar-buffer-size` = 32 MiB** (`include/nix/store/local-settings.hh:268-269`) in memory (`local-store.cc:1260-1296`).
  - **Larger NARs are extracted to a temp directory *inside the store*** while being hashed (`:1314-1326`), *before* the destination path is known.
  - Only then does it compute the path, `addTempRoot`, and check `isValidPath` (`:1352-1356`). If the path is already valid, the temp tree is deleted.
  - **[I]** So re-adding a 212 MB / 54k-file nixpkgs tree that already exists still costs ~92k file and directory creations plus their deletion on the daemon.
- **Small adds** (all `.drv`s): a per-path `PathLocks` lock file, `deletePath`, `autoGC()`, restore from memory, `optimisePath`, then `registerValidPath` in **its own SQLite transaction** (`:1358-1431`).
- **Durability.** `fsync-store-paths` defaults to `false` (`local-settings.hh:240-249`). SQLite runs in WAL with `synchronous=normal` (`local-store.cc:546-551`). So there is **no fsync per drv today**. ekabuild's planned durable-by-default ingest (README §B9) must not regress this (§4.3).

### 1.3 Classification

| Class | Ops | Who pays |
|---|---|---|
| **Per-derivation** | a/a′, b | Scales with drv count: 10k for a NixOS system, 10⁵+ for nixpkgs-wide jobs **[I]** |
| **Per-source-tree** (NAR stream) | c, d, f, g-miss, k | Scales with bytes and files. Dominated by the nixpkgs tree and user `src = ./.` |
| **Per-file** | m (rare), and the daemon-side extraction inside every NAR add | Hidden inside the daemon |
| **Per-input / per-process** | e, h, j, n, o, p | Small constants |
| **Blocking builds** | i (IFD), e/j (`EnsurePath` substitution) | Eval stalls for a substitution or a build |

---

## 2. Quantification

### 2.1 Local measurements **[M]**

The client is Tecnix 2.34.8, based on Determinate 3.21.9, with `lazy-trees = true`, `eval-cores = 1`, `store = auto` → daemon. The daemon is the C++ nix-daemon. The CPU is a Ryzen AI 9 HX 370 with SHA-NI. Runs used `strace -f -e trace=connect,write` against the daemon-socket fd, with the first u64 of each flushed write decoded as an opcode. Traces are in `/tmp/ekb-evalmeasure/`. **Nothing was built and no store path was written:** `--read-only`, `--offline`, and a `path:` nixpkgs that is already valid.

| Run | Wall | Worker ops sent |
|---|---|---|
| `nix eval --read-only --offline --no-eval-cache nixpkgs#hello.drvPath` | <1 s | handshake, `SetOptions`×2, `AddTempRoot`×3, `IsValidPath`×3, `AddIndirectRoot`×1 (registry), `QueryPathInfo`×1 |
| Same for `nixosSystem {…}.config.system.build.toplevel.drvPath` (minimal config, `--impure -f`) | 2.96 s, 863 MB RSS | **The same ~9 ops.** The whole NixOS eval read nixpkgs from the mounted lazy tree and made zero per-file daemon calls |
| `nix path-info` on the 10,962 paths of the current system's drv closure | **0.51 s** | 10,962 × `QueryPathInfo` (26), serial, one connection. **≈46 µs per round trip**, including client and daemon work |
| `nix-store -qR` of the current system's deriver (`…-nixos-system-nixos-26.11.20260816.e5bdc4a.drv`) | — | **9,987 `.drv`** (39.1 MB, mean 3.9 KB) + **975 sources** (243.6 MB NAR, median 1.3 KB; the largest is nixpkgs at 212 MB) |
| Which drv references the nixpkgs tree? | — | Only `etc-nix-registry.json.drv` (`nix.registry.nixpkgs.flake` pinning) |
| nixpkgs tree `rd49…-source` | — | 53,848 files, 37,896 dirs, NAR 212,098,824 B |
| `nix-store --dump` of it piped to `sha256sum` (warm cache) | 0.73 s | NAR serialisation is ~0.6 s of that |
| `sha256sum` / `nix hash --type sha256` / `--type blake3` of the 212 MB NAR in tmpfs | 0.10 / 0.12 / 0.05 s | Hashing is **not** the bottleneck. File walking and creation are |
| `.drv` files in `/nix/store` | — | 53,331 of 66,795 entries |

**Not measured, deliberately.** A non-read-only eval would write any missing `.drv`s, and the test `hello.drv` was not valid. The write-path cost per drv below is therefore estimated.

### 2.2 Published numbers

- **[PR #15546](https://github.com/NixOS/nix/pull/15546)** (closed 2026-06): `writeDerivation` makes 2 IPCs per drv. For 8k+ drvs on an M3 Pro (macOS), `nix eval --read-only` took 9 s and `nix eval` 20 s. Fusing the two ops gave 12.5 s. There was **≈1 ms per IPC on macOS**. It was closed in favour of a write-back cache plus async writes, which is DetNix's `AsyncPathWriter` design.
- **[#10119](https://github.com/NixOS/nix/issues/10119)**: `nix-instantiate -A hello --store ssh-ng://remote` took 8.6 s against 0.81 s for local instantiate plus `nix copy`. Per-op RTT × per-drv ops is the whole cost.
- **[#6309](https://github.com/NixOS/nix/issues/6309)**: daemon-store instantiation is measurably slower than a local store (store-open and IPC overhead in `nix-instantiate '<nixpkgs>' -A hello`).
- **DetNix 3.8.5** ([#157](https://github.com/DeterminateSystems/nix-src/pull/157)/[#158](https://github.com/DeterminateSystems/nix-src/pull/158)): "12k fewer daemon queries per eval" from dedup, plus the async path writer ([#162](https://github.com/DeterminateSystems/nix-src/pull/162)). See [determinate-nix.md](upstream/determinate-nix.md) line 63.
- **DetNix op 50**: `nix-store -qR` over ssh-ng at 10 ms RTT went from 119.7 s to 2.0 s ([#539](https://github.com/DeterminateSystems/nix-src/pull/539)).
- **Copying flakes to the store:** [#3121](https://github.com/NixOS/nix/issues/3121) "Copy local flakes to the store lazily" (+159, closed 2026-06-09, after the upstream lazy-copy commit `891ef140b`) and [#6530](https://github.com/NixOS/nix/issues/6530) "Lazy trees" (+96). Remaining issues:
  - [#10033](https://github.com/NixOS/nix/issues/10033): "copying '/' to the store";
  - [#11098](https://github.com/NixOS/nix/issues/11098): 2.19 macOS copy regression;
  - [#9684](https://github.com/NixOS/nix/issues/9684): libgit2 tarball cache 60% slower eval.

### 2.3 Estimates **[I]**

Per-op costs:

- **Round trip** (C++ daemon, Linux): ~40–50 µs measured. A Rust async daemon with in-memory validity and temp roots should reach ~10–20 µs; a Unix-socket ping-pong is ~5–10 µs.
- **C++ `AddToStore` of a 4 KB `.drv`:** lock file + flock + write + rename + canonicalise + SQLite transaction, estimated **~150–400 µs**. A transaction per drv with `synchronous=normal` WAL has no fsync. With `fsync-store-paths` or a durable-by-default design that fsyncs per path, it would be **1–5 ms per drv** on NVMe.

| Scenario (upstream 2.37 client) | Round trips | Daemon writes | Est. daemon-side time, C++ today | Est. ekabuild |
|---|---|---|---|---|
| Warm NixOS eval (10k drvs, all valid), lazy trees | ~20k (11+1 per drv) + ~2k (975 sources: 11+1) | 0 | ~1 s of IPC (Linux), ~20 s (macOS, per #15546) | ~0.3 s IPC |
| Cold NixOS eval (new nixpkgs rev: most drvs new) | ~30k | ~10k drvs (~39 MB) + changed sources | 2–4 s of registration + IPC | <1 s with group commit |
| …plus the nixpkgs tree copy (registry pin), not yet present | +2 | 212 MB NAR, 54k files, 38k dirs | **several seconds** (extract to temp, rename, optimise, register). Re-adds also extract then delete | file-level dedup: only *changed* files written (a nixpkgs bump changes ~1–5% of files) |
| Same with a DetNix client and ekabuild ops 49/50 | ~2 per batch + 1 per *missing* drv | same | — | warm: ~tens of round trips total |
| nixpkgs-wide eval (Hydra-style or `nix-eval-jobs` over ~10⁵ attrs) | 2–3 × 10⁵–10⁶ (drvs × ops) | 10⁵+ drvs | **tens of seconds to minutes** of registration | batch/async essential |

So on Linux the IPC term matters but is not dominant for one system eval. **Ingest throughput (drvs per second) and tree dedup are the daemon's real levers.** The IPC term matters more over ssh-ng (#10119) and for parallel evaluators (DetNix `eval-cores`, nix-eval-jobs, iets with 4 workers) that would otherwise serialise on per-connection round trips.

---

## 3. Lazy trees: what they remove, and what remains

### 3.1 Two implementations

| | **Determinate** (`lazy-trees`, on via `/etc/nix/nix.conf` in DetNix installs; C++ default `false`, `det:src/libexpr/include/nix/expr/eval-settings.hh:501-504`) | **Upstream 2.37** (always on for flake inputs; commit `891ef140b` "Don't copy flakes to the store unnecessarily", 2026-04-19; based on [#14050](https://github.com/NixOS/nix/pull/14050) and `1d130492d`) |
|---|---|---|
| Mount point | `StorePath::random(name)` (`det:src/libexpr/paths.cc:84-86`) | The **real** CA store path, computed by hashing the tree client-side (`src/libexpr/paths.cc:98`, `FetchMode::DryRun`) |
| Client cost on first mount | None (no hashing) unless a `narHash` is needed for the lock (`det:…/paths.cc:90-107`) | Full NAR hash of the tree, cached by fingerprint in the fetcher cache (`fetch-to-store.cc:68-88`) |
| Copy trigger | `devirtualize` when the string reaches derivation context, `toFile` refs, or output (`det:…/paths.cc:25-59`). Rewrites the random hash into the real one | `ensureLazyPathCopied` at the same points (`src/libexpr/paths.cc:50-86`). No rewriting is needed |
| What the daemon sees | Never a random path **[I]**; only real CA adds when devirtualised | Only real CA adds when the copy is triggered |
| Status | Shipping since DetNix 3.5.1 | Upstream "Lazy trees v2" [#13225](https://github.com/NixOS/nix/pull/13225) closed 2026-07-16. The hash-not-copy variant is merged and in 2.37 |

### 3.2 What still reaches the daemon

1. **Sources actually used by derivations:** patches, `builder.sh`, `src = ./.`. These are row c/f adds, and they hit the fetcher cache after the first eval, so 2 round trips each.
2. **Whole input trees whose `outPath` ends up in a derivation.** **[M]** On this system that is `nix.registry.nixpkgs.flake` → `etc-nix-registry.json` references nixpkgs, so the full 212 MB tree is copied once per nixpkgs revision. The same applies to `nixPath = ["nixpkgs=${inputs.nixpkgs}"]` and `toString self` in modules. This is a large, chunky, *mostly unchanged* tree, which is the ideal case for per-file dedup (§4.1).
3. **Filtered sources** (row d). These are uncacheable, so a full NAR is sent on every eval.
4. **`.drv` and `toFile` writes.** Lazy trees do nothing for these.
5. **Locked-input substitution** via `EnsurePath` (row e). This happens when the fetcher thinks the store may already have the tree (`fetchers.cc:338-344`).

### 3.3 Git hashing (`ContentAddressMethod::Git`)

- `git-hashing` (experimental, `Xp::GitHashing`) lets a store object be addressed by its **git tree hash** rather than a NAR SHA-256. See `fixed:git:sha1|sha256` (`src/libstore/content-address.cc:17-18,89-90,193-194`) and `outputHashMode = "git"` (`src/libexpr/primops.cc:1572-1573`).
- **Over the wire it is still a NAR.** The daemon parses the dump as `NixArchive` and re-hashes it git-style (`src/libstore/daemon.cc:479-482`; `store-api.cc:204-207`, "Git is not a serialization method").
- **Why it matters to ekabuild:**
  - A git tree hash is a **Merkle hash composable from per-file blob hashes.** A daemon holding the blobs can compute it without the client resending unchanged files. A tree manifest (§4.5) could be *verified* by recomputing only the changed subtrees.
  - A NAR SHA-256, by contrast, is a sequential hash over the whole stream and cannot be composed. It has to be recomputed over all bytes, or looked up from a cache keyed by a verified Merkle root (§4.1).
  - **But** git-hashed store paths differ from the `narHash`-derived paths that flake locks and `fetchTree` use today. Adoption is an evaluator and ecosystem decision; the daemon cannot impose it.
- **Recommendation:** support `fixed:git:*` adds correctly (required anyway). Keep **git blob/tree OIDs as secondary indexes** on CAS objects (SHA-1 and SHA-256), so that ekabuild can serve as a git-object store later (§3.4) at the cost of one more hash on ingest.

### 3.4 DetNix's tarball-cache CAS — could ekabuild's CAS serve as it?

**What it is.** `det:src/libfetchers/tarball-cache.cc` (908 lines) is a per-user SQLite DB (`~/.cache/nix/tarball-cache-detsys-v1.sqlite`) with these tables:
- `Blobs(oid, size)`;
- `BlobChunks(oid, seq, size, compression, data)`: 1 MiB chunks, zstd only when that makes them smaller;
- `Trees(oid, entries)`, keyed by **git object IDs** (`:110-123,660-740,804-812`).

It also caches `treeHashToNarHash` in the fetcher cache (`:427-441`); upstream does the same in `src/libfetchers/git-utils.cc:1005-1015`. This is exactly the "(Merkle root → narHash)" cache proposed in §4.1, keyed by git tree hash.

**Could ekabuild back it?**
- **Not for unmodified clients.** The tarball cache is written and read *in the client process*, and nothing in the worker protocol exposes it.
- **[I] Indirect wins are possible today.** When the client later `AddToStore`s that tree (rows c/f), ekabuild's file-level dedup makes the daemon-side copy cheap. The client still pays the NAR walk and socket copy.
- **Direct use needs a negotiated extension** (§4.5/§4.6) for a cooperating client:
  - `PutTree(manifest)` / `GetBlobs` / `TreeRoot → StorePath`, plus a way to *read* the CAS from the evaluator (fd passing of pack files, or a read-only mmap of immutable packs).
  - The objects are content-addressed, so a system-wide shared cache is safe against poisoning: the daemon verifies hashes.
  - It leaks existence across users ("does anyone have tree X?"); that side channel is small but real.
  - It would require ekabuild to index git OIDs (§3.3), or the client to switch to BLAKE3 keys.
- **iets already did this in user space** with BLAKE3 (§5). Its `treestore` is the closest match to ekabuild's CAS, so co-designing with iets beats retrofitting DetNix's SQLite cache.

---

## 4. Optimisation opportunities for ekabuild as the daemon

Each item says whether it helps **unmodified** clients (U, upstream CppNix), **DetNix** clients (D), or only **cooperating** clients (C: iets or a patched CppNix).

### 4.1 Streaming NAR ingest with per-file dedup and an "already have it" fast path (U, D, C)

**The pipeline for `AddToStore` (7), `AddToStoreNar` (39) and `AddMultipleToStore` (44):** parse the framed NAR *as it streams*. Per regular file, in a single pass:
- feed the **SHA-256 NAR hasher** (mandatory: it determines the CA path and the `narHash`);
- compute the file's **BLAKE3** (and FastCDC chunks for large files);
- look the BLAKE3 up in the CAS index, and write and compress the blob only if it is absent;
- emit a directory entry into an in-memory Merkle tree.

**At the end of the stream:**
1. Compute the store path from the SHA-256, `addTempRoot`, then check validity.
2. **Valid already:** return the `ValidPathInfo`. **Nothing touches `/nix/store`**, and only new blobs were written. Unlike C++, there is no temp-dir extraction above 32 MiB (§1.2).
3. **Not valid:** materialise from the CAS (reflink/copy, or "cold" per design-space §2), then commit metadata (§4.3).

**Expected impact [I]:**
- **Repeated add of an unchanged tree:** from ~92k file creations and deletions (nixpkgs) to zero writes. CPU is SHA-256 + BLAKE3 at ≥2 GB/s each [M], so ~0.15 s for nixpkgs, and the client-side NAR walk (~0.6 s [M]) dominates.
- **Changed tree** (new nixpkgs revision, edited flake): only changed files are written to the CAS. Materialising still writes all ~92k entries to `/nix/store` unless the path stays cold or uses composefs. *This is the real remaining cost*, and it is a materialisation decision, not an ingest one.
- **Filtered sources** (row d) sent on every eval become CPU-only on the daemon.

**(Tree BLAKE3 root → narHash) cache.**
- *Saving SHA-256 alone is not worth much*: SHA-NI SHA-256 is ~2 GB/s, about 2× slower than BLAKE3 [M].
- The cache matters where ekabuild **does not receive the bytes at all**: manifest uploads (§4.5), materialising from the CAS, or answering "what store path would this tree be?".
- **Soundness:** the root must be computed **by the daemon** from blob hashes it verified on ingest, never accepted from a client. Then `root → (narHash, narSize)` is a pure function and safe to cache forever.
- Key it per ingestion method: `nar` vs `git:sha1`/`git:sha256` vs `flat`.
- Can the NAR SHA-256 be composed from per-file pieces? **No.** SHA-256 is Merkle–Damgård, so its midstate depends on every preceding byte. Partial reuse is impossible; it is a whole-tree cache only.

### 4.2 Batched and pipelined validity: ops 49/50, and pipelining (D, C; U only via faster ops)

- **Implement DetNix `AddTempRoots` (49) and `QueryPathInfos` (50)** with feature strings `addTempRoots` (upstream too, `include/nix/store/worker-protocol.hh:157`) and `queryPathInfos`.
- **What it buys DetNix clients:** their `AsyncPathWriter` already batches drv validity checks into exactly these two ops (`det:…/async-path-writer.cc:195-223`). Against a daemon without op 50 they fall back to per-path `QueryPathInfo` (`det:…/store-api.cc:724-740`). So for DetNix clients, ekabuild with op 50 turns **~10k validity round trips into a handful.** **High impact, low effort.**
- **What it buys upstream 2.37 clients:** nothing. Upstream only uses `AddTempRoots` in `copyPaths` (`remote-store.cc:768-790`), and `writeDerivation` is still op 11 + op 1 per drv.
- **For unmodified clients, the only levers are making ops 1/11 cheap:**
  - in-memory validity index (no SQLite statement per call);
  - in-memory per-session temp roots, mirrored lazily to `temproots/<pid>` only when a C++ GC asks;
  - the reply written without an extra flush.
- **Pipelining:** the C++ client never pipelines. iets does (it writes up to 64 `AddTempRoot`s before reading, `src/remote/worker/mod.rs:119-123,1031-1050`). The daemon must process requests strictly in order but should read ahead and not block on a flush per op. Tokio framing gives this almost for free.

### 4.3 Batched `.drv` registration and no fsync per drv (U, D, C)

`.drv`s and `toFile` texts are small, numerous, and **re-derivable by re-evaluation**. Design for throughput:

- **Group commit.** Accept `AddToStore text:` requests, write the file (or keep it in a small-object pack plus a materialised copy), and append to an in-memory pending batch. A committer flushes the batch every ~N ms or K paths in **one DB transaction**.
- **Reply after the commit.** The client needs the path valid before it builds. Upstream clients send ops serially, so a per-op wait for the group commit adds latency. Mitigations:
  - commit immediately when only one request is pending (latency mode), and batch when there are several connections (DetNix `eval-cores`, nix-eval-jobs);
  - or **acknowledge before fsync**, keeping the commit ordered (see durability below).
- **Durability.** Keep today's semantics for text-CA paths: committed in DB order but not individually fsynced.
  - **Crash-consistency requirement:** after a crash the store is a *prefix* of commit order, and a valid path implies its references are valid.
  - An ordered log or WAL plus one `fdatasync`/`syncfs` per group gives that.
  - Any later commit that must be durable (a build output whose deriver is the drv) forces the earlier group out first.
  - The README's "durable by default, batched fsync" (§B9) is therefore compatible, **provided fsync is per group and never per drv.** Per-drv fsync would cost an estimated 10–50 s for a cold NixOS eval **[I]**.
- **Materialisation:** unmodified clients read `.drv` files from `/nix/store` directly (`LocalFSStore` accessor). They must exist as real files when the path becomes valid. Writing 10k × 4 KB files without fsync is ~0.1–0.3 s on ext4 **[I]**.
- **`AddMultipleToStore` (44):** already batch-shaped. It is used by `copyPaths` (fetchClosure, IFD copy-back) and by iets for its uploads. Implement it as *parallel parse/ingest plus one commit*, the DetNix pattern (`det:src/libstore/local-store.cc:1355-1503`). DetNix's writer would use it for drvs if it didn't need a NAR hash (`async-path-writer.cc:170`). A cooperating client can compute that trivially for flat text.

### 4.4 A content-addressed "already have it" short-circuit (U partial, C full)

- **Unmodified clients:** the short-circuit has to happen *after* receiving the bytes (§4.1), because op 7 has no hash up front. For text adds (`toFile`, drvs on DetNix), `text:sha256` plus refs determine the path once the bytes arrive, so validity can be checked before any write. That is cheap.
- **Cooperating clients:** negotiate an op, `AddToStoreIfMissing(name, ca, refs, narHash?, size)`. It returns `Valid(info)` or `SendBody`. This is the #15546 idea generalised. It is only useful where the client knows the hash without reading the tree: fingerprint-cache hits, iets lock entries, tarball-cache `treeHashToNarHash`.

### 4.5 Negotiated tree-manifest upload (C)

**Protocol sketch:** feature `ekabuild-tree-manifest`.

1. The client sends a manifest: sorted entries `(path, type, exec, size, blake3)` and symlink targets.
2. The daemon replies with the missing BLAKE3 set (a bitmap over manifest order).
3. The client sends only those blobs (framed, optionally zstd).
4. The daemon verifies each blob's BLAKE3, builds the Merkle root itself, looks up `root → narHash` (§4.1), or **recomputes the NAR SHA-256 by streaming from its CAS** (~2 GB/s, plus zstd decode) and caches it.
5. The daemon checks the expected store path, if the client sent one, and replies `ValidPathInfo`.

**Value:**
- An edited flake tree costs a few KB on the socket instead of the full NAR.
- With fd passing (§4.6), the daemon can even read new files itself.

**Costs and risks:**
- the client must BLAKE3 every file. It already reads every file to make the NAR, so this costs no extra I/O;
- a second upload code path to fuzz;
- **only cooperating clients benefit.** For CppNix it would mean patching `RemoteStore::addToStore(SourcePath…)` (`store-api.cc:195-215`) and `fetchToStore`. That is a modest patch (~300–500 LOC **[I]**), but it is a fork.
- **Hash compatibility:** the README recommends domain-separated BLAKE3 for CAS keys, while iets names files by plain `blake3(bytes)` (`src/treestore/mod.rs` docs). Define the manifest hash as **plain BLAKE3 of file bytes** and map it internally, or have ekabuild key blobs by plain BLAKE3. The domain separation can live in tree and chunk objects instead.

### 4.6 fd passing (`SCM_RIGHTS`) (C)

- **Upstream state.** [PR #13798](https://github.com/NixOS/nix/pull/13798) ("Add paths to the store asynchronously", open since 2025-08) makes evaluator adds async. In review, Ericson2314 asked for **passing an fd rather than a path**: the daemon must not open user paths by name, which is a confused deputy.
- **Design for ekabuild:** a negotiated op `AddToStoreFromFd(name, ca, filter=none)`. The client passes a directory fd (`O_PATH|O_DIRECTORY`, or a normal dirfd). The daemon walks it with `openat2(RESOLVE_BENEATH|RESOLVE_NO_SYMLINKS|RESOLVE_NO_MAGICLINKS)`, which needs no NAR serialisation on either side. Uses:
  - with §4.5, the daemon reads only files whose `(ino, mtime, size)` changed since the last ingest from that fd's tree (a stat cache keyed by device+inode) **[I]**;
  - passing a *pack file* fd the other way lets a cooperating evaluator mmap CAS blobs read-only (§3.4).
- **Caveats:**
  - **Filters** (row d) run in the evaluator, so fd passing needs the filter result shipped as a manifest (§4.5 covers this).
  - **Same-host only**, so not for ssh-ng.
  - **TOCTOU:** the tree can change during the walk. Hash what was read, and the result is self-consistent.
  - **Permission:** the daemon reads with the client's authority, granted by the fd, never by path.

### 4.7 Other items

- **IFD.** Make `BuildPaths` from an eval connection **pre-emptive in the global scheduler**, since the evaluator is blocked on it (README §C12). Answer `QueryDerivationOutputMap` and the `allowClosure` `QueryPathInfo` storm (row i) from memory. Op 50 helps DetNix clients here too.
- **`EnsurePath` for locked inputs** (row e): a CAS-backed local substituter (design-space §2) makes these hits instant when the tree is cold in the CAS.
- **`QueryPathInfo` after `AddToStore`.** `fetchToStore` re-queries what op 7 just returned (`fetch-to-store.cc:121-124`). The answer must come from an in-memory cache.
- **Connection-pool fairness.** DetNix with `eval-cores` and nix-eval-jobs open N connections. Per-connection state must stay cheap, and temp roots must be per session.

---

## 5. iets (numtide)

*Sources: `README.md`, `src/remote/worker/mod.rs`, `src/remote/plan.rs`, `src/treestore/mod.rs`, `proto/nix_remote.proto`, fetched read-only to `/tmp/ekb-iets-src/`. LGPL-2.1, so ekabuild (MIT/Apache) can borrow ideas only, not code.*

**How it talks to a store:**

- **Evaluation needs no daemon.** Fetched inputs go into a local **tree store**: per-file **BLAKE3**-named content in packs under `$XDG_CACHE_HOME/iets/inputs/`, deduplicated across inputs. Evaluation reads from the packs directly.

  > "Evaluation of a flake with fetched inputs needs no daemon and writes to no store." (`src/treestore/mod.rs` header)

  `.drv`s stay in memory.
- **At build time it plans one upload** (`src/remote/plan.rs`):
  1. Compute the closure of root drvs and sources.
  2. Ask the daemon what is missing with **`QueryValidPaths` (31), top-down**: two levels singly, then the rest in one call. "A warm store answers in one or two small calls" (`plan.rs:175-235`).
  3. Hash ATerms and source NARs on a thread pool (`plan.rs:72-73,483`).
  4. Send everything missing in **one `AddMultipleToStore` (44)** framed stream (`worker/mod.rs:1089-1113`).
  5. Then `BuildPathsWithResults` (46).
- **Ops implemented** (`worker/mod.rs`): `SetOptions`, `QueryValidPaths`, pipelined `AddTempRoot` (chunks of 512, last ≤64 pipelined behind the next query, `:119-123,1031-1061`), `QueryPathInfo`, `AddMultipleToStore`, `BuildPathsWithResults`, `QueryMissing`, `QueryDerivationOutputMap`, `AddIndirectRoot`, `QuerySubstitutablePathInfos`, `NarFromPath`, and perm roots. It does not use op 7 or 49/50.
- **It also speaks `grpc://`** (Mic92/nix-grpc-store, MIT proto). Its service `NixRemote` has batch-native RPCs: `QueryValidPaths`, streaming `AddMultipleToStore`, `QueryPathInfos`, `FetchNars`, `BuildDerivation`, `QueryMissing`, `GetBuildLog`, plus a `Scheduler` service (`proto/nix_remote.proto:141-150,310-312`).
- **Measured speed (their numbers):** 2–2.7× faster eval than Nix 2.36 on one worker, and 3.7–6.3× on four (README benchmarks).

**Implications for ekabuild:**

1. **iets already has the ideal load shape:** zero eval-time daemon traffic, then one validity query and one bulk upload. ekabuild serves it best by making **`QueryValidPaths` and `AddMultipleToStore` fast** (parallel ingest, one commit, per-file dedup). No new protocol is needed for a first win.
2. **Co-design candidates**, in order of value:
   - (a) **Tree-manifest upload** (§4.5). iets already has a BLAKE3 per file in its packs, so it can send `(path, mode, blake3)` without re-reading files, and ekabuild replies with missing blobs. For a nixpkgs bump this turns a 212 MB NAR into a few MB.
   - (b) **Chunk/blob-level `FetchNars` in reverse** (output copy-back) using the same manifest.
   - (c) **A shared `root → narHash` vocabulary.** iets keys trees by lock `narHash`; ekabuild can answer "do you have narHash X" via `QueryValidPaths` on the computed CA path. That works today.
   - (d) **Implementing the nix-grpc-store `NixRemote` proto in ekabuild.** It is MIT, batch-native, and iets already speaks it. It is a cleaner place for extensions (manifest upload, scheduler hooks) than the worker protocol, and it doubles as the remote-orchestrator surface ([orchestrator.md](orchestrator.md)).
3. **Trust.** iets uploads `.drv`s and `fixed:r` sources and relies on the daemon to verify the NAR hash and path (`plan.rs:323-328`). ekabuild must always verify CA paths on ingest (README §B8), including in any manifest path.
4. **Engagement:** contact is minimal and read-only so far. A proposal to numtide would be the manifest op plus gRPC parity. This is **[I]**; nothing was posted.

---

## 6. Recommendations (prioritised)

| # | Recommendation | Helps | Expected impact | Effort |
|---|---|---|---|---|
| 1 | **Streaming NAR ingest that never extracts to a temp tree.** Hash (SHA-256 + BLAKE3) and dedup per file in one pass, decide validity at end of stream, write nothing if the path is valid (§4.1) | U, D, C | **High** for flake/source-heavy evals: re-adds of 50k-file trees drop from ~90k FS ops to 0; changed trees write only changed blobs | Medium. It's the core ingest path, needed anyway |
| 2 | **Cheap per-drv ops for unmodified clients.** In-memory validity index and per-session temp roots, no SQLite per `IsValidPath`/`AddTempRoot`, async read-ahead (§4.2) | U, D, C | Medium on Linux (~1 s → ~0.3 s per warm system eval); high over ssh-ng and on high-RTT links | Low–medium |
| 3 | **Ops 49/50 with DetNix feature strings** (`addTempRoots`, `queryPathInfos`) (§4.2) | D, C | **High** for DetNix clients: ~20k validity round trips → batches | Low |
| 4 | **Group commit for small CA adds** (`.drv`, `toFile`, small sources). Ordered, one transaction per group, fsync per group or deferred, never per drv (§4.3) | U, D, C | High for cold evals and nixpkgs-wide jobs. Avoids a 10–50 s regression a naive durable-by-default design would cause | Medium. It must fit the crash-safety and GC design (design-space §5) |
| 5 | **Fast parallel `AddMultipleToStore`** (parallel parse/ingest, one commit) and fast `QueryValidPaths` (§4.3, §5) | U (fetchClosure, IFD copy), C (iets) | High for iets and for `nix copy`-style flows | Low–medium (DetNix template) |
| 6 | **(Merkle root → narHash) cache** per ingestion method, plus git OID secondary indexes (§3.3, §4.1) | enables 7–9 | Low alone; it is the enabler for manifest upload and CAS-side path computation | Low |
| 7 | **Negotiated tree-manifest upload** (`ekabuild-tree-manifest`), designed with iets. Plain-BLAKE3 file keys, daemon-verified (§4.5) | C | High for cooperating clients: nixpkgs bump ≈ changed files only on the socket | Medium; needs spec, fuzzing, and partner buy-in |
| 8 | **Implement the nix-grpc-store `NixRemote` service** as a second front end (§5) | C (iets), remote orchestrator | Medium; a clean home for extensions | Medium |
| 9 | **fd passing** (`AddToStoreFromFd`, `openat2(RESOLVE_BENEATH)`), plus read-only pack-fd export for evaluator-side CAS reads (§4.6, §3.4) | C | Medium–high locally (no NAR serialisation; stat-cache re-ingest) | Medium–high (security review) |
| 10 | **Scheduler priority for eval-blocking builds** (IFD, `EnsurePath`) and in-memory `QueryDerivationOutputMap` / closure queries (§4.7) | U, D, C | Medium for IFD-heavy code | Low once the scheduler exists |
| 11 | **Measure before tuning** (§2.3 is partly inference). Write-path benchmarks need a scratch store: re-run §2.1 on a throwaway `--store` chroot or VM with an existing nixpkgs revision vs a bumped one, counting ops and daemon CPU and FS ops | — | Validates items 1, 2 and 4 | Low |
| — | **Not worth it:** fusing ops 11 and 1 into a new opcode for upstream clients (#15546 was rejected upstream, so no client will send it), or caching the NAR SHA-256 alone (hashing is ~0.1 s per 200 MB) | | | |

---

## Sources

**Code (upstream 2.37.0):**
- `src/libstore/derivations.cc:119-144`
- `src/libstore/remote-store.cc:137,190-198,339-445,768-790`
- `src/libstore/store-api.cc:195-215,544-584`
- `src/libstore/local-store.cc:546-551,1227-1439`
- `src/libstore/include/nix/store/local-settings.hh:229-249,268-269`
- `src/libstore/daemon.cc:470-493`
- `src/libstore/local-fs-store.cc:45-56`
- `src/libstore/include/nix/store/worker-protocol.hh:132-157,236-284`
- `src/libexpr/primops.cc:62-153,1431,1790-1810,1905-1920,2006-2030,2173-2186,2749-2789,2896-2948`
- `src/libexpr/eval.cc:266-286,2722-2741,3445-3460`
- `src/libexpr/paths.cc:50-115`
- `src/libexpr/eval-cache.cc:645-651,817-826`
- `src/libfetchers/fetch-to-store.cc:45-149`
- `src/libfetchers/fetchers.cc:216-230,325-365`
- `src/libfetchers/path.cc:142-174`
- `src/libfetchers/git.cc:1193-1222`
- `src/libfetchers/tarball.cc:32-97`
- `src/libfetchers/cache.cc:136-141`
- `src/libfetchers/registry.cc:150-155`
- `src/libfetchers/git-utils.cc:1005-1015`
- `src/libexpr/primops/fetchClosure.cc:20-110`
- commits `891ef140b`, `1d130492d`

**Code (Determinate):**
- `src/libexpr/paths.cc:25-117`
- `src/libstore/async-path-writer.cc`
- `src/libstore/remote-store.cc:277-350`
- `src/libstore/store-api.cc:724-740`
- `src/libfetchers/path.cc:150-170`
- `src/libfetchers/tarball-cache.cc:110-123,427-441,660-812`
- `src/libexpr/primops.cc:1997,2907`

**Code (iets):** `README.md`, `src/remote/worker/mod.rs`, `src/remote/plan.rs`, `src/treestore/mod.rs`, `proto/nix_remote.proto`.

**Issues/PRs:** NixOS/nix [#15546](https://github.com/NixOS/nix/pull/15546), [#13798](https://github.com/NixOS/nix/pull/13798), [#10119](https://github.com/NixOS/nix/issues/10119), [#6309](https://github.com/NixOS/nix/issues/6309), [#3121](https://github.com/NixOS/nix/issues/3121), [#6530](https://github.com/NixOS/nix/issues/6530), [#13225](https://github.com/NixOS/nix/pull/13225), [#14050](https://github.com/NixOS/nix/pull/14050), [#10033](https://github.com/NixOS/nix/issues/10033), [#11098](https://github.com/NixOS/nix/issues/11098), [#9684](https://github.com/NixOS/nix/issues/9684). DeterminateSystems/nix-src [#157](https://github.com/DeterminateSystems/nix-src/pull/157), [#158](https://github.com/DeterminateSystems/nix-src/pull/158), [#162](https://github.com/DeterminateSystems/nix-src/pull/162), [#539](https://github.com/DeterminateSystems/nix-src/pull/539), [#646](https://github.com/DeterminateSystems/nix-src/pull/646).

**Related ekabuild docs:** [protocol-and-store.md](nix-daemon/protocol-and-store.md) (op table, §AddToStore), [determinate-nix.md](upstream/determinate-nix.md) §2.11–2.12, [nixos-nix-store-daemon.md](upstream/nixos-nix-store-daemon.md), [design-space.md](cas/design-space.md) §2, §5, §7, [prior-art.md](prior-art.md).

**Measurement artefacts:** `/tmp/ekb-evalmeasure/` (strace traces `hello.trace`, `nixos.trace`, `pi.trace`; `sysclosure.txt`; `nixos.nix`).
