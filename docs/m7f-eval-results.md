# M7f WP15: eval-upload benchmark and the `(root → narHash)` cache

*Run 2026-12-26 on the author's workstation (AMD Ryzen AI 9 HX 370, 24 threads, 46 GiB RAM, NVMe ext4 at 83% full, kernel 6.18.44), offline. Client: the pinned nix 2.37.0pre (`2984107`). Daemons: the pin's C++ `nix-daemon`, ekabuildd with WP15 (`ekabuild`), and ekabuildd built just before WP15 (`base`), each the `ssh-ng://localhost` `--stdio` side on a fresh relocated store. **Other agents were compiling on the same machine throughout** (load average 7–15): wall times are noisy, so the tables give median and minimum, and the cache's effect is also measured in-process. Design: [m7-design.md](m7-design.md) §7 (M7f), WP15. Decision 36: internal work only; nothing here has been sent to anyone.*

## Summary

- **An evaluation re-uploads every source tree on every run.** The client sends the full NAR whether or not the daemon has it: a 212 MB nixpkgs checkout via `builtins.path` costs 212 MB on the socket each time, and a NixOS eval re-sends 600 source paths (41.5 MB) on a warm store. Only `.drv`s are skipped when already valid (the client asks `IsValidPath` first).
- **Most of what is re-sent is already in the store, verbatim.** 591 of the NixOS eval's 613 non-`.drv` paths are files or directories of the nixpkgs tree being evaluated; the largest remaining path (an 18.3 MB filtered `source`) is a union of unchanged nixpkgs subtrees (`nixos/modules` 15.4 MB, `nixos/doc`, most of `lib/`). A nixpkgs bump changes 4% of the tree.
- **A tree upload by root would send 4.3% of the NAR for a nixpkgs bump** (9.1 MB instead of 212 MB: 7.1 MB of zstd blobs plus a 2.1 MB `DirRef` manifest). This meets §7's internal exit (≤ 10%).
- **Over today's worker protocol, ekabuildd was slower than the C++ daemon on a cold eval**: 19.8 s against 3.2 s (best runs) for a NixOS eval of 4,554 adds, because every add was a durable commit (≈ 1 `fsync`, 1 `fdatasync` and 2 `syncfs` per path). **Fixed after WP15 (concern 203, [below](#write-behind-for-single-adds-concern-203))**: single adds are now made durable behind the reply, a window at a time; the cold NixOS eval takes 3.6–3.8 s against 2.4–2.9 s for C++ (medians, 1.3–1.5×; was 15.8 s on the same runs). §7's other exit ("cold upload ≥ 4× faster than the C++ daemon") still needs a protocol change.
- **WP17's tree upload (`ekabuild-trees-1`, experimental) sends 3.76% of the NAR for the nixpkgs bump** (8.0 MB instead of 212.4 MB) and **141 bytes for an unchanged nixpkgs** (instead of 212.1 MB), measured end to end with `ekabuild add-tree` ([below](#wp17-tree-uploads-ekabuild-trees-1)). §7's internal bytes exit (≤ 10%) is met. Wall time over a local socket: unchanged tree 0.44 s against 1.16 s for the NAR (minima); a bump is still slower than the NAR path (2.90 s against 2.11 s), because the daemon must render the new tree once to compute its narHash and again to stage it.
- **WP16's `NixRemote` gRPC front-end** serves the vendored MIT proto on `grpc-listen` (off by default), mapping every RPC onto the worker session code ([below](#wp16-the-nixremote-grpc-front-end)); not benchmarked yet.
- **The `(root → narHash)` cache works and is cheap**, but it saves little for unmodified clients: when the bytes arrive, the SHA-256 is computed in the same pass as the ingest anyway. It does remove the second walk of Git-hashed (and `nar:sha512`, …) adds: 1.46 s → 2 µs for the nixpkgs tree's `git:sha1` in-process, and ~0.5 s off the wall time of a re-add under a new name. Its real job is to make a tree upload by root possible: the daemon's narHash of a known root goes from a 0.7 s render to a 2 µs lookup.

## The benchmark

`conformance/bench/eval-upload/` (run as below; no flake app yet, since `flake.nix` is shared):

```sh
NIX_BIN=/nix/store/…-nix-2.37.0pre20261220_2984107/bin \
EKABUILDD=target/release/ekabuildd EKABUILDD_BASE=/path/to/older/ekabuildd \
  conformance/bench/eval-upload/bench.sh [--rounds N] [--only cpp,ekabuild,base] [--groups src,git,nixos] [--keep]
```

- `bench.sh`: the workloads below on fresh stores; round 0 through the counting proxy, rounds 1..N timed without it; then the client alone (`nix-store --dump`, `nix-hash`), `trees.py`, `subtrees.py` and `report.py`.
- `wireproxy.py`: the store's `remote-program`. It parses the client-to-daemon stream (handshake, then every op and its arguments, including framed dumps) and logs ops, bytes per op, and per add the name, method and size.
- `trees.py`: tree statistics (the NAR size it computes equals `narSize` exactly for all three trees) and the tree-upload estimate for a bump.
- `subtrees.py`: which store paths of an eval are verbatim files or directories of the nixpkgs tree.
- `nixos.nix`: a minimal NixOS system (no bootloader, one ext4 root).
- In-process: `cargo run --release -p ekabuild-store --example root_hash_bench -- <dir> <tree> [<tree-b>]`, and `EKABUILD_BENCH_TREE=<tree> cargo test --release -p ekabuildd --bin ekabuildd -- --ignored --nocapture git_hash_cache_timing`.

Trees (all already in the local store, so the run needs no network): **A**, an unpinned 26.11 nixpkgs source (narHash `sha256-FBJR…`); **B**, `c8f90650` (2026-08-22, a few days after A); **C**, `ff8c1669` (this flake's nixpkgs pin). They are copied out of `/nix/store` first, so the client cannot treat them as store paths.

| Workload | What it does |
|---|---|
| `src-cold` / `src-same` / `src-bump` | `builtins.path { path = <tree>; name = "source"; }` in a derivation, as a local flake's source is copied: A into an empty store, A again, then B |
| `git-cold` / `git-rename` | `nix store add --mode git --hash-algo sha1` of A, then A again under another name (a new path, same tree) |
| `nixos-cold` / `nixos-warm` | `nix-instantiate nixos.nix --arg nixpkgs C`, twice |

## Ops and bytes

From the counting run (identical for all three daemons: the client decides what to send).

| Workload | Ops | Adds (NAR / text / git) | Client → daemon | Of which in adds | `IsValidPath` | `QueryPathInfo` | `AddTempRoot` |
|---|---:|---|---:|---:|---:|---:|---:|
| src-cold | 5 | 1 / 1 / 0 | 212.2 MB | 212.1 MB | 1 | 1 | 1 |
| **src-same** | 4 | 1 / 0 / 0 | **212.2 MB** | 212.1 MB | 1 | 1 | 1 |
| src-bump | 5 | 1 / 1 / 0 | 212.5 MB | 212.4 MB | 1 | 1 | 1 |
| git-cold | 2 | 0 / 0 / 1 (`AddToStoreNar`) | 212.2 MB | 212.1 MB | 1 | 0 | 0 |
| git-rename | 2 | 0 / 0 / 1 (`AddToStoreNar`) | 212.2 MB | 212.1 MB | 1 | 0 | 0 |
| nixos-cold | 14,106 | 600 / 3,954 / 0 | 58.8 MB | 55.2 MB | 5,632 | 600 | 3,320 |
| **nixos-warm** | 10,786 | 600 / 634 / 0 | **42.4 MB** | 41.5 MB | 5,632 | 600 | 3,320 |

- `builtins.path` sends the NAR **without asking first**: `src-same` moves the same 212 MB as `src-cold`.
- `nix store add` computes the path on the client, asks `IsValidPath`, and sends only when the path is new: an unchanged re-add under the same name sends nothing (seen while building the bench), but a new name sends the whole tree again (`git-rename`).
- The NixOS eval's warm run still sends **600 source adds, 41.3 MB**, and 634 of the 3,954 `.drv`s again (why the client re-sends these and not the others was not investigated). The largest: a filtered `source` (18.9 MB NAR), `programs.sqlite` (17.3 MB), another `source` (1.3 MB), then patches and scripts.
- Per eval, 5,632 `IsValidPath`, 3,320 `AddTempRoot` and 600 `QueryPathInfo` round trips, one at a time (no pipelining from the C++ client).

**What those uploads are** (`subtrees.py`, store after `nixos-cold` against tree C): 591 of the 613 non-`.drv` paths, 20.6 MB of file content, are byte-identical files (582) or directories (9) of nixpkgs. Of the other 22 (19.9 MB), the 18.3 MB `source` is `lib/`, `modules/` and `nixos/` filtered: checked one level down, `nixos/modules` (15.4 MB), `nixos/doc`, `nixos/maintainers`, `modules/` and all but `lib/path` of `lib/` are unchanged nixpkgs subtrees, so a manifest with directory references would name them instead of sending them.

## Time

Seconds, median / minimum of 3 rounds (7 for the second `git` table), wall clock of the client command including the daemon's start. The machine was loaded by other agents' builds; minima are the better guide.

| Workload | C++ | ekabuildd | ekabuildd before WP15 |
|---|---:|---:|---:|
| src-cold | 1.05 / 0.95 | 6.14 / 2.87 | 6.64 / 5.46 |
| src-same | 2.25 / 1.98 | 1.18 / 1.12 | 1.30 / 1.30 |
| src-bump | 3.26 / 2.20 | 5.47 / 4.46 | 4.79 / 4.02 |
| git-cold | 4.10 / 2.28 | 5.36 / 4.74 | 4.75 / 4.11 |
| git-rename | 5.54 / 2.83 | 7.53 / 3.42 | 5.65 / 4.35 |
| nixos-cold | 3.67 / 3.18 | 21.45 / 19.83 | 25.36 / 22.33 |
| nixos-warm | 1.79 / 1.61 | 3.11 / 2.37 | 2.60 / 2.56 |

`git` group alone, 7 rounds, ekabuildd only:

| Workload | ekabuildd | before WP15 |
|---|---:|---:|
| git-cold | 6.71 / 4.10 | 6.03 / 4.23 |
| git-rename | **4.43 / 3.54** | 5.71 / 4.02 |

The client alone, for tree A: `nix-store --dump` 0.36 s, `nix-hash --type sha256` 0.47 s (best of the runs; up to 2× under load).

Reading:
- **Unchanged re-add (`src-same`)**: ekabuildd 1.1 s against 2.0 s for C++. It writes nothing (all objects deduplicate, the path is valid) and the in-process ingest of an unchanged nixpkgs is 0.34 s (below). What remains is the client's NAR walk (~0.4 s), the 212 MB over the pipe and the ingest's SHA-256 + BLAKE3. **No daemon change removes the transfer and the client's walk; only a protocol change does.**
- **Cold adds (`src-cold`, `src-bump`, `git-cold`)**: ekabuildd writes every new tree twice (CAS packs, then the materialised store dir) and syncs it; the C++ daemon writes once and does not sync. A known trade-off (Decision 3, durability), large here because the trees are 92k entries.
- **NixOS eval (`nixos-cold`)**: 6.2× slower than C++. An `strace` of one run counted 4,132 `fsync`, 3,810 `fdatasync` and 7,866 `syncfs` for 4,554 adds (11 s of the run in `syncfs` alone, traced): every serial `AddToStore` is a durable registration plus a two-`syncfs` materialisation. This is the per-path commit cost of concern 96, and the case ESL §4.3 estimated at "10–50 s for a cold NixOS eval" if done per `.drv`; measured here, ~17 s. It is the largest cost ekabuildd adds to an eval today, and the first thing to fix before §7's "≥ 4× faster" exit can be met. *(Before concern 203's fix; see below.)*
- **`git-rename`**: ~0.5 s faster with the cache (minima 3.54 against 4.02, medians 4.43 against 5.71): the second walk of the CAS for the Git hash is gone (below).

## The `(root → narHash)` cache

`ekabuild-store/src/manifest.rs` (`RootHashCache`):
- Keyed by the root `Node` (BLAKE3 Merkle root, size, executable bit, or symlink target) and the method: `Nar(algo)` or `Git(algo)`. `Nar(Sha256)` keeps the narSize too.
- **Filled only from hashes the daemon computed** over content it verified: every ingest (`ingest_nar`, so also build outputs via `ingest_in_place`) records narHash and narSize; ekabuildd's `content_hash` records the Git and non-SHA-256 NAR hashes it walks. Nothing a client claims is ever inserted. A root's hash is a pure function of the tree, so entries never go stale; a hit says nothing about whether the objects are still present (a user must check, as a tree upload would via `Missing`).
- In memory, bounded (8,192 entries, FIFO), and only for trees whose NAR is ≥ 256 KiB (other kinds follow the narHash entry), so an eval's thousands of `.drv`s don't push the source trees out.
- API: `Store::root_nar_digest` (hit, or render from the CAS and remember), `render_nar_digest` (never cached; for verification), `cached_root_hash`, `note_root_hash`, `root_hash_stats`.
- Users today: ekabuildd's `content_hash` (Git and `nar:<non-sha256>` adds). Not used, deliberately: verification (`verify`, `ekabuild-store-check`, the staging render of adoption) must re-read the bytes.

In-process (`root_hash_bench`, tree A then B, best of 3; `git_hash_cache_timing`, tree A):

| Step | Time |
|---|---:|
| client NAR walk (Rust `dump_path`) | 0.42 s |
| ingest cold (212 MB NAR, 53,848 files, 95,595 new objects) | 0.37 s |
| ingest of the unchanged tree again | 0.34 s |
| ingest of B after A (5,068 new objects, 6.5 MB of packs) | 0.38 s |
| narHash of A's root by rendering the CAS | 0.69 s |
| **narHash of A's root from the cache** | **0.002 ms** |
| `git:sha1` of A by walking the CAS | 1.46 s (loaded) |
| **`git:sha1` of A from the cache** | **0.002 ms** |

**What it does not do for unmodified clients.** On `AddToStore`/`AddToStoreNar` the NAR arrives, and the ingest hashes it as it parses: the root is known only at the end of the stream, after the SHA-256 is done. The cache cannot skip that hash (SHA-256 cannot be composed from parts, ESL §4.1), so `src-same` is unchanged by WP15 (1.12 s against 1.30 s minimum, within the noise). The cache pays where the daemon has a root but not the bytes: a second hash of the same tree (Git, other algorithms, a new name), and above all an upload by root.

## What an `AddTrees`/`DirRef` proposal could claim

Only what the numbers support; the proposal itself is D5's and is not drafted here.

| Claim | Evidence (this run) |
|---|---|
| Unmodified clients re-send whole source trees on every eval | `src-same`: 212 MB for an unchanged nixpkgs; `nixos-warm`: 600 adds, 41.3 MB, with the store already holding all of it |
| The daemon already has almost all of it, by content | 591 / 613 source paths of a NixOS eval are verbatim nixpkgs files or directories; the largest other path is a union of unchanged nixpkgs subtrees |
| A tree upload by root costs a few % of the NAR on a bump | A → B: 2,313 new blobs (34.3 MB, **7.1 MB zstd-3**) + 2,487 changed directories (**2.1 MB** `DirRef` manifest, 40,111 entries) = **9.1 MB, 4.3% of 212 MB**. A full manifest without `DirRef` is 4.8 MB. A four-month bump (B → C): 22,275 blobs, 34.0 MB zstd, 3.7 MB manifest, 16% of 235 MB |
| An unchanged tree costs only its root | `DirRef` to a root the daemon holds; the daemon's narHash then comes from the cache in 2 µs instead of a 0.7 s render; the client still needs its own narHash or must accept the daemon's |
| The daemon can stay the only authority | Blobs are BLAKE3-verified on arrival, directories built by the daemon, narHash computed (or cached from its own computation) by the daemon; client roots and hashes are never trusted |
| Small paths need batching more than trees | 14,106 ops for one NixOS eval, 5,632 of them `IsValidPath` and 3,320 `AddTempRoot`, serial; and ekabuildd's per-add commit is today the dominant cost (≈ 17 s of 20 s) |

Caveats for any such claim: the estimate uses SHA-256 Merkle trees of the `directory.v1` shape and a 41-byte-per-entry manifest, not an implementation (that is WP17); bump sizes depend on what changed (16.6 MB of A → B's 34.3 MB is `hackage-packages.nix` alone, which byte deltas would shrink further); and the client's own cost (hashing every file with BLAKE3 as well as SHA-256) is not measured here. iets's figures ("212 MB → ~5 MB", `research/iets-inspiration.md` §4c) are of the same order as the 9.1 MB measured.

## Write-behind for single adds (concern 203)

*Run 2026-12-26 evening, same machine and client; other agents' jobs still running (load 2–7), so medians of 5 rounds, C++ and ekabuildd interleaved per round. `ekabuild` is the tree with the change, `base` the build just before it.*

| `nixos-cold` (median / min) | C++ | ekabuildd | base |
|---|---:|---:|---:|
| run 1 (load ≈ 2–4) | 2.45 / 2.43 | **3.60 / 3.58** | 15.98 / 14.80 |
| run 2 (load ≈ 4–7) | 2.90 / 2.36 | **3.81 / 3.54** | 15.79 / 15.53 |

`nixos-warm`: 1.87 s against 1.61 s for C++ (base 2.17 s). The gate (≤ 1.5× C++, ≤ 4.8 s) holds in both runs.

**What upstream guarantees per add.** `LocalStore::addToStore`/`addToStoreFromDump` (`nix:src/libstore/local-store.cc`) restore the tree and register it; `fsync-store-paths` defaults to `false` (no fsync of the tree) and the DB runs `pragma synchronous = normal` in WAL mode (`fsync-metadata` true), so a commit is not synced either. A process crash loses nothing; a power loss may lose the WAL tail and may also keep a registration whose files never reached the disk (nothing orders them).

**What ekabuildd does now** (`ekabuild-store::writebehind`, docs/m1-design.md "Write-behind"): an `AddToStore`/`AddToStoreNar` (and the single-path commits of NAR substitution and remote import, which share `add::finish_add`) writes pack bytes, stages and publishes the tree, and commits **one** relaxed transaction (object rows, path row valid, an `unsynced_paths` row), then replies. A flusher syncs a window of them (50 ms, 2048 paths or 256 MiB): one pack `fdatasync`, one `syncfs`, then deletes their rows. Every durable commit that can make a path valid flushes the deferred adds first. On open, paths still listed are checked (CAS render and tree hash against the narHash) and repaired or invalidated with their referrers. So the crash guarantee is **above** upstream's: valid ⇒ exact tree and CAS content, closure intact, after a process crash or a power loss; only not-yet-synced adds can be lost, as upstream's WAL tail. `fsync-store-paths = true` (or `sync-before-registering`) restores the synchronous commit per add.

**Where the time went**, per add before → after (in-process timers, one cold eval):
- 2 `syncfs`, 1 pack `fdatasync`, 1 WAL `fsync` → none on the reply path (the flusher pays ~20 per second of adds);
- two DB writes and a read (register cas-only, mark valid) → one write (`Store::add_deferred`);
- SQLite's automatic checkpoint inside `COMMIT` (≈ 5–10 ms every ~60 adds, on the writer thread every add waits for) → a checkpointer thread on its own connection (ekabuild-db);
- `IsValidPath` and the reference check read whole records (references parsed) → a state count (`all_valid`), one query per add;
- a `.drv` was read back from the CAS and parsed twice, and its masked hash computed again when used as an input → its text is kept from the dump, parsed once, its input hash cached;
- flat dumps of known size went through the parallel ingest pipeline (two thread spawns per add) and were spooled to a file on disk → sequential ingest, spooled in memory up to 1 MiB;
- the single-path materialisation went through rayon (three pool hand-offs) → the calling thread;
- the `--stdio` proxy copied through tokio's blocking pool (a hand-off per read and write) → two plain threads.

What is left (≈ 0.3 ms per add over C++): zstd and BLAKE3 of every file, the CAS read-back that stages the tree, and the larger transaction (object rows, sampling and inventory triggers).

Crash evidence: `ekabuild-store` `tests/powerloss.rs` `power_loss_loop` now runs deferred chains (one-step and two-step) in its child; `simulate_power_loss` removes or cuts the trees no `syncfs` covered (`trees.unsynced` note), cuts packs and the WAL as before, and every invariant (`check_invariants`: renders, objects, valid ⇒ exact tree, closure, cold tier) holds after the open-time check; one run (12 kills) had 24 unsynced trees listed, 6 damaged, 5 paths re-materialised by the open-time check. `tests/writebehind.rs` covers the flusher, close, flush-before-durable, damaged/missing trees, and lost content invalidating a referrer whose own content was durable.

## WP17: tree uploads (`ekabuild-trees-1`)

*Run 2026-12-26 late evening, same machine, offline; other agents' builds running (load average 7–10), so medians and minima of 3 rounds.*

**What it is.** An experimental worker-protocol feature (`ekabuild-wire/src/trees.rs`; daemon `ekabuildd/src/trees.rs` and `add::add_tree`), offered only with `experimental-features = ekabuild-trees`, so stock clients never see it:
- `TreesMissing` (keys → the keys the store lacks), `TreesPush` (a record stream of `EKOB` records, as `CasPushStream`), `TreesAdd` (name, `nar`/`git`/`flat`, algorithm, root node, references → path and narHash, or the keys still missing). Opcodes `0x6b30`–`0x6b32`, feature string `ekabuild-trees-1`.
- The client describes the tree in ekacas's object model (`directory.v1`, BLAKE3 blobs, FastCDC chunks, `blob.v1`) and asks level by level from the root; a directory the daemon has is not descended into. This is the design's `DirRef`: an unchanged subtree costs one key. `Tree` (an inline manifest) is the pushed directory records.
- **The daemon trusts only the root it is named**: pushed records are BLAKE3-verified, the tree is walked in its own CAS (`Store::tree_in_cas`, which also leases pending objects), the narHash is its own render or its `RootHashCache` entry (only ever its own computations), and the content address, the path and the reference check are its own. The path is then registered exactly as an `AddToStore` (`add::finish_add`: write-behind, staging from the CAS, rollback on failure). Paths are content-addressed, so untrusted clients may use it, as `AddToStore`; `.drv` names and `text` are refused.
- Test client: `ekabuild add-tree [--name N] [--mode nar|git|flat] [--hash-algo A] [--json] PATH` (files hashed in parallel, the records the daemon asks for compressed in parallel).

**Benchmark.** `conformance/bench/eval-upload/trees.sh` (`EKABUILDD`, `EKABUILD`, `NIX_BIN`; trees A and B as in WP15). ekabuildd in socket mode on a fresh relocated store, untrusted clients; the NAR path is `builtins.path` through `nix-instantiate` against the same daemon. NAR bytes are the NAR size (what `builtins.path` sends regardless, WP15's proxy counts); `add-tree` bytes are every request body it sent (keys, records, `TreesAdd`).

| Step | NAR bytes | NAR s | `add-tree` bytes | % of NAR | objects sent (dirs) | `add-tree` s |
|---|---:|---:|---:|---:|---:|---:|
| cold (A, empty store) | 212,098,824 | 2.19 / 2.11 | 82,990,064 | 39.1% | 95,595 (37,880) | 4.61 / 3.89 |
| **same** (A again) | 212,098,824 | 1.25 / 1.16 | **141** | 0.00007% | 0 | **0.46 / 0.44** |
| **bump** (A → B) | 212,427,408 | 2.13 / 2.11 | **7,989,885** | **3.76%** | 5,068 (2,487) | 3.09 / 2.90 |
| rename (A, new name) | 212,098,824 (WP15 `git-rename`) | — | 149 | 0.00007% | 0 | 1.86 / 1.65 |
| restart, then A again (cache empty) | 212,098,824 | — | 141 | 0.00007% | 0 | 1.85 / 1.48 |

Seconds are median / minimum. The bump's 8.0 MB is 6.5 MB of records (5,068 objects; 2,487 changed directories) plus 1.4 MB of keys asked over 9 round trips (41,529 keys); WP15's estimate was 9.1 MB (4.3%). Cold is 39% because the records are zstd-compressed and the client never sends what it already sent in the same upload.

**Where the time goes** (one bump, daemon debug timings and the client's `--json`):

| Part | Time |
|---|---:|
| client walk: read and hash 53,730 files (BLAKE3, FastCDC), 24 threads | 0.4–0.7 s |
| 9 `TreesMissing` round trips (41,529 keys) | ≈ 0.08 s |
| `TreesPush` of 5,068 records | 0.14 s |
| daemon: check every object of the tree is present (`tree_in_cas`) | 0.36 s |
| daemon: narHash of the new root (render from the CAS) | 0.93 s |
| daemon: register and stage the path (write-behind, as `AddToStore`) | 1.1 s |

Reading:
- **Unchanged tree: 2.6× faster and ~1.5 million times fewer bytes.** The daemon computes the path from the cached `(root → narHash)` and finds it valid before touching any object. After a restart the cache is empty and the narHash is rendered again (0.9 s): the persistent tier of WP15's follow-ups would remove that.
- **Bump: 26× fewer bytes, but 1.4× slower on a local socket.** The NAR path's ingest hashes the NAR as it arrives (0.38 s in-process for B after A, WP15); the tree path has no bytes to hash, so the daemon renders the new tree once for the narHash and again to stage it. Over a network link the byte saving dominates (at 1 Gbit/s the NAR alone is 1.7 s on the wire; at 100 Mbit/s 17 s). A single pass (stage while hashing, under a temporary name) would remove ≈ 0.9 s; not done.
- **Rename** sends nothing; it costs the staging of a new 92k-entry path.
- The client's walk (0.4–0.7 s) is comparable to its NAR walk today (`nix-store --dump` 0.36 s); an evaluator that keeps BLAKE3 digests of its inputs (iets does, `research/iets-inspiration.md` §3) would skip it.

Tests: `ekabuildd` `trees::tests` (an untrusted client: cold, unchanged, one file changed sends that blob and the three directories above it, a rename and `git:sha1`/`nar:sha512` send nothing, paths equal to `AddToStore`'s for the same NAR; missing objects named; feature off by default), `ekabuild-wire` `trees::tests` (encodings, records verify), `ekabuild-cli` `trees::tests`.

## WP16: the `NixRemote` gRPC front-end

`ekabuildd/src/grpc/` serves nix-grpc-store's `NixRemote` (`crates/ekabuildd/proto/nix_remote.proto`, vendored unchanged from Mic92/nix-grpc-store `b67b3697` via the copy in the local iets clone, MIT, licence beside it) when `grpc-listen` is set (default unset). tonic 0.14.9 / prost 0.14.6 and their dependencies resolved and built **offline** from the cargo cache (a scratch crate in `/tmp` first, `cargo tree --offline`); the code is generated at build time with protox (pure Rust, no `protoc`). The client constructors are not generated (`build_transport(false)`): the rpc `Connect` clashes with tonic's `connect`.

- Each RPC opens an in-process worker session (`server::serve`, the socket's code) with the connection's trust: `Connect` is the session itself (zstd each way, flushed per message, decompressed in ≤ 256 KiB pieces); `QueryValidPaths`, `QueryPathInfos` (infos at 1.16), `QueryMissing`, `AddMultipleToStore` (the decompressed stream is passed through as the op's framed payload, so the session parses and checks it as for any client), `FetchNars` (`NarFromPath` per path, one zstd stream, `eof` per path) and `BuildDerivation` (BasicDerivation and BuildResult at the request's `protocol`; log lines and phases streamed; output infos in `Done`) are the worker ops; `StoreInfo` reports the trust; `GetBuildLog` reads the stored log (`NOT_FOUND` without one). `Scheduler` is not served (`UNIMPLEMENTED`).
- **Trust is never more than on the daemon socket.** `grpc-listen = unix:PATH`: peer credentials, `allowed-users`/`trusted-users` exactly as the socket. `HOST:PORT`: plaintext TCP, refused at startup unless loopback, every client untrusted (no TLS or tokens yet).
- Tests (`grpc::tests`, a generated client over the Unix socket and loopback TCP): trust per listener; an untrusted client's unsigned `AddMultipleToStore` refused; a trusted client's add, `QueryValidPaths`, `QueryPathInfos` (decoded back), `FetchNars` of two paths, `QueryMissing`, a malformed `BuildDerivation` refused, and a worker handshake and queries tunnelled through `Connect`. Not tested: a real build through `BuildDerivation` (needs the sandbox), and iets or the C++ plugin as clients (not built here).

## Follow-ups

- ~~Group commit for serial `AddToStore`~~: done as write-behind (concern 203, below).
- A persistent cache: the in-memory cache is empty after a restart. The `paths` table already holds `(root, narHash)` for every registered path, but has no index on the root columns; an index (a store migration, numbered in landing order) would make it a persistent lower tier. A `narHash → root` lookup (for "subpath of the tree whose narHash is H", iets-inspiration §4c) needs an index on `nar_hash` too.
- Adoption's staging render (`ekabuild-store/src/adopt.rs`, WP11) could skip the render hash when the cache holds the manifest's root with the statement's narHash; left alone, because adoption is the place that verifies substituted content.
- A flake app `bench-eval-upload` once `flake.nix` is free.
- WP17: ~~one render for a new tree (stage while hashing, then rename into the computed path) instead of two; the persistent `(root → narHash)` tier~~ (done 2026-12-31, concerns 204 and 213; not re-measured); batching several roots per `TreesAdd` from a client (the op takes up to 4,096).
- WP16: map `Scheduler` onto the orchestrator; TLS and an authentication scheme before any non-loopback TCP; benchmark the cold NixOS upload through `AddMultipleToStore` against the socket.
- Nothing here has been proposed to or shared with numtide or Mic92 (Decision 36, D5).
