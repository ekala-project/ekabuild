# M1 exit criteria: results

*Run 2026-12-22 on the author's workstation: AMD Ryzen AI 9 HX 370 (24 threads), 46 GiB RAM, NVMe, ext4 `/` (holds both `/nix/store` and `/tmp`), kernel 6.18.44. Release build of `ekabuild-store-check` (`crates/ekabuild-store/src/bin/ekabuild-store-check.rs`). All state and output lived in `/tmp/ekabuild-m1/`. `/nix/store` was only read, and `/nix/var/nix/db/db.sqlite` was only opened through `nixdb` (`mode=ro`, `query_only`). Bulky state was deleted afterwards. Raw outputs were kept in `/tmp/ekabuild-m1/*.txt`.*

## Summary

| | Criterion | Result |
|---|---|---|
| **E1** | Full-store dry pass (dump → SHA-256, no storage) vs `db.sqlite` | 72 388 valid paths, 139.2 GiB of NAR: **72 387 match, 1 mismatch** (a genuinely modified path, confirmed by `nix-store --verify-path`), 0 errors. 46 s warm (3.1 GiB/s) |
| **E2** | Import `gens.txt` + `sample3000.txt`, then re-render every NAR | **4022 paths, 38.18 GiB NAR: 4022/4022 byte-identical** (sha256 and size). 0 bad. The 412 other requested paths were not importable: 411 are no longer valid in Nix's DB (GC'd since the list was made), and 1 is the E1 mismatch, recorded and skipped |
| **E3** | Materialise ~200 paths and verify | **200/200** materialised into `/tmp/ekabuild-m1/store` in 3.4 s, and 200/200 re-dumped trees match their narHash |
| **E4** | Crash loop with SIGKILL and an invariant check after each kill | **25 kills (plus 13 runs that completed), all 38 checks clean**. 4 kills left staging debris, which was cleaned on reopen |

## E1: `dump-verify --all`

```
ekabuild-store-check dump-verify --all --out e1-mismatches.txt
```

- **Method.**
  - Every `ValidPaths` row is read via `nixdb`.
  - Each path is serialised with `ekabuild_nar::dump_path` (which matches `nix-store --dump`) into a `NarHasher` tee over `io::sink()`, and the result is compared with the row's narHash/narSize.
  - Jobs are ordered largest first, one path per rayon job, 24 threads.
- **Numbers.**

  | Run | Paths | NAR | Wall | Throughput | CPU (user + sys) |
  |---|---|---|---|---|---|
  | First run (partly cold cache) | 72 382 | 139.2 GiB | 245 s | 581 MiB/s | 87 + 116 s |
  | Second run, after the scheduling fix below | 72 388 | 139.2 GiB | 46 s | 3084 MiB/s | 124 + 171 s |

  - **Caveat on run 1:** it was also limited by the rayon tail problem described under E2.
  - **Caveat on run 2:** the 46 GiB page cache still held much of the store from run 1.
  - **Size:** the store holds 139.2 GiB of NAR by Nix's own `narSize` sum. That is well below the ~690 GB the task estimated: on-disk usage of `/` includes much more than the valid paths' NAR size.
- **Mismatch (1).**

  ```
  /nix/store/csfsgihhpvn18ff472sb7nmn2mh3a253-system-units
    expected sha256:136wv43wb2nrj9hd683wvz0q17svydrhh7zhc2sflllyrr5vkasb (147496 bytes)
    got      sha256:09w8ivhyvhmwwzr50s9pkz0w4rgp78a1bqxrapcnn0irjsxj45mm (149240 bytes)
  ```

  Running `nix-store --verify-path` (read-only) on it reports `was modified! expected hash 'sha256:136wv…', got 'sha256:09w8i…'`. That is the same hash we computed. This is the known modified path in the system closure. There were no other mismatches and no read errors.

## E2: `import` and `render-verify`

```
ekabuild-store-check import --state e2-state --paths gens.txt --paths sample3000.txt
ekabuild-store-check render-verify --state e2-state
ekabuild-store-check check --state e2-state --store-dir store      # after E3
```

- **Method** (`Store::import_from_nix`):
  1. `nixdb::import` copies all 72 383 metadata rows (state cas-only, no root node).
  2. For each requested path, in parallel (24 jobs, one path per job), a dumping thread runs `dump_path` into an OS pipe (1 MiB `BufWriter`). The ingest thread reads the other end through a 1 MiB `BufReader` into `Store::add_nar`, with Nix's narHash/narSize as `expected`.
  3. `add_nar` parses with the strict `NarReader` under a `NarHasher` tee. Files go through `ObjectStore::put_file_tracked` (FastCDC above 64 KiB, zstd-3, dedup). Directories are stored bottom-up as `directory.v1`, and symlinks are inline.
  4. The result is verified. Then come the fdatasync of the packs, then one DB write batch holding the object rows, the root node and the cleared failure row.
  5. No temporary NAR files are written.
- **Requested paths.** 1818 (gens) + 3000 (sample) − 384 overlap = 4434.
  - 411 sample paths are no longer valid in Nix's DB, and none of them exist on disk; they were GC'd since `sample3000.txt` was made.
  - The modified `system-units` (in gens) was rejected with a narHash mismatch.
  - Both kinds are recorded in the `ingest_failures` table and left without content. The import did not abort.
  - 4022 paths were ingested. This means the "35 GiB" sample contributed 27.6 GiB.
- **Ingest throughput** (fresh state, warm source cache):
  - content phase 41.4 s for 38.18 GiB of NAR, i.e. **945 MiB/s**;
  - 48.0 s for the whole command, including the 72k-row metadata import and the final stats;
  - CPU 299 s user + 99 s sys (828%); max RSS 1.2 GiB.
  - The gens set alone runs at 927 MiB/s (11.7 s for 10.55 GiB).
- **CAS size vs logical:**

  | | Size |
  |---|---|
  | Logical (sum of narSize) | 38.18 GiB |
  | Unique object bytes before compression (after whole-file + CDC dedup) | 30.55 GiB (80%) |
  | **Packs on disk** (zstd-3, with record headers) | **13.69 GiB (35.9% of logical)**, 55 packs |
  | Metadata DB (72k path rows + 2.05M object rows) | 161 MiB (226 MiB with WAL) |

  This is consistent with `materialisation.md`: 41.1% for gens alone. Here gens alone came to 4.48 GiB = 42.5%.
- **Render.**
  - `render-verify` re-rendered all 4022 paths from the CAS with `NarWriter`, streaming every file through the verified `read_file`.
  - **4022/4022 matched narHash and narSize exactly.** It took 26.0 s (1505 MiB/s, 24 threads).
- **Invariant check** of the same state after E3 (`check`):
  - `integrity_check` ok;
  - 4022 paths rendered;
  - all 2 050 532 indexed objects read back verified;
  - 200 materialised paths verified on disk;
  - staging empty;
  - 0 problems (38 s).

### Scheduling fix found during E2

The first E2 run ingested at only 239 MiB/s, with 146% CPU. The causes, in the order found:

1. **Duplicate index inserts.**
   - Phase 1's `ObjectStore::prepare_commit` snapshots *every* pending object. With 24 concurrent ingests, each path's batch re-inserted the other paths' pending rows, and the DB writer thread was 100% busy.
   - **Fix:** added `CommitSet`, `put_file_tracked`/`put_directory_tracked` and `prepare_commit_set`.
     - Each ingest commits exactly the uncommitted objects it wrote *or depends on*: objects written by a concurrent ingest and still pending are included, so each batch is self-contained even if another fails.
     - The writer went idle, but throughput barely moved.
2. **fdatasync under the append lock.**
   - `sync` held the pack append mutex during fdatasync.
   - **Fix:** `Packs::sync` now snapshots under the lock, fdatasyncs outside it (serialised on its own mutex, so concurrent commits coalesce), and records the result. Again only a small gain.
3. **rayon's adaptive splitting (the real limit).**
   - With the work list sorted largest first, the first rayon leaf held the ~50 largest paths and processed them sequentially on one thread. Busy time was 118 thread-seconds in a 40 s wall.
   - **Fix:** `par_iter().with_max_len(1)` for per-path parallel loops (import, dump-verify, render-verify, checker, materialiser planning); `with_max_len(16)` over materialiser leaves.
   - Result: 270 → 927 MiB/s on gens.

The remaining tail is the single largest path: 820 MB of NAR at about 200 MB/s, because one path's files are ingested sequentially.

## E3: `materialise`

```
ekabuild-store-check materialise --state e2-state --store-dir /tmp/ekabuild-m1/store --paths e3-paths.txt
```

- **Paths:** 100 from gens (excluding the modified one) plus 100 from sample3000 that are not in gens.
- **Method** (`Store::materialise`):
  1. Per path in parallel, create directories in `<state>/cas/staging/batch-<pid>-<n>/` (same filesystem as the target; checked by `st_dev`) with `mkdirat` and `openat(O_NOFOLLOW|O_DIRECTORY)`.
  2. Write all files and symlinks of the batch in parallel with rayon. Each parent is opened with `openat2(RESOLVE_BENEATH|RESOLVE_NO_SYMLINKS|RESOLVE_NO_MAGICLINKS)`; files are created with `O_CREAT|O_EXCL|O_NOFOLLOW` from verified CAS reads, then `fchmod` 0444/0555 and `futimens` mtime 1. Symlinks are made with `symlinkat`, then `utimensat(AT_SYMLINK_NOFOLLOW)` sets mtime 1.
  3. Set directories to 0555 with mtime 1, children first.
  4. Run one `syncfs`.
  5. `renameat2(RENAME_NOREPLACE)` each path into the store dir.
     - The top-level directory stays 0700 until the rename: Linux requires write permission on a directory to move it to another parent, because its `..` entry changes.
     - After the rename it gets 0555 and mtime 1.
  6. Run a second `syncfs`, which is metadata only, so the renames are durable before the DB says so.
  7. Mark the paths materialised in one durable DB batch.
  8. Remove the batch dir.
- **Numbers.** 200/200 materialised, 0 failed:
  - 30 970 files (2.08 GiB), 7369 symlinks, 4357 directories;
  - 3.38 s including both syncfs calls (630 MiB/s).
- **Verification.**
  - The tool re-dumped all 200 published trees with `dump_path`: **200/200 match narHash** (0.6 s).
  - A spot check shows mode 555 and mtime 1 on a top-level directory.
  - Running again reports `already` for every path.

## E4: `crash-loop 25`

```
ekabuild-store-check crash-loop 25 --state e4-state --store-dir e4-store --paths e4-paths.txt --max-delay-ms 8000 --chunk 40
```

- **Workload.** The child (`crash-child`) opens the store, then for each chunk of 40 paths from a 300-path set (gens lines 200–498 plus the modified `system-units`):
  - runs `import_from_nix`, which includes the incremental `nixdb` metadata import;
  - then, for every other chunk, runs `materialise`.
- **Kills.** The parent SIGKILLs the child after a random 0–8 s; seed `1797977919373063188` makes the run reproducible.
- **After every kill or completion,** the parent counts the staging leftovers, reopens the store (taking the lock and cleaning staging), and runs `check_invariants`:
  1. `PRAGMA integrity_check` is ok.
  2. Every path with a root node renders its exact narHash and narSize.
  3. Every indexed object reads back verified, and blob indexes and directories decode.
  4. Every path marked materialised exists in the store dir and its re-dumped tree matches its narHash.
  5. The staging dir is empty.
- **Reset.** After a completion, the state and store dirs are wiped, so later kills hit early phases again.
- **Result.**
  - 38 runs: 25 kills, 13 completions.
  - 4 kills left a staging batch behind, and all were cleaned on reopen.
  - **0 problems in all 38 checks.**
  - Kills landed in the metadata import (0 paths), mid-ingest and mid-materialisation (39–199 paths with content).
  - Each completed run ends with 299 paths rendered OK, 73 836 objects OK and 159 materialised OK.
  - Total wall time: 160 s.

## Tests

`cargo test --offline --workspace`: 222 passed, 1 ignored (the real-`db.sqlite` import test). ekabuild-store has 27:

- 13 object-layer tests from phase 1;
- 2 phase-1 SIGKILL crash tests;
- 12 new store tests in `tests/store.rs`:
  - an ingest/render/materialise round trip on a tree with every NAR feature: non-UTF-8 names and symlink targets, exec bits, empty files and directories, a 3 MiB chunked file, dangling, absolute and directory symlinks, and case-only name differences;
  - top-level symlink and file paths;
  - an idempotent re-add, which writes no pack bytes, no rows and no DB batches;
  - chunk-level dedup of a near-identical 4 MiB file;
  - narHash mismatches rejected: wrong expected hash, wrong size only, and a mismatch against the registered hash. Also rejected: an unregistered path without metadata, and a truncated stream;
  - `RENAME_NOREPLACE`, plus a materialiser that never replaces and that adopts identical trees;
  - staging cleanup on open (a read-only tree with an escaping symlink), and the state-dir lock;
  - SQLite index lookup and insert;
  - `import_from_nix` against a fake Nix DB built from upstream `schema.sql`, with one modified path and one invalid path;
  - deep nesting (40 levels) and 500 entries;
  - `CommitSet` dependency semantics.

## Caveats and open items

- **Cache.** RAM (46 GiB) holds much of the data, and E2/E3 ran with a warm source cache. Throughputs are CPU-bound numbers, not cold-disk numbers.
- **Source of truth for E2.** The expected values are Nix's DB values. A path that is modified on disk *and* re-registered would not be caught here, but `nix-store --verify` wouldn't catch it either.
- **Large single paths.** Their files were ingested by one thread each. Resolved by intra-path parallel ingest, see [M1 follow-ups](#m1-follow-ups).
- **Rejected ingests.** Objects written by a rejected ingest (narHash mismatch) stay pending in memory for the process lifetime and are committed with no referrer only if another path depends on them. Otherwise they become unindexed pack bytes; both kinds are left for compaction and GC (post-M1).
- **Crash loop scope.** E4 exercised SIGKILL only. `crash-loop --power-loss` now also simulates power loss, see [M1 follow-ups](#m1-follow-ups).
- **Durability of the last DB commit.** The materialiser's DB commit is `Durable`. Ingest commits are `Relaxed` (WAL `synchronous=NORMAL`), which is crash-consistent; on power loss the last ingest commits can be lost, leaving only orphaned pack bytes.
- **Adoption.** A tree published just before a crash, with its DB state still cas-only, is adopted after re-hashing on the next materialisation. Anything else in the way is a conflict and is never replaced.

## M1 follow-ups

*Run 2026-12-22 on the same machine, with state and output in `/tmp/ekabuild-m1b/`. `/nix/store` was only read; Nix's DB was only opened through `nixdb`; no lock was taken on the real `/nix/var/nix`. "Before" is the release binary built from commit `1a93468`, "after" the same tool with the changes below.*

### 1. Intra-path parallel ingest

**Choice: (b) plus (a), an ordered pipeline inside `add_nar` that works at chunk granularity** (`crates/ekabuild-store/src/pipeline.rs`). It helps every large path, whatever its shape: many files (ghc-lib-parser), one huge file (the disk image), or both.

- **(c) was rejected.** Ingesting the tree directly and computing the narHash in a separate `dump_path` pass reads every byte twice. Worse, it has a TOCTOU gap: a file that changes between the two reads would be stored with content that does not match the narHash that was verified. It would also only help `import_from_nix`, not NARs from substituters or clients.
- **(a) alone** (inside `put_file`) does not help paths made of many medium-sized files.

**How it works:**

| Thread | Work (order) |
|---|---|
| narHash thread | SHA-256 of the raw stream. `HashTee` hands over 1 MiB copies of the bytes the parser consumed. |
| parser (the `add_nar` caller) | NAR parse, FastCDC cut (`chunk_file`, the same window and cut rule as `ekacas::blob::chunk_reader`, checked against it), whole-file BLAKE3 (needed for the directory entry), `directory.v1` encoding. Objects are queued as jobs in batches of up to 1 MiB or 512 objects. |
| workers (`ingest_threads`, default one per CPU; plain threads on a FIFO queue) | Chunk BLAKE3, the dedup *precheck* (pending set, then index), and for absent objects zstd plus record encoding (`prepare_record`, a pure function shared with the sequential path). |
| applier (one per ingest) | Applies batches **in submission order**: it redoes the dedup check exactly as sequential `put_raw` would at that point (pending, then index; the index lookup is skipped if no commit happened since the precheck, tracked by a commit generation), appends the record, tracks the `CommitSet`, and writes each chunked file's `blob.v1` after its chunks. |

Applying in order is what makes the result identical to the sequential path:

- same objects and record bytes;
- same `CommitSet` order;
- without concurrent ingests, the same pack bytes at the same offsets.

**Backpressure.** Raw bytes queued but not yet applied are capped per ingest and store-wide (`ingest_inflight_cap`, 256 MiB). A parser over the cap waits for its own applier. Nothing waits on another ingest's batches, so concurrent ingests cannot deadlock.

**When it is used.** NARs of at least `parallel_ingest_min` (64 MiB) are parallelised, but only while at most half the cores are taken by ingests. Inside `import_from_nix`, only once fewer paths are waiting than half the jobs (`ImportOptions::intra_path` overrides this). A batch is also prepared on the parser itself when every worker is busy.

This load rule came from measurement. An early version parallelised every path of at least 4 MiB. With 24 paths in flight, that cost about 25% more CPU for the same work (12 physical cores, SMT) and made the warm-cache subset import about 30% slower (31 s vs 24 s). With the rule, multi-path imports run as before, and the pipeline takes over when the paths alone cannot fill the cores: a single large path, or the tail of an import.

Smaller changes made along the way:

- For a parallelised import path, the dump pipe is enlarged to 1 MiB with `F_SETPIPE_SZ`, after which the pipe stopped limiting ingest speed.
- `AddOutcome::new_bytes` now counts directory records too; it undercounted before.
- `StoreConfig::readers` defaults to `2 × CPUs + 4`.

**Correctness evidence:**

- **`tests/parallel.rs`** ingests the same NARs into a sequential store and a parallel store with 6 workers and a 1 MiB in-flight cap, so backpressure is constant. The NARs cover:
  - chunked files and files at 64 KiB and 64 KiB + 1;
  - the same file twice, the same directory twice, and repeated chunks inside one file (3 MiB of zeros);
  - 700 small files, so batches also close by object count;
  - a third path sharing most content with the first;
  - a rejected ingest first, whose pending objects the accepted one must find.

  The test asserts identical `AddOutcome`s (root, narHash, object and byte counts), identical index rows (same pack and offset), and **byte-identical pack files** across pack rotation. Every path re-renders to its NAR and the invariant check is clean. A second test truncates streams mid-file and at the end, and checks that nothing is registered and that the full stream ingests afterwards.
- **A `pipeline.rs` unit test** checks that `chunk_file` yields exactly `chunk_reader`'s chunks and whole-file digest, with odd-sized short reads, at sizes around the window and `CHUNK_MAX`.
- **E2-style checks on a subset.** The subset is gens.txt plus the 20 largest paths of sample3000.txt: 1836 paths, 24.69 GiB of NAR. It includes clang-20.1.8-debug (2.56 GiB, the largest of either list), the 0.85 GiB ekaos-disk-image, ghc-lib-parser and linux-firmware.
  - It was imported once with the before binary (sequential) and once with the after binary forcing every path through the pipeline (`--jobs 8 --parallel-min-mib 0 --intra-path always`).
  - The new `content-digest` command hashes the sorted object keys and raw lengths, and the sorted root nodes. Both stores gave **identical results: 1 318 963 objects `e34debb1…`, 1835 roots `4804bc91…`**.
  - On the parallel store, `render-verify` found **1835/1835 byte-identical** (24.69 GiB, 10.0 s) and `check` found 0 problems: integrity ok, all 1 318 963 objects read back verified.
  - The 1836th path is the known modified `system-units`, rejected as in E2.

**Throughput.** Single path, fresh state, warm cache; content phase as reported by `import`, two runs each:

| Path | NAR | Before | After | Speed-up |
|---|---|---|---|---|
| clang-20.1.8-debug | 2.56 GiB | 351 / 304 MiB/s (7.5 / 8.6 s) | 876 / 978 MiB/s (3.0 / 2.7 s) | 2.8× |
| ekaos-disk-image (one 871 MiB qcow2) | 0.85 GiB | 277 / 306 MiB/s | 987 / 863 MiB/s | 3.2× |
| ghc-lib-parser | 0.82 GiB | 262 / 334 MiB/s | 812 / 918 MiB/s | 2.9× |
| linux-firmware (zstd files) | 0.76 GiB | 282 / 367 MiB/s | 719 / 830 MiB/s | 2.4× |

In-process, from a NAR file without the dump pipe, clang-debug ingests at 337 MiB/s sequential and 1028 MiB/s parallel.

The remaining single-path limit is the parser thread: FastCDC, whole-file BLAKE3 and copies, about 1.3 GiB/s.

**Multi-path import.** For the warm-cache subset (24 jobs), the runs were ABBA with a 40 s cool-down between them, because this laptop drifts by ±15% when runs are back to back:

| Run | Content phase | CPU user + sys | Max RSS |
|---|---|---|---|
| after | 22.8 s (1110 MiB/s) | 208 + 61 s | 0.98 GB |
| before | 21.9 s (1153 MiB/s) | 215 + 59 s | 1.07 GB |
| before | 23.4 s (1080 MiB/s) | 212 + 61 s | 1.01 GB |
| after | 22.2 s (1139 MiB/s) | 201 + 57 s | 0.90 GB |

Multi-path imports are unchanged within noise, as intended: the paths themselves already keep the cores busy.

**Full E2** (gens.txt + sample3000.txt; 4022 paths, 38.18 GiB, 24 jobs), ABBA with cool-downs:

| Run | Content phase | CPU user + sys |
|---|---|---|
| after | 43.6 s (897 MiB/s) | 273 + 93 s |
| before | 41.9 s (933 MiB/s) | 275 + 90 s |
| before | 42.7 s (916 MiB/s) | 277 + 90 s |
| after | 43.0 s (908 MiB/s) | 293 + 94 s |

The two are equal within noise. This import is now disk-read bound: 38 GiB of sources plus 14 GiB of packs no longer fit the 46 GiB page cache, and each run read about 34 GiB from NVMe according to `/proc/diskstats`. Earlier, back-to-back runs without cool-downs ranged from 42 to 62 s for either binary.

The last "after" state passed the E2 checks:

- `render-verify`: **4022/4022 byte-identical** (38.18 GiB, 20.3 s).
- `check`: integrity ok, 2 050 532 objects read back verified, 0 problems.
- `content-digest`: 2 050 532 objects `bcc0e96d…`, 4022 roots `fda44881…`.

### 2. End-to-end power-loss simulation

**Durable-extent notes** (`ekabuild_db::sync_note`; enabled by `StoreConfig::sync_log`, off by default). A note is a small file holding an **upper bound** on how much of a file may be on stable storage, replaced atomically (write + rename):

- **Packs:** `Packs` notes a pack's length before every fdatasync, on sync and on rotation.
- **WAL:** the DB writer notes the WAL length after each `synchronous=FULL` commit, before any ticket resolves. SQLite's automatic checkpoint runs inside `COMMIT`, where it cannot be noted first, so with the hook the writer sets `wal_autocheckpoint=0` and runs the same `PASSIVE` checkpoint itself after each commit once the WAL has grown by 1000 pages, noting the length first. A relaxed commit that restarts the WAL (the header's checkpoint sequence number changes) lowers the note to the 32-byte header: a restart requires a complete, synced checkpoint, so the older frames are already in the DB file.

**`crash-loop --power-loss`** (`ekabuild_store::powerloss::simulate_power_loss`). After each SIGKILL:

1. Every pack is truncated to a random length in `[note, len]`. A pack without a note can be truncated anywhere in `[0, len]`.
2. The WAL is truncated the same way. SQLite recovery then replays the longest valid prefix of frames.
3. `-shm` is deleted.
4. The store is reopened and checked.

The lower bound is hit a quarter of the time and the upper bound a quarter of the time.

Because every note is an upper bound on what was synced, a truncation never removes really durable bytes. Recovery must therefore never find an index row past the end of a pack. The loop treats any such repair as a violation of the ordering contract.

**Recovery on open** (`ekabuild_store::recovery`). One aggregate query compares each pack's furthest indexed record end with the file length, without reading any pack. Rows that do not fit are dropped. Every path whose tree needs a dropped object is then reset to "registered, no content": root cleared, state cas-only (a materialised path is demoted), and an `ingest_failures` row added. Such paths are re-ingestable: import or `add_nar` fill them again, and the next materialisation adopts the tree already on disk.

This handles synced data lost anyway (a lying disk, a DB restored without its packs). On the 2.05M-object E2 state it takes 1.2 s per open: one aggregate scan of the `objects` table, which could become an index on `(pack, offset)` if that matters. `tests/powerloss.rs` checks it by halving the newest pack: it asserts the paths are reset, the checker is clean, re-ingest plus adoption restores everything, and the next open finds nothing to repair.

**What is not simulated:**

- reordering of unsynced writes other than as a lost suffix;
- torn sectors inside a synced prefix;
- lost directory entries of packs that were never synced (packs with a note had their directory fsynced in the same `sync`);
- loss of unsynced renames in the store dir. The materialiser `syncfs`es before its durable commit, so a lost rename can only leave a cas-only path, which is re-created or adopted.

Unsynced WAL frames in a restarted WAL that lie below the previous note are kept, not cut. That is a valid but less adversarial outcome.

**SQLite guarantees relied on:**

- WAL frames carry cumulative checksums and salts, so recovery replays exactly a prefix of commits.
- A checkpoint syncs the WAL before writing the DB, and syncs the DB before it may restart the WAL.
- `synchronous=FULL` syncs the WAL at commit.

**Results:**

- `tests/powerloss.rs` `power_loss_loop`: 12 SIGKILL plus power-loss iterations of a child that ingests (sequential and parallel) and materialises every third path. All invariant checks are clean, and there are no repairs.
- **`crash-loop 25 --power-loss`** on the E4 workload (300 paths, chunks of 40, kills at 0–8 s, seed 20261222): **37 runs: 25 kills (each followed by simulated power loss) and 12 completions, all 37 checks clean, 160.6 s.**

- Packs were cut after 11 kills, 467 MB in total. In several of those kills every unsynced byte was lost, up to 141.9 of 143.5 MB.
- The WAL was cut after 12 kills, 264 MB in total, five times all the way down to its 32-byte header.
- Recovery never had to drop a row.
- 3 staging leftovers were cleaned on reopen.
- After a kill, between 0 and 276 paths had content. Every surviving path rendered its narHash, and every materialised path matched on disk.

### 3. Coexistence and the fence on open

`StoreConfig::coexist` (`ekabuild_store::coexist`) is either `Coexistence::Isolated` (no Nix state dir, as before) or `Coexistence::Nix(NixCoexist { state, mode: Auto|Guest|Owner, store_dir, detect, fence_fd })`.

`Store::open` runs `detect` and `decide` **before creating anything**:

| Decision | Effect |
|---|---|
| Refuse | `StoreError::Refused` with the conflicts and the full detection report as evidence. Nothing is created. |
| Guest | No fence. `materialise` into the shared store dir, the same inode or anything under it including through symlinks, fails with `ReadOnlyStoreDir`. |
| Owner | The `Fence` is held for the Store's lifetime (`Store::fence()` exposes it for fd-store handover). A provided fd is adopted instead (`with_fence_fd`); `Auto` with an adopted fd is Owner. |

**Owner without an fd** first runs the Owner policy *as if* the fence were held. Any conflict (a daemon listener, active daemon units, a C++ LocalStore holding `big-lock`, another exclusive holder) refuses **without opening `big-lock`**. Only then does it try `LOCK_EX|LOCK_NB`, never blocking. Contention becomes Refuse with fresh evidence.

**Defaults.** `StoreConfig::default()` is Auto against `/nix/var/nix` and `/nix/store`. Auto never takes the fence, so on this machine, where a nix-daemon is running, the result is Guest:

```
$ ekabuild-store-check check --state guest-state --nix-state /nix/var/nix
store mode: guest
```

An isolated Store also refuses to materialise into `/nix/store`. Tests and the check tool use `StoreConfig::isolated()`.

`ekabuild-store-check` takes `--nix-state DIR`, `--mode auto|guest|owner` and `--no-systemd`. It stays isolated by default. Adopting an inherited fd from the CLI is not offered: it would need `unsafe` `OwnedFd::from_raw_fd`.

**Tests** (`tests/coexist.rs`, fake state dirs in temp dirs, no systemd query):

- Owner holds the fence: a C++-style `LOCK_SH` gets `EWOULDBLOCK`. A second Owner Store with another ekabuild state dir is Refused with evidence and creates nothing. After the first Store is dropped, Owner succeeds again.
- Adopting a handed-over fence fd under Auto gives Owner.
- A **foreign process** holding `LOCK_SH` (the test binary re-executed) forces Refuse in Owner mode (on the evidence, naming its pid, before any lock attempt) and in Auto mode. The holder's lock is never disturbed.
- Guest with a listener on the fake daemon socket: no fence, and `materialise` is refused for the shared store dir, `dir/.`, `nix/./store` and a symlink alias, while a private dir works. Without a daemon, Auto refuses ("no C++ nix-daemon") and explicit Guest proceeds with a warning.
- An isolated Store refuses `/nix/store`.
- The defaults against the real system give Guest or Refuse, never Owner (passive detection only).

### Tests and check

The `CLAUDE.md` check (`cargo fmt`, `clippy -D warnings`, `cargo test`) passes for the whole workspace: 235 passed, 1 ignored (previously 222). New in ekabuild-store: `tests/parallel.rs` (2), `tests/powerloss.rs` (3), `tests/coexist.rs` (7) and the `chunk_file` unit test.

### Still open

- **Power-loss coverage of SQLite** is limited to dropping a suffix beyond the last sync point. A VFS-level simulation (dropping individual unsynced writes) would need a custom VFS, which is `unsafe` through `libsqlite3-sys`.
- **The parser thread caps a single path** at about 1 GiB/s. Going beyond needs splitting FastCDC and the whole-file BLAKE3 of one huge file, for example a BLAKE3 subtree hash per window.
- **Multi-path imports are I/O-bound** once the sources no longer fit in the page cache, and are unchanged by this work.
