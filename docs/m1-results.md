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
- **Large single paths.** Their files are ingested by one thread each (no intra-path parallelism yet), which sets the tail of big imports.
- **Rejected ingests.** Objects written by a rejected ingest (narHash mismatch) stay pending in memory for the process lifetime and are committed with no referrer only if another path depends on them. Otherwise they become unindexed pack bytes; both kinds are left for compaction and GC (post-M1).
- **Crash loop scope.** It exercises SIGKILL only. Power-loss simulation (truncating packs to their synced extent) remains covered only by phase 1's object-layer crash test.
- **Durability of the last DB commit.** The materialiser's DB commit is `Durable`. Ingest commits are `Relaxed` (WAL `synchronous=NORMAL`), which is crash-consistent; on power loss the last ingest commits can be lost, leaving only orphaned pack bytes.
- **Adoption.** A tree published just before a crash, with its DB state still cas-only, is adopted after re-hashing on the next materialisation. Anything else in the way is a conflict and is never replaced.
