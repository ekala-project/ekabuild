# Materialising store paths from a compressed CAS on ext4

*Run 2026-12-21/22 on the author's workstation: AMD Ryzen AI 9 HX 370 (24 threads), 46 GiB RAM, WD_BLACK SN850X NVMe, ext4 `/` (holds both `/nix/store` and `/tmp`), kernel 6.18.44. The tool is `materialise-bench/`, built offline. Raw output is in `results/materialise-*.txt`.*

## Question

ekabuild's tiering idea: hot store paths are real files in `/nix/store`, and cold generations live only in the compressed block CAS. They are materialised on demand, for example on rollback or when a path is needed again. On ext4 there are no reflinks, so:

- What does materialisation cost, both for an update and for a whole closure?
- Which strategy should be the default: fresh copies, hardlinks to an object dir, copies from an object dir, or composefs?

## Method

`materialise-bench` (a single `main.rs`, about 770 lines) has these subcommands:

- **`ingest`** builds a scratch CAS with the same layout as `dedup-results.md`.
  - Whole-file BLAKE3 blobs, zstd -3.
  - Blobs under 16 KiB raw are appended to 64 pack files; larger ones are loose `blobs/xx/<hex>` files.
  - Optional `--cdc` splits files over 256 KiB with FastCDC 16/64/256 KiB.
  - The tree (dirs, exec bits, symlinks) goes into `index.bin`.
- **`materialise --mode full|link|copy`** writes `<out>/<storepath-name>/…`.
  - Files get Nix-canonical mode 0444/0555 and mtime 1.
  - Phase 1 creates dirs, in parallel per store path. Phase 2 writes files and symlinks, in parallel over a flat job list.
  - **(a) full**: decompress from the CAS and write a fresh file every time.
  - **(b) link**: hardlink from an uncompressed object dir `objects/xx/<hex>[x]`. The exec bit is part of the key, because hardlinks share mode. Objects that are missing are decompressed on demand.
  - **(c) copy**: `copy_file_range` from the same object dir.
  - **(d) baseline**: `cp -a` of the original store paths, serial or `xargs -P24`.
- **`--fsync none|file|syncfs`** sets durability.
  - `none`: no syncing.
  - `file`: `fsync` every written file (and every new object).
  - `syncfs`: one `syncfs(2)` at the end. It is included in the wall time.
- **`objects`** pre-builds an object dir for a path list.
- **`evict`** gives a cold cache without root. It calls `syncfs`, then `POSIX_FADV_DONTNEED` on every file. `fincore` confirmed it drops a 108 MiB blob to 0 resident pages.
- **`verity-probe`** tries `FS_IOC_ENABLE_VERITY` on a scratch file.

Driver scripts are in `materialise-bench/scripts/`.

**Correctness.** Trees were checked with `nix hash path` against the originals:

- all 96 new33 paths, in all three modes;
- 61 sampled gens paths, including store paths whose root is a symlink.

All were bit-identical, including exec bits and symlinks. Directories are left 0755, not 0555, so the scratch dirs could be deleted.

Two bugs found on the way are worth keeping in mind for the real implementation:

1. walkdir follows root symlinks by default.
2. Publishing objects with `rename()` races with concurrent `link()`. Replacing the name drops the old inode's `nlink` to 0, and `linkat` on it fails with ENOENT. The fix is to publish no-replace (`link(tmp, final)`, then accept EEXIST, then unlink tmp, or use `renameat2(RENAME_NOREPLACE)`).

**Datasets** (from `results/`):

| | Paths | Files | Symlinks | Logical | Role |
|---|---|---|---|---|---|
| new33 | 96 | 3.2k | 24k | 535 MiB | the new paths of the system-32 → 33 update |
| gens | 1818 | 240k | ~170k dirs+symlinks | 10.5 GiB | system-32 ∪ system-33: rollback-scale, "whole closure cold" |
| g32 | 1722 | | | 10.4 GiB | the generation already present in the update case |

## Results

### Ingest (gens, 10.5 GiB logical)

| | Wall | CPU (user+sys) | MiB/s logical | CAS size |
|---|---|---|---|---|
| whole-file, 1 thread | 41.3 s | 32.0 s | 260 | 4408 MiB (41.1%) |
| whole-file, 24 threads | 8.7 s | 133 s | 1228 | same |
| whole-file, 24 threads, source evicted | 8.5 s | 127 s | 1268 | same |
| CDC 64K, 1 thread | 45.4 s | 34.1 s | 236 | 4454 MiB (41.5%) |
| CDC 64K, 24 threads | 6.8 s | 87 s | 1584 | same |

- Ingest is CPU-bound: BLAKE3 + zstd -3 runs at about 335 MiB per CPU-second.
- It scales to about 1.2–1.6 GiB/s with 24 threads. Multi-threaded CPU time is inflated by SMT and rayon spinning.
- The new33 ingest takes 1.2 s.

### Materialise a whole closure: gens, 10.5 GiB, 240k files, cold source

Wall seconds. The durable runs (`syncfs` included) are from 4 runs: 1 in `materialise-gens.txt` and 3 in `materialise-repeat.txt`. Ranges are wide; see the caveats.

| Strategy | t=1, no sync | t=24, no sync | t=1 durable (syncfs) | t=24 durable (syncfs) | t=24 per-file fsync |
|---|---|---|---|---|---|
| (a) full: decompress + write | 20.0 | **7.3** | 22–33 | **10–33 (median ~19)** | 37.3 |
| (b) link, empty object dir (decompress once + link) | 24.3 | 5.5 | 32–38 | 12–29 | 39.2 |
| (b) link, object dir already populated | 2.8 | **1.1** | 3.1–4.2 | **1.5–5.6** | n/a |
| (c) copy from populated object dir | 22.9 | 8.6 | 27–42 | 16–29 | 41.7 |
| (d) `cp -a` from /nix/store (baseline) | 32.5 | 23.6 | 33–65 | 19–36 | n/a |

Other measurements:

- **Building an object dir** for one full generation (g32, 210k objects, 9.9 GiB) from a cold CAS:
  - 5.5 s with no sync, 17.5 s with syncfs, 24.3 s with per-file fsync (all t=24);
  - 29–34 s single-threaded.
- **Single-thread full mode** uses about 14 CPU-seconds for 10.5 GiB, so decompression plus writing runs at about 750 MiB/s per core. Writing is not CPU-bound beyond a few threads.

### Update case: system-33's 96 new paths, with system-32 already present

The CAS holds both generations. For (b) and (c), the object dir already holds all of g32's objects. Cold cache. Wall seconds:

| Strategy | t=1 none | t=1 syncfs | t=1 fsync/file | t=24 none | t=24 syncfs | t=24 fsync/file |
|---|---|---|---|---|---|---|
| (a) full (writes all 535 MiB) | 1.18 | 1.76 | 3.27 | 0.69 | 1.21 | 0.99 |
| (b) link (decompresses only **1925 objects / 77 MiB**) | 0.47 | 1.05 | 1.40 | **0.21** | 0.86 | **0.44** |
| (c) copy (same 77 MiB new) | 0.80 | 1.42 | 4.18 | 0.33 | 1.24 | 1.63 |
| (d) `cp -a`, no previous gen (new33 run) | 0.78 | 1.09 | | 0.32 | 0.61 | |

- Of the 3037 unique blobs in the new paths, 1112 already exist locally. Only 77 MiB raw (≈31 MiB compressed) is genuinely new, which matches `dedup-results.md` E1.
- Every strategy materialises a real update in **about 1 s, durably**.

### Disk usage (gens; allocated bytes on ext4)

| Representation | Allocated | Inodes |
|---|---|---|
| Originals in /nix/store | 11 862 MiB | 412k |
| **CAS, whole-file zstd-3** | **4 524 MiB** (38%) | 32k (181k small blobs in 64 packs) |
| CAS, + FastCDC 64K | 4 762 MiB | 121k |
| Uncompressed object dir (gens) | 10 522 MiB | 213k |
| Uncompressed object dir (g32 only) | 10 441 MiB | 211k |
| Tree, full copies, (a)/(c) | 11 862 MiB | 412k |
| Tree hardlinked into object dir, (b): objects + tree together | 11 107 MiB | 412k entries |
| (c) object dir + copied tree | ≈22 400 MiB | |

- **(c) doubles disk use:** it keeps the object dir *and* full copies. It is dominated by (a) on speed, too.
- **(b) adds no extra space on top of the hot tree.** The linked files *are* the objects. Within these two generations it saves 6% through whole-file dedup, which is what `auto-optimise-store` gives today.
- The real "extra cost" of an object dir is objects whose hot paths have gone. They must be GC'd at `nlink == 1`, exactly like `.links`. **Keeping a cold generation's objects in the object dir costs about 2.3× its CAS size** (10.4 GiB vs 4.5 GiB), which defeats the compressed cold tier.
- **Hardlink pressure.** The most-shared object (gens) gets 842 links, and `st_nlink` peaks at 843. That is far from ext4's 65 000 limit. Link counts grow with the number of distinct store paths sharing a blob, not with generations. EMLINK must still fall back to copying.

### Kernel options without root (`results/materialise-env.txt`)

| Feature | State here |
|---|---|
| erofs | `CONFIG_EROFS_FS=m` (module present, not loaded). `EROFS_FS_BACKED_BY_FILE=y`, so it can mount an image file without a loop device. `ZIP_ZSTD=y` |
| overlayfs | `CONFIG_OVERLAY_FS=m` (module present, not loaded, so there is no `/sys/module/overlay/parameters`). Kernel ≥6.6 gives data-only lowers and `verity=` |
| FUSE | loaded, `/sys/fs/fuse/connections` exists, `CONFIG_FUSE_PASSTHROUGH=y` |
| fs-verity | `CONFIG_FS_VERITY=y` and `/sys/fs/ext4/features/verity` = supported. **But `FS_IOC_ENABLE_VERITY` returns EOPNOTSUPP on this filesystem**, because the ext4 `verity` feature flag is not set. Setting it needs root (`tune2fs -O verity`) |
| fscache on-demand (Nydus-style) | `CACHEFILES_ONDEMAND` / `EROFS_FS_ONDEMAND` not set |
| Tools | `mkcomposefs`, `composefs-info`, `mkfs.erofs`, `erofsfuse`, `fsverity` are absent, and there are no builds in /nix/store |

**Is composefs viable here?** On features alone, yes. The kernel has everything for an EROFS metadata image plus an overlay with data-only lowers pointing at an ext4 object dir. It cannot be tested without root, because neither erofs nor the data-only overlay can be mounted from a user namespace.

Integrity (`verity=require`) is not available until root sets the ext4 verity flag, so on this machine it would run with `verity=off`. Images could be built in-process with `composefs-rs`, so a missing `mkcomposefs` does not block it.

What it would buy on ext4:

- materialisation becomes "write one EROFS image" (metadata only), instead of creating 400k inodes;
- each path gets its own inodes, so none of the observable hardlink quirks;
- page cache is shared across duplicates.

What it would not buy is disk: the object dir is still **uncompressed**, the same 10.5 GiB as (b). It also brings the open questions from `design-space.md` M3: image granularity, mount count, `/nix/store` becoming an overlay, and boot ordering.

## Caveats

- **Cache.** RAM (46 GiB) exceeds the datasets, and the 30 GB scratch budget rules out data larger than RAM. "Cold" means *data* pages evicted with `FADV_DONTNEED`, which works without root. Dentry and inode caches stayed warm, so cold numbers are somewhat optimistic for metadata-heavy work (dirs, links).
- **Writeback noise dominates the durable numbers.** Each gens run writes about 10.5 GiB, and the previous run's deletion and writeback, NVMe SLC-cache state and normal desktop load all vary. Identical durable runs differ by up to 3× (for example, (a) t=24 syncfs gave 10, 15, 24 and 33 s). Medians and ranges are given; single figures are one run.
  - In the first pass, "warm" runs were *slower* than "cold" ones, because the previous run's dirty pages were still flushing. All later runs `sync` first.
  - One `cp -a` repetition was discarded: the wall clock jumped, probably a suspend.
- **Without sync, fast numbers are page-cache writes.** For 10 GiB they are partly throttled by dirty limits. Durable throughput on this disk is about 0.4–1 GiB/s.
- **CPU time.** Multi-threaded CPU seconds include rayon spin and SMT; use the single-thread CPU numbers for efficiency.
- **Scope.** This is one machine, one ext4 filesystem and one NVMe. `/tmp` and `/nix/store` are on the same filesystem, so hardlinks were tested on the right fs.
- **Not measured.** composefs and EROFS mounts (needs root), dematerialisation and GC costs, and DB registration.

## Takeaways for ekabuild

1. **"Hot = real files, cold = compressed CAS" is fast enough on ext4.**
   - **Updates.** An update's new paths (535 MiB, 3k files, 24k symlinks) materialise durably in **~1 s** with any strategy. Only 77 MiB of content is actually new.
   - **Rollbacks.** A rollback to the previous generation touches the same ~100 paths and costs the same ~1 s.
   - **Worst case.** Rebuilding an entire 10.5 GiB closure from a cold CAS (everything GC'd) takes **~10–30 s durably** at 24 threads, versus 19–36 s for `cp -a` of the same files. Decompression is not the bottleneck; disk write bandwidth is.
   - **Compression helps cold reads.** Reading a 4.4 GiB compressed CAS beats reading 10.5 GiB of originals.
   - Ingest runs at about 1.2–1.6 GiB/s with 24 threads (260 MiB/s single-threaded), so compressing a demoted generation is a background chore of seconds.
2. **Durability: write everything, then one `syncfs` (or a batch of fsyncs), then register in the DB.**
   - Per-file `fsync` costs 2–4× as much as one `syncfs` on whole closures, and about 2× on updates single-threaded. Crash safety comes from DB registration happening only after the sync, with `pending` paths rolled back on restart.
   - `syncfs` flushes the whole filesystem. On a busy machine, prefer `sync_file_range` on the written files, then `fsync`s in parallel.
3. **Hardlink vs copy vs composefs on ext4.**
   - **(a) full copy from the compressed CAS** is as fast as or faster than plain `cp -a`. It needs no uncompressed object dir and keeps Nix's one-inode-per-file semantics. **Recommended default.** Parallelise over files: rayon over a flat file list, directories first.
   - **(b) hardlinks** are 5–10× faster *only when the objects are already decompressed*.
     - That is true for content shared with hot paths (the update case: 1112 of 3037 blobs) and for any object dir you choose to keep.
     - Keeping a cold generation's objects uncompressed costs 2.3× its CAS size, which defeats the cold tier.
     - With hot-only objects, (b) is `auto-optimise-store` (`.links`) reimplemented. It inherits the observable shared-inode semantics, EMLINK, and the `nlink == 1` GC.
     - Keep it as the opt-in "optimise" mode, as `design-space.md` already recommends. If adopted, publish objects with no-replace semantics (see the bug above).
   - **(c) copy from an object dir** is dominated: no faster than (a), and it needs the object dir *plus* full copies (≈2× disk). Do not implement it.
   - **composefs** is supported by this kernel (file-backed EROFS, overlay data-only lowers; fs-verity needs root to enable on ext4). It is the right long-term answer if materialisation cost or the inode count of very large closures ever matters, or to get verity. It does not reduce disk on ext4, because objects stay uncompressed, and it adds mount and image-granularity complexity. Not a default; revisit after M1 ships.
4. **Implementation notes from the tool.**
   - Pack small blobs: 85% of blobs are under 16 KiB, and the CAS has 32k inodes instead of 213k.
   - Store root-symlink paths correctly: do not follow root links.
   - Make the exec bit part of the object key for any hardlink scheme.
   - CDC 64K changes CAS size by only +5% here and ingest speed not at all, so the CDC decision should rest on transfer, not on local materialisation.

## Reproduce

```sh
cd research/experiments/materialise-bench
PATH=/nix/store/…-gcc-wrapper-15.2.0/bin:$PATH CARGO_TARGET_DIR=/tmp/ekabuild-mat/target \
  cargo build --release --offline
cp scripts/*.sh /tmp/ekabuild-mat/ && cd /tmp/ekabuild-mat
./run.sh ingest gens && ./run.sh mat gens   # → results/materialise-gens*.txt
./update.sh                                  # needs ./cas built from gens.txt
mv cas cas-gens && ./repeat.sh && ./du.sh
```
