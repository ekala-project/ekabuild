# M1 design: store core

*Status: agreed scope for milestone M1. See `research/architecture-roadmap.md` §2.2–2.3 and §5. Phase 2 (SQLite object index, NAR ingest/render, materialiser, import, check tool) is implemented; exit-criteria results are in `docs/m1-results.md`.*

**Exit criteria:**
- Import a large sample of this machine's store (read-only), and re-render every NAR with a byte-identical narHash.
- A full-store dry pass (dump → hash, no storage) matches `db.sqlite` for every path.
- A crash-loop invariant checker is clean.

**M1 never writes `/nix/store` or `/nix/var/nix`.** All tests use temporary store and state dirs.

## Crates

| Crate | Owns | Depends on |
|---|---|---|
| `ekabuild-nar` (new) | NAR pull-parser (strict, upstream rules), writer, filesystem dumper, narHash tee | `ekabuild-core` |
| `ekabuild-db` (new) | ekabuild metadata DB (schema, migrations, single writer with group commit, readers); read-only access to Nix's `db.sqlite` and import of its metadata | `ekabuild-core`, `rusqlite` |
| `ekabuild-coexist` (new) | Passive detection of running C++ Nix; the fence (exclusive `big-lock`); policy | `rustix` |
| `ekabuild-store` | CAS object layer (packs, zstd, verification, fsync ordering); NAR ingest into the CAS; NAR render; materialiser; the check tool | `ekacas`, `ekabuild-nar`, `ekabuild-db` |
| `ekacas` | Gains `BlobIndex` (`blob.v1`, the chunk list of a chunked file) | — |

## On-disk layout (state dir, default `/nix/var/ekabuild`, always configurable)

```
<state>/db/ekabuild.sqlite      # WAL; ekabuild-db
<state>/cas/packs/pack-<id>.ekp # append-only object packs; ekabuild-store
<state>/cas/staging/            # materialisation staging (same fs as the store dir)
```

## CAS objects (ekabuild-store)

- **Kinds:**
  - `chunk`: file content ≤ `CHUNK_MAX`;
  - `blob-index`: `blob.v1`, for files larger than `CHUNK_THRESHOLD`;
  - `directory`: `directory.v1`.
- **Identity:**
  - a file of ≤ `CHUNK_THRESHOLD` bytes is one chunk, and blob digest = chunk digest = BLAKE3(content);
  - a larger file has blob digest = BLAKE3(whole content) (Decision 19, casita/snix-compatible), and its content is described by a `blob-index` object stored under the blob digest.
- **Objects are small** (≤ 64 KiB except large directories), so **all objects live in packs**.
- **Pack record:** `magic | kind u8 | digest 32B | codec u8 (0 raw, 1 zstd) | raw_len u32 | stored_len u32 | data`.
  - The BLAKE3 of the decompressed data must equal the digest; it is verified on every read.
  - Packs are append-only, fsynced before index rows referencing them are committed, and rotate at 256 MiB.
- **The object index** (`digest → pack, offset, stored_len, raw_len, kind, codec`) is behind an `ObjectIndex` trait. There is an in-memory implementation for tests, and the SQLite implementation lives in ekabuild-store on ekabuild-db's connection in phase 2.
- **Crash ordering:**
  1. write pack bytes;
  2. fsync the pack;
  3. commit index rows plus path rows in one transaction.

  Orphaned pack bytes are allowed and get reclaimed by compaction (see below).
- **Write-behind for single adds (concern 203, `ekabuild-store::writebehind`).** A serial client's `AddToStore` (an evaluation sends thousands) is *deferred*: the reply comes once the add is crash-consistent, and a background flusher makes it durable with the others of its window (50 ms, or 2048 paths, or 256 MiB): one pack `fdatasync`, one `syncfs` per store dir, then the paths' `unsynced_paths` rows are deleted (a relaxed write after the syncs). Per add, in order:
  1. pack bytes written, not synced;
  2. tree staged and published by `rename` (no `syncfs`);
  3. one relaxed transaction (`synchronous=NORMAL`, as upstream's default): object rows, the path row (valid) and its `unsynced_paths` row.

  Rules that keep the invariants:
  - every durable commit that can make a path valid (`materialise`, `commit_outputs`, `commit_staged`, `replace_valid_content`) first flushes the deferred adds completed before it, so a durable path never refers to one a power loss can still take away;
  - the WAL is a prefix of its commits, so a registration survives a power loss only together with its `unsynced_paths` row (until the flush that synced its data deleted it);
  - on open, after the pack check below, every path with such a row is checked: valid only if its CAS content renders to its narHash **and** its tree hashes to it. A damaged or missing tree is written again from the CAS; lost CAS content makes the path invalid ("registered, no content"), and every valid path referring to an invalid one is made invalid too (re-materialised if its own content is intact); so is every valid referrer of a path the pack check reset, even with no row left. Then the trees and **every pack on disk** are synced (not only this process's: the dead process's unsynced pack tails were only read back from the page cache, and a later add may deduplicate against them, concern 240), and only then the rows deleted.

  **Guarantee**, against upstream's (`fsync-store-paths = false` and `synchronous = normal` by default: neither tree nor registration is synced when an add returns, and after a power loss a registration may survive without its files): a process crash loses nothing acknowledged; a power loss can lose the adds not yet covered by a WAL sync (a durable commit or a checkpoint; upstream likewise loses its WAL tail), but never leaves a valid path without its exact tree, its CAS content, or a valid closure. `fsync-store-paths` (or `sync-before-registering`) restores the synchronous commit per add. The power-loss loop (`tests/powerloss.rs`) runs deferred chains, damages their unsynced trees (`powerloss::simulate_power_loss`: removed, or a file cut) and checks every invariant after the open-time check.

## CAS reclamation (pack compaction)

*Added 2026-12-23 (concern 35). Code: `crates/ekabuild-store/src/compact.rs`, `Store::compact_objects`.*

The CAS is a **second copy** of the store's content, kept so closures and paths can be updated and transferred cheaply (Decision 3). The store dir stays the authoritative, user-visible store: reclamation never touches it, never changes what is registered or valid ("valid" stays "materialised in the store dir"), and `CollectGarbage`'s `bytesFreed` keeps upstream's meaning (bytes `deletePath` freed in the store dir). CAS reclamation is reported separately.

- **Liveness: mark, not refcounts.** An object is live if it is reachable from the root node of any registered path (valid or cas-only) through directory and blob-index objects. Each run loads every index row into one sorted array (≈60 B per object: ~180 MiB at 3 M objects), walks all registered roots in parallel, and reads each reachable directory and blob index once (verified); chunks are only marked. Refcounts were rejected: they put a read-modify-write per object on the ingest hot path, still need the old tree walked on delete, and leak after crashes (attic #64/#66/#361). Measured on 500 paths of this machine's system closure (110 k objects, 649 MiB of packs): marking takes 0.01–0.2 s warm.
- **Retention.** Dead objects are what make the *next* update or transfer cheap: a new generation shares most chunks with the one just deleted. Triggers on `paths` journal the root node of every deleted path, and every replaced or cleared root, in `cas_dead_roots` (time and order of death). Roots that died less than `cas-retention-period` ago are walked like live roots, newest first, until `cas-retention-max-size` bytes of retained-only records is reached; older entries are pruned. Dead objects without a journal entry (abandoned ingests, garbage from before the journal) are not retained.
- **Compaction.** A *sealed* pack (not the active pack, holding no pending object) is rewritten once at least `cas-compaction-dead-percent` of its bytes is neither live nor retained; a fully dead pack is just deleted. The active pack is sealed for compaction (later writes open a new pack) only if it qualifies, holds no pending object, and nothing was appended since the run's snapshot. Per batch (at most one pack's worth of kept records):
  1. copy the kept records byte-for-byte, verified, into a fresh pack (`O_EXCL`, new id); fdatasync it; fsync the pack dir;
  2. under the exclusive *reclamation gate*, one **durable** transaction moves the kept rows and deletes the dropped ones;
  3. unlink the old packs; fsync the pack dir.

  A crash before 2 leaves an orphan pack with no rows; after 2, old packs with no rows. Both are fully dead and deleted by the next run. A power loss can only lose unsynced bytes of the new pack, which no row references until 2 commits.
- **Concurrency.**
  - *Reads* hold the gate shared across index lookup and pack read, so once step 2 releases it no reader holds a location in an old pack, and the old packs (and their cached fds) can go.
  - *Ingest* may deduplicate against an object the run found dead. While a run is active, every dedup hit on a committed object is recorded (under the shared gate, so none falls between the run's last look and its commit); such objects are kept, and a batch whose dropped rows were hit after it was copied is abandoned and retried. Hits from before the run are covered by ingest leases (held from an ingest's first dedup check until its registration): the run waits for older leases before loading the index, and is skipped if they outlast `lease_timeout` (10 s in the daemon).
  - One run at a time; the store's state-dir lock keeps other processes out.
- **Triggers.** `CollectGarbage` with a deleting action (`cas-compact-on-gc`, default on) replies first, then compacts in the background (outside `gc.lock`; concern 79): always after `DeleteDead`; after `DeleteSpecific` (`nix-store --delete`) only once the NAR bytes of paths deleted since the last run reach `cas-compaction-dead-percent` of the pack bytes. At most one run is in flight and one queued; shutdown cancels a run at its next step (bounded wait). The outcome (`CAS compaction: … MiB reclaimed; … MiB retained …`) goes to a `tracing` event and `<state>/cas/last-compaction`, which `ekabuild-store-check last-compaction --state DIR` prints while the daemon runs. Manually: `ekabuild-store-check compact --state DIR [--dry-run] [--retention-period DUR] [--retention-max-size N] [--dead-percent P]` (daemon stopped).
- **Settings** (ekabuild's own, daemon-wide: clients cannot override them):

  | Setting | Default | Meaning |
  |---|---|---|
  | `cas-retention-period` | `14d` | keep objects of paths deleted less than this ago (`s/m/h/d/w` suffixes; `0` keeps nothing) |
  | `cas-retention-max-size` | `4G` | at most this many bytes of pack records kept for deleted paths, newest first |
  | `cas-compaction-dead-percent` | `50` | rewrite a pack once this share of it is reclaimable (1–100; casita uses 50) |
  | `cas-compact-on-gc` | `true` | compact in the background after a deleting `CollectGarbage` (see Triggers) |

  14 days covers two weekly update cycles; 4 GiB covers a few weekly deltas (0.9–1.8 GiB compressed per mass-rebuild week, `research/experiments/dedup-results.md`).
- **Measured** (500 paths of the system closure, 1.70 GiB NAR, 649 MiB packs; 250 paths' content then dropped): with default retention nothing is reclaimed (319 MiB retained for 249 roots, 0.3 s); with `--retention-period 0` the default threshold reclaims 219 MiB from 2 of 3 packs in 1.9 s, and `--dead-percent 1` the remaining 100 MiB in 1.8 s (649 → 330 MiB, every remaining path re-renders its narHash).

## NAR (ekabuild-nar)

- **Strict parse,** matching `nix:src/libutil/archive.cc`:
  - tokens and padding exactly as upstream, with padding required to be zero;
  - entry names strictly increasing, 1–255 bytes, no `/` or NUL, not `.`/`..`;
  - symlink targets ≤ 4095 bytes;
  - nesting depth < 64;
  - `executable` marker followed by an empty string.
- **Pull API:** events `Directory`, `Entry(name)`, `File{executable, size}` (then the caller reads exactly `size` bytes), `Symlink(target)`, `End`. A tee computes SHA-256 + length of the raw stream (narHash/narSize).
- **Writer** with the mirror-image API.
- **`dump_path`**: canonical serialisation of a filesystem path (sorted entries, exec = owner-x bit, rejects other file types). It must produce `nix-store --dump` bytes.

## Metadata DB (ekabuild-db)

- **Schema v1:**
  - `paths(id, base_name UNIQUE, nar_hash BLOB32, nar_size, root node: kind/digest/size/executable/target, deriver, ca, sigs, ultimate, registration_time, state)`. `state` is 0 cas-only, 1 materialised, 2 pending.
  - `refs(referrer, reference) WITHOUT ROWID`
  - `realisations`
  - `schema_migrations`
  - The object-index tables are added by ekabuild-store in phase 2 as a migration.
  - ekabuild-store's later migrations (`STORE_MIGRATIONS`) add, among others, v8 `root_hashes`:
    the persistent `(root → hash)` cache (concern 204). Key `(root_digest, root_kind, root_size,
    root_executable, method nar/git, algo)`; `hash`, `nar_size` (nar only), a BLAKE3 row
    `checksum`. A partial index `paths_root` on `paths(root_digest)`, and triggers that delete a
    root's rows when the last `paths` row with that root is deleted or changes its root.
- **Concurrency:** one writer thread with group commit (a batch per transaction; durability set per batch), WAL, `temp_store=memory`, and a reader connection pool. WAL checkpoints run on their own connection and thread (`PASSIVE`, requested every 16 commits), not inside the writer's `COMMIT` as `wal_autocheckpoint` would (a few ms every ~60 small commits that every queued write waited for; concern 203). With the power-loss hook (`sync_log`) the writer still checkpoints itself, noting the WAL first.
- **`nixdb` (read-only).** Opens Nix's `db.sqlite` with `mode=ro` and the same VFS Nix uses (never `immutable=1`), using short read transactions. It iterates `ValidPaths`/`Refs`/`DerivationOutputs`/`Realisations`. Import copies metadata only; content is ingested from the filesystem by ekabuild-store.
