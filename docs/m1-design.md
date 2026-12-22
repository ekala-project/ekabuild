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

  Orphaned pack bytes are allowed and get reclaimed by compaction (post-M1).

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
- **Concurrency:** one writer thread with group commit (a batch per transaction; durability set per batch), WAL, `temp_store=memory`, and a reader connection pool.
- **`nixdb` (read-only).** Opens Nix's `db.sqlite` with `mode=ro` and the same VFS Nix uses (never `immutable=1`), using short read transactions. It iterates `ValidPaths`/`Refs`/`DerivationOutputs`/`Realisations`. Import copies metadata only; content is ingested from the filesystem by ekabuild-store.
