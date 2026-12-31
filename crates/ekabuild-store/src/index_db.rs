//! The SQLite [`ObjectIndex`] on ekabuild-db's connection, and the store's
//! own tables (migration domain [`STORE_DOMAIN`]).

use std::sync::Arc;

use ekabuild_db::{Db, DbError, Durability, Migration, MigrationStep};
use ekacas::Digest;
use rusqlite::{Connection, OptionalExtension, params};

use crate::objects::{
    Codec, IndexError, ObjectEntry, ObjectIndex, ObjectKey, ObjectKind, ObjectLocation,
};

/// Migration domain of ekabuild-store's tables.
pub const STORE_DOMAIN: &str = "ekabuild-store";

/// Schema v1 of ekabuild-store's tables.
const STORE_SCHEMA_V1: &str = r#"
-- CAS object index: where each committed object's record lives.
-- Rows are inserted only after the pack bytes are durable (fdatasync).
create table objects (
    digest     blob    not null check (length(digest) = 32),
    kind       integer not null check (kind in (1, 2, 3)), -- chunk, directory, blob-index
    pack       integer not null check (pack >= 0),
    offset     integer not null check (offset >= 0),
    codec      integer not null check (codec in (0, 1)),       -- raw, zstd
    raw_len    integer not null check (raw_len >= 0),
    stored_len integer not null check (stored_len >= 0),
    primary key (digest, kind)
) without rowid;

-- Paths whose content could not be ingested (e.g. the on-disk tree no
-- longer matches its registered narHash). Latest attempt per path.
create table ingest_failures (
    base_name     text    primary key,
    expected_hash blob,                 -- SHA-256 digest, if known
    expected_size integer,
    actual_hash   blob,                 -- SHA-256 digest, if hashing finished
    actual_size   integer,
    reason        text    not null,
    time          integer not null      -- unix seconds
) without rowid;
"#;

/// Schema v2: the journal of dead roots that drives CAS retention
/// (`crate::compact`). Triggers on ekabuild-db's `paths` table record the
/// root node of every path that is deleted, or whose root node is replaced
/// or cleared, so every way a path's content can lose its last reference
/// is covered without the deleting code knowing about the CAS. Symlink
/// roots hold no objects and are not recorded.
const STORE_SCHEMA_V2: &str = r#"
create table cas_dead_roots (
    kind   integer not null check (kind in (0, 1)),   -- paths.root_kind: file, directory
    digest blob    not null check (length(digest) = 32),
    size   integer not null check (size >= 0),
    time   integer not null,                         -- unix seconds of the last death
    seq    integer not null,                         -- order of deaths (ties in `time`)
    primary key (digest, kind)
) without rowid;
create index cas_dead_roots_seq on cas_dead_roots (seq);

create trigger cas_dead_roots_on_delete after delete on paths
when old.root_kind in (0, 1)
begin
    insert into cas_dead_roots (kind, digest, size, time, seq)
    values (old.root_kind, old.root_digest, old.root_size, cast(strftime('%s', 'now') as integer),
            (select coalesce(max(seq), 0) + 1 from cas_dead_roots))
    on conflict (digest, kind) do update set time = excluded.time, seq = excluded.seq;
end;

create trigger cas_dead_roots_on_update after update of root_kind, root_digest on paths
when old.root_kind in (0, 1)
     and (new.root_kind is not old.root_kind or new.root_digest is not old.root_digest)
begin
    insert into cas_dead_roots (kind, digest, size, time, seq)
    values (old.root_kind, old.root_digest, old.root_size, cast(strftime('%s', 'now') as integer),
            (select coalesce(max(seq), 0) + 1 from cas_dead_roots))
    on conflict (digest, kind) do update set time = excluded.time, seq = excluded.seq;
end;
"#;

/// Schema v3 (M4, `docs/m4-design.md` §5.3, §6): the CASSigs of registered
/// paths, and the **cold tier**.
///
/// - `path_cas_sigs`: the `CASSig`s a path was substituted with (or
///   signed with), so they can be served again. They go with the row.
/// - `cold_paths`: the metadata of paths deleted by the garbage collector
///   **by liveness** (`DeleteDead`), kept while compaction retains their
///   objects (`crate::compact` prunes them with their dead roots), so the
///   path can be re-materialised with no download (`crate::cold`). A cold
///   row is never a registered path: registering the path again deletes
///   it, and nothing that answers validity reads this table.
/// - The trigger split: the cold tier is filled by triggers on `paths` and
///   `refs` **only while `cold_capture` has a row**, which
///   [`crate::cold::delete_paths_to_cold`] inserts and removes inside the
///   deleting transaction. Every other deletion (`DeleteSpecific`, i.e.
///   `nix-store --delete`, invalidation, rollback of a cas-only row) leaves
///   no cold row; its objects are still retained by `cas_dead_roots`.
///   `delete_paths` drops a set's references before its rows, so the
///   `refs` trigger collects them in `cold_pending_refs` first. Only valid
///   paths with content become cold.
const STORE_SCHEMA_V3: &str = r#"
create table path_cas_sigs (
    path_id integer not null references paths(id) on delete cascade,
    sig     text    not null,                         -- '<key name>:<base64>'
    primary key (path_id, sig)
) without rowid;

create table cold_paths (
    base_name       text    primary key,
    nar_hash        blob    not null check (length(nar_hash) = 32),
    nar_size        integer not null check (nar_size >= 0),
    root_kind       integer not null check (root_kind in (0, 1, 2)),
    root_digest     blob,
    root_size       integer,
    root_executable integer,
    root_target     blob,
    deriver         text,                             -- base name
    ca              text,
    sigs            text,                             -- space-separated
    cas_sigs        text,                             -- space-separated
    refs            text,                             -- base names, space-separated
    ultimate        integer not null default 0 check (ultimate in (0, 1)),
    died_at         integer not null                  -- unix seconds
) without rowid;
create index cold_paths_root on cold_paths (root_kind, root_digest);

-- One row while a deletion by liveness runs (inside its transaction).
create table cold_capture (
    id integer primary key check (id = 1)
);

-- References of paths being deleted into the cold tier, collected as
-- `delete_paths` drops them (before the rows themselves).
create table cold_pending_refs (
    referrer  text not null,                          -- base name
    reference text not null,                          -- base name
    primary key (referrer, reference)
) without rowid;

create trigger cold_refs_capture before delete on refs
when exists (select 1 from cold_capture)
begin
    insert or ignore into cold_pending_refs (referrer, reference)
    select a.base_name, b.base_name from paths a, paths b
    where a.id = old.referrer and b.id = old.reference
      and a.state = 1 and a.root_kind is not null;
end;

create trigger cold_paths_capture before delete on paths
when exists (select 1 from cold_capture) and old.state = 1 and old.root_kind is not null
begin
    insert or replace into cold_paths (base_name, nar_hash, nar_size, root_kind, root_digest,
        root_size, root_executable, root_target, deriver, ca, sigs, cas_sigs, refs, ultimate,
        died_at)
    values (old.base_name, old.nar_hash, old.nar_size, old.root_kind, old.root_digest,
        old.root_size, old.root_executable, old.root_target, old.deriver, old.ca, old.sigs,
        (select group_concat(sig, ' ') from path_cas_sigs where path_id = old.id),
        (select group_concat(n, ' ') from (
            select b.base_name as n from refs r join paths b on b.id = r.reference
            where r.referrer = old.id
            union
            select reference from cold_pending_refs where referrer = old.base_name)),
        old.ultimate, cast(strftime('%s', 'now') as integer));
    delete from cold_pending_refs where referrer = old.base_name;
end;

-- A registered path is never cold.
create trigger cold_paths_on_register after insert on paths
begin
    delete from cold_paths where base_name = new.base_name;
end;
"#;

/// ekabuild-store's migrations; pass them in
/// [`DbOptions::migrations`](ekabuild_db::DbOptions::migrations).
pub const STORE_MIGRATIONS: &[Migration] = &[
    Migration {
        domain: STORE_DOMAIN,
        version: 1,
        name: "object-index",
        step: MigrationStep::Sql(STORE_SCHEMA_V1),
    },
    Migration {
        domain: STORE_DOMAIN,
        version: 2,
        name: "cas-dead-roots",
        step: MigrationStep::Sql(STORE_SCHEMA_V2),
    },
    Migration {
        domain: STORE_DOMAIN,
        version: 3,
        name: "cold-tier",
        step: MigrationStep::Sql(STORE_SCHEMA_V3),
    },
    Migration {
        domain: STORE_DOMAIN,
        version: 4,
        name: "inventory-journal",
        step: MigrationStep::Sql(crate::inventory::STORE_SCHEMA_V4),
    },
    Migration {
        domain: STORE_DOMAIN,
        version: 5,
        name: "chunk-samples",
        step: MigrationStep::Sql(crate::samples::SAMPLES_SCHEMA),
    },
    Migration {
        domain: STORE_DOMAIN,
        version: 6,
        name: "build-history",
        step: MigrationStep::Sql(crate::history::HISTORY_SCHEMA),
    },
    Migration {
        domain: STORE_DOMAIN,
        version: 7,
        name: "write-behind",
        step: MigrationStep::Sql(crate::writebehind::WRITE_BEHIND_SCHEMA),
    },
    Migration {
        domain: STORE_DOMAIN,
        version: 8,
        name: "root-hashes",
        step: MigrationStep::Sql(crate::root_hash_db::ROOT_HASHES_SCHEMA),
    },
    Migration {
        domain: STORE_DOMAIN,
        version: 9,
        name: "provenance",
        step: MigrationStep::Sql(crate::provenance::PROVENANCE_SCHEMA),
    },
    Migration {
        domain: STORE_DOMAIN,
        version: 10,
        name: "build-history-memory",
        step: MigrationStep::Sql(crate::history::HISTORY_MEMORY_SCHEMA),
    },
];

/// Inserts object rows on `conn` (insert-or-ignore), e.g. inside a write
/// batch together with path rows.
pub(crate) fn insert_object_rows(
    conn: &Connection,
    entries: &[ObjectEntry],
) -> Result<(), DbError> {
    use std::fmt::Write as _;
    // Set-based, a few thousand rows per statement, not one statement per
    // row. The sampling triggers on `objects` (`crate::samples`) give every
    // insert a statement journal, and inside the writer's per-batch
    // savepoint that sub-journal holds every page the batch changed so
    // far: closing each statement truncates the in-memory sub-journal by
    // walking it from the start, so row-by-row inserts were quadratic in
    // the batch (M7 WP11: 45% of the daemon's CPU, all on the DB writer
    // thread, when substituting a 420k-object closure).
    const ROWS: usize = 4096;
    let mut stmt = conn.prepare_cached(
        "insert or ignore into objects (digest, kind, pack, offset, codec, raw_len, stored_len) \
         select unhex(value ->> 0), value ->> 1, value ->> 2, value ->> 3, value ->> 4, \
                value ->> 5, value ->> 6 \
         from json_each(?1)",
    )?;
    let mut json = String::new();
    for batch in entries.chunks(ROWS) {
        json.clear();
        json.push('[');
        for (i, e) in batch.iter().enumerate() {
            let offset = i64::try_from(e.location.offset).map_err(|_| DbError::Corrupt {
                table: "objects",
                key: e.digest.to_string(),
                reason: "offset out of range".into(),
            })?;
            if i > 0 {
                json.push(',');
            }
            // Writing to a String cannot fail.
            let _ = write!(
                json,
                "[\"{}\",{},{},{},{},{},{}]",
                e.digest.to_hex(),
                e.kind as u8,
                e.location.pack,
                offset,
                e.location.codec as u8,
                e.location.raw_len,
                e.location.stored_len,
            );
        }
        json.push(']');
        stmt.execute(params![json])?;
    }
    Ok(())
}

/// Moves object rows to new locations (compaction): each `(old, new)`
/// pair updates the row of `old`'s key if it is still at `old`'s location.
pub(crate) fn move_object_rows(
    conn: &Connection,
    moves: &[(ObjectEntry, ObjectLocation)],
) -> Result<(), DbError> {
    let mut stmt = conn.prepare_cached(
        "update objects set pack = ?3, offset = ?4 \
         where digest = ?1 and kind = ?2 and pack = ?5 and offset = ?6",
    )?;
    for (old, new) in moves {
        let off = |o: u64| {
            i64::try_from(o).map_err(|_| DbError::Corrupt {
                table: "objects",
                key: old.digest.to_string(),
                reason: "offset out of range".into(),
            })
        };
        stmt.execute(params![
            &old.digest.as_bytes()[..],
            old.kind as u8,
            new.pack,
            off(new.offset)?,
            old.location.pack,
            off(old.location.offset)?,
        ])?;
    }
    Ok(())
}

/// Deletes object rows (compaction), each only if it is still at the
/// given location.
pub(crate) fn delete_object_rows(
    conn: &Connection,
    entries: &[ObjectEntry],
) -> Result<(), DbError> {
    let mut stmt = conn.prepare_cached(
        "delete from objects where digest = ?1 and kind = ?2 and pack = ?3 and offset = ?4",
    )?;
    for e in entries {
        let offset = i64::try_from(e.location.offset).map_err(|_| DbError::Corrupt {
            table: "objects",
            key: e.digest.to_string(),
            reason: "offset out of range".into(),
        })?;
        stmt.execute(params![
            &e.digest.as_bytes()[..],
            e.kind as u8,
            e.location.pack,
            offset
        ])?;
    }
    Ok(())
}

fn lookup_on(conn: &Connection, key: &ObjectKey) -> Result<Option<ObjectLocation>, DbError> {
    let row: Option<(i64, i64, i64, i64, i64)> = conn
        .prepare_cached(
            "select pack, offset, codec, raw_len, stored_len from objects \
             where digest = ?1 and kind = ?2",
        )?
        .query_row(params![&key.digest.as_bytes()[..], key.kind as u8], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?))
        })
        .optional()?;
    let Some((pack, offset, codec, raw_len, stored_len)) = row else {
        return Ok(None);
    };
    let bad = |what: &str| DbError::Corrupt {
        table: "objects",
        key: key.digest.to_string(),
        reason: format!("{what} out of range"),
    };
    Ok(Some(ObjectLocation {
        pack: u32::try_from(pack).map_err(|_| bad("pack"))?,
        offset: u64::try_from(offset).map_err(|_| bad("offset"))?,
        codec: u8::try_from(codec)
            .ok()
            .and_then(Codec::from_u8)
            .ok_or_else(|| bad("codec"))?,
        raw_len: u32::try_from(raw_len).map_err(|_| bad("raw_len"))?,
        stored_len: u32::try_from(stored_len).map_err(|_| bad("stored_len"))?,
    }))
}

/// Every object row, in key order (for the checker).
pub(crate) fn all_objects(conn: &Connection) -> Result<Vec<ObjectEntry>, DbError> {
    let mut stmt = conn.prepare(
        "select digest, kind, pack, offset, codec, raw_len, stored_len from objects \
         order by pack, offset",
    )?;
    let mut rows = stmt.query([])?;
    let mut out = Vec::new();
    while let Some(r) = rows.next()? {
        let digest: Vec<u8> = r.get(0)?;
        let kind: u8 = r.get(1)?;
        let key = Digest::try_from(&digest[..]).map_err(|e| DbError::Corrupt {
            table: "objects",
            key: format!("{digest:02x?}"),
            reason: e.to_string(),
        })?;
        let bad = |what: &str| DbError::Corrupt {
            table: "objects",
            key: key.to_string(),
            reason: format!("bad {what}"),
        };
        let kind = ObjectKind::from_u8(kind).ok_or_else(|| bad("kind"))?;
        let codec = Codec::from_u8(r.get(4)?).ok_or_else(|| bad("codec"))?;
        let offset: i64 = r.get(3)?;
        out.push(ObjectEntry {
            kind,
            digest: key,
            location: ObjectLocation {
                pack: r.get(2)?,
                offset: u64::try_from(offset).map_err(|_| bad("offset"))?,
                codec,
                raw_len: r.get(5)?,
                stored_len: r.get(6)?,
            },
        });
    }
    Ok(out)
}

/// A recorded ingest failure (table `ingest_failures`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IngestFailureRecord {
    /// Store path base name.
    pub base_name: String,
    /// Expected narHash digest (SHA-256), if known.
    pub expected_hash: Option<Vec<u8>>,
    /// Expected narSize, if known.
    pub expected_size: Option<u64>,
    /// Actual narHash digest, if hashing finished.
    pub actual_hash: Option<Vec<u8>>,
    /// Actual narSize, if hashing finished.
    pub actual_size: Option<u64>,
    /// Human-readable reason.
    pub reason: String,
    /// Unix seconds of the attempt.
    pub time: i64,
}

pub(crate) fn record_failure(conn: &Connection, f: &IngestFailureRecord) -> Result<(), DbError> {
    conn.prepare_cached(
        "insert into ingest_failures (base_name, expected_hash, expected_size, actual_hash, \
         actual_size, reason, time) values (?1, ?2, ?3, ?4, ?5, ?6, ?7) \
         on conflict(base_name) do update set expected_hash = excluded.expected_hash, \
         expected_size = excluded.expected_size, actual_hash = excluded.actual_hash, \
         actual_size = excluded.actual_size, reason = excluded.reason, time = excluded.time",
    )?
    .execute(params![
        f.base_name,
        f.expected_hash,
        f.expected_size.map(|s| s as i64),
        f.actual_hash,
        f.actual_size.map(|s| s as i64),
        f.reason,
        f.time
    ])?;
    Ok(())
}

pub(crate) fn clear_failure(conn: &Connection, base_name: &str) -> Result<(), DbError> {
    conn.prepare_cached("delete from ingest_failures where base_name = ?1")?
        .execute([base_name])?;
    Ok(())
}

pub(crate) fn list_failures(conn: &Connection) -> Result<Vec<IngestFailureRecord>, DbError> {
    let mut stmt = conn.prepare(
        "select base_name, expected_hash, expected_size, actual_hash, actual_size, reason, time \
         from ingest_failures order by base_name",
    )?;
    let rows = stmt.query_map([], |r| {
        Ok(IngestFailureRecord {
            base_name: r.get(0)?,
            expected_hash: r.get(1)?,
            expected_size: r.get::<_, Option<i64>>(2)?.map(|s| s as u64),
            actual_hash: r.get(3)?,
            actual_size: r.get::<_, Option<i64>>(4)?.map(|s| s as u64),
            reason: r.get(5)?,
            time: r.get(6)?,
        })
    })?;
    Ok(rows.collect::<Result<_, _>>()?)
}

/// [`ObjectIndex`] over the `objects` table: lookups on the reader pool,
/// inserts as one write batch on the writer thread.
///
/// [`Store`](crate::Store) does not use [`insert_batch`](ObjectIndex::insert_batch)
/// on the ingest path: it commits object rows and path rows in a single
/// batch instead (see [`Store::add_nar`](crate::Store::add_nar)).
#[derive(Debug, Clone)]
pub struct SqliteIndex {
    db: Arc<Db>,
    durability: Durability,
}

impl SqliteIndex {
    /// An index on `db`, which must have been opened with
    /// [`STORE_MIGRATIONS`]. Inserts use `durability`.
    pub fn new(db: Arc<Db>, durability: Durability) -> Self {
        Self { db, durability }
    }

    /// The underlying DB.
    pub fn db(&self) -> &Arc<Db> {
        &self.db
    }

    /// Number of indexed objects.
    pub fn len(&self) -> Result<u64, IndexError> {
        self.db
            .read(|r| {
                let n: i64 = r
                    .conn()
                    .query_row("select count(*) from objects", [], |row| row.get(0))?;
                Ok(n as u64)
            })
            .map_err(IndexError::new)
    }

    /// Whether the index is empty.
    pub fn is_empty(&self) -> Result<bool, IndexError> {
        Ok(self.len()? == 0)
    }
}

impl ObjectIndex for SqliteIndex {
    fn lookup_batch(&self, keys: &[ObjectKey]) -> Result<Vec<Option<ObjectLocation>>, IndexError> {
        self.db
            .read(|r| keys.iter().map(|k| lookup_on(r.conn(), k)).collect())
            .map_err(IndexError::new)
    }

    fn insert_batch(&self, entries: &[ObjectEntry]) -> Result<(), IndexError> {
        if entries.is_empty() {
            return Ok(());
        }
        let entries = entries.to_vec();
        self.db
            .write(self.durability, move |t| {
                insert_object_rows(t.conn(), &entries)
            })
            .map_err(IndexError::new)
    }

    /// A `synchronous=FULL` group commit ([`Durability::Durable`]): it
    /// syncs the WAL, so every earlier (relaxed) commit is durable too.
    fn insert_batch_durable(&self, entries: &[ObjectEntry]) -> Result<(), IndexError> {
        if entries.is_empty() {
            return self.sync_durable();
        }
        let entries = entries.to_vec();
        self.db
            .write(Durability::Durable, move |t| {
                insert_object_rows(t.conn(), &entries)
            })
            .map_err(IndexError::new)
    }

    /// A transaction that writes nothing syncs nothing, so this
    /// checkpoints instead: SQLite syncs the WAL before copying it into
    /// the database file and syncs that file after
    /// ([`Db::checkpoint`]). Only needed when a durable commit has no
    /// rows of its own (every object was committed already, perhaps
    /// relaxed).
    fn sync_durable(&self) -> Result<(), IndexError> {
        self.db.checkpoint().map_err(IndexError::new)
    }
}
