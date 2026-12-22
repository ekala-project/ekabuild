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

/// ekabuild-store's migrations; pass them in
/// [`DbOptions::migrations`](ekabuild_db::DbOptions::migrations).
pub const STORE_MIGRATIONS: &[Migration] = &[Migration {
    domain: STORE_DOMAIN,
    version: 1,
    name: "object-index",
    step: MigrationStep::Sql(STORE_SCHEMA_V1),
}];

/// Inserts object rows on `conn` (insert-or-ignore), e.g. inside a write
/// batch together with path rows.
pub(crate) fn insert_object_rows(
    conn: &Connection,
    entries: &[ObjectEntry],
) -> Result<(), DbError> {
    let mut stmt = conn.prepare_cached(
        "insert or ignore into objects (digest, kind, pack, offset, codec, raw_len, stored_len) \
         values (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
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
            offset,
            e.location.codec as u8,
            e.location.raw_len,
            e.location.stored_len,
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
}
