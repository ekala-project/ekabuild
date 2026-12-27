//! The push journal (`docs/m4-design.md` §4.2 step 2): for one static
//! target, every object already uploaded and where (`pack`, `offset`,
//! `record_len`). Rows are written only after their pack is durably in
//! the cache, so a killed push resumes without re-uploading them. A row is
//! only a hint: it is used only while its pack still exists in the cache.
//!
//! Location: `$XDG_CACHE_HOME/ekabuild/push/<cache-id>.sqlite` (default
//! `~/.cache`), with `<cache-id>` the BLAKE3 of the target URL.
//!
//! **Deltas** (M7c WP10, concern 160 (b)): every `(target, base)` pair a
//! push computed, at which zstd level, and its outcome: rejected (with the
//! record's length, so a rerun with the same level skips it), computed
//! (the record itself, kept until it is published), or published (its
//! location). A killed push therefore recomputes no delta it finished:
//! the deltas of a level-19 push are most of its CPU (concern 159).

use std::path::{Path, PathBuf};
use std::sync::Arc;

use ekacas::pack::ObjectKind;
use ekacas::{BlobDigest, Digest, Location};
use rusqlite::{Connection, OptionalExtension, params};

use crate::error::{Error, Result};

#[derive(Debug)]
pub(crate) struct Journal {
    conn: Connection,
}

/// The journal file for target `url`.
pub(crate) fn default_path(url: &str) -> Result<PathBuf> {
    let base = match std::env::var_os("XDG_CACHE_HOME").filter(|v| !v.is_empty()) {
        Some(d) => PathBuf::from(d),
        None => std::env::var_os("HOME")
            .filter(|v| !v.is_empty())
            .map(|h| PathBuf::from(h).join(".cache"))
            .ok_or_else(|| Error::new("neither XDG_CACHE_HOME nor HOME is set"))?,
    };
    let id = blake3::hash(url.as_bytes()).to_hex();
    Ok(base
        .join("ekabuild/push")
        .join(format!("{}.sqlite", &id[..32])))
}

impl Journal {
    pub(crate) fn open(path: &Path) -> Result<Self> {
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir)?;
        }
        let conn = Connection::open(path)?;
        conn.execute_batch(
            "pragma journal_mode = wal;
             pragma synchronous = normal;
             create table if not exists objects (
                 kind integer not null,
                 digest blob not null,
                 pack text not null,
                 offset integer not null,
                 record_len integer not null,
                 primary key (kind, digest)
             ) without rowid;
             create table if not exists deltas (
                 target blob not null,
                 base blob not null,
                 level integer not null,
                 record_len integer not null,
                 record blob,
                 pack text,
                 offset integer,
                 primary key (target, base)
             ) without rowid;",
        )?;
        Ok(Self { conn })
    }

    /// Where `(kind, digest)` was uploaded, if it was.
    pub(crate) fn lookup(&self, kind: ObjectKind, digest: &Digest) -> Result<Option<Location>> {
        let row = self
            .conn
            .prepare_cached(
                "select pack, offset, record_len from objects where kind = ?1 and digest = ?2",
            )?
            .query_row(params![kind as u8, digest.as_bytes()], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, i64>(1)?,
                    r.get::<_, i64>(2)?,
                ))
            })
            .optional()?;
        let Some((pack, offset, len)) = row else {
            return Ok(None);
        };
        match (u64::try_from(offset), u32::try_from(len)) {
            (Ok(offset), Ok(record_len)) => Ok(Some(Location {
                pack: Arc::from(pack),
                offset,
                record_len,
            })),
            _ => Ok(None),
        }
    }

    /// Records the objects of one uploaded pack.
    pub(crate) fn record(&mut self, rows: &[(ObjectKind, Digest, Location)]) -> Result<()> {
        let tx = self.conn.transaction()?;
        {
            let mut st = tx.prepare_cached(
                "insert or replace into objects (kind, digest, pack, offset, record_len)
                 values (?1, ?2, ?3, ?4, ?5)",
            )?;
            for (kind, digest, loc) in rows {
                let offset = i64::try_from(loc.offset)
                    .map_err(|_| Error::new("pack offset out of range"))?;
                st.execute(params![
                    *kind as u8,
                    digest.as_bytes(),
                    &*loc.pack,
                    offset,
                    i64::from(loc.record_len)
                ])?;
            }
        }
        tx.commit()?;
        Ok(())
    }

    /// What the journal knows of delta `(target, base)` at zstd `level`.
    pub(crate) fn delta(
        &self,
        target: &BlobDigest,
        base: &BlobDigest,
        level: i32,
    ) -> Result<Option<DeltaRow>> {
        let row = self
            .conn
            .prepare_cached(
                "select level, record_len, record, pack, offset from deltas
                 where target = ?1 and base = ?2",
            )?
            .query_row(params![target.as_bytes(), base.as_bytes()], |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    r.get::<_, i64>(1)?,
                    r.get::<_, Option<Vec<u8>>>(2)?,
                    r.get::<_, Option<String>>(3)?,
                    r.get::<_, Option<i64>>(4)?,
                ))
            })
            .optional()?;
        let Some((lvl, len, record, pack, offset)) = row else {
            return Ok(None);
        };
        let Ok(record_len) = u32::try_from(len) else {
            return Ok(None);
        };
        Ok(match (pack, offset, record) {
            (Some(pack), Some(offset), _) => u64::try_from(offset).ok().map(|offset| {
                DeltaRow::Published(Location {
                    pack: Arc::from(pack),
                    offset,
                    record_len,
                })
            }),
            (_, _, Some(record)) if record.len() == record_len as usize => {
                Some(DeltaRow::Computed(record))
            }
            _ if lvl == i64::from(level) => Some(DeltaRow::Rejected { record_len }),
            _ => None,
        })
    }

    /// Records the outcome of computing delta `(target, base)`: its record
    /// if it is to be published, else only its length.
    pub(crate) fn delta_computed(
        &self,
        target: &BlobDigest,
        base: &BlobDigest,
        level: i32,
        record: &[u8],
        keep: bool,
    ) -> Result<()> {
        self.conn
            .prepare_cached(
                "insert or replace into deltas (target, base, level, record_len, record, pack, offset)
                 values (?1, ?2, ?3, ?4, ?5, null, null)",
            )?
            .execute(params![
                target.as_bytes(),
                base.as_bytes(),
                level,
                record.len() as i64,
                keep.then_some(record)
            ])?;
        Ok(())
    }

    /// Records where the deltas of one uploaded delta pack are; their
    /// records are dropped from the journal.
    pub(crate) fn deltas_published(
        &mut self,
        rows: &[(BlobDigest, BlobDigest, Location)],
    ) -> Result<()> {
        let tx = self.conn.transaction()?;
        {
            let mut st = tx.prepare_cached(
                "update deltas set record = null, pack = ?3, offset = ?4, record_len = ?5
                 where target = ?1 and base = ?2",
            )?;
            for (target, base, loc) in rows {
                let offset = i64::try_from(loc.offset)
                    .map_err(|_| Error::new("pack offset out of range"))?;
                st.execute(params![
                    target.as_bytes(),
                    base.as_bytes(),
                    &*loc.pack,
                    offset,
                    i64::from(loc.record_len)
                ])?;
            }
        }
        tx.commit()?;
        Ok(())
    }
}

/// A journaled delta ([`Journal::delta`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum DeltaRow {
    /// Computed at the same level and not worth publishing.
    Rejected { record_len: u32 },
    /// Computed, not yet published: the record.
    Computed(Vec<u8>),
    /// Published at this location (if its pack is still there).
    Published(Location),
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn delta_rows() {
        let dir = tempfile::tempdir().unwrap();
        let mut j = Journal::open(&dir.path().join("j.sqlite")).unwrap();
        let (t, b, b2) = (
            BlobDigest::of(b"t"),
            BlobDigest::of(b"b"),
            BlobDigest::of(b"b2"),
        );
        assert_eq!(j.delta(&t, &b, 19).unwrap(), None);
        j.delta_computed(&t, &b, 19, b"record", true).unwrap();
        j.delta_computed(&t, &b2, 19, b"big record", false).unwrap();
        assert_eq!(
            j.delta(&t, &b, 19).unwrap(),
            Some(DeltaRow::Computed(b"record".to_vec()))
        );
        assert_eq!(
            j.delta(&t, &b2, 19).unwrap(),
            Some(DeltaRow::Rejected { record_len: 10 })
        );
        // A rejection at another level is recomputed.
        assert_eq!(j.delta(&t, &b2, 3).unwrap(), None);
        let loc = Location {
            pack: Arc::from("cas/v1/p/x.ekbp"),
            offset: 16,
            record_len: 52,
        };
        j.deltas_published(&[(t, b, loc.clone())]).unwrap();
        assert_eq!(j.delta(&t, &b, 3).unwrap(), Some(DeltaRow::Published(loc)));
    }
}
