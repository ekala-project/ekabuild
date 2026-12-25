//! The push journal (`docs/m4-design.md` §4.2 step 2): for one static
//! target, every object already uploaded and where (`pack`, `offset`,
//! `record_len`). Rows are written only after their pack is durably in
//! the cache, so a killed push resumes without re-uploading them. A row is
//! only a hint: it is used only while its pack still exists in the cache.
//!
//! Location: `$XDG_CACHE_HOME/ekabuild/push/<cache-id>.sqlite` (default
//! `~/.cache`), with `<cache-id>` the BLAKE3 of the target URL.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use ekacas::pack::ObjectKind;
use ekacas::{Digest, Location};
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
}
