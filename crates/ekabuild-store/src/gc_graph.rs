//! The whole path graph in one read, for the GC's in-memory mark
//! (`ekabuild_gc::mark`, Decision 42 (j)): one scan of `paths` and one of
//! `refs` instead of a query per path.

use ekabuild_core::StorePath;

use crate::error::StoreError;
use crate::store::Store;

/// Every registered path (cas-only and pending rows included), as
/// parallel vectors.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GcGraphRows {
    pub paths: Vec<StorePath>,
    /// Materialised (valid).
    pub valid: Vec<bool>,
    pub deriver: Vec<Option<StorePath>>,
    /// `(referrer, reference)` indices into `paths`.
    pub refs: Vec<(u32, u32)>,
    /// NAR size of each path.
    pub nar_size: Vec<u64>,
    /// Registration time of each path (unix seconds).
    pub registration_time: Vec<u64>,
    /// Whether each path's content is in the CAS (it has a root node).
    pub cas_content: Vec<bool>,
}

impl Store {
    /// Read [`GcGraphRows`] in one read transaction.
    pub fn gc_graph(&self) -> Result<GcGraphRows, StoreError> {
        Ok(self.db().read(|r| {
            let conn = r.conn();
            let mut out = GcGraphRows::default();
            let mut ids = std::collections::HashMap::new();
            let mut stmt = conn.prepare(
                "select id, base_name, state, deriver, nar_size, registration_time, \
                 root_kind is not null from paths",
            )?;
            let mut rows = stmt.query([])?;
            while let Some(row) = rows.next()? {
                let id: i64 = row.get(0)?;
                let base: String = row.get(1)?;
                // A malformed name cannot be a path of the store dir.
                let Ok(path) = StorePath::from_base_name(&base) else {
                    continue;
                };
                let state: i64 = row.get(2)?;
                let deriver: Option<String> = row.get(3)?;
                let nar_size: i64 = row.get(4)?;
                let reg: i64 = row.get(5)?;
                let cas: bool = row.get(6)?;
                let i =
                    u32::try_from(out.paths.len()).map_err(|_| ekabuild_db::DbError::Corrupt {
                        table: "paths",
                        key: base.clone(),
                        reason: "more than 2^32 paths".to_owned(),
                    })?;
                ids.insert(id, i);
                out.paths.push(path);
                out.valid.push(state == 1);
                out.deriver
                    .push(deriver.and_then(|d| StorePath::from_base_name(&d).ok()));
                out.nar_size.push(u64::try_from(nar_size).unwrap_or(0));
                out.registration_time.push(u64::try_from(reg).unwrap_or(0));
                out.cas_content.push(cas);
            }
            let mut stmt = conn.prepare("select referrer, reference from refs")?;
            let mut rows = stmt.query([])?;
            while let Some(row) = rows.next()? {
                let (a, b): (i64, i64) = (row.get(0)?, row.get(1)?);
                if let (Some(&a), Some(&b)) = (ids.get(&a), ids.get(&b)) {
                    out.refs.push((a, b));
                }
            }
            Ok(out)
        })?)
    }
}
