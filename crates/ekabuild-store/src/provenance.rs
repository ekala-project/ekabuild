//! Determinate Nix's provenance per path (`ekabuild_core::provenance`):
//! unsigned JSON, stored in table `path_provenance` (store migration 9,
//! [`PROVENANCE_SCHEMA`]).
//!
//! Determinate keeps it in a `ValidPaths.provenance` column
//! (`det:src/libstore/local-store.cc:713`, migration `20241024-provenance`).
//! Here it is a side table of `paths`, as the `CASSig`s are
//! ([`crate::manifest::path_cas_sigs_in`]): a row goes with its path
//! (`on delete cascade`), and nothing that answers validity or signatures
//! reads it. A path whose provenance is unknown has no row.
//!
//! A row is written once: [`Store::record_provenance`] keeps an existing
//! row, so a second add or registration of a valid path does not replace
//! where it first came from.

use std::collections::BTreeMap;

use ekabuild_core::StorePath;
use ekabuild_db::{Db, Durability};
use rusqlite::{OptionalExtension, params};

use crate::{Store, StoreError};

/// Store schema v9: one provenance JSON per registered path.
pub(crate) const PROVENANCE_SCHEMA: &str = r#"
create table path_provenance (
    path_id    integer primary key references paths(id) on delete cascade,
    provenance text    not null check (length(provenance) > 0)
);
"#;

/// The provenance of the registered path `path` in `db`, if recorded.
pub fn path_provenance_in(db: &Db, path: &StorePath) -> Result<Option<String>, StoreError> {
    Ok(db.read(|r| {
        Ok(r.conn()
            .prepare_cached(
                "select v.provenance from path_provenance v join paths p on p.id = v.path_id \
                 where p.base_name = ?1",
            )?
            .query_row([path.base_name()], |row| row.get::<_, String>(0))
            .optional()?)
    })?)
}

/// The provenance of each of `paths` that has one, in one read.
pub fn paths_provenance_in(
    db: &Db,
    paths: &[StorePath],
) -> Result<BTreeMap<StorePath, String>, StoreError> {
    Ok(db.read(|r| {
        let mut stmt = r.conn().prepare_cached(
            "select v.provenance from path_provenance v join paths p on p.id = v.path_id \
             where p.base_name = ?1",
        )?;
        let mut out = BTreeMap::new();
        for p in paths {
            if let Some(v) = stmt
                .query_row([p.base_name()], |row| row.get::<_, String>(0))
                .optional()?
            {
                out.insert(p.clone(), v);
            }
        }
        Ok(out)
    })?)
}

impl Store {
    /// The recorded provenance of `path` (`None` if unknown or not
    /// registered).
    pub fn path_provenance(&self, path: &StorePath) -> Result<Option<String>, StoreError> {
        path_provenance_in(self.db(), path)
    }

    /// Records the provenance of registered paths, in one transaction.
    /// A path that already has one keeps it; one that is not registered is
    /// skipped. Returns how many rows were written.
    pub fn record_provenance(&self, entries: &[(StorePath, String)]) -> Result<usize, StoreError> {
        if entries.is_empty() {
            return Ok(0);
        }
        let entries: Vec<(String, String)> = entries
            .iter()
            .filter(|(_, v)| !v.is_empty())
            .map(|(p, v)| (p.base_name().to_owned(), v.clone()))
            .collect();
        Ok(self.db().write(Durability::Relaxed, move |t| {
            let mut stmt = t.conn().prepare_cached(
                "insert or ignore into path_provenance (path_id, provenance) \
                 select id, ?2 from paths where base_name = ?1",
            )?;
            let mut n = 0;
            for (base, v) in &entries {
                n += stmt.execute(params![base, v])?;
            }
            Ok(n)
        })?)
    }
}
