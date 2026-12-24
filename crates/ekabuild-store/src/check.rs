//! The store invariant checker (used after every kill of the crash loop).

use std::path::Path;

use ekabuild_core::StorePath;
use parking_lot::Mutex;
use rayon::prelude::*;

use crate::error::{NarDigest, StoreError};
use crate::fsutil;
use crate::objects::ObjectKind;
use crate::store::Store;
use crate::verify::dump_digest;

/// What [`check_invariants`] examined and found.
#[derive(Debug, Clone, Default)]
pub struct CheckReport {
    /// Output of `PRAGMA integrity_check` (`["ok"]` when healthy).
    pub integrity: Vec<String>,
    /// Paths with a root node whose NAR was re-rendered.
    pub paths_rendered: usize,
    /// Indexed objects read back.
    pub objects_read: usize,
    /// Paths in state materialised that were checked on disk.
    pub materialised_checked: usize,
    /// Entries left in the staging dir after opening the store (must be 0).
    pub staging_leftovers: usize,
    /// Every violated invariant, one line each.
    pub problems: Vec<String>,
}

impl CheckReport {
    /// Whether every invariant holds.
    pub fn is_clean(&self) -> bool {
        self.problems.is_empty()
    }
}

/// Checks the store's invariants:
///
/// 1. the DB passes `PRAGMA integrity_check`;
/// 2. every path with a root node renders a NAR with exactly its
///    registered narHash and narSize;
/// 3. every indexed object reads back verified (blob indexes also decode);
/// 4. every path marked materialised exists under `store_dir` (if given),
///    and its tree hashes to its narHash;
/// 5. the staging dir is empty (it is cleaned when the store is opened, so
///    this checks that cleaning works on whatever a crash left);
/// 6. every reference of a materialised (valid) path is materialised too
///    (the closure invariant, also across batch commits);
/// 7. the cold tier ([`crate::cold`]) never holds a registered path, every
///    cold row with objects has its root in the dead-root journal, and no
///    capture state is left over (`cold_capture`, `cold_pending_refs`).
pub fn check_invariants(
    store: &Store,
    store_dir: Option<&Path>,
) -> Result<CheckReport, StoreError> {
    let mut report = CheckReport::default();
    let problems = Mutex::new(Vec::new());
    let problem = |s: String| problems.lock().push(s);

    report.integrity = store.db().read(|r| {
        let mut stmt = r.conn().prepare("pragma integrity_check")?;
        let rows = stmt.query_map([], |row| row.get::<_, String>(0))?;
        Ok(rows.collect::<Result<Vec<_>, _>>()?)
    })?;
    if report.integrity != ["ok"] {
        problem(format!("integrity_check: {}", report.integrity.join("; ")));
    }

    let with_content = store.paths_with_content()?;
    report.paths_rendered = with_content.len();
    with_content.par_iter().with_max_len(1).for_each(|p| {
        if let Err(e) = check_render(store, p) {
            problem(format!("render {p}: {e}"));
        }
    });

    let objects = store.indexed_objects()?;
    report.objects_read = objects.len();
    objects.par_iter().for_each(|e| {
        let r = match e.kind {
            ObjectKind::BlobIndex => store
                .objects()
                .get_blob_index(ekacas::BlobDigest::new(e.digest))
                .map(drop),
            ObjectKind::Directory => store
                .objects()
                .get_directory(ekacas::DirectoryDigest::new(e.digest))
                .map(drop),
            ObjectKind::Chunk => store.objects().get(e.digest, e.kind).map(drop),
        };
        if let Err(err) = r {
            problem(format!("object {} {}: {err}", e.kind, e.digest));
        }
    });

    let materialised = store.materialised_paths()?;
    if let Some(dir) = store_dir {
        report.materialised_checked = materialised.len();
        materialised.par_iter().with_max_len(1).for_each(|p| {
            let rec = match store.path_record(p) {
                Ok(Some(r)) => r,
                Ok(None) => return,
                Err(e) => return problem(format!("materialised {p}: {e}")),
            };
            if rec.root.is_none() {
                problem(format!("materialised {p} has no root node"));
            }
            let want = NarDigest {
                hash: rec.info.info.nar_hash.clone(),
                size: rec.info.info.nar_size,
            };
            match dump_digest(&dir.join(p.base_name())) {
                Ok(d) if d == want => {}
                Ok(d) => problem(format!("materialised {p}: on disk {d}, registered {want}")),
                Err(e) => problem(format!("materialised {p}: {e}")),
            }
        });
    }

    let valid: std::collections::HashSet<&StorePath> = materialised.iter().collect();
    materialised
        .par_iter()
        .for_each(|p| match store.path_record(p) {
            Ok(Some(rec)) => {
                for r in &rec.info.info.references {
                    if r != p && !valid.contains(r) {
                        problem(format!("materialised {p} refers to invalid {r}"));
                    }
                }
            }
            Ok(None) => {}
            Err(e) => problem(format!("materialised {p}: {e}")),
        });

    let cold: Vec<String> = store.db().read(|r| {
        let q = |sql: &str| -> Result<Vec<String>, ekabuild_db::DbError> {
            let mut stmt = r.conn().prepare(sql)?;
            let rows = stmt.query_map([], |row| row.get(0))?;
            Ok(rows.collect::<Result<Vec<_>, _>>()?)
        };
        let mut out = q("select 'cold path ' || c.base_name || ' is registered' \
             from cold_paths c join paths p on p.base_name = c.base_name")?;
        out.extend(q(
            "select 'cold path ' || c.base_name || ' has no dead-root entry' \
             from cold_paths c where c.root_kind in (0, 1) \
             and not exists (select 1 from cas_dead_roots d \
                 where d.kind = c.root_kind and d.digest = c.root_digest)",
        )?);
        out.extend(q("select 'cold_capture has leftover rows' \
             where exists (select 1 from cold_capture)")?);
        out.extend(q("select 'cold_pending_refs has leftover rows' \
             where exists (select 1 from cold_pending_refs)")?);
        Ok(out)
    })?;
    for p in cold {
        problem(p);
    }

    let leftovers = fsutil::list_dir(store.staging_dir())
        .map_err(StoreError::io("list", store.staging_dir()))?;
    report.staging_leftovers = leftovers.len();
    if !leftovers.is_empty() {
        problem(format!(
            "staging dir has {} leftover entries",
            leftovers.len()
        ));
    }

    report.problems = problems.into_inner();
    report.problems.sort();
    Ok(report)
}

fn check_render(store: &Store, p: &StorePath) -> Result<(), StoreError> {
    let rec = store
        .path_record(p)?
        .ok_or_else(|| StoreError::NotRegistered(p.to_string()))?;
    let got = store.nar_digest(p)?;
    let want = NarDigest {
        hash: rec.info.info.nar_hash,
        size: rec.info.info.nar_size,
    };
    if got != want {
        return Err(StoreError::NarMismatch {
            path: p.base_name().to_owned(),
            expected: want,
            actual: got,
        });
    }
    Ok(())
}
