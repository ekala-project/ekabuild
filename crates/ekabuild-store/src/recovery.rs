//! Open-time consistency check of the object index against the packs.
//!
//! The ordering contract (pack bytes fdatasynced before index rows are
//! committed) means that after a crash or power loss every index row points
//! at durable pack bytes. If storage loses synced data anyway (a lying disk,
//! a restored backup of the DB without its packs, a truncated pack), some
//! rows point past the end of their pack. [`recover_on_open`] repairs that,
//! so the invariants hold again:
//!
//! 1. For each pack, the end of the furthest indexed record is compared
//!    with the file length (one aggregate query, no pack reads). A missing
//!    pack counts as length 0.
//! 2. Rows whose record does not fit are **dropped** from the index.
//! 3. Only if rows were dropped: every path with a root node is walked
//!    (directories and blob indexes are read verified; chunks are only
//!    looked up) and every path that needs a dropped object is **reset to
//!    "registered, no content"**: root node cleared, state cas-only (a
//!    materialised path is demoted, so no path stays valid without its
//!    objects), and an `ingest_failures` row says why. Such paths are
//!    re-ingestable: [`Store::add_nar`](crate::Store::add_nar) or
//!    [`Store::import_from_nix`](crate::Store::import_from_nix) fill them
//!    again, and a tree already on disk is adopted by the next
//!    materialisation after re-hashing.
//!
//! The repair runs as one durable DB batch. Records that are present but
//! corrupt are not detected here (that needs reading every record); reads
//! verify every record and fail cleanly, and the checker reports them.

use std::collections::{HashMap, HashSet};

use ekabuild_core::StorePath;
use ekabuild_db::{Db, Durability, PathState};
use ekacas::chunking::is_chunked;
use ekacas::{BlobDigest, Node};
use parking_lot::Mutex;
use rayon::prelude::*;
use rusqlite::params;

use crate::error::StoreError;
use crate::index_db::{IngestFailureRecord, record_failure};
use crate::objects::{ObjectKey, ObjectKind, ObjectStore, RECORD_HEADER_LEN, list_packs};
use crate::store::node_from_root;

/// What [`recover_on_open`] found and repaired.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RecoveryReport {
    /// Packs on disk.
    pub packs: usize,
    /// Packs some index rows point past the end of (or that are missing).
    pub short_packs: Vec<u32>,
    /// Index rows dropped.
    pub rows_dropped: u64,
    /// Paths reset to "registered, no content".
    pub paths_reset: Vec<StorePath>,
    /// Time the check (and repair) took.
    pub elapsed: std::time::Duration,
}

impl RecoveryReport {
    /// Whether anything was repaired.
    pub fn repaired(&self) -> bool {
        self.rows_dropped > 0
    }
}

/// See the [module docs](self).
pub(crate) fn recover_on_open(
    db: &Db,
    objects: &ObjectStore,
) -> Result<RecoveryReport, StoreError> {
    let start = std::time::Instant::now();
    let mut report = RecoveryReport::default();
    let mut lens: HashMap<u32, u64> = HashMap::new();
    for (id, path) in list_packs(objects.packs_dir())? {
        let len = std::fs::metadata(&path)
            .map_err(StoreError::io("stat", &path))?
            .len();
        lens.insert(id, len);
    }
    report.packs = lens.len();
    let check_len = (RECORD_HEADER_LEN + crate::objects::CHECK_LEN) as i64;
    let ends: Vec<(u32, i64)> = db.read(|r| {
        let mut stmt = r.conn().prepare(
            "select pack, max(offset + stored_len + case kind when 3 then ?1 else ?2 end) \
             from objects group by pack",
        )?;
        let rows = stmt.query_map(params![check_len, RECORD_HEADER_LEN as i64], |row| {
            Ok((row.get(0)?, row.get(1)?))
        })?;
        Ok(rows.collect::<Result<Vec<_>, _>>()?)
    })?;
    let short: Vec<(u32, i64)> = ends
        .into_iter()
        .filter_map(|(pack, end)| {
            let len = lens.get(&pack).copied().unwrap_or(0);
            (end > len as i64).then_some((pack, len as i64))
        })
        .collect();
    if short.is_empty() {
        report.elapsed = start.elapsed();
        return Ok(report);
    }
    report.short_packs = short.iter().map(|(p, _)| *p).collect();

    // Drop the rows that do not fit, in one durable batch.
    let dropped = db.write(Durability::Durable, move |t| {
        let mut n = 0u64;
        for (pack, len) in &short {
            n += t.conn().execute(
                "delete from objects where pack = ?1 and \
                 offset + stored_len + case kind when 3 then ?2 else ?3 end > ?4",
                params![pack, check_len, RECORD_HEADER_LEN as i64, len],
            )? as u64;
        }
        Ok(n)
    })?;
    report.rows_dropped = dropped;

    // Find the paths that lost objects.
    let names: Vec<String> = db.read(|r| {
        let mut stmt = r
            .conn()
            .prepare("select base_name from paths where root_kind is not null")?;
        let rows = stmt.query_map([], |row| row.get::<_, String>(0))?;
        Ok(rows.collect::<Result<Vec<_>, _>>()?)
    })?;
    let ok_cache: Mutex<HashSet<ObjectKey>> = Mutex::new(HashSet::new());
    let lost: Mutex<Vec<StorePath>> = Mutex::new(Vec::new());
    let errors: Mutex<Vec<StoreError>> = Mutex::new(Vec::new());
    names.par_iter().with_max_len(1).for_each(|n| {
        let r = (|| -> Result<(), StoreError> {
            let p = StorePath::from_base_name(n)
                .map_err(|e| StoreError::Other(format!("bad base name '{n}' in DB: {e}")))?;
            let Some(rec) = db.path_info(&p)? else {
                return Ok(());
            };
            let Some(root) = &rec.root else {
                return Ok(());
            };
            if !tree_complete(objects, &node_from_root(root)?, &ok_cache) {
                lost.lock().push(p);
            }
            Ok(())
        })();
        if let Err(e) = r {
            errors.lock().push(e);
        }
    });
    if let Some(e) = errors.into_inner().into_iter().next() {
        return Err(e);
    }
    let mut lost = lost.into_inner();
    lost.sort();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64);
    let reset = lost.clone();
    db.write(Durability::Durable, move |t| {
        for p in &reset {
            t.set_root(p, None)?;
            t.set_state(p, PathState::CasOnly)?;
            record_failure(
                t.conn(),
                &IngestFailureRecord {
                    base_name: p.base_name().to_owned(),
                    expected_hash: None,
                    expected_size: None,
                    actual_hash: None,
                    actual_size: None,
                    reason: "recovery: objects lost (index rows pointed past the end of a pack); \
                             content must be re-ingested"
                        .into(),
                    time: now,
                },
            )?;
        }
        Ok(())
    })?;
    report.paths_reset = lost;
    report.elapsed = start.elapsed();
    Ok(report)
}

/// Whether every object below `node` is indexed (directories and blob
/// indexes are also read back verified).
fn tree_complete(objects: &ObjectStore, node: &Node, ok: &Mutex<HashSet<ObjectKey>>) -> bool {
    let present = |kind, digest| {
        let key = ObjectKey { kind, digest };
        if ok.lock().contains(&key) {
            return true;
        }
        let found = objects.index().lookup(&key).is_ok_and(|l| l.is_some());
        if found {
            ok.lock().insert(key);
        }
        found
    };
    match node {
        Node::Symlink { .. } => true,
        Node::File { digest, size, .. } => {
            if !is_chunked(*size) {
                return present(ObjectKind::Chunk, digest.digest());
            }
            let key = ObjectKey {
                kind: ObjectKind::BlobIndex,
                digest: digest.digest(),
            };
            if ok.lock().contains(&key) {
                return true;
            }
            let Ok(index) = objects.get_blob_index(BlobDigest::new(digest.digest())) else {
                return false;
            };
            let complete = index
                .chunks()
                .iter()
                .all(|c| present(ObjectKind::Chunk, c.digest.digest()));
            if complete {
                ok.lock().insert(key);
            }
            complete
        }
        Node::Directory { digest, .. } => {
            let key = ObjectKey {
                kind: ObjectKind::Directory,
                digest: digest.digest(),
            };
            if ok.lock().contains(&key) {
                return true;
            }
            let Ok(dir) = objects.get_directory(*digest) else {
                return false;
            };
            let complete = dir.iter().all(|(_, n)| tree_complete(objects, n, ok));
            if complete {
                ok.lock().insert(key);
            }
            complete
        }
    }
}
