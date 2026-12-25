//! The cold tier (`docs/m4-design.md` §6, Decision 30 D12): paths the
//! garbage collector deleted **by liveness** keep their metadata while
//! compaction retains their objects, so they can be made valid again with
//! no download.
//!
//! - **Filled** by [`delete_paths_to_cold`], the deletion a GC by liveness
//!   (`DeleteDead`, with or without `maxFreed`) uses: the triggers of
//!   ekabuild-store schema v3 copy each deleted valid path's row, its
//!   references and its `CASSig`s into `cold_paths`. Every other deletion
//!   (`DeleteSpecific`, i.e. `nix-store --delete`) stays a plain delete;
//!   its objects are still retained for dedup.
//! - **Pruned** by compaction ([`Store::compact_objects`]) in the same
//!   pass that prunes the dead-root journal, before any object is dropped:
//!   a cold row exists only while its root's objects are retained.
//! - **Never valid.** A cold row is not a registered path: nothing that
//!   answers validity, path info or GC reads `cold_paths`, nothing in the
//!   store dir changes, and registering the path again removes its row.
//! - **Re-materialised** only on request, through [`Store::adopt_cold`]
//!   ([`Store::adopt_trees`]: references first, the narHash re-verified,
//!   which catches CAS rot). The daemon offers cold paths as substitutable
//!   (with `downloadSize = 0`) only to clients with `substitute = true`;
//!   no signature is checked, since each path was valid in this store.

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::path::Path;

use ekabuild_core::{
    ContentAddress, Hash, HashAlgo, StorePath, UnkeyedValidPathInfo, ValidPathInfo,
};
use ekabuild_db::{DbError, Durability, RootNode, WriteTx};
use ekacas::Node;
use rusqlite::{OptionalExtension, Row};

use crate::adopt::{AdoptFailure, AdoptPath, AdoptReport};
use crate::error::StoreError;
use crate::store::{Store, node_from_root};

/// A path in the cold tier ([`Store::cold_path`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ColdPath {
    /// Its metadata as it was when it was deleted (`registration_time` is
    /// 0: a re-materialisation registers it anew).
    pub info: ValidPathInfo,
    /// The root node of its tree in the CAS.
    pub root: Node,
    /// Its `CASSig`s.
    pub cas_sigs: BTreeSet<ekacas::Signature>,
    /// When it was deleted (unix seconds).
    pub died_at: i64,
}

impl ColdPath {
    /// The [`AdoptPath`] that re-materialises it (no derivation outputs:
    /// the caller adds them for a `.drv`).
    pub fn adopt_path(&self) -> AdoptPath {
        AdoptPath {
            info: self.info.clone(),
            root: self.root.clone(),
            cas_sigs: self.cas_sigs.clone(),
            drv_outputs: BTreeMap::new(),
        }
    }
}

/// [`WriteTx::delete_paths`] for a garbage collection **by liveness**: as
/// it, and every deleted path that was valid with content goes to the cold
/// tier (the trigger split of schema v3). Use the plain `delete_paths` for
/// `DeleteSpecific` and everything else.
pub fn delete_paths_to_cold(t: &WriteTx<'_>, paths: &[StorePath]) -> Result<u64, DbError> {
    let conn = t.conn();
    conn.execute("insert or ignore into cold_capture (id) values (1)", [])?;
    let deleted = t.delete_paths(paths);
    // Off again even if the delete failed and the caller goes on.
    let off = conn.execute_batch("delete from cold_pending_refs; delete from cold_capture;");
    let n = deleted?;
    off?;
    Ok(n)
}

const COLD_COLS: &str = "base_name, nar_hash, nar_size, root_kind, root_digest, root_size, \
     root_executable, root_target, deriver, ca, sigs, cas_sigs, refs, ultimate, died_at";

fn bad(base: &str, what: impl std::fmt::Display) -> StoreError {
    StoreError::Other(format!("bad cold_paths row '{base}': {what}"))
}

/// The raw columns of one `cold_paths` row.
struct ColdRow {
    base: String,
    nar_hash: Vec<u8>,
    nar_size: i64,
    kind: i64,
    digest: Option<Vec<u8>>,
    size: Option<i64>,
    exec: Option<i64>,
    target: Option<Vec<u8>>,
    deriver: Option<String>,
    ca: Option<String>,
    sigs: Option<String>,
    cas_sigs: Option<String>,
    refs: Option<String>,
    ultimate: i64,
    died_at: i64,
}

fn cold_row(r: &Row<'_>) -> rusqlite::Result<ColdRow> {
    Ok(ColdRow {
        base: r.get(0)?,
        nar_hash: r.get(1)?,
        nar_size: r.get(2)?,
        kind: r.get(3)?,
        digest: r.get(4)?,
        size: r.get(5)?,
        exec: r.get(6)?,
        target: r.get(7)?,
        deriver: r.get(8)?,
        ca: r.get(9)?,
        sigs: r.get(10)?,
        cas_sigs: r.get(11)?,
        refs: r.get(12)?,
        ultimate: r.get(13)?,
        died_at: r.get(14)?,
    })
}

impl ColdRow {
    fn parse(self) -> Result<ColdPath, StoreError> {
        let b = self.base.as_str();
        let path = StorePath::from_base_name(b).map_err(|e| bad(b, e))?;
        let nar_hash = Hash::from_digest(HashAlgo::Sha256, &self.nar_hash)
            .ok_or_else(|| bad(b, "nar_hash"))?;
        let digest = || -> Result<[u8; 32], StoreError> {
            self.digest
                .as_deref()
                .and_then(|d| <[u8; 32]>::try_from(d).ok())
                .ok_or_else(|| bad(b, "root_digest"))
        };
        let size = u64::try_from(self.size.unwrap_or(0)).map_err(|_| bad(b, "root_size"))?;
        let root = match self.kind {
            0 => RootNode::File {
                digest: digest()?,
                size,
                executable: self.exec == Some(1),
            },
            1 => RootNode::Directory {
                digest: digest()?,
                size,
            },
            2 => RootNode::Symlink {
                target: self.target.clone().unwrap_or_default(),
            },
            k => return Err(bad(b, format!("root_kind {k}"))),
        };
        let base_names = |s: &Option<String>| -> Result<BTreeSet<StorePath>, StoreError> {
            s.as_deref()
                .unwrap_or("")
                .split_ascii_whitespace()
                .map(|n| StorePath::from_base_name(n).map_err(|e| bad(b, e)))
                .collect()
        };
        let sigs = self
            .sigs
            .as_deref()
            .unwrap_or("")
            .split_ascii_whitespace()
            .map(|s| ekabuild_core::Signature::parse(s).map_err(|e| bad(b, e)))
            .collect::<Result<_, _>>()?;
        let cas_sigs = self
            .cas_sigs
            .as_deref()
            .unwrap_or("")
            .split_ascii_whitespace()
            .map(|s| ekacas::Signature::parse(s).map_err(|e| bad(b, e)))
            .collect::<Result<_, _>>()?;
        let ca = self
            .ca
            .as_deref()
            .map(|c| ContentAddress::parse(c).map_err(|e| bad(b, e)))
            .transpose()?;
        let deriver = self
            .deriver
            .as_deref()
            .map(|d| StorePath::from_base_name(d).map_err(|e| bad(b, e)))
            .transpose()?;
        let mut info = UnkeyedValidPathInfo::new(nar_hash);
        info.nar_size = u64::try_from(self.nar_size).map_err(|_| bad(b, "nar_size"))?;
        info.references = base_names(&self.refs)?;
        info.deriver = deriver;
        info.ca = ca;
        info.sigs = sigs;
        info.ultimate = self.ultimate != 0;
        info.registration_time = 0;
        Ok(ColdPath {
            info: ValidPathInfo { path, info },
            root: node_from_root(&root)?,
            cas_sigs,
            died_at: self.died_at,
        })
    }
}

impl Store {
    /// The cold-tier entry of `path`, if it has one. A registered path
    /// never has one.
    pub fn cold_path(&self, path: &StorePath) -> Result<Option<ColdPath>, StoreError> {
        let row = self.db().read(|r| {
            Ok(r.conn()
                .prepare_cached(&format!(
                    "select {COLD_COLS} from cold_paths where base_name = ?1"
                ))?
                .query_row([path.base_name()], cold_row)
                .optional()?)
        })?;
        row.map(ColdRow::parse).transpose()
    }

    /// Every path in the cold tier, sorted.
    pub fn cold_paths(&self) -> Result<Vec<StorePath>, StoreError> {
        let names: Vec<String> = self.db().read(|r| {
            let mut stmt = r
                .conn()
                .prepare("select base_name from cold_paths order by base_name")?;
            let rows = stmt.query_map([], |row| row.get::<_, String>(0))?;
            Ok(rows.collect::<Result<Vec<_>, _>>()?)
        })?;
        names
            .iter()
            .map(|n| StorePath::from_base_name(n).map_err(|e| bad(n, e)))
            .collect()
    }

    /// How many paths are in the cold tier.
    pub fn cold_path_count(&self) -> Result<u64, StoreError> {
        Ok(self.db().read(|r| {
            Ok(r.conn()
                .prepare_cached("select count(*) from cold_paths")?
                .query_row([], |row| row.get::<_, i64>(0))?)
        })? as u64)
    }

    /// Whether the cold tier holds any path (cheap: one index probe).
    pub fn has_cold_paths(&self) -> Result<bool, StoreError> {
        Ok(self.db().read(|r| {
            Ok(r.conn()
                .prepare_cached("select exists (select 1 from cold_paths)")?
                .query_row([], |row| row.get::<_, bool>(0))?)
        })?)
    }

    /// Removes `paths` from the cold tier (e.g. once a re-materialisation
    /// found its objects gone or rotten). Returns how many were removed.
    pub fn forget_cold_paths(&self, paths: &[StorePath]) -> Result<u64, StoreError> {
        let names: Vec<String> = paths.iter().map(|p| p.base_name().to_owned()).collect();
        Ok(self.db().write(Durability::Relaxed, move |t| {
            let mut stmt = t
                .conn()
                .prepare_cached("delete from cold_paths where base_name = ?1")?;
            let mut n = 0u64;
            for b in &names {
                n += stmt.execute([b])? as u64;
            }
            Ok(n)
        })?)
    }

    /// Makes cold `paths` valid again from the CAS, with no download
    /// ([`adopt_trees`](Self::adopt_trees), one batch). A path's
    /// references must be valid or in `paths` (the caller realises the
    /// others first, from the cold tier or a cache). Paths already valid
    /// are reported as such; paths not in the cold tier fail. A path
    /// whose objects are gone or render to a different narHash leaves the
    /// cold tier (it continues through the normal substituters).
    pub fn adopt_cold(
        &self,
        store_dir: &Path,
        paths: &[StorePath],
    ) -> Result<AdoptReport, StoreError> {
        let mut items = Vec::with_capacity(paths.len());
        let mut not_cold = Vec::new();
        let mut seen = HashSet::new();
        for p in paths {
            if !seen.insert(p) {
                continue;
            }
            match self.cold_path(p)? {
                Some(c) => items.push(c.adopt_path()),
                None => not_cold.push(p.clone()),
            }
        }
        let mut report = self.adopt_trees(store_dir, items)?;
        for p in not_cold {
            if self
                .db()
                .query_valid(std::slice::from_ref(&p))?
                .contains(&p)
            {
                report.already.push(p);
            } else {
                report
                    .failed
                    .push((p, AdoptFailure::Other("not in the cold tier".to_owned())));
            }
        }
        let gone: Vec<StorePath> = report
            .failed
            .iter()
            .filter(|(_, f)| {
                matches!(
                    f,
                    AdoptFailure::MissingObjects(_) | AdoptFailure::NarMismatch { .. }
                )
            })
            .map(|(p, _)| p.clone())
            .collect();
        if !gone.is_empty() {
            self.forget_cold_paths(&gone)?;
        }
        Ok(report)
    }
}
