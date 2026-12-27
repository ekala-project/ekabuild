//! Owner-mode takeover: adopt C++ Nix's store in place
//! ([`Store::takeover_import`], concern 210).
//!
//! Upstream has no equivalent; the closest is `nix copy --all --from
//! local?read-only=true`, which dumps every NAR, streams it through the
//! daemon socket and has the daemon write (or adopt) the tree again. Here
//! every path C++ Nix registered as valid in `db.sqlite` (read with
//! [`NixDb`]: `mode=ro`, WAL-aware, never `immutable=1`) is ingested into
//! the CAS straight from the tree already at `<store>/<name>`
//! ([`Store::ingest_in_place`], one read of each file, nothing written to
//! the store dir), checked against Nix's narHash/narSize, and registered
//! valid (materialised) with Nix's metadata: references, deriver,
//! registration time, `ultimate`, signatures, `ca` and derivation outputs;
//! then `BuildTraceV3` realisations ([`nixdb::import`]).
//!
//! References are registered before their referrers (levels of the
//! reference graph; [`Store::commit_outputs_with_drv_outputs`] per batch),
//! so the closure invariant holds after every batch and an interrupted run
//! leaves only valid, complete closures. **Resumable**: a rerun skips what
//! is already valid. While the marker [`INCOMPLETE_MARKER`] exists in the
//! state dir, ekabuildd refuses deleting GCs: a whole-store GC deletes every
//! store entry ekabuild does not know (upstream semantics), which would be
//! every path not imported yet.
//!
//! The store must be opened in owner mode (`Coexistence::Nix` with
//! `Requested::Owner`), so the fence (`big-lock`) is held and no C++ Nix
//! process writes the store meanwhile, and the state lock keeps ekabuildd
//! out.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use ekabuild_core::{StorePath, ValidPathInfo};
use ekabuild_db::nixdb::{self, NixDb, NixPathRow};
use parking_lot::Mutex;
use rayon::prelude::*;

use crate::error::{NarDigest, StoreError};
use crate::import::{ImportFailure, ImportProgress};
use crate::ingest::{IngestedNar, OutputCommit};
use crate::store::Store;

/// Exists in the state dir from the start of a takeover import until a run
/// finishes with every Nix-valid path valid here. ekabuildd refuses to
/// delete garbage while it exists.
pub const INCOMPLETE_MARKER: &str = "takeover-import.incomplete";

/// Options for [`Store::takeover_import`].
#[derive(Debug, Clone)]
pub struct TakeoverOptions {
    /// Paths ingested concurrently.
    pub jobs: usize,
    /// Paths per durable registration batch.
    pub batch: usize,
    /// Remove [`INCOMPLETE_MARKER`] even if some paths failed (their trees
    /// stay on disk unregistered, so a GC through ekabuild deletes them).
    pub accept_failures: bool,
    /// Live counters.
    pub progress: Option<Arc<ImportProgress>>,
}

impl Default for TakeoverOptions {
    fn default() -> Self {
        Self {
            jobs: std::thread::available_parallelism().map_or(4, |n| n.get()),
            batch: 256,
            accept_failures: false,
            progress: None,
        }
    }
}

/// What [`Store::takeover_import`] did.
#[derive(Debug, Clone, Default)]
pub struct TakeoverReport {
    /// Valid paths in Nix's DB.
    pub nix_paths: u64,
    /// Of those, already valid here (earlier run, or ekabuild's own).
    pub already_valid: u64,
    /// Registered by this run.
    pub adopted: u64,
    /// NAR bytes of the adopted paths.
    pub nar_bytes: u64,
    /// Objects newly written to the CAS.
    pub new_objects: u64,
    /// Pack bytes newly written (compressed).
    pub new_bytes: u64,
    /// Realisations imported from `BuildTraceV3`.
    pub realisations: u64,
    /// Paths that could not be adopted, with the reason (missing or
    /// modified trees, and their referrers).
    pub failed: Vec<ImportFailure>,
    /// Whether [`INCOMPLETE_MARKER`] was removed.
    pub complete: bool,
    pub elapsed: Duration,
}

/// Orders `todo` into levels: every path's references (other than itself)
/// are valid already or in an earlier level. Paths with a reference that
/// is neither (missing from both DBs, failed, or on a cycle) fail.
fn levels(
    todo: Vec<NixPathRow>,
    valid: &HashSet<StorePath>,
    failed: &mut Vec<ImportFailure>,
) -> Vec<Vec<NixPathRow>> {
    let mut pending: HashMap<StorePath, NixPathRow> =
        todo.into_iter().map(|r| (r.info.path.clone(), r)).collect();
    let mut done: HashSet<StorePath> = HashSet::new();
    let mut out = Vec::new();
    loop {
        let ready: Vec<StorePath> = pending
            .values()
            .filter(|r| {
                r.info
                    .info
                    .references
                    .iter()
                    .all(|p| *p == r.info.path || valid.contains(p) || done.contains(p))
            })
            .map(|r| r.info.path.clone())
            .collect();
        if ready.is_empty() {
            break;
        }
        let mut level: Vec<NixPathRow> = ready
            .iter()
            .filter_map(|p| pending.remove(p))
            .collect::<Vec<_>>();
        // Largest first, so a few huge paths don't form the tail.
        level.sort_by(|a, b| {
            b.info
                .info
                .nar_size
                .cmp(&a.info.info.nar_size)
                .then_with(|| a.info.path.cmp(&b.info.path))
        });
        done.extend(ready);
        out.push(level);
    }
    let mut rest: Vec<NixPathRow> = pending.into_values().collect();
    rest.sort_by(|a, b| a.info.path.cmp(&b.info.path));
    for r in rest {
        let missing: Vec<String> = r
            .info
            .info
            .references
            .iter()
            .filter(|p| **p != r.info.path && !valid.contains(*p) && !done.contains(*p))
            .map(|p| p.to_string())
            .take(3)
            .collect();
        failed.push(ImportFailure {
            path: r.info.path.clone(),
            expected: Some(digest_of(&r.info)),
            actual: None,
            reason: format!(
                "reference not adoptable (missing, or on a cycle): {}",
                missing.join(", ")
            ),
        });
    }
    out
}

fn digest_of(info: &ValidPathInfo) -> NarDigest {
    NarDigest {
        hash: info.info.nar_hash.clone(),
        size: info.info.nar_size,
    }
}

impl Store {
    /// Adopts every path valid in Nix's DB `nix` whose tree is at
    /// `<store_dir>/<name>`: see the module docs. Per-path failures (a
    /// missing or modified tree, and every path referring to one) are
    /// reported, not fatal; DB and CAS errors are.
    pub fn takeover_import(
        &self,
        nix: &NixDb,
        store_dir: &Path,
        opts: &TakeoverOptions,
    ) -> Result<TakeoverReport, StoreError> {
        let start = Instant::now();
        let marker = self.state_dir().join(INCOMPLETE_MARKER);
        write_marker(&marker)?;

        // Every valid path in Nix's DB, in short read transactions.
        let mut rows: Vec<NixPathRow> = Vec::new();
        let mut after = 0;
        loop {
            let page = nix.paths_after(after, 5000)?;
            let Some(last) = page.last() else { break };
            after = last.id;
            rows.extend(page);
        }
        let mut report = TakeoverReport {
            nix_paths: rows.len() as u64,
            ..TakeoverReport::default()
        };

        // What is valid here already: Nix's paths, and their references.
        let mut asked: BTreeSet<StorePath> = BTreeSet::new();
        for r in &rows {
            asked.insert(r.info.path.clone());
            asked.extend(r.info.info.references.iter().cloned());
        }
        let asked: Vec<StorePath> = asked.into_iter().collect();
        let mut valid: HashSet<StorePath> = HashSet::new();
        for chunk in asked.chunks(1000) {
            let chunk = chunk.to_vec();
            valid.extend(self.db().read(move |r| r.query_valid(&chunk))?);
        }
        let todo: Vec<NixPathRow> = rows
            .into_iter()
            .filter(|r| !valid.contains(&r.info.path))
            .collect();
        report.already_valid = report.nix_paths - todo.len() as u64;

        let mut failed = Vec::new();
        let levels = levels(todo, &valid, &mut failed);
        let pool = rayon::ThreadPoolBuilder::new()
            .num_threads(opts.jobs.max(1))
            .thread_name(|i| format!("ekabuild-takeover-{i}"))
            .build()
            .map_err(|e| StoreError::Other(format!("thread pool: {e}")))?;
        let mut bad: HashSet<StorePath> = failed.iter().map(|f| f.path.clone()).collect();

        for level in levels {
            // A referrer of a failed path fails too (closure invariant).
            let (level, broken): (Vec<_>, Vec<_>) = level.into_iter().partition(|r| {
                !r.info
                    .info
                    .references
                    .iter()
                    .any(|p| *p != r.info.path && bad.contains(p))
            });
            for r in broken {
                bad.insert(r.info.path.clone());
                failed.push(ImportFailure {
                    path: r.info.path.clone(),
                    expected: Some(digest_of(&r.info)),
                    actual: None,
                    reason: "a reference failed to import".into(),
                });
            }
            for chunk in level.chunks(opts.batch.max(1)) {
                let results: Mutex<Vec<(usize, Result<IngestedNar, StoreErrorOr>)>> =
                    Mutex::new(Vec::with_capacity(chunk.len()));
                pool.install(|| {
                    chunk
                        .par_iter()
                        .with_max_len(1)
                        .enumerate()
                        .for_each(|(i, r)| {
                            let res = self.adopt_one(store_dir, &r.info);
                            if let Some(p) = &opts.progress {
                                p.done.fetch_add(1, Ordering::Relaxed);
                                if res.is_err() {
                                    p.failed.fetch_add(1, Ordering::Relaxed);
                                }
                            }
                            results.lock().push((i, res));
                        });
                });
                let mut results = results.into_inner();
                results.sort_by_key(|(i, _)| *i);
                let mut commits = Vec::with_capacity(results.len());
                for (i, res) in results {
                    let row = &chunk[i];
                    match res {
                        Ok(ing) => {
                            report.adopted += 1;
                            report.nar_bytes += ing.nar().size;
                            report.new_objects += ing.new_objects();
                            report.new_bytes += ing.new_bytes();
                            if let Some(p) = &opts.progress {
                                p.nar_bytes.fetch_add(ing.nar().size, Ordering::Relaxed);
                            }
                            commits.push((
                                OutputCommit {
                                    info: row.info.clone(),
                                    content: Some(ing),
                                },
                                row.drv_outputs.clone(),
                            ));
                        }
                        Err(StoreErrorOr::Failed(f)) => {
                            bad.insert(f.path.clone());
                            failed.push(f);
                        }
                        Err(StoreErrorOr::Fatal(e)) => return Err(e),
                    }
                }
                if !commits.is_empty() {
                    self.commit_outputs_with_drv_outputs(store_dir, commits, Vec::new())?;
                }
            }
        }

        // Realisations (CA derivations), after the paths they name.
        let r = nixdb::import(
            nix,
            self.db(),
            &nixdb::ImportOptions {
                paths: false,
                ..nixdb::ImportOptions::default()
            },
        )?;
        report.realisations = r.realisations_imported;

        failed.sort_by(|a, b| a.path.cmp(&b.path));
        report.failed = failed;
        if report.failed.is_empty() || opts.accept_failures {
            std::fs::remove_file(&marker)
                .or_else(|e| {
                    if e.kind() == std::io::ErrorKind::NotFound {
                        Ok(())
                    } else {
                        Err(e)
                    }
                })
                .map_err(StoreError::io("remove", &marker))?;
            report.complete = true;
        }
        report.elapsed = start.elapsed();
        Ok(report)
    }

    /// Ingests one tree in place and checks it against Nix's narHash.
    fn adopt_one(
        &self,
        store_dir: &Path,
        info: &ValidPathInfo,
    ) -> Result<IngestedNar, StoreErrorOr> {
        let expected = digest_of(info);
        let fail = |reason: String, actual: Option<NarDigest>| {
            StoreErrorOr::Failed(ImportFailure {
                path: info.path.clone(),
                expected: Some(expected.clone()),
                actual,
                reason,
            })
        };
        let ing = match self.ingest_in_place(store_dir, &info.path, None) {
            Ok(i) => i,
            Err(e @ (StoreError::Db(_) | StoreError::Object(_))) => {
                return Err(StoreErrorOr::Fatal(e));
            }
            Err(e) => return Err(fail(format!("reading the tree: {e}"), None)),
        };
        if *ing.nar() != expected {
            return Err(fail(
                "narHash mismatch: the on-disk tree differs from Nix's DB".into(),
                Some(ing.nar().clone()),
            ));
        }
        Ok(ing)
    }
}

/// Whether ekabuildd must refuse deleting GCs: the takeover import of
/// `state_dir` has not finished.
pub fn takeover_incomplete(state_dir: &Path) -> bool {
    state_dir.join(INCOMPLETE_MARKER).exists()
}

fn write_marker(marker: &Path) -> Result<(), StoreError> {
    use std::io::Write as _;
    let mut f = std::fs::File::create(marker).map_err(StoreError::io("create", marker))?;
    f.write_all(b"ekabuild-store-check import-nix-db has not finished; deleting GCs are refused\n")
        .and_then(|()| f.sync_all())
        .map_err(StoreError::io("write", marker))?;
    if let Some(dir) = marker.parent() {
        std::fs::File::open(dir)
            .and_then(|d| d.sync_all())
            .map_err(StoreError::io("fsync", dir))?;
    }
    Ok(())
}

enum StoreErrorOr {
    Failed(ImportFailure),
    Fatal(StoreError),
}
