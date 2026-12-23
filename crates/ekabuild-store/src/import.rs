//! Import from an existing Nix store: [`Store::import_from_nix`].

use std::collections::HashMap;
use std::io::{BufReader, BufWriter};
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use ekabuild_core::StorePath;
use ekabuild_db::Durability;
use ekabuild_db::nixdb::{self, NixDb};
use ekabuild_nar::dump_path;
use parking_lot::Mutex;
use rayon::prelude::*;

use crate::error::{NarDigest, StoreError};
use crate::index_db::{IngestFailureRecord, record_failure};
use crate::ingest::{AddNar, AddOutcome};
use crate::store::Store;

/// Buffer on each side of the dump → ingest pipe.
const PIPE_BUF: usize = 1 << 20;

/// Live counters of a running import, for progress reporting.
#[derive(Debug, Default)]
pub struct ImportProgress {
    /// Paths finished (ingested, already present or failed).
    pub done: AtomicU64,
    /// Paths that failed.
    pub failed: AtomicU64,
    /// NAR bytes ingested.
    pub nar_bytes: AtomicU64,
}

/// Options for [`Store::import_from_nix`].
#[derive(Debug, Clone)]
pub struct ImportOptions {
    /// Paths ingested concurrently (each uses one dumping and one ingesting
    /// thread).
    pub jobs: usize,
    /// Import Nix's metadata (all of `ValidPaths`, incrementally) first.
    pub import_metadata: bool,
    /// Optional live counters.
    pub progress: Option<Arc<ImportProgress>>,
    /// Intra-path parallelism: `None` (default) once fewer paths are
    /// waiting than half the jobs; `Some(true)` for every path (still
    /// subject to [`StoreConfig`](crate::StoreConfig)'s size and load
    /// limits); `Some(false)` never.
    pub intra_path: Option<bool>,
}

impl Default for ImportOptions {
    fn default() -> Self {
        Self {
            jobs: std::thread::available_parallelism().map_or(8, |n| n.get()),
            import_metadata: true,
            progress: None,
            intra_path: None,
        }
    }
}

/// A path whose content could not be imported.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImportFailure {
    /// The path.
    pub path: StorePath,
    /// narHash/narSize from Nix's DB, if it has the path.
    pub expected: Option<NarDigest>,
    /// What the on-disk tree hashed to, if hashing finished.
    pub actual: Option<NarDigest>,
    /// Why.
    pub reason: String,
}

/// The result of [`Store::import_from_nix`].
#[derive(Debug, Clone, Default)]
pub struct ImportReport {
    /// Paths asked for.
    pub requested: usize,
    /// Metadata rows newly imported from Nix's DB.
    pub metadata_imported: u64,
    /// Paths whose content was ingested now.
    pub ingested: u64,
    /// Paths that already had content.
    pub already_present: u64,
    /// NAR bytes of the ingested paths (logical size).
    pub nar_bytes: u64,
    /// Regular files in the ingested paths.
    pub files: u64,
    /// Objects newly written.
    pub new_objects: u64,
    /// Pack bytes newly written (compressed, with record headers).
    pub new_bytes: u64,
    /// Failed paths, including narHash mismatches; also recorded in the
    /// DB ([`Store::ingest_failures`]).
    pub failed: Vec<ImportFailure>,
    /// Wall time of the content phase.
    pub elapsed: Duration,
}

impl Store {
    /// Imports `paths` from an existing Nix store, read-only.
    ///
    /// 1. Copies Nix's metadata into the ekabuild DB ([`nixdb::import`];
    ///    incremental), so every path is registered (state cas-only, no
    ///    root node) with its references.
    /// 2. For each requested path without content, in parallel
    ///    (`opts.jobs`): a dumping thread runs
    ///    [`dump_path`] on `<store_dir>/<base name>` into a pipe, and the
    ///    calling thread ingests the other end with [`Store::add_nar`],
    ///    with the narHash/narSize from Nix's DB as the expected value. No
    ///    temporary NAR files. Paths are ingested with intra-path
    ///    parallelism (`pipeline.rs`) only once fewer paths are waiting than
    ///    half of `opts.jobs`: before that, the paths themselves keep the
    ///    cores busy and the hand-offs would only cost CPU.
    /// 3. A path whose tree does not match its narHash (modified on disk),
    ///    or that cannot be read, is recorded in the `ingest_failures`
    ///    table and in the report, stays without content, and does not
    ///    stop the import.
    pub fn import_from_nix(
        &self,
        nix: &NixDb,
        store_dir: &Path,
        paths: &[StorePath],
        opts: &ImportOptions,
    ) -> Result<ImportReport, StoreError> {
        let mut report = ImportReport {
            requested: paths.len(),
            ..ImportReport::default()
        };
        if opts.import_metadata {
            let r = nixdb::import(nix, self.db(), &nixdb::ImportOptions::default())?;
            report.metadata_imported = r.imported;
        }

        // Expected values straight from Nix's DB.
        let mut expected: HashMap<StorePath, NarDigest> = HashMap::with_capacity(paths.len());
        for chunk in paths.chunks(1000) {
            for row in nix.paths_by_name(chunk)? {
                expected.insert(
                    row.info.path.clone(),
                    NarDigest {
                        hash: row.info.info.nar_hash.clone(),
                        size: row.info.info.nar_size,
                    },
                );
            }
        }

        let mut work: Vec<(StorePath, NarDigest)> = Vec::new();
        let mut failed: Vec<ImportFailure> = Vec::new();
        for p in paths {
            match expected.get(p) {
                Some(e) => work.push((p.clone(), e.clone())),
                None => failed.push(ImportFailure {
                    path: p.clone(),
                    expected: None,
                    actual: None,
                    reason: "not valid in Nix's DB".into(),
                }),
            }
        }
        // Largest first, so a few huge paths don't form the tail.
        work.sort_by(|a, b| b.1.size.cmp(&a.1.size).then_with(|| a.0.cmp(&b.0)));
        work.dedup_by(|a, b| a.0 == b.0);

        let start = Instant::now();
        let pool = rayon::ThreadPoolBuilder::new()
            .num_threads(opts.jobs.max(1))
            .thread_name(|i| format!("ekabuild-import-{i}"))
            .build()
            .map_err(|e| StoreError::Other(format!("thread pool: {e}")))?;
        let acc = Mutex::new((report, failed));
        let started = AtomicUsize::new(0);
        let jobs = opts.jobs.max(1);
        let fatal: Mutex<Option<StoreError>> = Mutex::new(None);
        pool.install(|| {
            // One path per rayon job: with the default adaptive splitting the
            // largest-first prefix would run sequentially on one thread.
            work.par_iter().with_max_len(1).for_each(|(path, exp)| {
                if fatal.lock().is_some() {
                    return;
                }
                // Intra-path parallelism only once fewer paths are waiting
                // than half the jobs, i.e. when the import alone can no
                // longer keep the cores busy (a single large path, or the
                // tail of the work list).
                let waiting = work.len() - started.fetch_add(1, Ordering::Relaxed) - 1;
                let parallel = opts.intra_path.unwrap_or(waiting < jobs.div_ceil(2));
                let res = self.import_one(store_dir, path, exp, parallel);
                if let Some(p) = &opts.progress {
                    p.done.fetch_add(1, Ordering::Relaxed);
                }
                let mut a = acc.lock();
                match res {
                    Ok(AddOutcome::Added {
                        nar,
                        files,
                        new_objects,
                        new_bytes,
                        ..
                    }) => {
                        a.0.ingested += 1;
                        a.0.nar_bytes += nar.size;
                        a.0.files += files;
                        a.0.new_objects += new_objects;
                        a.0.new_bytes += new_bytes;
                        if let Some(p) = &opts.progress {
                            p.nar_bytes.fetch_add(nar.size, Ordering::Relaxed);
                        }
                    }
                    Ok(AddOutcome::AlreadyPresent { .. }) => a.0.already_present += 1,
                    Err(Outcome::Failed(f)) => {
                        if let Some(p) = &opts.progress {
                            p.failed.fetch_add(1, Ordering::Relaxed);
                        }
                        a.1.push(f);
                    }
                    Err(Outcome::Fatal(e)) => {
                        fatal.lock().get_or_insert(e);
                    }
                }
            });
        });
        if let Some(e) = fatal.into_inner() {
            return Err(e);
        }
        let (mut report, mut failed) = acc.into_inner();
        report.elapsed = start.elapsed();

        if !failed.is_empty() {
            failed.sort_by(|a, b| a.path.cmp(&b.path));
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_secs() as i64);
            let rows: Vec<IngestFailureRecord> = failed
                .iter()
                .map(|f| IngestFailureRecord {
                    base_name: f.path.base_name().to_owned(),
                    expected_hash: f.expected.as_ref().map(|d| d.hash.digest().to_vec()),
                    expected_size: f.expected.as_ref().map(|d| d.size),
                    actual_hash: f.actual.as_ref().map(|d| d.hash.digest().to_vec()),
                    actual_size: f.actual.as_ref().map(|d| d.size),
                    reason: f.reason.clone(),
                    time: now,
                })
                .collect();
            self.db().write(Durability::Relaxed, move |t| {
                for r in &rows {
                    record_failure(t.conn(), r)?;
                }
                Ok(())
            })?;
        }
        report.failed = failed;
        Ok(report)
    }

    /// Dumps one path into a pipe and ingests the other end.
    fn import_one(
        &self,
        store_dir: &Path,
        path: &StorePath,
        expected: &NarDigest,
        may_parallelise: bool,
    ) -> Result<AddOutcome, Outcome> {
        if let Some(root) = self.root_node(path).map_err(Outcome::Fatal)? {
            return Ok(AddOutcome::AlreadyPresent { root });
        }
        let fs_path = store_dir.join(path.base_name());
        let failed = |reason: String, actual: Option<NarDigest>| {
            Outcome::Failed(ImportFailure {
                path: path.clone(),
                expected: Some(expected.clone()),
                actual,
                reason,
            })
        };
        let (rx, tx) = std::io::pipe().map_err(|e| failed(format!("pipe: {e}"), None))?;
        if may_parallelise
            && self.ingest_pool().is_some()
            && expected.size >= self.config().parallel_ingest_min
        {
            // A large path is ingested in parallel and the pipe becomes the
            // limit: fewer, larger transfers (the default is 64 KiB). Best
            // effort, as the size is capped by /proc/sys/fs/pipe-max-size.
            let _ = rustix::pipe::fcntl_setpipe_size(&tx, PIPE_BUF);
        }
        let req = AddNar {
            path: path.clone(),
            expected: Some(expected.clone()),
            info: None,
        };
        let (ingest, dump) = std::thread::scope(|s| {
            let dumper = s.spawn(|| {
                let w = BufWriter::with_capacity(PIPE_BUF, tx);
                dump_path(&fs_path, w).and_then(|w| {
                    w.into_inner()
                        .map(drop)
                        .map_err(|e| ekabuild_nar::NarError::from_io(e.into_error()))
                })
            });
            // `rx` is dropped when `add_nar` returns, so a dumper blocked on
            // a full pipe gets EPIPE if ingest stops early.
            let ingest = self.add_nar_with(
                BufReader::with_capacity(PIPE_BUF, rx),
                &req,
                may_parallelise,
            );
            let dump = dumper
                .join()
                .unwrap_or(Err(ekabuild_nar::NarError::WriterState("dumper panicked")));
            (ingest, dump)
        });
        match (ingest, dump) {
            // A complete NAR that matched its narHash is valid regardless.
            (Ok(out), _) => Ok(out),
            (Err(StoreError::NarMismatch { actual, .. }), Ok(())) => Err(failed(
                "narHash mismatch: the on-disk tree differs from Nix's DB".into(),
                Some(actual),
            )),
            // A dump failure explains a truncated stream on the ingest side.
            (_, Err(e)) => Err(failed(format!("dumping {}: {e}", fs_path.display()), None)),
            (Err(e @ (StoreError::Db(_) | StoreError::Object(_))), Ok(())) => {
                Err(Outcome::Fatal(e))
            }
            (Err(e), Ok(())) => Err(failed(format!("ingest: {e}"), None)),
        }
    }
}

/// A per-path failure, or one that must stop the import (DB/CAS broken).
#[derive(Debug)]
enum Outcome {
    Failed(ImportFailure),
    Fatal(StoreError),
}
