//! [`Daemon`]: state shared by every connection.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt::Display;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};

use ekabuild_config::{DaemonSettings, NixPaths};
use ekabuild_core::{StoreDir, StorePath, ValidPathInfo};
use ekabuild_db::{PathRecord, PathState};
use ekabuild_store::Store;
use ekabuild_wire::daemon::OpError;

/// The open store and the daemon-wide configuration.
#[derive(Debug)]
pub(crate) struct Daemon {
    pub(crate) store: Store,
    pub(crate) paths: NixPaths,
    pub(crate) settings: DaemonSettings,
    /// `paths.store_dir` as a filesystem path.
    pub(crate) store_dir_path: PathBuf,
    /// Spool files for incoming dumps (`<ekabuild state>/tmp`).
    pub(crate) tmp_dir: PathBuf,
    path_locks: Mutex<HashMap<StorePath, Arc<Mutex<()>>>>,
    /// Temp roots per session (in memory until M2b's GC interop).
    temp_roots: Mutex<BTreeMap<u64, BTreeSet<StorePath>>>,
    next_session: AtomicU64,
    spool_seq: AtomicU64,
}

/// Locks a std mutex, ignoring poisoning (the protected data stays
/// consistent: every critical section is a single map operation).
pub(crate) fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// An error for the client.
pub(crate) fn op_err(e: impl Display) -> OpError {
    OpError::new(e.to_string())
}

/// Holds the per-path lock while adding a path (upstream `PathLocks` on
/// the output path).
pub(crate) struct PathGuard<'a> {
    daemon: &'a Daemon,
    path: StorePath,
    lock: Arc<Mutex<()>>,
}

impl PathGuard<'_> {
    /// Runs `f` while holding the lock.
    pub(crate) fn with<R>(&self, f: impl FnOnce() -> R) -> R {
        let _g = lock(&self.lock);
        f()
    }
}

impl Drop for PathGuard<'_> {
    fn drop(&mut self) {
        let mut locks = lock(&self.daemon.path_locks);
        // Two references: the map's and ours.
        if Arc::strong_count(&self.lock) <= 2 {
            locks.remove(&self.path);
        }
    }
}

impl Daemon {
    pub(crate) fn new(
        store: Store,
        paths: NixPaths,
        settings: DaemonSettings,
        tmp_dir: PathBuf,
    ) -> Self {
        let store_dir_path = PathBuf::from(paths.store_dir.as_str());
        Self {
            store,
            paths,
            settings,
            store_dir_path,
            tmp_dir,
            path_locks: Mutex::new(HashMap::new()),
            temp_roots: Mutex::new(BTreeMap::new()),
            next_session: AtomicU64::new(1),
            spool_seq: AtomicU64::new(0),
        }
    }

    pub(crate) fn store_dir(&self) -> &StoreDir {
        &self.paths.store_dir
    }

    /// The full path of `p`.
    pub(crate) fn print(&self, p: &StorePath) -> String {
        self.store_dir().display(p)
    }

    pub(crate) fn new_session_id(&self) -> u64 {
        self.next_session.fetch_add(1, Ordering::Relaxed)
    }

    pub(crate) fn next_spool_id(&self) -> u64 {
        self.spool_seq.fetch_add(1, Ordering::Relaxed)
    }

    /// The lock for `path`.
    pub(crate) fn path_lock(&self, path: &StorePath) -> PathGuard<'_> {
        let lock = lock(&self.path_locks)
            .entry(path.clone())
            .or_default()
            .clone();
        PathGuard {
            daemon: self,
            path: path.clone(),
            lock,
        }
    }

    pub(crate) fn add_temp_roots(&self, session: u64, paths: impl IntoIterator<Item = StorePath>) {
        lock(&self.temp_roots)
            .entry(session)
            .or_default()
            .extend(paths);
    }

    pub(crate) fn end_session(&self, session: u64) {
        lock(&self.temp_roots).remove(&session);
    }

    pub(crate) fn temp_roots(&self) -> BTreeMap<u64, BTreeSet<StorePath>> {
        lock(&self.temp_roots).clone()
    }

    /// The record of `p` if it is valid (materialised).
    pub(crate) fn valid_record(&self, p: &StorePath) -> Result<Option<PathRecord>, OpError> {
        Ok(self
            .store
            .path_record(p)
            .map_err(op_err)?
            .filter(|r| r.state == PathState::Materialised))
    }

    pub(crate) fn is_valid(&self, p: &StorePath) -> Result<bool, OpError> {
        Ok(self.valid_record(p)?.is_some())
    }

    /// `queryPathInfo`, failing with upstream's `InvalidPath` message.
    pub(crate) fn query_path_info(&self, p: &StorePath) -> Result<ValidPathInfo, OpError> {
        self.valid_record(p)?
            .map(|r| r.info)
            .ok_or_else(|| self.invalid_path(p))
    }

    pub(crate) fn invalid_path(&self, p: &StorePath) -> OpError {
        OpError::new(format!("path '{}' is not valid", self.print(p)))
    }

    /// The valid subset of `paths`.
    pub(crate) fn valid_subset(&self, paths: &[StorePath]) -> Result<BTreeSet<StorePath>, OpError> {
        self.store.db().query_valid(paths).map_err(op_err)
    }
}
