//! [`Daemon`]: state shared by every connection.

use std::collections::{BTreeSet, HashSet};
use std::fmt::Display;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard};

use ekabuild_config::{DaemonSettings, NixPaths};
use ekabuild_core::{StoreDir, StorePath, ValidPathInfo};
use ekabuild_db::{PathRecord, PathState};
use ekabuild_gc::{CppInterop, CppTempRoots, GcLayout, TempRootRegistry};
use ekabuild_store::{Store, StoreMode};
use ekabuild_wire::daemon::OpError;

use crate::subst::SubstPool;

/// The open store and the daemon-wide configuration.
#[derive(Debug)]
pub(crate) struct Daemon {
    pub(crate) store: Store,
    pub(crate) paths: NixPaths,
    pub(crate) settings: DaemonSettings,
    /// Where store paths live on disk: `paths.store_dir`, or the real store
    /// dir of a relocated store (`paths.real_store_dir`).
    pub(crate) store_dir_path: PathBuf,
    /// Spool files for flat dumps of unknown size (`<ekabuild state>/tmp`).
    pub(crate) tmp_dir: PathBuf,
    /// Temp roots of every session, and the GC epoch.
    pub(crate) temp_roots: Arc<TempRootRegistry>,
    /// Where the GC finds roots, `gc.lock` and `gc-socket`.
    pub(crate) gc_layout: GcLayout,
    /// Substituters, per client configuration.
    pub(crate) subst: SubstPool,
    /// Memoised masked hashes for `.drv` invariant checks.
    pub(crate) masked_cache: ekabuild_core::derivation::MaskedHashCache,
    /// The scheduler and executor (set once at startup, [`Daemon::builds`]).
    pub(crate) builds: std::sync::OnceLock<crate::build_ops::Builds>,
    /// Background CAS compaction after deleting GCs.
    pub(crate) compactor: Arc<crate::compactor::Compactor>,
    /// Delta packs pushed to the cache endpoint (set when it starts), so
    /// that compaction collects those of dead blobs (concern 199).
    pub(crate) delta_packs: std::sync::OnceLock<Arc<crate::cache_deltas::DeltaPacks>>,
    /// Automatic GC (`min-free`/`max-free`).
    pub(crate) auto_gc: crate::autogc::AutoGc,
    /// This daemon, once shared ([`Daemon::builds`] sets it): for work
    /// that outlives a borrowed `&Daemon` (the auto-GC's compaction).
    me: std::sync::OnceLock<std::sync::Weak<Daemon>>,
    /// Peers over iroh (`docs/m6-design.md`, WP1).
    pub(crate) mesh: crate::mesh::Mesh,
    /// Delta records this daemon computed as a holder (M6c WP8).
    pub(crate) delta_cache: crate::peer_delta::DeltaCache,
    /// Where build uids come from (`build-uid-broker`, M7a); set at
    /// startup, [`ekabuild_build::local::SingleUid`] when unset.
    pub(crate) uid_broker: std::sync::OnceLock<Arc<dyn ekabuild_build::local::UidBroker>>,
    /// Slot reservations from orchestrators (`peer-reservations`, M7d
    /// WP13): set on first use, `None` when off.
    pub(crate) reservations: std::sync::OnceLock<Option<Arc<crate::reserve::Reservations>>>,
    /// `ignore-gc-delete-failure` of the served store's URI (concern 253).
    pub(crate) ignore_gc_delete_failure: bool,
    /// The GC trash (`gc-trash`, Decision 42 (j)): `None` when off, in
    /// guest mode, or on another file system than the store dir.
    pub(crate) gc_trash: Option<Arc<ekabuild_gc::Trash>>,
    path_locks: Arc<PathLocks>,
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

/// Per-path locks (upstream `PathLocks` on the output path): held while a
/// path is added or substituted.
#[derive(Debug, Default)]
struct PathLocks {
    held: Mutex<HashSet<StorePath>>,
    released: Condvar,
}

/// A held path lock; released on drop. `Send`, so a substitution can hold
/// it from `begin` to `commit`.
#[derive(Debug)]
pub(crate) struct PathGuard {
    locks: Arc<PathLocks>,
    path: StorePath,
    /// `<store>/<path>.lock`, removed on drop ([`PathGuard::with_lock_file`]).
    lock_file: Option<PathBuf>,
    /// The scheduler's lock on the path ([`Daemon::add_path_lock`]),
    /// released after the daemon's (fields drop after `Drop::drop`).
    sched: Option<ekabuild_sched::PathLockGuard>,
}

impl PathGuard {
    /// Runs `f` while holding the lock.
    pub(crate) fn with<R>(&self, f: impl FnOnce() -> R) -> R {
        f()
    }

    /// Also creates `<store>/<path>.lock` and removes it on drop, after the
    /// path is registered, as upstream's `PathLocks` on the path being added
    /// or substituted does (`LocalStore::addToStore`,
    /// `PathSubstitutionGoal`, `setDeletion(true)`;
    /// `nix:src/libstore/unix/pathlocks.cc`). Tools watching the store dir
    /// take the removal as "this path is now valid": `cachix watch-store`
    /// and `watch-exec` push exactly the paths whose `.lock` went away
    /// (roadmap §7 open item 5). Best effort: a store dir the daemon cannot
    /// write (guest mode) has none.
    pub(crate) fn with_lock_file(mut self, store_dir_path: &std::path::Path) -> Self {
        use std::os::unix::fs::OpenOptionsExt;
        let file = store_dir_path.join(format!("{}.lock", self.path.base_name()));
        let created = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .open(&file);
        if created.is_ok() {
            self.lock_file = Some(file);
        }
        self
    }
}

impl Drop for PathGuard {
    fn drop(&mut self) {
        // Before the in-memory lock goes: the next holder's file is its own.
        if let Some(f) = self.lock_file.take() {
            let _ = std::fs::remove_file(f);
        }
        lock(&self.locks.held).remove(&self.path);
        self.locks.released.notify_all();
    }
}

/// Coexistence `guest`: the C++ daemon owns the store and runs the GC, so
/// sessions' temp roots go to its `temproots/` too (concern 38;
/// `research/coexistence.md` §3.3). A test client checks now that the
/// directory is writable, so a misconfiguration shows at startup rather
/// than on the first `AddTempRoot`.
fn publish_temp_roots_to_cpp(registry: &TempRootRegistry, layout: &GcLayout) {
    let cpp = CppTempRoots::of(layout);
    if let Err(e) = cpp.client() {
        eprintln!(
            "warning: cannot publish temp roots to the Nix garbage collector \
             ({e}); a Nix GC may delete paths clients are reading"
        );
    }
    registry.publish_to_cpp(cpp);
}

/// The GC trash of `store` (`<ekabuild state>/gc-trash`): opened with
/// `gc-trash` outside guest mode. Whatever a crash left in it is unlinked
/// in the background now, also when the setting was turned off since.
fn open_gc_trash(
    store: &Store,
    settings: &DaemonSettings,
    store_dir_path: &std::path::Path,
) -> Option<Arc<ekabuild_gc::Trash>> {
    let dir = store.state_dir().join("gc-trash");
    let wanted = settings.gc_trash && store.mode() != StoreMode::Guest;
    if !wanted && !dir.exists() {
        return None;
    }
    let trash = match ekabuild_gc::Trash::open(&dir, store_dir_path) {
        Ok(t) => t?,
        Err(e) => {
            tracing::warn!("cannot open the GC trash '{}': {e}", dir.display());
            return None;
        }
    };
    trash.empty_in_background();
    wanted.then_some(trash)
}

impl Daemon {
    pub(crate) fn new(
        store: Store,
        paths: NixPaths,
        settings: DaemonSettings,
        tmp_dir: PathBuf,
        subst: SubstPool,
    ) -> Self {
        let store_dir_path = paths
            .real_store_dir
            .clone()
            .unwrap_or_else(|| PathBuf::from(paths.store_dir.as_str()));
        let mut gc_layout = GcLayout::new(paths.store_dir.clone(), &paths.state_dir);
        // A relocated store's processes run from the physical dir (concern 36).
        gc_layout.real_store_dir = paths.real_store_dir.clone();
        let flag = |k: &str| settings.other.get(k).is_some_and(|v| v.trim() == "true");
        if flag("use-roots-daemon") {
            let socket = gc_layout.roots_daemon_socket_path();
            // `ekabuild-roots` also resolves permanent roots (concern 221).
            gc_layout.runtime_roots = if flag("roots-daemon-permanent-roots") {
                ekabuild_gc::roots::RuntimeRoots::RootsDaemonWithPermanent(socket)
            } else {
                ekabuild_gc::roots::RuntimeRoots::RootsDaemon(socket)
            };
        }
        let mesh = crate::mesh::Mesh::new(&paths, &settings.peer);
        let temp_roots = TempRootRegistry::new();
        if store.mode() == StoreMode::Guest {
            publish_temp_roots_to_cpp(&temp_roots, &gc_layout);
        }
        let gc_trash = open_gc_trash(&store, &settings, &store_dir_path);
        // Last uses of paths (`gc-retention-period`) from earlier runs.
        let uses = store.state_dir().join("gc-last-use");
        match ekabuild_gc::policy::read_last_uses(&uses) {
            Ok(u) => temp_roots.load_last_uses(u),
            Err(e) => tracing::warn!("reading '{}': {e}", uses.display()),
        }
        Self {
            store,
            paths,
            settings,
            store_dir_path,
            tmp_dir,
            temp_roots,
            gc_layout,
            subst,
            masked_cache: ekabuild_core::derivation::MaskedHashCache::default(),
            builds: std::sync::OnceLock::new(),
            compactor: Arc::default(),
            delta_packs: std::sync::OnceLock::new(),
            auto_gc: crate::autogc::AutoGc::default(),
            me: std::sync::OnceLock::new(),
            mesh,
            delta_cache: crate::peer_delta::DeltaCache::default(),
            uid_broker: std::sync::OnceLock::new(),
            reservations: std::sync::OnceLock::new(),
            ignore_gc_delete_failure: false,
            gc_trash,
            path_locks: Arc::default(),
            spool_seq: AtomicU64::new(0),
        }
    }

    /// The scheduler and executor. Initialised by [`crate::build_ops::init`]
    /// right after the daemon is created.
    pub(crate) fn builds(self: &Arc<Self>) -> &crate::build_ops::Builds {
        let _ = self.me.set(Arc::downgrade(self));
        self.builds.get_or_init(|| crate::build_ops::init(self))
    }

    /// This daemon as an `Arc`, once [`builds`](Self::builds) ran.
    pub(crate) fn arc(&self) -> Option<Arc<Daemon>> {
        self.me.get().and_then(std::sync::Weak::upgrade)
    }

    pub(crate) fn store_dir(&self) -> &StoreDir {
        &self.paths.store_dir
    }

    /// The full path of `p`.
    /// Fails if the store is served read-only (`local?read-only=true`):
    /// checked before a write starts, so nothing is ingested for it.
    pub(crate) fn check_writable(&self) -> Result<(), OpError> {
        self.store
            .check_writable_store_dir(&self.store_dir_path)
            .map_err(|e| OpError::new(e.to_string()))
    }

    pub(crate) fn print(&self, p: &StorePath) -> String {
        self.store_dir().display(p)
    }

    pub(crate) fn next_spool_id(&self) -> u64 {
        self.spool_seq.fetch_add(1, Ordering::Relaxed)
    }

    /// [`Daemon::path_lock`] without waiting: `None` if it is held.
    pub(crate) fn try_path_lock(&self, path: &StorePath) -> Option<PathGuard> {
        let locks = &self.path_locks;
        let mut held = lock(&locks.held);
        if !held.insert(path.clone()) {
            return None;
        }
        Some(PathGuard {
            locks: Arc::clone(locks),
            path: path.clone(),
            lock_file: None,
            sched: None,
        })
    }

    /// [`path_lock`](Self::path_lock) for an add a client asked for: the
    /// scheduler's lock on `path` first, so the add waits while a build
    /// produces the same path, as upstream's single `<path>.lock` makes it
    /// (concern 165). Not for the imports and substitutions the scheduler
    /// runs for a goal, which holds that lock already. Without a scheduler
    /// yet, no build holds one. Call from a blocking context.
    pub(crate) fn add_path_lock(&self, path: &StorePath) -> PathGuard {
        let sched = self
            .builds
            .get()
            .map(|b| b.scheduler.path_locks().lock_blocking(path));
        let mut g = self.path_lock(path);
        g.sched = sched;
        g
    }

    /// [`add_path_lock`](Self::add_path_lock) without waiting: `None` if a
    /// build or another add holds `path`.
    pub(crate) fn try_add_path_lock(&self, path: &StorePath) -> Option<PathGuard> {
        let sched = match self.builds.get() {
            Some(b) => Some(b.scheduler.path_locks().try_lock(path)?),
            None => None,
        };
        let mut g = self.try_path_lock(path)?;
        g.sched = sched;
        Some(g)
    }

    /// Takes the lock for `path`, blocking while someone else holds it.
    /// Call from a blocking context.
    pub(crate) fn path_lock(&self, path: &StorePath) -> PathGuard {
        let locks = &self.path_locks;
        let mut held = lock(&locks.held);
        while held.contains(path) {
            held = locks.released.wait(held).unwrap_or_else(|e| e.into_inner());
        }
        held.insert(path.clone());
        PathGuard {
            locks: Arc::clone(locks),
            path: path.clone(),
            lock_file: None,
            sched: None,
        }
    }

    /// Which C++ GC interoperability this daemon provides, or `None` if it
    /// may not collect garbage at all: a guest's store dir and state dir
    /// belong to the C++ daemon, which runs the GC (and serves `gc-socket`).
    pub(crate) fn gc_interop(&self) -> Option<CppInterop> {
        match self.store.mode() {
            StoreMode::Guest => None,
            StoreMode::Owner | StoreMode::Isolated => Some(CppInterop::default()),
        }
    }

    /// The record of `p` if it is valid (materialised).
    pub(crate) fn valid_record(&self, p: &StorePath) -> Result<Option<PathRecord>, OpError> {
        Ok(self
            .store
            .path_record(p)
            .map_err(op_err)?
            .filter(|r| r.state == PathState::Materialised))
    }

    /// Whether `p` is valid (its state only, not its whole record).
    pub(crate) fn is_valid(&self, p: &StorePath) -> Result<bool, OpError> {
        self.store
            .db()
            .all_valid(std::slice::from_ref(p))
            .map_err(op_err)
    }

    /// `queryPathInfo`, failing with upstream's `InvalidPath` message.
    pub(crate) fn query_path_info(&self, p: &StorePath) -> Result<ValidPathInfo, OpError> {
        self.valid_record(p)?
            .map(|r| r.info)
            .ok_or_else(|| self.invalid_path(p))
    }

    /// Upstream's `InvalidPath`, the path in magenta as `HintFmt` prints
    /// it (concern 274).
    pub(crate) fn invalid_path(&self, p: &StorePath) -> OpError {
        OpError::new(format!(
            "path '{}' is not valid",
            ekabuild_wire::daemon::magenta(self.print(p))
        ))
    }

    /// The valid subset of `paths`.
    pub(crate) fn valid_subset(&self, paths: &[StorePath]) -> Result<BTreeSet<StorePath>, OpError> {
        self.store.db().query_valid(paths).map_err(op_err)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The `.lock` a watcher such as `cachix watch-store` waits for:
    /// created with the guard, gone when it drops (after registration).
    #[test]
    fn lock_file_lives_as_long_as_the_guard() {
        let dir = tempfile::tempdir().unwrap();
        let path = StorePath::from_base_name("7rjj86a15146cq1d9aqcjhb3xfbyy0lc-x").unwrap();
        let lock_file = dir.path().join(format!("{}.lock", path.base_name()));
        let locks = Arc::new(PathLocks::default());
        let guard = PathGuard {
            locks: Arc::clone(&locks),
            path: path.clone(),
            lock_file: None,
            sched: None,
        }
        .with_lock_file(dir.path());
        assert!(lock_file.is_file());
        drop(guard);
        assert!(!lock_file.exists());

        // Without one (an unwritable store dir), dropping is a no-op.
        let guard = PathGuard {
            locks,
            path,
            lock_file: None,
            sched: None,
        }
        .with_lock_file(&dir.path().join("missing"));
        assert!(guard.lock_file.is_none());
    }
}
