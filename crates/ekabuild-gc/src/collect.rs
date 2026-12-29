//! `CollectGarbage` and `FindRoots`: the liveness walk, dead-set computation
//! and deletion, mirroring `LocalStore::collectGarbage` in
//! `nix:src/libstore/gc.cc` (2.37), with Determinate's fixes (see the crate
//! docs for the list).

use std::collections::{BTreeSet, HashMap, HashSet, VecDeque};
use std::fmt;
use std::fs;
use std::sync::Arc;

use ekabuild_core::{StoreDir, StorePath};
use tracing::{debug, warn};

use crate::error::{BoxError, DeleteError, GcError};
use crate::fsutil::GcLockFile;
use crate::paths::maybe_parse_store_path;
use crate::registry::{GcEpoch, TempRootRegistry};
use crate::roots::{CENSORED, GcLayout, PathValidity, Roots};
use crate::socket::GcSocketServer;
use crate::temproots::{StaleTempRoots, find_temp_roots};

/// What the GC needs to know about a valid path.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GcPathInfo {
    /// References (may include the path itself).
    pub references: Vec<StorePath>,
    /// The deriver, if recorded.
    pub deriver: Option<StorePath>,
}

/// The store operations the GC needs. `ekabuild-store` implements this over
/// its DB and materialised tree.
///
/// Contract:
/// - answers reflect the store *now*; never serve a cached negative
///   validity answer during a GC (Determinate #806);
/// - a path being added must be temp-rooted (via its session's
///   [`crate::TempRootSession::add`]) **before** it becomes valid or
///   appears in the store dir under its final name.
pub trait GcStore: PathValidity + Sync {
    /// The logical store dir.
    fn store_dir(&self) -> &StoreDir;

    /// `queryPathInfo` reduced to references and deriver; `None` if invalid.
    fn query_path_info(&self, path: &StorePath) -> Result<Option<GcPathInfo>, BoxError>;

    /// Valid referrers (`queryGCReferrers`); may include `path` itself.
    fn query_referrers(&self, path: &StorePath) -> Result<Vec<StorePath>, BoxError>;

    /// `queryPartialDerivationOutputMap(drv)` values (`None` = unknown output
    /// path, e.g. a floating CA output not yet built).
    fn query_derivation_outputs(&self, drv: &StorePath)
    -> Result<Vec<Option<StorePath>>, BoxError>;

    /// `queryValidDerivers(path)`: valid derivations with an output `path`.
    fn query_valid_derivers(&self, path: &StorePath) -> Result<Vec<StorePath>, BoxError>;

    /// Names in the real store dir (any order; `.`/`..`/`.links` are skipped
    /// by the caller). Errors abort the GC (Determinate #754).
    fn list_store_dir(&self) -> Result<Vec<String>, BoxError>;

    /// `invalidatePathChecked` + `deleteStorePath`: invalidate the path
    /// (failing with [`DeleteError::PathInUse`] if it still has valid
    /// referrers other than itself), then remove it from disk. Returns the
    /// freed-bytes estimate ([`crate::fsutil::delete_path`]).
    fn delete_path(&self, path: &StorePath) -> Result<u64, DeleteError>;

    /// Delete a store-dir entry that is not a store path (stray file,
    /// `*.lock`, `tmp-*`). `None` if skipped (a locked `tmp-*` dir). See
    /// [`crate::fsutil::delete_store_entry`].
    fn delete_entry(&self, name: &str) -> Result<Option<u64>, DeleteError>;

    /// Called under the GC lock before root discovery: drop caches
    /// (Determinate #806) and, if `deleting`, the `db/reserved` file.
    fn gc_started(&self, deleting: bool) -> Result<(), BoxError> {
        let _ = deleting;
        Ok(())
    }

    /// Called after a deleting run (also when `maxFreed` stopped it): the
    /// place for `.links` cleanup ([`crate::fsutil::clean_links_dir`]).
    fn deletion_finished(&self) -> Result<(), BoxError> {
        Ok(())
    }
}

/// `GCOptions::GCAction` (wire u64 0..=3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GcAction {
    ReturnLive = 0,
    ReturnDead = 1,
    DeleteDead = 2,
    DeleteSpecific = 3,
}

impl GcAction {
    /// From the wire value.
    pub fn from_u64(v: u64) -> Option<Self> {
        Some(match v {
            0 => Self::ReturnLive,
            1 => Self::ReturnDead,
            2 => Self::DeleteDead,
            3 => Self::DeleteSpecific,
            _ => return None,
        })
    }

    fn deletes(self) -> bool {
        matches!(self, Self::DeleteDead | Self::DeleteSpecific)
    }
}

/// `GCOptions::GCPaths`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GcPaths {
    WholeStore,
    SpecificPaths {
        paths: BTreeSet<StorePath>,
        /// Allow dead referrers of candidates to be deleted too.
        delete_referrers: bool,
    },
}

/// `GCOptions`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GcOptions {
    pub action: GcAction,
    /// Ignore reachability from permanent and runtime roots (temp roots
    /// still count). The daemon refuses it for every client
    /// (`you are not allowed to ignore liveness`).
    pub ignore_liveness: bool,
    pub paths_to_delete: GcPaths,
    /// Stop once more than this many bytes were freed.
    pub max_freed: u64,
}

impl Default for GcOptions {
    fn default() -> Self {
        Self {
            action: GcAction::DeleteDead,
            ignore_liveness: false,
            paths_to_delete: GcPaths::WholeStore,
            max_freed: u64::MAX,
        }
    }
}

/// `GCResults`: full path strings, and bytes freed.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GcResults {
    pub paths: BTreeSet<String>,
    pub bytes_freed: u64,
}

/// Which C++ interoperability mechanisms a run uses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CppInterop {
    /// Hold `<state>/gc.lock` exclusively for the run.
    pub gc_lock: bool,
    /// Serve `<state>/gc-socket/socket` for the run.
    pub gc_socket: bool,
    /// Read (and clean stale) `<state>/temproots/*`.
    pub temproots_files: bool,
}

impl Default for CppInterop {
    fn default() -> Self {
        Self {
            gc_lock: true,
            gc_socket: true,
            temproots_files: true,
        }
    }
}

/// GC settings (`GCSettings`/`LocalSettings` subset).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GcSettings {
    /// `keep-derivations` (default true): whole-store GC keeps derivers of
    /// live paths and only deletes a `.drv` together with its outputs.
    pub keep_derivations: bool,
    /// `keep-outputs` (default false): whole-store GC keeps outputs of live
    /// derivations.
    pub keep_outputs: bool,
    /// `ignore-gc-delete-failure` (a local store's setting, default false):
    /// continue past deletion failures with a warning
    /// (`nix:src/libstore/local-store.cc`, `deleteStorePath`).
    pub ignore_delete_failure: bool,
    /// C++ interop mechanisms.
    pub interop: CppInterop,
}

impl Default for GcSettings {
    fn default() -> Self {
        Self {
            keep_derivations: true,
            keep_outputs: false,
            ignore_delete_failure: false,
            interop: CppInterop::default(),
        }
    }
}

/// Why a path could not be deleted (Determinate #130, "why alive").
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AliveReason {
    /// Reached the GC root `root` (labels: link paths or `{censored}`).
    Root {
        root: StorePath,
        links: BTreeSet<String>,
    },
    /// Reached a temporary root.
    TempRoot { root: StorePath },
    /// Reached `path`, already known to be alive.
    ReferencedBy { path: StorePath },
    /// `SpecificPaths` without `deleteReferrers`: referrer `path` was not
    /// requested.
    NotRequested { path: StorePath },
    /// The store refused to invalidate it (`PathInUse`).
    InUse { message: String },
}

impl AliveReason {
    /// A Determinate-style explanation for `path`.
    pub fn explain(&self, store_dir: &StoreDir, path: &StorePath) -> String {
        let p = store_dir.display(path);
        match self {
            Self::Root { root, links } => {
                let link = links.iter().next().cloned().unwrap_or_default();
                let by = if link.starts_with('{') {
                    format!("in use by '{link}'")
                } else {
                    format!("referenced by the GC root '{link}'")
                };
                if root == path {
                    format!("Cannot delete path '{p}' because it's {by}")
                } else {
                    format!(
                        "Cannot delete path '{p}' because it's referenced by path '{}', which is {by}",
                        store_dir.display(root)
                    )
                }
            }
            Self::TempRoot { root } => format!(
                "Cannot delete path '{p}' because it's in use by a temporary root '{}'",
                store_dir.display(root)
            ),
            Self::ReferencedBy { path: r } | Self::NotRequested { path: r } => format!(
                "Cannot delete path '{p}' because it's referenced by path '{}'",
                store_dir.display(r)
            ),
            Self::InUse { message } => format!("Cannot delete path '{p}': {message}"),
        }
    }
}

/// GC stages, as Determinate's activities (#808).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GcStage {
    FindGcRoots,
    FindGarbage,
    DeleteGarbage,
    DeleteUnusedLinks,
}

/// Progress counters: Determinate's `nix.gc.{alive_paths,dead_paths,
/// deleted_paths,freed_bytes}` (#808).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct GcProgress {
    pub alive_paths: u64,
    pub dead_paths: u64,
    pub deleted_paths: u64,
    pub freed_bytes: u64,
}

/// Receives stage changes and progress; the daemon forwards them as
/// activities / `STDERR_RESULT`s.
pub trait GcObserver: Sync {
    fn stage(&self, _stage: GcStage) {}
    fn progress(&self, _progress: &GcProgress) {}
}

/// An observer that ignores everything.
#[derive(Debug, Clone, Copy, Default)]
pub struct NoObserver;

impl GcObserver for NoObserver {}

/// The garbage collector over a store, a layout and a temp-root registry.
pub struct GarbageCollector<'a, S: GcStore + ?Sized> {
    store: &'a S,
    layout: &'a GcLayout,
    registry: &'a Arc<TempRootRegistry>,
    settings: GcSettings,
    observer: &'a dyn GcObserver,
}

impl<S: GcStore + ?Sized> fmt::Debug for GarbageCollector<'_, S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GarbageCollector")
            .field("layout", self.layout)
            .field("settings", &self.settings)
            .finish_non_exhaustive()
    }
}

enum Stop {
    Limit,
    Err(GcError),
}

impl From<GcError> for Stop {
    fn from(e: GcError) -> Self {
        Self::Err(e)
    }
}

fn store_err(e: BoxError) -> Stop {
    Stop::Err(GcError::Store(e))
}

impl<'a, S: GcStore + ?Sized> GarbageCollector<'a, S> {
    pub fn new(
        store: &'a S,
        layout: &'a GcLayout,
        registry: &'a Arc<TempRootRegistry>,
        settings: GcSettings,
    ) -> Self {
        Self {
            store,
            layout,
            registry,
            settings,
            observer: &NoObserver,
        }
    }

    /// Report stages and progress to `observer`.
    pub fn with_observer(mut self, observer: &'a dyn GcObserver) -> Self {
        self.observer = observer;
        self
    }

    /// `FindRoots` (op 14): gcroots, profiles, runtime roots, temp-roots
    /// files and session temp roots. Pass `censor = !trusted`. Stale
    /// temp-roots files are left alone (no `gc.lock` is held).
    pub fn find_roots(&self, censor: bool) -> Result<Roots, GcError> {
        let mut roots = Roots::new();
        // Unreadable potential roots were logged; listing roots goes on, as
        // upstream's `--print-roots` does.
        let _unreadable = self
            .layout
            .find_roots_no_temp(self.store, censor, &mut roots)?;
        if self.settings.interop.temproots_files {
            find_temp_roots(
                &self.layout.temproots_dir(),
                self.store.store_dir(),
                StaleTempRoots::Keep,
                censor,
                &mut roots,
            )?;
        }
        self.registry.session_roots(censor, &mut roots);
        Ok(roots)
    }

    /// `CollectGarbage` (op 20). Blocking: run it on a blocking thread.
    pub fn collect_garbage(&self, options: &GcOptions) -> Result<GcResults, GcError> {
        if let GcPaths::SpecificPaths { paths, .. } = &options.paths_to_delete
            && paths.is_empty()
        {
            return Ok(GcResults::default());
        }
        let deleting = options.action.deletes();
        let interop = self.settings.interop;

        let epoch = self.registry.begin_gc();
        let _lock = if interop.gc_lock {
            let p = self.layout.gc_lock_path();
            if let Some(dir) = p.parent() {
                fs::create_dir_all(dir)
                    .map_err(|e| GcError::io_path("creating directory", dir, e))?;
            }
            Some(GcLockFile::acquire_exclusive(&p)?)
        } else {
            None
        };
        let server = if interop.gc_socket {
            Some(GcSocketServer::start(
                &self.layout.gc_socket_path(),
                self.store.store_dir().clone(),
                self.registry.clone(),
            )?)
        } else {
            None
        };

        let result = self.run(&epoch, options, deleting);

        if let Some(s) = server {
            s.stop();
        }
        drop(epoch);
        result
    }

    fn run(
        &self,
        epoch: &GcEpoch,
        options: &GcOptions,
        deleting: bool,
    ) -> Result<GcResults, GcError> {
        self.store.gc_started(deleting).map_err(GcError::Store)?;

        // Find the roots. With the GC lock held, permanent roots can't grow.
        self.observer.stage(GcStage::FindGcRoots);
        crate::print_info!("finding garbage collector roots...");
        let mut root_map = Roots::new();
        if !options.ignore_liveness {
            // Upstream always censors inside the GC.
            let unreadable = self
                .layout
                .find_roots_no_temp(self.store, true, &mut root_map)?;
            // Fail closed (concern 221): a root this process cannot read may
            // protect anything, so a deleting GC deletes nothing. Upstream
            // runs as root and only logs; the read-only actions go on with
            // a warning (their answer may list protected paths as dead).
            if !unreadable.is_empty() {
                if deleting {
                    return Err(GcError::UnreadableRoots(unreadable));
                }
                for u in &unreadable {
                    warn!(
                        "cannot read potential root {u}; paths it protects may be listed as dead"
                    );
                }
            }
        }
        // Temp roots created before we took the lock; newer ones arrive via
        // the registry (sessions) or the socket.
        if self.settings.interop.temproots_files {
            let mut temp = Roots::new();
            find_temp_roots(
                &self.layout.temproots_dir(),
                self.store.store_dir(),
                StaleTempRoots::Remove,
                true,
                &mut temp,
            )?;
            for (p, labels) in temp {
                epoch.add_scoped(&p);
                root_map.entry(p).or_default().extend(labels);
            }
        }
        for p in epoch.session_root_paths() {
            root_map.entry(p).or_default().insert(CENSORED.to_owned());
        }

        let mut run = Run {
            gc: self,
            epoch,
            options,
            deleting,
            whole_store: matches!(options.paths_to_delete, GcPaths::WholeStore),
            roots: root_map,
            alive: HashSet::new(),
            dead: HashSet::new(),
            referrers_cache: HashMap::new(),
            reasons: HashMap::new(),
            results: GcResults::default(),
            deleted: 0,
        };

        self.observer.stage(if deleting {
            GcStage::DeleteGarbage
        } else {
            GcStage::FindGarbage
        });
        match run.walk() {
            Ok(()) | Err(Stop::Limit) => {}
            Err(Stop::Err(e)) => return Err(e),
        }
        run.report();

        let store_dir = self.store.store_dir();
        match options.action {
            GcAction::ReturnLive => {
                run.results.paths = run.alive.iter().map(|p| store_dir.display(p)).collect();
            }
            GcAction::ReturnDead => {
                run.results.paths = run.dead.iter().map(|p| store_dir.display(p)).collect();
            }
            GcAction::DeleteDead | GcAction::DeleteSpecific => {
                self.observer.stage(GcStage::DeleteUnusedLinks);
                self.store.deletion_finished().map_err(GcError::Store)?;
            }
        }
        Ok(run.results)
    }
}

/// Clears `pending` when a candidate's traversal ends (upstream
/// `releasePending`).
struct PendingGuard<'a>(&'a GcEpoch);

impl Drop for PendingGuard<'_> {
    fn drop(&mut self) {
        self.0.clear_pending();
    }
}

struct Run<'r, 'a, S: GcStore + ?Sized> {
    gc: &'r GarbageCollector<'a, S>,
    epoch: &'r GcEpoch,
    options: &'r GcOptions,
    deleting: bool,
    whole_store: bool,
    roots: Roots,
    alive: HashSet<StorePath>,
    dead: HashSet<StorePath>,
    referrers_cache: HashMap<StorePath, Vec<StorePath>>,
    reasons: HashMap<StorePath, AliveReason>,
    results: GcResults,
    deleted: u64,
}

impl<S: GcStore + ?Sized> Run<'_, '_, S> {
    fn store(&self) -> &S {
        self.gc.store
    }

    fn settings(&self) -> &GcSettings {
        &self.gc.settings
    }

    fn full(&self, p: &StorePath) -> String {
        self.store().store_dir().display(p)
    }

    fn valid(&self, p: &StorePath) -> Result<bool, Stop> {
        self.store().is_valid_path(p).map_err(store_err)
    }

    fn report(&self) {
        self.gc.observer.progress(&GcProgress {
            alive_paths: self.alive.len() as u64,
            dead_paths: self.dead.len() as u64,
            deleted_paths: self.deleted,
            freed_bytes: self.results.bytes_freed,
        });
    }

    fn walk(&mut self) -> Result<(), Stop> {
        match &self.options.paths_to_delete {
            GcPaths::SpecificPaths { paths, .. } => {
                match self.options.action {
                    GcAction::DeleteDead => {
                        crate::print_info!("deleting garbage within specified paths...")
                    }
                    GcAction::DeleteSpecific => crate::print_info!("deleting specified paths..."),
                    _ => crate::print_info!("determining live/dead paths..."),
                }
                for p in paths {
                    self.maybe_delete_referrers_closure(p)?;
                    self.report();
                    if !self.dead.contains(p) {
                        if self.options.action == GcAction::DeleteSpecific {
                            return Err(Stop::Err(GcError::StillAlive {
                                path: self.full(p),
                                reason: self.reasons.get(p).cloned(),
                            }));
                        }
                        crate::client_log!(
                            DEBUG,
                            crate::clientlog::LVL_DEBUG,
                            "cannot delete '{}' because it's still alive",
                            self.full(p)
                        );
                    }
                }
            }
            GcPaths::WholeStore => {
                if self.options.max_freed == 0 {
                    return Ok(());
                }
                match self.options.action {
                    GcAction::DeleteDead => crate::print_info!("deleting garbage..."),
                    GcAction::DeleteSpecific => return Err(GcError::DeleteEntireStore.into()),
                    _ => crate::print_info!("determining live/dead paths..."),
                }
                let names = self.store().list_store_dir().map_err(store_err)?;
                let store_dir = self.store().store_dir().clone();
                for name in names {
                    if name == "." || name == ".." || name == ".links" {
                        continue;
                    }
                    let full = format!("{}/{name}", store_dir.as_str());
                    if let Some(p) = maybe_parse_store_path(&store_dir, &full) {
                        self.maybe_delete_referrers_closure(&p)?;
                        self.report();
                    } else if self.deleting {
                        self.delete_entry(&name, full)?;
                    }
                }
            }
        }
        Ok(())
    }

    fn check_limit(&self) -> Result<(), Stop> {
        if self.results.bytes_freed > self.options.max_freed {
            crate::print_info!(
                "deleted more than {} bytes; stopping",
                self.options.max_freed
            );
            return Err(Stop::Limit);
        }
        Ok(())
    }

    fn delete_entry(&mut self, name: &str, full: String) -> Result<(), Stop> {
        // Upstream prints `deleting` before deleting, after the `tmp-*`
        // lock check; here the skip is known only afterwards.
        match self.store().delete_entry(name) {
            Ok(None) => return Ok(()),
            Ok(Some(bytes)) => {
                crate::print_info!("deleting '{full}'");
                self.results.paths.insert(full);
                self.results.bytes_freed += bytes;
                self.deleted += 1;
            }
            Err(e) => {
                crate::print_info!("deleting '{full}'");
                self.delete_failed(&full, e, false)?;
            }
        }
        self.check_limit()
    }

    /// `LocalStore::deleteStorePath`'s failure: a warning with
    /// `ignore-gc-delete-failure`, else the error. `known`: a store path
    /// (else other garbage in the store dir).
    fn delete_failed(&self, full: &str, e: DeleteError, known: bool) -> Result<(), Stop> {
        let source = match e {
            DeleteError::PathInUse(m) => m.into(),
            DeleteError::Other(e) => e,
        };
        if self.settings().ignore_delete_failure {
            if known {
                warn!("ignoring failure to remove store path \"{full}\": {source}");
            } else {
                warn!("ignoring failure to remove garbage in store directory \"{full}\": {source}");
            }
            Ok(())
        } else {
            Err(Stop::Err(GcError::Delete {
                path: full.to_owned(),
                known,
                source,
            }))
        }
    }

    /// Mark `p` and its closure alive. With `keep-outputs`/`keep-derivations`
    /// (whole-store only) the closure includes outputs of derivations and
    /// derivers. Stops at paths already alive (Determinate #805); `alive` is
    /// kept closed under this relation, so that is exact.
    fn mark_alive(&mut self, p: &StorePath) -> Result<(), Stop> {
        let (outputs, derivers) = if self.whole_store {
            (
                self.settings().keep_outputs,
                self.settings().keep_derivations,
            )
        } else {
            (false, false)
        };
        let mut stack = vec![p.clone()];
        while let Some(x) = stack.pop() {
            if self.alive.contains(&x) {
                continue;
            }
            self.alive.insert(x.clone());
            let Some(info) = self.store().query_path_info(&x).map_err(store_err)? else {
                continue;
            };
            stack.extend(
                info.references
                    .into_iter()
                    .filter(|r| *r != x && !self.alive.contains(r)),
            );
            if outputs && x.is_derivation() {
                for o in self
                    .store()
                    .query_derivation_outputs(&x)
                    .map_err(store_err)?
                    .into_iter()
                    .flatten()
                {
                    if !self.alive.contains(&o) && self.valid(&o)? {
                        stack.push(o);
                    }
                }
            }
            if derivers
                && let Some(d) = info.deriver
                && !self.alive.contains(&d)
                && self.valid(&d)?
            {
                stack.push(d);
            }
        }
        Ok(())
    }

    fn keep(&mut self, start: &StorePath, reason: AliveReason) -> Result<(), Stop> {
        if let AliveReason::Root { root, .. } | AliveReason::TempRoot { root } = &reason {
            let root = root.clone();
            self.mark_alive(&root)?;
        }
        self.mark_alive(start)?;
        if !self.whole_store {
            self.reasons.insert(start.clone(), reason);
        }
        Ok(())
    }

    fn referrers(&mut self, p: &StorePath) -> Result<Vec<StorePath>, Stop> {
        if let Some(r) = self.referrers_cache.get(p) {
            return Ok(r.clone());
        }
        let r = self.store().query_referrers(p).map_err(store_err)?;
        self.referrers_cache.insert(p.clone(), r.clone());
        Ok(r)
    }

    /// Upstream `maybeDeleteReferrersClosure`: BFS over referrers (plus
    /// derivation-output / deriver edges for whole-store GC) from `start`.
    /// If nothing reached is alive, everything visited is garbage and is
    /// deleted referrers-first.
    fn maybe_delete_referrers_closure(&mut self, start: &StorePath) -> Result<(), Stop> {
        let epoch = self.epoch;
        let _release = PendingGuard(epoch);
        let mut visited = BTreeSet::new();
        let mut todo = VecDeque::new();
        visited.insert(start.clone());
        todo.push_back(start.clone());

        while let Some(path) = todo.pop_front() {
            if self.alive.contains(&path) {
                debug!(
                    "cannot delete '{}' because '{}' is alive",
                    self.full(start),
                    self.full(&path)
                );
                return self.keep(start, AliveReason::ReferencedBy { path });
            }
            if self.dead.contains(&path) {
                continue;
            }
            if let Some(links) = self.roots.get(&path) {
                debug!("cannot delete '{}' because it's a root", self.full(&path));
                let links = links.clone();
                return self.keep(start, AliveReason::Root { root: path, links });
            }
            if let GcPaths::SpecificPaths {
                paths,
                delete_referrers: false,
            } = &self.options.paths_to_delete
                && !paths.contains(&path)
            {
                debug!(
                    "cannot delete '{}' because '{}' is not in the specified paths to delete",
                    self.full(start),
                    self.full(&path)
                );
                if !self.whole_store {
                    self.reasons
                        .insert(start.clone(), AliveReason::NotRequested { path });
                }
                return Ok(());
            }
            // Only the membership check + `pending` are serialised against
            // registrations; marking happens outside (Determinate #769).
            if epoch.check_temp_root_or_pend(&path) {
                debug!(
                    "cannot delete '{}' because it's a temporary root",
                    self.full(&path)
                );
                return self.keep(start, AliveReason::TempRoot { root: path });
            }

            if self.valid(&path)? {
                for r in self.referrers(&path)? {
                    if visited.insert(r.clone()) {
                        todo.push_back(r);
                    }
                }
                if self.whole_store {
                    let mut extra = Vec::new();
                    // keep-derivations: delete a .drv only with its outputs.
                    if self.settings().keep_derivations && path.is_derivation() {
                        for o in self
                            .store()
                            .query_derivation_outputs(&path)
                            .map_err(store_err)?
                            .into_iter()
                            .flatten()
                        {
                            if self.valid(&o)?
                                && self
                                    .store()
                                    .query_path_info(&o)
                                    .map_err(store_err)?
                                    .is_some_and(|i| i.deriver.as_ref() == Some(&path))
                            {
                                extra.push(o);
                            }
                        }
                    }
                    // keep-outputs: delete an output only with its derivers.
                    if self.settings().keep_outputs {
                        extra.extend(
                            self.store()
                                .query_valid_derivers(&path)
                                .map_err(store_err)?,
                        );
                    }
                    for e in extra {
                        if visited.insert(e.clone()) {
                            todo.push_back(e);
                        }
                    }
                }
            }
        }

        for path in self.topo_sort(&visited)? {
            if !self.dead.insert(path.clone()) {
                continue;
            }
            if !self.deleting {
                continue;
            }
            // Re-check: a temp root may have arrived since the BFS visited
            // this path. Determinate also takes it out of `dead` (#9).
            if epoch.check_temp_root_or_pend(&path) {
                debug!(
                    "not deleting '{}' because it became a temporary root after initial scan",
                    self.full(&path)
                );
                self.dead.remove(&path);
                self.keep(&path, AliveReason::TempRoot { root: path.clone() })?;
                continue;
            }
            let full = self.full(&path);
            // `deleteFromStore`: printed before the deletion.
            crate::print_info!("deleting '{full}'");
            let r = self.store().delete_path(&path);
            epoch.clear_pending();
            match r {
                Ok(bytes) => {
                    self.results.paths.insert(full);
                    self.results.bytes_freed += bytes;
                    self.deleted += 1;
                    self.referrers_cache.remove(&path);
                    self.check_limit()?;
                }
                // Upstream only logs "BUG: …" (issue 11923); Determinate
                // keeps the path alive.
                Err(DeleteError::PathInUse(message)) => {
                    warn!("not deleting '{full}': {message}");
                    self.dead.remove(&path);
                    self.keep(&path, AliveReason::InUse { message })?;
                }
                Err(e) => self.delete_failed(&full, e, true)?,
            }
        }
        Ok(())
    }

    /// Upstream `topoSortPaths`: referrers before references, among `items`.
    fn topo_sort(&self, items: &BTreeSet<StorePath>) -> Result<Vec<StorePath>, Stop> {
        struct Frame {
            node: StorePath,
            children: Vec<StorePath>,
            idx: usize,
        }
        let children = |p: &StorePath| -> Result<Vec<StorePath>, Stop> {
            let mut refs = self
                .store()
                .query_path_info(p)
                .map_err(store_err)?
                .map(|i| i.references)
                .unwrap_or_default();
            refs.sort();
            refs.dedup();
            Ok(refs)
        };
        let mut sorted = Vec::with_capacity(items.len());
        let mut visited = HashSet::new();
        let mut parents = HashSet::new();
        for i in items {
            if !visited.insert(i.clone()) {
                continue;
            }
            parents.insert(i.clone());
            let mut stack = vec![Frame {
                node: i.clone(),
                children: children(i)?,
                idx: 0,
            }];
            while let Some(top) = stack.last_mut() {
                if top.idx < top.children.len() {
                    let c = top.children[top.idx].clone();
                    top.idx += 1;
                    if c == top.node || !items.contains(&c) {
                        continue;
                    }
                    if parents.contains(&c) {
                        return Err(Stop::Err(GcError::Cycle {
                            path: self.full(&c),
                            parent: self.full(&top.node),
                        }));
                    }
                    if !visited.insert(c.clone()) {
                        continue;
                    }
                    parents.insert(c.clone());
                    let kids = children(&c)?;
                    stack.push(Frame {
                        node: c,
                        children: kids,
                        idx: 0,
                    });
                } else if let Some(f) = stack.pop() {
                    parents.remove(&f.node);
                    sorted.push(f.node);
                }
            }
        }
        sorted.reverse();
        Ok(sorted)
    }
}
