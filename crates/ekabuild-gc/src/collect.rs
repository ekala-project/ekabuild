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
    /// NAR size (for `gc-retention-max-size`).
    pub nar_size: u64,
    /// Registration time, unix seconds (for `gc-retention-period`).
    pub registration_time: u64,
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

    /// Valid referrers (`queryGCReferrers`); may include `path` itself. In
    /// store-path order (the walk's BFS order, which the in-memory mark
    /// reproduces).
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

    /// The whole graph in one read, for the in-memory mark
    /// ([`MarkStrategy::InMemory`]): every registered path with its
    /// validity, deriver and references, consistent with the per-path
    /// answers above. `None` (the default) builds it from those answers.
    fn graph_snapshot(&self) -> Result<Option<GcSnapshot>, BoxError> {
        Ok(None)
    }

    /// Which of these (valid, dead) paths something can give back after
    /// deletion: a configured substituter has it, or it goes to the cold
    /// tier (`gc-retention-unsubstitutable`). The default: none.
    fn restorable(&self, paths: &[StorePath]) -> Result<HashSet<StorePath>, BoxError> {
        let _ = paths;
        Ok(HashSet::new())
    }
}

/// [`GcStore::graph_snapshot`]: parallel vectors, one entry per path.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GcSnapshot {
    /// Every registered path (any order).
    pub paths: Vec<StorePath>,
    /// Whether each is valid.
    pub valid: Vec<bool>,
    /// Each one's deriver, if recorded.
    pub deriver: Vec<Option<StorePath>>,
    /// `(referrer, reference)` indices into `paths`, self-references
    /// included, of every path (valid or not).
    pub refs: Vec<(u32, u32)>,
    /// Each one's NAR size (may be empty: 0), for the retention policies.
    pub nar_size: Vec<u64>,
    /// Each one's registration time, unix seconds (may be empty: 0).
    pub registration_time: Vec<u64>,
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
    /// How a whole-store run computes liveness (`gc-mark`).
    pub mark: MarkStrategy,
    /// `gc-retention-*`: dead paths a whole-store run keeps anyway.
    pub retention: crate::policy::GcRetention,
    /// Last uses by hash part for `gc-retention-period`; `None`: the
    /// registry's ([`TempRootRegistry::last_uses`]), read when the run
    /// needs them.
    pub last_uses: Option<Arc<HashMap<String, u64>>>,
}

impl Default for GcSettings {
    fn default() -> Self {
        Self {
            keep_derivations: true,
            keep_outputs: false,
            ignore_delete_failure: false,
            interop: CppInterop::default(),
            mark: MarkStrategy::default(),
            retention: crate::policy::GcRetention::default(),
            last_uses: None,
        }
    }
}

/// How a whole-store run reads the graph (`gc-mark`, Decision 42 (j)).
/// Both give the same answers (see [`crate::mark`]); `SpecificPaths` runs
/// always walk.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MarkStrategy {
    /// Upstream's per-candidate walk, one store query per question.
    Walk,
    /// A snapshot of the whole store, liveness seeded in one pass.
    InMemory,
    /// [`Self::InMemory`] once the store dir has at least `threshold`
    /// entries, else [`Self::Walk`].
    Auto { threshold: usize },
}

impl Default for MarkStrategy {
    fn default() -> Self {
        Self::Auto {
            threshold: crate::mark::DEFAULT_THRESHOLD,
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

pub(crate) enum Stop {
    Limit,
    Err(GcError),
}

impl From<GcError> for Stop {
    fn from(e: GcError) -> Self {
        Self::Err(e)
    }
}

pub(crate) fn store_err(e: BoxError) -> Stop {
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

        let whole_store = matches!(options.paths_to_delete, GcPaths::WholeStore);
        // The store dir is listed once, before the walk; a failure is
        // reported where the walk lists it (after its first line).
        let names: Result<Vec<String>, BoxError> = if whole_store
            && options.max_freed != 0
            && options.action != GcAction::DeleteSpecific
        {
            self.store.list_store_dir()
        } else {
            Ok(Vec::new())
        };

        self.observer.stage(if deleting {
            GcStage::DeleteGarbage
        } else {
            GcStage::FindGarbage
        });
        let in_memory = whole_store
            && names.as_ref().is_ok_and(|n| match self.settings.mark {
                MarkStrategy::Walk => false,
                MarkStrategy::InMemory => true,
                MarkStrategy::Auto { threshold } => n.len() >= threshold,
            });
        // Retention policies (whole-store only, and never for a run that
        // does nothing): the paths they keep join the roots.
        let mut graph = None;
        if whole_store
            && options.max_freed != 0
            && options.action != GcAction::DeleteSpecific
            && self.settings.retention.active()
            && let Ok(n) = &names
        {
            let mut g = crate::mark::MemGraph::build(self.store, n, &root_map, &self.settings)
                .map_err(GcError::Store)?;
            let uses = match &self.settings.last_uses {
                Some(u) => Arc::clone(u),
                None => Arc::new(self.registry.last_uses()),
            };
            let kept = crate::policy::retention_roots(
                &mut g,
                self.store,
                &root_map,
                &self.settings,
                &uses,
            )
            .map_err(GcError::Store)?;
            if !kept.is_empty() {
                crate::print_info!(
                    "keeping {} dead paths by the retention policy (gc-retention-*)",
                    kept.len()
                );
            }
            for p in kept {
                root_map
                    .entry(p)
                    .or_default()
                    .insert(crate::policy::RETENTION_ROOT.to_owned());
            }
            graph = Some(g);
        }
        if in_memory && let Ok(n) = &names {
            let graph = match graph {
                Some(g) => g,
                None => crate::mark::MemGraph::build(self.store, n, &root_map, &self.settings)
                    .map_err(GcError::Store)?,
            };
            let mut run = Run::new(self, graph, epoch, options, deleting, &root_map);
            if options.max_freed != 0 {
                run.seed(n).map_err(GcError::Store)?;
            }
            run.finish(names)
        } else {
            let graph = DbGraph {
                store: self.store,
                referrers_cache: HashMap::new(),
            };
            Run::new(self, graph, epoch, options, deleting, &root_map).finish(names)
        }
    }
}

/// How the walk reads the store's graph: [`DbGraph`] asks the store per
/// path (the original walk), [`crate::mark::MemGraph`] answers from a
/// snapshot of the whole store taken at the start of the run. The walk
/// ([`Run`]) is the same code over both, so both give the same answers
/// for the same graph; the snapshot's speed comes from answering without
/// queries and from seeding the live set in one pass ([`Run::seed`]).
pub(crate) trait Graph {
    /// A node: the store path itself, or an index into the snapshot
    /// (numbered in store-path order, so that `Ord` agrees).
    type Id: Clone + Eq + std::hash::Hash + Ord + fmt::Debug;

    /// The node of `path`, if the graph knows it.
    fn id(&self, path: &StorePath) -> Option<Self::Id>;
    /// The path of a node.
    fn path<'x>(&'x self, id: &'x Self::Id) -> &'x StorePath;
    /// `isValidPath`.
    fn valid(&mut self, id: &Self::Id) -> Result<bool, BoxError>;
    /// References and deriver of a valid node (`queryPathInfo`); `None` if
    /// invalid. A deriver the graph does not know is `None` too (it is not
    /// valid).
    fn info(&mut self, id: &Self::Id) -> Result<Option<NodeInfo<Self::Id>>, BoxError>;
    /// Valid referrers, in store-path order (`queryGCReferrers`).
    fn referrers(&mut self, id: &Self::Id) -> Result<Vec<Self::Id>, BoxError>;
    /// Known outputs of a derivation (`queryPartialDerivationOutputMap`
    /// values that are set).
    fn outputs(&mut self, id: &Self::Id) -> Result<Vec<Self::Id>, BoxError>;
    /// `queryValidDerivers`.
    fn valid_derivers(&mut self, id: &Self::Id) -> Result<Vec<Self::Id>, BoxError>;
    /// The node was deleted.
    fn deleted(&mut self, id: &Self::Id);
}

/// [`Graph::info`].
pub(crate) struct NodeInfo<I> {
    pub(crate) references: Vec<I>,
    pub(crate) deriver: Option<I>,
}

/// The store as a [`Graph`], one query per question: the original walk.
pub(crate) struct DbGraph<'s, S: GcStore + ?Sized> {
    store: &'s S,
    referrers_cache: HashMap<StorePath, Vec<StorePath>>,
}

impl<S: GcStore + ?Sized> Graph for DbGraph<'_, S> {
    type Id = StorePath;

    fn id(&self, path: &StorePath) -> Option<StorePath> {
        Some(path.clone())
    }

    fn path<'x>(&'x self, id: &'x StorePath) -> &'x StorePath {
        id
    }

    fn valid(&mut self, id: &StorePath) -> Result<bool, BoxError> {
        self.store.is_valid_path(id)
    }

    fn info(&mut self, id: &StorePath) -> Result<Option<NodeInfo<StorePath>>, BoxError> {
        Ok(self.store.query_path_info(id)?.map(|i| NodeInfo {
            references: i.references,
            deriver: i.deriver,
        }))
    }

    fn referrers(&mut self, id: &StorePath) -> Result<Vec<StorePath>, BoxError> {
        if let Some(r) = self.referrers_cache.get(id) {
            return Ok(r.clone());
        }
        let r = self.store.query_referrers(id)?;
        self.referrers_cache.insert(id.clone(), r.clone());
        Ok(r)
    }

    fn outputs(&mut self, id: &StorePath) -> Result<Vec<StorePath>, BoxError> {
        Ok(self
            .store
            .query_derivation_outputs(id)?
            .into_iter()
            .flatten()
            .collect())
    }

    fn valid_derivers(&mut self, id: &StorePath) -> Result<Vec<StorePath>, BoxError> {
        self.store.query_valid_derivers(id)
    }

    fn deleted(&mut self, id: &StorePath) {
        self.referrers_cache.remove(id);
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

pub(crate) struct Run<'r, 'a, S: GcStore + ?Sized, G: Graph> {
    gc: &'r GarbageCollector<'a, S>,
    pub(crate) graph: G,
    epoch: &'r GcEpoch,
    options: &'r GcOptions,
    deleting: bool,
    whole_store: bool,
    roots: HashMap<G::Id, BTreeSet<String>>,
    pub(crate) alive: HashSet<G::Id>,
    dead: HashSet<G::Id>,
    reasons: HashMap<G::Id, AliveReason>,
    results: GcResults,
    deleted: u64,
}

impl<'r, 'a, S: GcStore + ?Sized, G: Graph> Run<'r, 'a, S, G> {
    fn new(
        gc: &'r GarbageCollector<'a, S>,
        graph: G,
        epoch: &'r GcEpoch,
        options: &'r GcOptions,
        deleting: bool,
        root_map: &Roots,
    ) -> Self {
        let roots = root_map
            .iter()
            .filter_map(|(p, l)| Some((graph.id(p)?, l.clone())))
            .collect();
        Self {
            gc,
            graph,
            epoch,
            options,
            deleting,
            whole_store: matches!(options.paths_to_delete, GcPaths::WholeStore),
            roots,
            alive: HashSet::new(),
            dead: HashSet::new(),
            reasons: HashMap::new(),
            results: GcResults::default(),
            deleted: 0,
        }
    }

    /// Walk, then fill in the answer for the action.
    fn finish(mut self, names: Result<Vec<String>, BoxError>) -> Result<GcResults, GcError> {
        match self.walk(names) {
            Ok(()) | Err(Stop::Limit) => {}
            Err(Stop::Err(e)) => return Err(e),
        }
        self.report();

        let store_dir = self.store().store_dir().clone();
        match self.options.action {
            GcAction::ReturnLive => {
                self.results.paths = self
                    .alive
                    .iter()
                    .map(|p| store_dir.display(self.graph.path(p)))
                    .collect();
            }
            GcAction::ReturnDead => {
                self.results.paths = self
                    .dead
                    .iter()
                    .map(|p| store_dir.display(self.graph.path(p)))
                    .collect();
            }
            GcAction::DeleteDead | GcAction::DeleteSpecific => {
                self.gc.observer.stage(GcStage::DeleteUnusedLinks);
                self.store().deletion_finished().map_err(GcError::Store)?;
            }
        }
        Ok(self.results)
    }

    pub(crate) fn store(&self) -> &'a S {
        self.gc.store
    }

    /// The roots' nodes.
    pub(crate) fn root_ids(&self) -> impl Iterator<Item = G::Id> + '_ {
        self.roots.keys().cloned()
    }

    fn settings(&self) -> &GcSettings {
        &self.gc.settings
    }

    fn full(&self, p: &G::Id) -> String {
        self.store().store_dir().display(self.graph.path(p))
    }

    fn valid(&mut self, p: &G::Id) -> Result<bool, Stop> {
        self.graph.valid(p).map_err(store_err)
    }

    fn info(&mut self, p: &G::Id) -> Result<Option<NodeInfo<G::Id>>, Stop> {
        self.graph.info(p).map_err(store_err)
    }

    fn report(&self) {
        self.gc.observer.progress(&GcProgress {
            alive_paths: self.alive.len() as u64,
            dead_paths: self.dead.len() as u64,
            deleted_paths: self.deleted,
            freed_bytes: self.results.bytes_freed,
        });
    }

    fn walk(&mut self, names: Result<Vec<String>, BoxError>) -> Result<(), Stop> {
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
                    let Some(id) = self.graph.id(p) else {
                        continue;
                    };
                    self.maybe_delete_referrers_closure(&id)?;
                    self.report();
                    if !self.dead.contains(&id) {
                        if self.options.action == GcAction::DeleteSpecific {
                            return Err(Stop::Err(GcError::StillAlive {
                                path: self.full(&id),
                                reason: self.reasons.get(&id).cloned(),
                            }));
                        }
                        crate::client_log!(
                            DEBUG,
                            crate::clientlog::LVL_DEBUG,
                            "cannot delete '{}' because it's still alive",
                            self.full(&id)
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
                let names = names.map_err(store_err)?;
                let store_dir = self.store().store_dir().clone();
                for name in &names {
                    if name == "." || name == ".." || name == ".links" {
                        continue;
                    }
                    let full = format!("{}/{name}", store_dir.as_str());
                    if let Some(p) = maybe_parse_store_path(&store_dir, &full) {
                        if let Some(id) = self.graph.id(&p) {
                            self.maybe_delete_referrers_closure(&id)?;
                            self.report();
                        }
                    } else if self.deleting {
                        self.delete_entry(name, full)?;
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

    /// Whether `keep-outputs`/`keep-derivations` apply (whole-store only).
    pub(crate) fn keep_flags(&self) -> (bool, bool) {
        if self.whole_store {
            (
                self.settings().keep_outputs,
                self.settings().keep_derivations,
            )
        } else {
            (false, false)
        }
    }

    /// Mark `p` and its closure alive. With `keep-outputs`/`keep-derivations`
    /// (whole-store only) the closure includes outputs of derivations and
    /// derivers. Stops at paths already alive (Determinate #805); `alive` is
    /// kept closed under this relation, so that is exact.
    pub(crate) fn mark_alive(&mut self, p: &G::Id) -> Result<(), Stop> {
        let (outputs, derivers) = self.keep_flags();
        let mut stack = vec![p.clone()];
        while let Some(x) = stack.pop() {
            if self.alive.contains(&x) {
                continue;
            }
            self.alive.insert(x.clone());
            let Some(info) = self.info(&x)? else {
                continue;
            };
            stack.extend(
                info.references
                    .into_iter()
                    .filter(|r| *r != x && !self.alive.contains(r)),
            );
            if outputs && self.graph.path(&x).is_derivation() {
                for o in self.graph.outputs(&x).map_err(store_err)? {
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

    fn keep(&mut self, start: &G::Id, reason: AliveReason) -> Result<(), Stop> {
        if let AliveReason::Root { root, .. } | AliveReason::TempRoot { root } = &reason
            && let Some(root) = self.graph.id(root)
        {
            self.mark_alive(&root)?;
        }
        self.mark_alive(start)?;
        if !self.whole_store {
            self.reasons.insert(start.clone(), reason);
        }
        Ok(())
    }

    /// Upstream `maybeDeleteReferrersClosure`: BFS over referrers (plus
    /// derivation-output / deriver edges for whole-store GC) from `start`.
    /// If nothing reached is alive, everything visited is garbage and is
    /// deleted referrers-first.
    fn maybe_delete_referrers_closure(&mut self, start: &G::Id) -> Result<(), Stop> {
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
                let reason = AliveReason::ReferencedBy {
                    path: self.graph.path(&path).clone(),
                };
                return self.keep(start, reason);
            }
            if self.dead.contains(&path) {
                continue;
            }
            if let Some(links) = self.roots.get(&path) {
                debug!("cannot delete '{}' because it's a root", self.full(&path));
                let reason = AliveReason::Root {
                    root: self.graph.path(&path).clone(),
                    links: links.clone(),
                };
                return self.keep(start, reason);
            }
            if let GcPaths::SpecificPaths {
                paths,
                delete_referrers: false,
            } = &self.options.paths_to_delete
                && !paths.contains(self.graph.path(&path))
            {
                debug!(
                    "cannot delete '{}' because '{}' is not in the specified paths to delete",
                    self.full(start),
                    self.full(&path)
                );
                if !self.whole_store {
                    let reason = AliveReason::NotRequested {
                        path: self.graph.path(&path).clone(),
                    };
                    self.reasons.insert(start.clone(), reason);
                }
                return Ok(());
            }
            // Only the membership check + `pending` are serialised against
            // registrations; marking happens outside (Determinate #769).
            if epoch.check_temp_root_or_pend(self.graph.path(&path)) {
                debug!(
                    "cannot delete '{}' because it's a temporary root",
                    self.full(&path)
                );
                let reason = AliveReason::TempRoot {
                    root: self.graph.path(&path).clone(),
                };
                return self.keep(start, reason);
            }

            if self.valid(&path)? {
                for r in self.graph.referrers(&path).map_err(store_err)? {
                    if visited.insert(r.clone()) {
                        todo.push_back(r);
                    }
                }
                if self.whole_store {
                    let mut extra = Vec::new();
                    // keep-derivations: delete a .drv only with its outputs.
                    if self.settings().keep_derivations && self.graph.path(&path).is_derivation() {
                        for o in self.graph.outputs(&path).map_err(store_err)? {
                            if self.valid(&o)?
                                && self
                                    .info(&o)?
                                    .is_some_and(|i| i.deriver.as_ref() == Some(&path))
                            {
                                extra.push(o);
                            }
                        }
                    }
                    // keep-outputs: delete an output only with its derivers.
                    if self.settings().keep_outputs {
                        extra.extend(self.graph.valid_derivers(&path).map_err(store_err)?);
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
            if epoch.check_temp_root_or_pend(self.graph.path(&path)) {
                debug!(
                    "not deleting '{}' because it became a temporary root after initial scan",
                    self.full(&path)
                );
                self.dead.remove(&path);
                let reason = AliveReason::TempRoot {
                    root: self.graph.path(&path).clone(),
                };
                self.keep(&path, reason)?;
                continue;
            }
            let full = self.full(&path);
            // `deleteFromStore`: printed before the deletion.
            crate::print_info!("deleting '{full}'");
            let r = self.store().delete_path(self.graph.path(&path));
            epoch.clear_pending();
            match r {
                Ok(bytes) => {
                    self.results.paths.insert(full);
                    self.results.bytes_freed += bytes;
                    self.deleted += 1;
                    self.graph.deleted(&path);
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
    fn topo_sort(&mut self, items: &BTreeSet<G::Id>) -> Result<Vec<G::Id>, Stop> {
        struct Frame<I> {
            node: I,
            children: Vec<I>,
            idx: usize,
        }
        fn children<S: GcStore + ?Sized, G: Graph>(
            run: &mut Run<'_, '_, S, G>,
            p: &G::Id,
        ) -> Result<Vec<G::Id>, Stop> {
            let mut refs = run.info(p)?.map(|i| i.references).unwrap_or_default();
            refs.sort();
            refs.dedup();
            Ok(refs)
        }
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
                children: children(self, i)?,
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
                        let (path, parent) = (self.full(&c), self.full(&top.node));
                        return Err(Stop::Err(GcError::Cycle { path, parent }));
                    }
                    if !visited.insert(c.clone()) {
                        continue;
                    }
                    parents.insert(c.clone());
                    let kids = children(self, &c)?;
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
