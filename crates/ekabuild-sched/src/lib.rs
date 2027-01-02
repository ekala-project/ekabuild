//! Global scheduler and build orchestrator (M3 WP5; the executor seam for
//! M5). Design: `docs/m3-design.md` §3; semantics: upstream's goals in
//! `nix:src/libstore/build/*`.
//!
//! One [`Scheduler`] per daemon serves every client. A client operation
//! (`BuildPaths`, `BuildPathsWithResults`, `BuildDerivation`, `EnsurePath`)
//! becomes a [`BuildRequest`]; [`Scheduler::submit`] returns a
//! [`RequestHandle`] that yields [`RequestEvent`]s (build logs, phases,
//! waiting reasons, warnings) and ends with [`RequestEvent::Finished`],
//! carrying one upstream-shaped `BuildResult` per target.
//!
//! # Graph
//!
//! Goals mirror upstream's (the private `graph` module documents the interest mechanics):
//!
//! | Node | Upstream |
//! |---|---|
//! | path | `StoreObjectSubstitutionGoal`: valid, or substitute, or `NoSubstituters` |
//! | goal | `DerivationTrampolineGoal`: obtain the `.drv`, one output node per wanted output, aggregate |
//! | output | `DerivationGoal`: valid ⇒ `AlreadyValid`; substitute; resolve (CA); realise inputs; build |
//! | build | `DerivationBuildingGoal`: local capability, locks, admission, [`Executor::run`] |
//!
//! Nodes are deduplicated daemon-wide. Orchestration nodes (goal, output)
//! are keyed by a per-request *profile* (mode, `keep-going`, `fallback`,
//! `substitute`, substituter), so those options keep their exact upstream
//! meaning per request; path nodes are shared per substituter and build
//! nodes per `(drv, mode)`, so a build runs once however many clients want
//! it. A node is cancelled only when no request wants it any more.
//!
//! # Per-request semantics on shared nodes
//!
//! - `keep-going`: without it, a request (and each of its nodes) stops
//!   waiting for its other goals at the first failure that is not
//!   `NoSubstituters` (`nix:src/libstore/build/goal.cc:172-218`); work
//!   another request still wants keeps running.
//! - `fallback`: a substitution failure other than `NoSubstituters` gives a
//!   request without `fallback` `TransientFailure`
//!   (`derivation-goal.cc:137-147`), while one with it builds.
//! - `max-jobs = 0`: the request contributes no local executor. A build
//!   that no interested request allows locally is `InputRejected` with
//!   upstream's text (`derivation-building-goal.cc:430-476`).
//! - Timeouts, `max-build-log-size` and `log-lines` of a shared build are
//!   the most permissive among the requests interested in it, re-evaluated
//!   when one detaches.
//! - Results of cancelled goals are `None` (omitted from
//!   `BuildPathsWithResults`, `entry-points.cc:105-115`);
//!   [`build_paths_error`] gives `BuildPaths`' error.
//!
//! # Not here
//!
//! No I/O: the store, substituters, executors and the clock are traits
//! ([`StoreView`], [`Substitute`], [`Executor`], [`Clock`]).
//!
//! # Placement
//!
//! The scheduler holds an [`ExecutorSet`]: the local executor plus remote
//! machines (M5, `docs/m5-design.md` §2–3). Each build is placed by
//! [`place`]'s cost model and admitted by the chosen executor's pool; a
//! lost run is placed again. Outputs built remotely stay there
//! (`AvailableRemote`) until there is home demand; when every holder is
//! gone, their producer is rebuilt. A request uses the daemon's machines
//! or, for a trusted client's own `builders`, exactly those
//! ([`Remotes`]); a build shared by several requests may use the union.

mod graph;
mod locks;
mod monitor;
mod msg;
mod nodes;

pub mod executor;
pub mod place;
pub mod pool;
pub mod store;

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use ekabuild_core::derivation::{BasicDerivation, ExperimentalFeatures};
use ekabuild_core::{
    BuildFailureStatus, BuildOutcome, BuildResult, DerivedPath, SingleDerivedPath, StoreDir,
    StorePath,
};
use parking_lot::Mutex;
use tokio::sync::{Semaphore, mpsc};

pub use executor::{
    BuildEvent, BuildJob, BuiltOutputs, CasImport, EventSink, Executor, ExecutorId, FetchError,
    ImportSink, JobContext, JobShape, LogJson, Lost, LostAt, Rejection, RemoteExecutor, RemoteLoad,
    RemoteMissing, RemoteOutput, RemoteOutputs, RunFailure, RunOutcome, SpeculativeLog, TrustClass,
};
pub use locks::{PathLockGuard, PathLocks};
pub use place::{ExecutorSet, MachineSpec, PlaceConfig, Remotes, StagingPlan};
pub use pool::{
    DEFAULT_MEMORY_RECHECK, Grant, MemoryGate, MemoryProbe, Priority, Share, SlotLatch, Ticket,
    TokenPool,
};
pub use store::{
    Clock, RootHold, StoreResult, StoreView, SubstFailure, SubstOutcome, Substitute, SystemClock,
};

use graph::{Graph, Parent, Profile, ReqInfo, RequestId};

/// `BuildMode`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum BuildMode {
    #[default]
    Normal,
    Repair,
    Check,
}

/// A request's settings, from the client's `SetOptions` as clamped by
/// `ekabuild-config` (Decision 22).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RequestOptions {
    pub keep_going: bool,
    /// `fallback`.
    pub fallback: bool,
    /// `substitute`.
    pub use_substitutes: bool,
    /// The request's share of the daemon-wide local pool (Decision 40
    /// (c), [`TokenPool`] docs): at most this many of its local builds run
    /// at once (capped by the pool's `max-jobs`), and contended slots are
    /// divided among requests in proportion to it. 0 = no local builds for
    /// this request; `u32::MAX` (the default) = no client value, i.e. the
    /// pool's `max-jobs`.
    pub max_jobs: u32,
    /// Effective `cores`: the most a build of this request asks for at
    /// admission (0 = all of `build-cpus`).
    pub cores: u32,
    /// Seconds, 0 = unlimited.
    pub max_silent_time: u64,
    /// `timeout`, seconds, 0 = unlimited.
    pub build_timeout: u64,
    /// `max-build-log-size`, bytes, 0 = unlimited.
    pub max_log_size: u64,
    /// `log-lines`: the tail shown when a builder fails.
    pub log_lines: usize,
    pub priority: Priority,
    /// The remote executors this request may use: the daemon's machines,
    /// or a trusted client's own `builders` (`docs/m5-design.md` D3).
    pub remotes: Remotes,
    /// Executor settings of this request's client (see [`JobContext`]).
    pub context: Option<JobContext>,
    /// The request comes from a running build (recursive Nix), which
    /// holds a slot while it waits: its builds are admitted at once,
    /// beyond `max-jobs`, so nesting cannot deadlock. Upstream gives such
    /// a request a fresh `Worker` with its own `max-jobs`
    /// (`nix:src/libstore/build/derivation-building-goal.cc:1141-1154`).
    pub nested: bool,
}

impl Default for RequestOptions {
    fn default() -> Self {
        Self {
            keep_going: false,
            fallback: false,
            use_substitutes: true,
            max_jobs: u32::MAX,
            cores: 0,
            max_silent_time: 0,
            build_timeout: 0,
            max_log_size: 0,
            log_lines: 25,
            priority: Priority::Interactive,
            remotes: Remotes::Daemon,
            context: None,
            nested: false,
        }
    }
}

/// One thing to realise.
#[derive(Debug, Clone)]
pub enum Target {
    /// `BuildPaths`/`BuildPathsWithResults`/`EnsurePath`.
    Path(DerivedPath),
    /// `BuildDerivation`: an in-memory derivation; all outputs. Errors
    /// become a `MiscFailure` result, as upstream's
    /// `Worker::buildDerivation` does (`entry-points.cc:118-131`).
    Derivation {
        drv_path: StorePath,
        drv: Arc<BasicDerivation>,
    },
}

/// A client operation.
#[derive(Clone)]
pub struct BuildRequest {
    pub targets: Vec<Target>,
    pub mode: BuildMode,
    pub options: RequestOptions,
    /// The client's substituters (`None`: no substitution).
    pub substituter: Option<Arc<dyn Substitute>>,
}

impl std::fmt::Debug for BuildRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BuildRequest")
            .field("targets", &self.targets)
            .field("mode", &self.mode)
            .field("options", &self.options)
            .field("substituter", &self.substituter.as_ref().map(|s| s.key()))
            .finish()
    }
}

/// The results of a request: one per target, `None` if the goal was
/// cancelled (a sibling failed without `keep-going`); or the message of an
/// `Error` that failed the whole operation, as upstream throws it.
pub type RequestResult = Result<Vec<Option<BuildResult>>, String>;

/// What a request reports while it runs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RequestEvent {
    /// An event of a build this request is interested in (also when
    /// another request started it).
    Build {
        drv_path: StorePath,
        event: BuildEvent,
    },
    Warning(String),
    /// An error upstream logs with `logError` while the operation goes on:
    /// the failure of a goal that is not one of the request's targets
    /// (`Goal::finish`, `nix:src/libstore/build/goal.cc:70-80`).
    Error(String),
    /// The last event.
    Finished(RequestResult),
}

/// Daemon-wide scheduler settings.
#[derive(Debug, Clone)]
pub struct SchedConfig {
    pub store_dir: StoreDir,
    pub xp: ExperimentalFeatures,
    /// `always-allow-substitutes`.
    pub always_allow_substitutes: bool,
    /// The `nix-command` feature is enabled: the failure hint says
    /// `nix log` rather than `nix-store -l`.
    pub nix_command: bool,
    /// How often a [`RunOutcome::Lost`] run is retried before it becomes
    /// `TransientFailure`.
    pub max_lost_retries: u32,
    /// Bound on concurrent substitutions across all clients, on top of
    /// whatever the [`Substitute`] implementations enforce. `None`: none.
    pub max_substitution_jobs: Option<usize>,
}

impl SchedConfig {
    pub fn new(store_dir: StoreDir) -> Self {
        Self {
            store_dir,
            xp: ExperimentalFeatures::default(),
            always_allow_substitutes: false,
            nix_command: true,
            max_lost_retries: 2,
            max_substitution_jobs: None,
        }
    }
}

/// Shared state of the scheduler.
pub(crate) struct Inner {
    pub(crate) config: SchedConfig,
    pub(crate) store: Arc<dyn StoreView>,
    pub(crate) executors: Arc<ExecutorSet>,
    pub(crate) clock: Arc<dyn Clock>,
    pub(crate) graph: Arc<Graph>,
    pub(crate) roots: Mutex<BTreeMap<StorePath, usize>>,
    pub(crate) locks: Arc<locks::OutputLocks>,
    pub(crate) subst_jobs: Option<Semaphore>,
    /// Inputs whose substitution at home was deferred
    /// (`remote-defer-substitution`), with what the substituters said of
    /// them and how to obtain them at home after all.
    pub(crate) deferred: Mutex<std::collections::HashMap<StorePath, nodes::Deferred>>,
    next_request: AtomicU64,
}

impl std::fmt::Debug for Inner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Inner")
            .field("config", &self.config)
            .field("executors", &self.executors)
            .finish_non_exhaustive()
    }
}

/// A temp root held by the scheduler, released on drop.
pub(crate) struct RootGuard {
    inner: Arc<Inner>,
    path: StorePath,
    /// The store's hold ([`StoreView::hold_root`]): what a running GC
    /// sees. The map in [`Inner::roots`] only labels roots for `FindRoots`.
    _held: Option<store::RootHold>,
}

impl std::fmt::Debug for RootGuard {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RootGuard")
            .field("path", &self.path)
            .finish_non_exhaustive()
    }
}

impl Drop for RootGuard {
    fn drop(&mut self) {
        let mut roots = self.inner.roots.lock();
        if let Some(n) = roots.get_mut(&self.path) {
            *n -= 1;
            if *n == 0 {
                roots.remove(&self.path);
            }
        }
    }
}

impl Inner {
    /// Temp-root `path` while the guard lives (upstream goals'
    /// `addTempRoot`). Visible to a GC already running (concern 262): the
    /// store's hold resolves only once the GC will not delete the path.
    pub(crate) async fn root(self: &Arc<Self>, path: &StorePath) -> RootGuard {
        *self.roots.lock().entry(path.clone()).or_insert(0) += 1;
        // Counted first, so the guard (and its release) exists even if the
        // hold's future is dropped.
        let mut guard = RootGuard {
            inner: Arc::clone(self),
            path: path.clone(),
            _held: None,
        };
        guard._held = self.store.hold_root(path).await;
        guard
    }

    /// [`Self::root`] for several paths.
    pub(crate) async fn root_all(self: &Arc<Self>, paths: Vec<StorePath>) -> Vec<RootGuard> {
        let mut out = Vec::with_capacity(paths.len());
        for p in &paths {
            out.push(self.root(p).await);
        }
        out
    }

    pub(crate) fn store_dir(&self) -> &StoreDir {
        &self.config.store_dir
    }
}

/// The daemon-wide scheduler. Cloning shares it.
#[derive(Debug, Clone)]
pub struct Scheduler {
    inner: Arc<Inner>,
}

impl Scheduler {
    /// A scheduler with only the local executor.
    pub fn new(
        config: SchedConfig,
        store: Arc<dyn StoreView>,
        executor: Arc<dyn Executor>,
        clock: Arc<dyn Clock>,
    ) -> Self {
        Self::with_executors(config, store, Arc::new(ExecutorSet::new(executor)), clock)
    }

    /// A scheduler placing builds on `executors`.
    pub fn with_executors(
        config: SchedConfig,
        store: Arc<dyn StoreView>,
        executors: Arc<ExecutorSet>,
        clock: Arc<dyn Clock>,
    ) -> Self {
        let subst_jobs = config.max_substitution_jobs.map(Semaphore::new);
        Self {
            inner: Arc::new(Inner {
                config,
                store,
                executors,
                clock,
                graph: Arc::new(Graph::default()),
                roots: Mutex::new(BTreeMap::new()),
                locks: Arc::default(),
                subst_jobs,
                deferred: Mutex::default(),
                next_request: AtomicU64::new(0),
            }),
        }
    }

    /// Start a request. Must be called within a tokio runtime. Dropping
    /// the handle (a client disconnect) cancels the request: its goals
    /// are detached, and work no other request wants stops.
    pub fn submit(&self, req: BuildRequest) -> RequestHandle {
        let inner = &self.inner;
        let id = inner.next_request.fetch_add(1, Ordering::Relaxed) + 1;
        let (tx, rx) = mpsc::unbounded_channel();
        inner
            .graph
            .state
            .lock()
            .requests
            .insert(id, ReqInfo::new(req.options.clone(), tx.clone()));
        let task = tokio::spawn(run_request(Arc::clone(inner), id, req, tx));
        RequestHandle {
            events: rx,
            task: task.abort_handle(),
        }
    }

    /// Paths the scheduler needs kept alive: derivations being built, their
    /// known outputs and inputs. The GC registry adds these to its roots.
    pub fn temp_roots(&self) -> BTreeSet<StorePath> {
        self.inner.roots.lock().keys().cloned().collect()
    }

    /// The local executor's pool (Decision 22's daemon-wide pool).
    pub fn pool(&self) -> &TokenPool {
        self.inner.executors.local().pool()
    }

    /// The scheduler's path locks, which build goals hold on their
    /// outputs: an add a client asks for takes them too, so it waits for a
    /// build producing the same path (upstream: one `<path>.lock` for both,
    /// concern 165).
    pub fn path_locks(&self) -> PathLocks {
        PathLocks::new(Arc::clone(&self.inner.locks))
    }

    /// The executors builds are placed on.
    pub fn executors(&self) -> &Arc<ExecutorSet> {
        &self.inner.executors
    }

    /// Remote-only outputs (valid on a machine, not at home) that only
    /// executor `id` holds: what a draining machine must not take away
    /// (concern 462).
    pub async fn sole_held(&self, id: &ExecutorId) -> Result<Vec<StorePath>, String> {
        let mut out = Vec::new();
        for p in self.inner.executors.holders().sole(id) {
            if !self.inner.store.is_valid(&p).await? {
                out.push(p);
            }
        }
        Ok(out)
    }

    /// Copy home the outputs only executor `id` holds ([`sole_held`]),
    /// before it leaves. A path it cannot deliver stays known without a
    /// holder and is rebuilt when a consumer needs it (concern 463); an
    /// output home rejects is forgotten, as for any copy home.
    ///
    /// [`sole_held`]: Self::sole_held
    pub async fn evacuate(&self, id: &ExecutorId) -> Result<(), String> {
        let paths = self.sole_held(id).await?;
        if paths.is_empty() {
            return Ok(());
        }
        match self
            .inner
            .executors
            .materialise(&self.inner.store, &paths)
            .await
        {
            Ok(()) | Err(place::MaterialiseError::Lost(_)) => Ok(()),
            Err(place::MaterialiseError::Rejected(why)) => Err(why),
            Err(place::MaterialiseError::Error(e)) => Err(e),
        }
    }

    /// Unfinished goals in the graph (diagnostics).
    pub fn live_goals(&self) -> usize {
        self.inner.graph.state.lock().live_nodes()
    }
}

/// A running request. Dropping it cancels the request.
#[derive(Debug)]
pub struct RequestHandle {
    events: mpsc::UnboundedReceiver<RequestEvent>,
    task: tokio::task::AbortHandle,
}

impl Drop for RequestHandle {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl RequestHandle {
    /// The next event; `None` after [`RequestEvent::Finished`]. Cancel-safe.
    pub async fn next_event(&mut self) -> Option<RequestEvent> {
        self.events.recv().await
    }

    /// Wait for the result, discarding other events.
    pub async fn finish(mut self) -> RequestResult {
        while let Some(ev) = self.events.recv().await {
            if let RequestEvent::Finished(r) = ev {
                return r;
            }
        }
        Err("internal error: the request ended without a result".to_owned())
    }

    /// Wait for the result, collecting the other events.
    pub async fn finish_with_events(mut self) -> (RequestResult, Vec<RequestEvent>) {
        let mut events = Vec::new();
        while let Some(ev) = self.events.recv().await {
            if let RequestEvent::Finished(r) = ev {
                return (r, events);
            }
            events.push(ev);
        }
        (
            Err("internal error: the request ended without a result".to_owned()),
            events,
        )
    }
}

/// Ends a request in the graph when its task ends or is aborted.
struct RequestGuard {
    inner: Arc<Inner>,
    id: RequestId,
}

impl Drop for RequestGuard {
    fn drop(&mut self) {
        graph::with_state(&self.inner.graph, |st| st.end_request(self.id));
    }
}

async fn run_request(
    inner: Arc<Inner>,
    id: RequestId,
    req: BuildRequest,
    tx: mpsc::UnboundedSender<RequestEvent>,
) {
    // Declared first, so it drops last, after every goal detached.
    let _guard = RequestGuard {
        inner: Arc::clone(&inner),
        id,
    };
    let profile = Profile {
        mode: req.mode,
        keep_going: req.options.keep_going,
        fallback: req.options.fallback,
        use_substitutes: req.options.use_substitutes,
        subst: req
            .substituter
            .clone()
            .filter(|_| req.options.use_substitutes)
            .map(store::SubstRef),
    };
    let result = nodes::run_targets(&inner, Parent::Request(id), &profile, &req.targets).await;
    let _ = tx.send(RequestEvent::Finished(result));
}

/// The name upstream's `Worker::buildPaths` reports a failed goal by: the
/// path, or for a derivation goal its `.drv` (`entry-points.cc:43-50`).
fn goal_name(store_dir: &StoreDir, target: &Target) -> String {
    match target {
        Target::Path(DerivedPath::Opaque(p)) => store_dir.display(p),
        Target::Path(DerivedPath::Built { drv_path, .. }) => drv_path.render_with(store_dir),
        Target::Derivation { drv_path, .. } => {
            SingleDerivedPath::Opaque(drv_path.clone()).render_with(store_dir)
        }
    }
}

/// `BuildPaths`' error (`Worker::buildPaths`, `entry-points.cc:27-64`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BuildPathsError {
    /// The single failure's status (it is re-thrown as a `BuildError`),
    /// or `None` for "build of … failed".
    pub status: Option<BuildFailureStatus>,
    pub msg: String,
    /// Further failures upstream logs with `logError` before throwing.
    pub logged: Vec<String>,
}

/// `BuildPaths` semantics over a request's results: `Ok` if every goal
/// succeeded; else the error upstream throws. Goals are counted once
/// however often they were requested; a cancelled goal counts as failed.
pub fn build_paths_error(
    store_dir: &StoreDir,
    targets: &[Target],
    results: &[Option<BuildResult>],
) -> Result<(), BuildPathsError> {
    let mut failed: BTreeSet<String> = BTreeSet::new();
    let mut first: Option<(BuildFailureStatus, String)> = None;
    let mut logged = Vec::new();
    let mut done: BTreeSet<String> = BTreeSet::new();
    for (t, r) in targets.iter().zip(results) {
        let name = goal_name(store_dir, t);
        let key = match t {
            Target::Path(p) => p.render_with(store_dir),
            Target::Derivation { .. } => name.clone(),
        };
        if !done.insert(key) {
            continue;
        }
        match r.as_ref().map(|r| &r.outcome) {
            Some(BuildOutcome::Success(_)) => continue,
            Some(BuildOutcome::Failure(f)) => {
                if first.is_some() {
                    logged.push(f.msg.clone());
                } else {
                    first = Some((f.status, f.msg.clone()));
                }
            }
            None => {}
        }
        failed.insert(name);
    }
    if failed.is_empty() {
        return Ok(());
    }
    if failed.len() == 1
        && let Some((status, msg)) = first
    {
        return Err(BuildPathsError {
            status: Some(status),
            msg,
            logged,
        });
    }
    if let Some((_, msg)) = first {
        logged.push(msg);
    }
    let names: Vec<String> = failed.iter().map(|n| format!("'{n}'")).collect();
    Err(BuildPathsError {
        status: None,
        msg: format!("build of {} failed", msg::m(names.join(", "))),
        logged,
    })
}
