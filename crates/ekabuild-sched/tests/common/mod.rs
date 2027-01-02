//! Fakes for the scheduler tests: an in-memory store, a scripted
//! substituter and a scripted executor that counts what it runs.

#![allow(dead_code, unreachable_pub, clippy::unwrap_used)]

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use ekabuild_core::derivation::{
    BasicDerivation, Derivation, DerivationInputs, DerivationOutput, InputNode,
};
use ekabuild_core::{
    BuildFailureStatus, BuildResult, BuildTimings, DerivedPath, OutputsSpec, StoreDir, StorePath,
    UnkeyedRealisation,
};
use ekabuild_sched::place::{BuildRecord, HistoryBook, HistoryKey, HistoryRows, PathMeta};
use ekabuild_sched::{
    BuildEvent, BuildJob, BuildMode, BuildRequest, Clock, EventSink, Executor, ExecutorId, Grant,
    JobContext, JobShape, Lost, LostAt, Rejection, RequestOptions, RunFailure, RunOutcome,
    SchedConfig, Scheduler, StoreResult, StoreView, SubstFailure, SubstOutcome, Substitute, Target,
    TokenPool, TrustClass,
};
use futures::FutureExt;
use futures::future::BoxFuture;
use parking_lot::Mutex;

pub const SYSTEM: &str = "x86_64-linux";

pub fn store_dir() -> StoreDir {
    StoreDir::new("/nix/store")
}

/// A deterministic store path for `name`.
pub fn sp(name: &str) -> StorePath {
    let mut h1: u64 = 0xcbf2_9ce4_8422_2325;
    let mut h2: u64 = 0x1000_0000_01b3;
    for b in name.bytes() {
        h1 = (h1 ^ u64::from(b)).wrapping_mul(0x0100_0000_01b3);
        h2 = (h2 ^ u64::from(b))
            .wrapping_mul(0xcbf2_9ce4_8422_2325)
            .rotate_left(7);
    }
    let hash = format!(
        "{:016}{:016}",
        h1 % 10_000_000_000_000_000,
        h2 % 10_000_000_000_000_000
    );
    StorePath::from_base_name(&format!("{hash}-{name}")).unwrap()
}

/// The fake clock: always the same time, so results are reproducible.
#[derive(Debug)]
pub struct FixedClock;

pub const NOW: i64 = 1_700_000_000;

impl Clock for FixedClock {
    fn now(&self) -> i64 {
        NOW
    }
}

#[derive(Debug, Default)]
pub struct FakeStore {
    pub valid: Mutex<BTreeSet<StorePath>>,
    pub drvs: Mutex<BTreeMap<StorePath, Derivation>>,
    pub written: Mutex<Vec<StorePath>>,
    /// Build trace: `(drv, output)` to path.
    pub realisations: Mutex<BTreeMap<(StorePath, String), StorePath>>,
    /// Sizes and references, for placement.
    pub meta: Mutex<HashMap<StorePath, PathMeta>>,
    /// Build history (`placement-estimates = history`).
    pub history: Mutex<HistoryBook>,
    /// One-shot delays of `is_valid` (to order the scheduler's tasks in a
    /// test): per path, how many queries to answer at once first, and how
    /// long the next one takes.
    pub slow_once: Mutex<HashMap<StorePath, (usize, Duration)>>,
}

impl FakeStore {
    pub fn is_valid_now(&self, p: &StorePath) -> bool {
        self.valid.lock().contains(p)
    }

    pub fn add_valid(&self, p: &StorePath) {
        self.valid.lock().insert(p.clone());
    }

    /// Make the `is_valid` query of `p` after the next `skip` take `d`.
    pub fn slow_once(&self, p: &StorePath, skip: usize, d: Duration) {
        self.slow_once.lock().insert(p.clone(), (skip, d));
    }

    /// Add an input-addressed derivation `name` with output `out` (and
    /// `extra` outputs), depending on the `out` of each of `deps` and on
    /// the sources `srcs`. Returns the `.drv` path.
    pub fn drv(&self, name: &str, deps: &[&StorePath], srcs: &[&StorePath]) -> StorePath {
        self.drv_outputs(name, &["out"], deps, srcs)
    }

    pub fn drv_outputs(
        &self,
        name: &str,
        outputs: &[&str],
        deps: &[&StorePath],
        srcs: &[&StorePath],
    ) -> StorePath {
        let drv_path = sp(&format!("{name}.drv"));
        let d = Derivation {
            name: name.to_owned(),
            outputs: outputs
                .iter()
                .map(|o| {
                    (
                        (*o).to_owned(),
                        DerivationOutput::InputAddressed {
                            path: out_path(name, o),
                        },
                    )
                })
                .collect(),
            inputs: DerivationInputs {
                srcs: srcs.iter().map(|p| (*p).clone()).collect(),
                drvs: deps
                    .iter()
                    .map(|d| ((*d).clone(), InputNode::outputs(["out"])))
                    .collect(),
            },
            platform: SYSTEM.into(),
            builder: "/bin/sh".into(),
            args: vec![],
            env: BTreeMap::new(),
            structured_attrs: None,
        };
        self.drvs.lock().insert(drv_path.clone(), d);
        self.add_valid(&drv_path);
        drv_path
    }

    /// A floating content-addressed derivation `name` (output `out`)
    /// depending on the `out` of each of `deps`.
    pub fn drv_ca(&self, name: &str, deps: &[&StorePath]) -> StorePath {
        let p = self.drv(name, deps, &[]);
        let mut drvs = self.drvs.lock();
        let d = drvs.get_mut(&p).unwrap();
        d.outputs.insert(
            "out".into(),
            DerivationOutput::CaFloating {
                method: ekabuild_core::ContentAddressMethod::NixArchive,
                algo: ekabuild_core::HashAlgo::Sha256,
            },
        );
        p
    }

    pub fn set_platform(&self, drv: &StorePath, system: &str) {
        if let Some(d) = self.drvs.lock().get_mut(drv) {
            d.platform = system.into();
        }
    }

    pub fn set_env(&self, drv: &StorePath, k: &str, v: &str) {
        if let Some(d) = self.drvs.lock().get_mut(drv) {
            d.env.insert(k.into(), v.into());
        }
    }

    pub fn basic(&self, drv: &StorePath) -> BasicDerivation {
        let d = self.drvs.lock().get(drv).unwrap().clone();
        d.map_inputs(|i| i.srcs)
    }
}

/// The path of output `o` of derivation `name`.
pub fn out_path(name: &str, o: &str) -> StorePath {
    if o == "out" {
        sp(name)
    } else {
        sp(&format!("{name}-{o}"))
    }
}

fn ready<T: Send + 'static>(t: T) -> BoxFuture<'static, T> {
    futures::future::ready(t).boxed()
}

impl StoreView for FakeStore {
    fn is_valid(&self, path: &StorePath) -> BoxFuture<'static, StoreResult<bool>> {
        let v = self.is_valid_now(path);
        let delay = {
            let mut slow = self.slow_once.lock();
            match slow.get_mut(path) {
                Some((0, d)) => {
                    let d = *d;
                    slow.remove(path);
                    Some(d)
                }
                Some((skip, _)) => {
                    *skip -= 1;
                    None
                }
                None => None,
            }
        };
        match delay {
            Some(d) => async move {
                tokio::time::sleep(d).await;
                Ok(v)
            }
            .boxed(),
            None => ready(Ok(v)),
        }
    }

    fn read_derivation(&self, drv_path: &StorePath) -> BoxFuture<'static, StoreResult<Derivation>> {
        ready(
            self.drvs
                .lock()
                .get(drv_path)
                .cloned()
                .ok_or_else(|| format!("no derivation {drv_path:?}")),
        )
    }

    fn realisation(
        &self,
        drv_path: &StorePath,
        output: &str,
    ) -> BoxFuture<'static, StoreResult<Option<StorePath>>> {
        ready(Ok(self
            .realisations
            .lock()
            .get(&(drv_path.clone(), output.to_owned()))
            .cloned()))
    }

    fn path_meta(&self, path: &StorePath) -> BoxFuture<'static, StoreResult<Option<PathMeta>>> {
        ready(Ok(self.meta.lock().get(path).cloned()))
    }

    fn build_history(&self, key: HistoryKey) -> BoxFuture<'static, StoreResult<HistoryRows>> {
        ready(Ok(self.history.lock().rows(&key)))
    }

    fn record_build(&self, record: BuildRecord) -> BoxFuture<'static, StoreResult<()>> {
        self.history.lock().record(record);
        ready(Ok(()))
    }

    fn machine_speeds(&self) -> BoxFuture<'static, StoreResult<Vec<(String, f64, u32)>>> {
        ready(Ok(self.history.lock().speeds()))
    }

    fn write_derivation(
        &self,
        drv: &BasicDerivation,
    ) -> BoxFuture<'static, StoreResult<StorePath>> {
        let full = ekabuild_core::derivation::resolution::unresolve(drv);
        let p = full.store_path(&store_dir()).map_err(|e| e.to_string());
        if let Ok(p) = &p {
            self.written.lock().push(p.clone());
            self.drvs.lock().insert(p.clone(), full);
            self.add_valid(p);
        }
        ready(p)
    }
}

/// What the fake substituter does for a path.
#[derive(Debug, Clone)]
pub enum SubstBehaviour {
    /// Substitute after this long.
    Ok(Duration),
    /// A cache error (`TransientFailure`).
    Broken,
}

#[derive(Debug)]
pub struct FakeSubst {
    pub key: String,
    pub store: Arc<FakeStore>,
    pub paths: Mutex<HashMap<StorePath, SubstBehaviour>>,
    pub calls: Mutex<Vec<StorePath>>,
    /// Build-trace entries the cache has: `(drv, output)` to path.
    pub traces: Mutex<HashMap<(StorePath, String), StorePath>>,
    pub trace_calls: Mutex<Vec<(StorePath, String)>>,
    /// Sizes and references the cache reports (`query_meta`; offered
    /// paths without an entry: 1000 bytes, no references).
    pub metas: Mutex<HashMap<StorePath, PathMeta>>,
    pub meta_calls: AtomicUsize,
}

impl FakeSubst {
    pub fn new(key: &str, store: &Arc<FakeStore>) -> Arc<Self> {
        Arc::new(Self {
            key: key.to_owned(),
            store: Arc::clone(store),
            paths: Mutex::new(HashMap::new()),
            calls: Mutex::new(Vec::new()),
            traces: Mutex::new(HashMap::new()),
            trace_calls: Mutex::new(Vec::new()),
            metas: Mutex::new(HashMap::new()),
            meta_calls: AtomicUsize::new(0),
        })
    }

    pub fn offer(&self, p: &StorePath, b: SubstBehaviour) {
        self.paths.lock().insert(p.clone(), b);
    }

    pub fn offer_trace(&self, drv: &StorePath, output: &str, p: &StorePath) {
        self.traces
            .lock()
            .insert((drv.clone(), output.to_owned()), p.clone());
    }
}

impl Substitute for FakeSubst {
    fn key(&self) -> &str {
        &self.key
    }

    fn substitute(
        &self,
        path: &StorePath,
        _repair: bool,
        _ca: Option<&ekabuild_core::ContentAddress>,
    ) -> BoxFuture<'static, Result<SubstOutcome, SubstFailure>> {
        self.calls.lock().push(path.clone());
        let b = self.paths.lock().get(path).cloned();
        let store = Arc::clone(&self.store);
        let path = path.clone();
        async move {
            match b {
                None => Err(SubstFailure {
                    status: BuildFailureStatus::NoSubstituters,
                    msg: format!("no substituter has {path:?}"),
                }),
                Some(SubstBehaviour::Broken) => Err(SubstFailure {
                    status: BuildFailureStatus::TransientFailure,
                    msg: format!("cache broken for {path:?}"),
                }),
                Some(SubstBehaviour::Ok(d)) => {
                    tokio::time::sleep(d).await;
                    store.add_valid(&path);
                    Ok(SubstOutcome::Substituted)
                }
            }
        }
        .boxed()
    }

    fn query_meta(
        &self,
        paths: Vec<StorePath>,
    ) -> BoxFuture<'static, Result<BTreeMap<StorePath, PathMeta>, String>> {
        self.meta_calls.fetch_add(1, Ordering::SeqCst);
        let offered = self.paths.lock();
        let metas = self.metas.lock();
        let r = paths
            .into_iter()
            .filter(|p| offered.contains_key(p))
            .map(|p| {
                let m = metas.get(&p).cloned().unwrap_or(PathMeta {
                    nar_size: 1000,
                    references: BTreeSet::new(),
                    samples: None,
                });
                (p, m)
            })
            .collect();
        ready(Ok(r))
    }

    fn substitute_trace_entry(
        &self,
        id: &ekabuild_core::DrvOutput,
    ) -> BoxFuture<'static, Result<ekabuild_core::UnkeyedRealisation, SubstFailure>> {
        let key = (id.drv_path.clone(), id.output_name.clone());
        self.trace_calls.lock().push(key.clone());
        let r = match self.traces.lock().get(&key) {
            Some(p) => {
                self.store.realisations.lock().insert(key, p.clone());
                Ok(ekabuild_core::UnkeyedRealisation::new(p.clone()))
            }
            None => Err(SubstFailure {
                status: BuildFailureStatus::NoSubstituters,
                msg: String::new(),
            }),
        };
        ready(r)
    }
}

/// What the fake executor does for a derivation (by name).
#[derive(Debug, Clone)]
pub enum Behaviour {
    /// Succeed after this long, writing these log lines first.
    Ok(Duration, Vec<String>),
    /// Write the lines, then exit 1 after this long.
    Fail(Duration, Vec<String>),
    /// Never finish, never write.
    Hang,
    /// Write a line every second forever.
    Spam,
    /// Write this many bytes at once, then finish after a second.
    Burst(usize),
    /// Be lost this many times, then succeed.
    Lost(usize),
    /// Register the outputs at once, then finish after this long (a
    /// `post-build-hook` running after registration).
    RegisteredThen(Duration),
    /// The builder exits at once and the grant is dropped, then
    /// "registration" fails after this long (an FOD hash mismatch), as an
    /// executor that frees its slot at builder exit would (concern 245).
    DropThenFail(Duration),
    /// The builder exits at once and the grant is dropped, then the
    /// outputs are registered after this long.
    DropThenOk(Duration),
}

#[derive(Debug, Default)]
pub struct Stats {
    pub running: AtomicUsize,
    pub peak: AtomicUsize,
    /// Completed runs per derivation name.
    pub completed: Mutex<BTreeMap<String, usize>>,
    /// Runs dropped before they finished (killed).
    pub killed: Mutex<Vec<String>>,
    /// Cores granted, per run, in start order.
    pub cores: Mutex<Vec<(String, u32)>>,
    pub started: Mutex<Vec<String>>,
}

impl Stats {
    pub fn completed(&self, name: &str) -> usize {
        self.completed.lock().get(name).copied().unwrap_or(0)
    }

    pub fn killed(&self, name: &str) -> usize {
        self.killed.lock().iter().filter(|n| *n == name).count()
    }
}

struct RunGuard {
    stats: Arc<Stats>,
    name: String,
    done: bool,
}

impl Drop for RunGuard {
    fn drop(&mut self) {
        self.stats.running.fetch_sub(1, Ordering::SeqCst);
        if self.done {
            *self
                .stats
                .completed
                .lock()
                .entry(self.name.clone())
                .or_insert(0) += 1;
        } else {
            self.stats.killed.lock().push(self.name.clone());
        }
    }
}

/// A post-build hook run: the derivation, its outputs, and whether they
/// were all valid at home.
pub type HookRun = (StorePath, Vec<StorePath>, bool);

/// A run's name and the `peak_mem` estimate its job carried.
pub type JobPeak = (String, Option<u64>);

#[derive(Debug)]
pub struct FakeExecutor {
    pub pool: TokenPool,
    pub store: Arc<FakeStore>,
    pub behaviours: Mutex<HashMap<String, Behaviour>>,
    pub stats: Arc<Stats>,
    pub features: BTreeSet<String>,
    pub lost: Mutex<HashMap<String, usize>>,
    /// A `post-build-hook` for remote builds: `Some(fail)`.
    pub hook: Mutex<Option<bool>>,
    /// Its runs: the derivation, its outputs, and whether they were all
    /// valid at home when it ran.
    pub hook_runs: Arc<Mutex<Vec<HookRun>>>,
    /// [`Executor::after_remotes`] for every job (an `external-builders`
    /// local executor).
    pub after_remotes: AtomicBool,
    /// A peak memory to report (`BuildEvent::MemoryPeak`), by name.
    pub peaks: Mutex<HashMap<String, u64>>,
    /// Each run's name and the `peak_mem` estimate its job carried.
    pub job_peaks: Arc<Mutex<Vec<JobPeak>>>,
}

impl FakeExecutor {
    pub fn new(store: &Arc<FakeStore>, slots: u32, cpus: u32) -> Arc<Self> {
        Arc::new(Self {
            pool: TokenPool::new(slots, cpus),
            store: Arc::clone(store),
            behaviours: Mutex::new(HashMap::new()),
            stats: Arc::new(Stats::default()),
            // As upstream's default `system-features` with `ca-derivations`.
            features: BTreeSet::from(["ca-derivations".to_owned()]),
            lost: Mutex::new(HashMap::new()),
            hook: Mutex::new(None),
            hook_runs: Arc::default(),
            after_remotes: AtomicBool::new(false),
            peaks: Mutex::new(HashMap::new()),
            job_peaks: Arc::default(),
        })
    }

    pub fn set(&self, name: &str, b: Behaviour) {
        self.behaviours.lock().insert(name.to_owned(), b);
    }
}

impl Executor for FakeExecutor {
    fn id(&self) -> ExecutorId {
        ExecutorId("fake".into())
    }

    fn class(&self) -> TrustClass {
        TrustClass::Trusted
    }

    fn eligible(&self, job: &JobShape) -> Result<(), Rejection> {
        let mut r = Rejection::default();
        if job.system != SYSTEM && !job.is_builtin {
            r.bad_platform = Some((job.system.clone(), SYSTEM.to_owned()));
        }
        if !job.required_features.is_subset(&self.features) {
            r.missing_features = Some((job.required_features.clone(), self.features.clone()));
        }
        if r == Rejection::default() {
            Ok(())
        } else {
            Err(r)
        }
    }

    fn pool(&self) -> &TokenPool {
        &self.pool
    }

    fn after_remotes(&self, _job: &JobShape) -> bool {
        self.after_remotes.load(Ordering::SeqCst)
    }

    fn run(
        &self,
        job: BuildJob,
        grant: Grant,
        events: EventSink,
    ) -> BoxFuture<'static, RunOutcome> {
        let name = job.drv.name.clone();
        let behaviour = self
            .behaviours
            .lock()
            .get(&name)
            .cloned()
            .unwrap_or(Behaviour::Ok(Duration::from_secs(1), vec![]));
        let stats = Arc::clone(&self.stats);
        let store = Arc::clone(&self.store);
        let lost_before = {
            let mut l = self.lost.lock();
            let n = l.entry(name.clone()).or_insert(0);
            *n += 1;
            *n - 1
        };
        let peak_mem = self.peaks.lock().get(&name).copied();
        self.job_peaks.lock().push((name.clone(), job.peak_mem));
        let n = stats.running.fetch_add(1, Ordering::SeqCst) + 1;
        stats.peak.fetch_max(n, Ordering::SeqCst);
        stats.cores.lock().push((name.clone(), grant.cores()));
        stats.started.lock().push(name.clone());
        let mut guard = RunGuard {
            stats,
            name,
            done: false,
        };
        async move {
            let mut grant = Some(grant);
            events.send(BuildEvent::Started {
                machine: String::new(),
            });
            let timings = BuildTimings {
                times_built: 1,
                start_time: NOW,
                stop_time: NOW,
                cpu_user: None,
                cpu_system: None,
            };
            let register = || {
                let mut outs = BTreeMap::new();
                if job.mode == BuildMode::Check {
                    return outs;
                }
                for (o, p) in &job.outputs {
                    let p = match p {
                        Some(p) => p.clone(),
                        // A floating CA output: its path is known now.
                        None => {
                            let p = sp(&format!("{}-ca-{o}", job.drv.name));
                            store
                                .realisations
                                .lock()
                                .insert((job.drv_path.clone(), o.clone()), p.clone());
                            p
                        }
                    };
                    store.add_valid(&p);
                    outs.insert(o.clone(), UnkeyedRealisation::new(p));
                }
                outs
            };
            let out = match behaviour {
                Behaviour::Ok(d, lines) => {
                    for l in lines {
                        events.log(format!("{l}\n"));
                    }
                    tokio::time::sleep(d).await;
                    if let Some(p) = peak_mem {
                        events.send(BuildEvent::MemoryPeak(p));
                    }
                    RunOutcome::Registered(register(), timings)
                }
                Behaviour::Fail(d, lines) => {
                    for l in lines {
                        events.log(format!("{l}\n"));
                    }
                    tokio::time::sleep(d).await;
                    RunOutcome::Failed(
                        RunFailure::Builder {
                            status: BuildFailureStatus::PermanentFailure,
                            builder_status: "failed with exit code 1".into(),
                            extra_msg_after: String::new(),
                        },
                        timings,
                    )
                }
                Behaviour::Hang => futures::future::pending().await,
                Behaviour::Spam => loop {
                    events.log("spam\n");
                    tokio::time::sleep(Duration::from_secs(1)).await;
                },
                Behaviour::Burst(n) => {
                    events.log(vec![b'x'; n]);
                    tokio::time::sleep(Duration::from_secs(1)).await;
                    RunOutcome::Registered(register(), timings)
                }
                Behaviour::DropThenFail(d) => {
                    drop(grant.take());
                    if !d.is_zero() {
                        tokio::time::sleep(d).await;
                    }
                    RunOutcome::Failed(
                        RunFailure::Other(ekabuild_core::BuildFailure {
                            status: BuildFailureStatus::HashMismatch,
                            msg: format!(
                                "hash mismatch in fixed-output derivation '{}'",
                                job.drv.name
                            ),
                            is_non_deterministic: false,
                        }),
                        timings,
                    )
                }
                Behaviour::DropThenOk(d) => {
                    drop(grant.take());
                    tokio::time::sleep(d).await;
                    RunOutcome::Registered(register(), timings)
                }
                Behaviour::RegisteredThen(d) => {
                    let outs = register();
                    tokio::time::sleep(d).await;
                    RunOutcome::Registered(outs, timings)
                }
                Behaviour::Lost(times) => {
                    tokio::time::sleep(Duration::from_secs(1)).await;
                    if lost_before < times {
                        RunOutcome::Lost(Lost::new(LostAt::Running, "connection reset"))
                    } else {
                        RunOutcome::Registered(register(), timings)
                    }
                }
            };
            guard.done = true;
            drop(guard);
            out
        }
        .boxed()
    }

    fn post_build_hook(
        &self,
        drv_path: &StorePath,
        _context: Option<&JobContext>,
        outputs: &[StorePath],
        events: EventSink,
    ) -> Option<BoxFuture<'static, Result<(), RunFailure>>> {
        let fail = (*self.hook.lock())?;
        let store = Arc::clone(&self.store);
        let (drv_path, outputs) = (drv_path.clone(), outputs.to_vec());
        let hook_runs = Arc::clone(&self.hook_runs);
        Some(
            async move {
                let home = outputs.iter().all(|p| store.is_valid_now(p));
                events.log("hook ran\n");
                hook_runs.lock().push((drv_path, outputs, home));
                if fail {
                    Err(RunFailure::Other(ekabuild_core::BuildFailure {
                        status: BuildFailureStatus::MiscFailure,
                        msg: "program \"hook\" failed with exit code 1".into(),
                        is_non_deterministic: false,
                    }))
                } else {
                    Ok(())
                }
            }
            .boxed(),
        )
    }
}

/// A scheduler over fresh fakes.
pub struct World {
    pub store: Arc<FakeStore>,
    pub exec: Arc<FakeExecutor>,
    pub sched: Scheduler,
}

impl World {
    pub fn new(slots: u32) -> Self {
        Self::with(slots, slots, |_| {})
    }

    pub fn with(slots: u32, cpus: u32, f: impl FnOnce(&mut SchedConfig)) -> Self {
        let store = Arc::new(FakeStore::default());
        let exec = FakeExecutor::new(&store, slots, cpus);
        let mut config = SchedConfig::new(store_dir());
        f(&mut config);
        let sched = Scheduler::new(
            config,
            Arc::clone(&store) as Arc<dyn StoreView>,
            Arc::clone(&exec) as Arc<dyn Executor>,
            Arc::new(FixedClock),
        );
        Self { store, exec, sched }
    }

    pub fn stats(&self) -> &Stats {
        &self.exec.stats
    }
}

pub fn built(drv: &StorePath) -> Target {
    Target::Path(DerivedPath::built(drv.clone(), OutputsSpec::All))
}

pub fn request(targets: Vec<Target>, options: RequestOptions) -> BuildRequest {
    BuildRequest {
        targets,
        mode: BuildMode::Normal,
        options,
        substituter: None,
    }
}

pub fn keep_going() -> RequestOptions {
    RequestOptions {
        keep_going: true,
        ..RequestOptions::default()
    }
}

/// The status of a result, for compact assertions.
pub fn status(r: &BuildResult) -> ekabuild_core::BuildStatus {
    r.status()
}

pub fn msg(r: &BuildResult) -> String {
    match &r.outcome {
        ekabuild_core::BuildOutcome::Failure(f) => f.msg.clone(),
        ekabuild_core::BuildOutcome::Success(_) => String::new(),
    }
}

/// Strip ANSI escapes, as a client does when stderr is not a terminal.
pub fn plain(s: &str) -> String {
    let mut out = String::new();
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\x1b' {
            for c in chars.by_ref() {
                if c.is_ascii_alphabetic() {
                    break;
                }
            }
        } else {
            out.push(c);
        }
    }
    out
}
