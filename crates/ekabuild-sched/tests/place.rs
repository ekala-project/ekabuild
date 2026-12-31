//! Placement over a fake remote executor (`docs/m5-design.md` §3, §6,
//! §8.4): affinity, wait + ship + run, the shared pools, lost runs,
//! machine features, lazy copy-back and rebuilds, and the property that
//! no pool is ever over-committed and every ready job is placed.

#![allow(clippy::unwrap_used)]

mod common;

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use bytes::Bytes;
use common::*;
use ekabuild_core::{
    BuildFailure, BuildFailureStatus, BuildStatus, BuildSuccessStatus, BuildTimings, Hash,
    HashAlgo, StorePath, UnkeyedValidPathInfo,
};
use ekabuild_sched::place::{
    BuildRecord, ChunkSample, ChunkSamples, Estimates, ExecStats, HistoryKey, KeepIntermediates,
    MachineSpec, PathInventory, PathMeta, PlaceConfig, StageSource, StagingPlan,
};
use ekabuild_sched::{
    BuildEvent, BuildJob, EventSink, Executor, ExecutorId, ExecutorSet, FetchError, Grant,
    ImportSink, JobShape, Lost, LostAt, Rejection, RemoteExecutor, RemoteOutput, RequestOptions,
    RunFailure, RunOutcome, SchedConfig, Scheduler, StoreView, TokenPool, TrustClass,
};
use futures::FutureExt;
use futures::future::BoxFuture;
use futures::stream::BoxStream;
use parking_lot::Mutex;
use proptest::prelude::*;

fn rt() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .start_paused(true)
        .build()
        .unwrap()
}

/// Imports into the fake home store.
#[derive(Debug)]
struct HomeSink {
    store: Arc<FakeStore>,
    imported: Mutex<Vec<StorePath>>,
    /// Refuse every import with this reason (a failed trust check).
    reject: Mutex<Option<String>>,
}

impl ImportSink for HomeSink {
    fn import(
        &self,
        _from: &ExecutorId,
        _class: TrustClass,
        path: &StorePath,
        _info: &UnkeyedValidPathInfo,
        _nar: BoxStream<'static, std::io::Result<Bytes>>,
    ) -> BoxFuture<'static, Result<(), FetchError>> {
        if let Some(why) = self.reject.lock().clone() {
            return futures::future::ready(Err(FetchError::Rejected(why))).boxed();
        }
        self.store.add_valid(path);
        self.imported.lock().push(path.clone());
        futures::future::ready(Ok(())).boxed()
    }
}

/// A remote machine: holds its own valid set, stages what the plan says,
/// leaves outputs remote (`BuiltRemote`).
struct FakeRemote {
    this: std::sync::Weak<FakeRemote>,
    name: String,
    spec: MachineSpec,
    pool: TokenPool,
    inventory: PathInventory,
    valid: Mutex<BTreeSet<StorePath>>,
    durations: Mutex<HashMap<String, Duration>>,
    /// Runs left to lose, and where.
    lose: Mutex<Vec<LostAt>>,
    /// Fetches left to fail.
    fetch_failures: AtomicUsize,
    staged_bytes: AtomicUsize,
    running: AtomicUsize,
    peak: AtomicUsize,
    built: Mutex<Vec<String>>,
    /// Varies the narHash this machine reports (a non-deterministic
    /// build, or a lying machine).
    salt: Mutex<u8>,
    /// Runs left to fail with `TransientFailure`.
    transient: AtomicUsize,
    /// An ekabuildd peer (direct fetches, `StageSource::Peer`).
    peer: std::sync::atomic::AtomicBool,
    /// The staging plans of its runs.
    plans: Mutex<Vec<StagingPlan>>,
    /// Runs left whose `Peer`/`Relay` sources are lost at staging.
    lose_holders: AtomicUsize,
    /// Home's store (set by [`Fleet`]): a `Home` source home lacks fails
    /// the staging, as on a real machine.
    home: Mutex<Option<Arc<FakeStore>>>,
    /// Its chunk sample (M6c), once one was applied.
    chunks: ChunkSamples,
    /// `builders-use-substitutes`: it substitutes `SelfSubstitute` paths
    /// that its cache has.
    subst: std::sync::atomic::AtomicBool,
    cache: Mutex<BTreeSet<StorePath>>,
    /// What it substituted itself.
    self_substituted: Mutex<Vec<StorePath>>,
    /// Paths asked about with `QueryMissing`.
    missing_asked: AtomicUsize,
    /// What its `Ping` reports.
    load: Mutex<Option<ekabuild_sched::RemoteLoad>>,
}

impl FakeRemote {
    fn new(name: &str, max_jobs: u32, speed: f64) -> Arc<Self> {
        Self::with_features(name, max_jobs, speed, &[], &[])
    }

    fn with_features(
        name: &str,
        max_jobs: u32,
        speed: f64,
        supported: &[&str],
        mandatory: &[&str],
    ) -> Arc<Self> {
        Self::make(
            name,
            max_jobs,
            speed,
            supported,
            mandatory,
            TrustClass::Trusted,
        )
    }

    fn make(
        name: &str,
        max_jobs: u32,
        speed: f64,
        supported: &[&str],
        mandatory: &[&str],
        class: TrustClass,
    ) -> Arc<Self> {
        let set = |v: &[&str]| v.iter().map(|s| (*s).to_owned()).collect();
        Arc::new_cyclic(|this| Self {
            this: this.clone(),
            name: name.into(),
            spec: MachineSpec {
                systems: BTreeSet::from([SYSTEM.to_owned()]),
                supported_features: set(supported),
                mandatory_features: set(mandatory),
                max_jobs,
                speed_factor: speed,
                class,
            },
            pool: TokenPool::new(max_jobs, max_jobs),
            inventory: PathInventory::new(),
            valid: Mutex::new(BTreeSet::new()),
            durations: Mutex::new(HashMap::new()),
            lose: Mutex::new(Vec::new()),
            fetch_failures: AtomicUsize::new(0),
            staged_bytes: AtomicUsize::new(0),
            running: AtomicUsize::new(0),
            peak: AtomicUsize::new(0),
            built: Mutex::new(Vec::new()),
            salt: Mutex::new(0),
            transient: AtomicUsize::new(0),
            peer: std::sync::atomic::AtomicBool::new(false),
            plans: Mutex::new(Vec::new()),
            lose_holders: AtomicUsize::new(0),
            home: Mutex::new(None),
            chunks: ChunkSamples::new(),
            subst: std::sync::atomic::AtomicBool::new(false),
            cache: Mutex::new(BTreeSet::new()),
            self_substituted: Mutex::new(Vec::new()),
            missing_asked: AtomicUsize::new(0),
            load: Mutex::new(None),
        })
    }

    /// A machine of trust class `class`.
    fn of_class(name: &str, class: TrustClass) -> Arc<Self> {
        Self::make(name, 1, 1.0, &[], &[], class)
    }

    fn holds(&self, p: &StorePath) -> bool {
        self.valid.lock().contains(p)
    }

    fn built(&self, name: &str) -> usize {
        self.built.lock().iter().filter(|n| *n == name).count()
    }

    /// Substitute the plan's `SelfSubstitute` paths from its cache; one it
    /// cannot get is not at home either (deferred): staging is lost.
    fn self_substitute(&self, plan: &StagingPlan) -> Result<(), Lost> {
        for m in &plan.missing {
            if m.source != StageSource::SelfSubstitute || self.holds(&m.path) {
                continue;
            }
            if !self.subst.load(Ordering::SeqCst) || !self.cache.lock().contains(&m.path) {
                return Err(Lost::new(
                    LostAt::Staging,
                    format!("'{}' is not valid at home", m.path),
                ));
            }
            self.valid.lock().insert(m.path.clone());
            self.self_substituted.lock().push(m.path.clone());
        }
        Ok(())
    }

    fn stage_now(&self, plan: &StagingPlan) {
        let mut v = self.valid.lock();
        for m in &plan.missing {
            if v.insert(m.path.clone()) {
                self.staged_bytes
                    .fetch_add(usize::try_from(m.nar_size).unwrap(), Ordering::SeqCst);
            }
        }
    }
}

struct Running(Arc<FakeRemote>);

impl Drop for Running {
    fn drop(&mut self) {
        self.0.running.fetch_sub(1, Ordering::SeqCst);
    }
}

fn salted(size: u64, salt: u8) -> UnkeyedValidPathInfo {
    let mut i = UnkeyedValidPathInfo::new(Hash::compute(HashAlgo::Sha256, &[salt]));
    i.nar_size = size;
    i
}

fn info(size: u64) -> UnkeyedValidPathInfo {
    let mut i = UnkeyedValidPathInfo::new(Hash::compute(HashAlgo::Sha256, b""));
    i.nar_size = size;
    i
}

impl Executor for FakeRemote {
    fn id(&self) -> ExecutorId {
        ExecutorId(self.name.clone())
    }

    fn class(&self) -> TrustClass {
        self.spec.class
    }

    fn eligible(&self, job: &JobShape) -> Result<(), Rejection> {
        self.spec.eligible(job)
    }

    fn pool(&self) -> &TokenPool {
        &self.pool
    }

    fn spec(&self) -> Option<&MachineSpec> {
        Some(&self.spec)
    }

    fn remote(&self) -> Option<&dyn RemoteExecutor> {
        Some(self)
    }

    // `fetch_update` is deprecated for `try_update` on newer nightlies (the dev
    // shell's); stable 1.98 has no `try_update`.
    #[allow(deprecated)]
    fn run(
        &self,
        job: BuildJob,
        grant: Grant,
        events: EventSink,
    ) -> BoxFuture<'static, RunOutcome> {
        let me = self.this.upgrade().unwrap();
        async move {
            let _grant = grant;
            let n = me.running.fetch_add(1, Ordering::SeqCst) + 1;
            me.peak.fetch_max(n, Ordering::SeqCst);
            let _r = Running(Arc::clone(&me));
            let lose = me.lose.lock().pop();
            if me
                .transient
                .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_sub(1))
                .is_ok()
            {
                return RunOutcome::Failed(
                    RunFailure::Other(BuildFailure {
                        status: BuildFailureStatus::TransientFailure,
                        msg: format!("build on '{}' failed: out of disk", me.name),
                        is_non_deterministic: false,
                    }),
                    BuildTimings::default(),
                );
            }
            if lose == Some(LostAt::Connect) {
                return RunOutcome::Lost(Lost::new(LostAt::Connect, "connection refused"));
            }
            let plan = job.staging.clone().unwrap();
            me.plans.lock().push(plan.clone());
            let gone: Vec<(StorePath, ExecutorId)> = plan
                .missing
                .iter()
                .filter_map(|m| m.source.holder().map(|e| (m.path.clone(), e.clone())))
                .collect();
            if !gone.is_empty()
                && me
                    .lose_holders
                    .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_sub(1))
                    .is_ok()
            {
                return RunOutcome::Lost(
                    Lost::new(LostAt::Staging, "the holder is gone").with_holders_lost(gone),
                );
            }
            if let Err(l) = me.self_substitute(&plan) {
                return RunOutcome::Lost(l);
            }
            me.stage_now(&plan);
            // Every input must be there now.
            for p in &plan.closure {
                assert!(me.holds(p), "{} lacks input {p:?}", me.name);
            }
            events.send(BuildEvent::Started {
                machine: me.name.clone(),
            });
            let d = me
                .durations
                .lock()
                .get(&job.drv.name)
                .copied()
                .unwrap_or(Duration::from_secs(1));
            tokio::time::sleep(d).await;
            if let Some(at) = lose {
                return RunOutcome::Lost(Lost::new(at, "connection reset"));
            }
            let mut outs = BTreeMap::new();
            for (o, p) in &job.outputs {
                let p = p.clone().unwrap();
                me.valid.lock().insert(p.clone());
                outs.insert(
                    o.clone(),
                    RemoteOutput {
                        path: p,
                        info: salted(1000, *me.salt.lock()),
                        realisation: None,
                    },
                );
            }
            me.built.lock().push(job.drv.name.clone());
            RunOutcome::BuiltRemote(outs, BuildTimings::default())
        }
        .boxed()
    }
}

impl RemoteExecutor for FakeRemote {
    fn inventory(&self) -> &PathInventory {
        &self.inventory
    }

    fn probe(
        &self,
        paths: Vec<StorePath>,
    ) -> BoxFuture<'static, Result<BTreeSet<StorePath>, Lost>> {
        let v = self.valid.lock();
        let r = paths.into_iter().filter(|p| v.contains(p)).collect();
        futures::future::ready(Ok(r)).boxed()
    }

    fn stage(&self, plan: StagingPlan, _events: EventSink) -> BoxFuture<'static, Result<(), Lost>> {
        if let Err(l) = self.self_substitute(&plan) {
            return futures::future::ready(Err(l)).boxed();
        }
        if let Some(home) = self.home.lock().as_ref()
            && let Some(m) = plan.missing.iter().find(|m| {
                m.source == StageSource::Home && !self.holds(&m.path) && !home.is_valid_now(&m.path)
            })
        {
            return futures::future::ready(Err(Lost::new(
                LostAt::Staging,
                format!("'{}' is not valid at the local store", m.path),
            )))
            .boxed();
        }
        self.stage_now(&plan);
        futures::future::ready(Ok(())).boxed()
    }

    // `fetch_update` is deprecated for `try_update` on newer nightlies (the dev
    // shell's); stable 1.98 has no `try_update`.
    #[allow(deprecated)]
    fn fetch(
        &self,
        paths: Vec<StorePath>,
        sink: Arc<dyn ImportSink>,
    ) -> BoxFuture<'static, Result<(), FetchError>> {
        let fail = self
            .fetch_failures
            .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_sub(1))
            .is_ok();
        let id = self.id();
        let have: Vec<bool> = paths.iter().map(|p| self.holds(p)).collect();
        async move {
            if fail {
                return Err(FetchError::Lost(Lost::new(LostAt::AfterBuild, "reset")));
            }
            for (p, h) in paths.iter().zip(have) {
                if !h {
                    return Err(FetchError::Lost(Lost::new(LostAt::AfterBuild, "gone")));
                }
                sink.import(
                    &id,
                    TrustClass::Trusted,
                    p,
                    &info(1000),
                    Box::pin(futures::stream::empty()),
                )
                .await?;
            }
            Ok(())
        }
        .boxed()
    }

    fn pin(&self, _paths: &[StorePath]) {}

    fn stats(&self) -> ExecStats {
        ExecStats::default()
    }

    fn peer_node(&self) -> Option<String> {
        self.peer
            .load(Ordering::SeqCst)
            .then(|| format!("node-{}", self.name))
    }

    fn chunk_samples(&self) -> Option<&ChunkSamples> {
        self.chunks.is_ready().then_some(&self.chunks)
    }

    fn substitutes(&self) -> bool {
        self.subst.load(Ordering::SeqCst)
    }

    fn load(&self) -> Option<ekabuild_sched::RemoteLoad> {
        *self.load.lock()
    }

    fn query_missing(
        &self,
        paths: Vec<StorePath>,
    ) -> BoxFuture<'static, Result<Option<ekabuild_sched::executor::RemoteMissing>, Lost>> {
        self.missing_asked.fetch_add(paths.len(), Ordering::SeqCst);
        let cache = self.cache.lock();
        let will: BTreeSet<StorePath> = paths.into_iter().filter(|p| cache.contains(p)).collect();
        let nar = 1_000_000_000 * will.len() as u64;
        futures::future::ready(Ok(Some(ekabuild_sched::executor::RemoteMissing {
            will_substitute: will,
            download_size: nar / 4,
            nar_size: nar,
        })))
        .boxed()
    }
}

/// A scheduler over the local fake executor and fake remotes.
struct Fleet {
    store: Arc<FakeStore>,
    local: Arc<FakeExecutor>,
    remotes: Vec<Arc<FakeRemote>>,
    sink: Arc<HomeSink>,
    sched: Scheduler,
}

impl Fleet {
    fn new(local_slots: u32, remotes: Vec<Arc<FakeRemote>>, store: Arc<FakeStore>) -> Self {
        Self::with_config(local_slots, remotes, store, PlaceConfig::default())
    }

    fn with_config(
        local_slots: u32,
        remotes: Vec<Arc<FakeRemote>>,
        store: Arc<FakeStore>,
        config: PlaceConfig,
    ) -> Self {
        let local = FakeExecutor::new(&store, local_slots, local_slots);
        let sink = Arc::new(HomeSink {
            store: Arc::clone(&store),
            imported: Mutex::new(Vec::new()),
            reject: Mutex::new(None),
        });
        let mut set = ExecutorSet::new(Arc::clone(&local) as Arc<dyn Executor>)
            .with_import_sink(Arc::clone(&sink) as Arc<dyn ImportSink>)
            .with_config(config);
        for r in &remotes {
            *r.home.lock() = Some(Arc::clone(&store));
            set = set.with_remote(Arc::clone(r) as Arc<dyn Executor>, r.spec.speed_factor);
        }
        let sched = Scheduler::with_executors(
            SchedConfig::new(store_dir()),
            Arc::clone(&store) as Arc<dyn StoreView>,
            Arc::new(set),
            Arc::new(FixedClock),
        );
        Self {
            store,
            local,
            remotes,
            sink,
            sched,
        }
    }

    async fn build(&self, drvs: &[&StorePath], opts: RequestOptions) -> Vec<BuildStatus> {
        let targets = drvs.iter().map(|d| built(d)).collect();
        let res = self
            .sched
            .submit(request(targets, opts))
            .finish()
            .await
            .unwrap();
        res.into_iter().map(|r| r.unwrap().status()).collect()
    }
}

fn no_local() -> RequestOptions {
    RequestOptions {
        max_jobs: 0,
        ..RequestOptions::default()
    }
}

const BUILT: BuildStatus = BuildStatus::Success(BuildSuccessStatus::Built);

/// A source of `size` bytes, valid at home.
fn source(store: &FakeStore, name: &str, size: u64) -> StorePath {
    let p = sp(name);
    store.add_valid(&p);
    store.meta.lock().insert(
        p.clone(),
        PathMeta {
            nar_size: size,
            references: BTreeSet::new(),
            samples: None,
        },
    );
    p
}

#[tokio::test(start_paused = true)]
async fn affinity_follows_the_inputs() {
    let store = Arc::new(FakeStore::default());
    let big = source(&store, "big", 1_000_000_000);
    let r1 = FakeRemote::new("r1", 1, 1.0);
    let r2 = FakeRemote::new("r2", 1, 1.0);
    r2.valid.lock().insert(big.clone());
    let f = Fleet::new(1, vec![r1, r2], store);
    let x = f.store.drv("x", &[], &[&big]);
    assert_eq!(f.build(&[&x], no_local()).await, vec![BUILT]);
    assert_eq!(f.remotes[1].built("x"), 1);
    assert_eq!(f.remotes[0].staged_bytes.load(Ordering::SeqCst), 0);
    // Copied home: it is a target.
    assert!(f.store.is_valid_now(&out_path("x", "out")));
    let d = f.sched.executors().decisions();
    let line = d.last().unwrap().to_string();
    assert!(line.starts_with("place ") && line.contains(" -> r2 ") && line.contains("alt=r1"));
}

/// M6c (`docs/m6-design.md` §5): after a mass rebuild no machine holds
/// the input *path*, but one holds most of its *chunks* (yesterday's
/// generation): with chunk samples placement picks it; without, the
/// machines tie.
#[tokio::test(start_paused = true)]
async fn chunk_samples_pick_the_chunk_richer_machine() {
    let key = |i: u32| {
        let mut k = [0u8; 32];
        k[..4].copy_from_slice(&i.to_le_bytes());
        k
    };
    let chunks: Vec<ChunkSample> = (0..200)
        .map(|i| ChunkSample {
            key: key(i),
            stored_len: 40_000,
        })
        .collect();
    for first_rich in [false, true] {
        let store = Arc::new(FakeStore::default());
        let src = sp("big");
        store.add_valid(&src);
        store.meta.lock().insert(
            src.clone(),
            PathMeta {
                nar_size: 1_000_000_000,
                references: BTreeSet::new(),
                samples: Some(chunks.clone().into()),
            },
        );
        let rich = FakeRemote::new("rich", 1, 1.0);
        // More free slots: without samples, the near-tie goes to `poor`.
        let poor = FakeRemote::new("poor", 2, 1.0);
        // `rich` holds 90% of the chunks, `poor` 10%; neither the path.
        let held = |n: usize| chunks.iter().take(n).copied().collect::<Vec<_>>();
        rich.chunks.apply(true, held(180), [], [], []);
        poor.chunks.apply(true, held(20), [], [], []);
        let remotes = if first_rich {
            vec![rich, poor]
        } else {
            vec![poor, rich]
        };
        let f = Fleet::new(1, remotes, store);
        let x = f.store.drv("x", &[], &[&src]);
        assert_eq!(f.build(&[&x], no_local()).await, vec![BUILT]);
        let r = usize::from(!first_rich);
        assert_eq!(f.remotes[r].name, "rich");
        assert_eq!(f.remotes[r].built("x"), 1);
        let d = f.sched.executors().decisions();
        let line = d.last().unwrap().to_string();
        assert!(line.contains(" -> rich "), "{line}");
    }
    // Too few samples (< 32): no estimate, the ρ path (a tie).
    let few: Vec<ChunkSample> = chunks.iter().take(31).copied().collect();
    let e = ekabuild_sched::place::estimate_missing(&few, |_| false, 64);
    assert!(!e.usable());
}

/// Decision 35's E4: chunk samples never move a job to where it ships more
/// bytes than the path-level choice. `a` holds the input path and is busy;
/// `b` holds 90% of its chunks and is free. Costed by its chunk estimate,
/// `b` would win (51 MB of staging against `a`'s wait); costed by its NAR
/// size (2 GB), it would not, and the path-level choice (`a`, nothing to
/// send) stands.
#[tokio::test(start_paused = true)]
async fn chunk_samples_never_ship_more_than_path_level() {
    let key = |i: u32| {
        let mut k = [0u8; 32];
        k[..4].copy_from_slice(&i.to_le_bytes());
        k
    };
    let chunks: Vec<ChunkSample> = (0..200)
        .map(|i| ChunkSample {
            key: key(i),
            stored_len: 40_000,
        })
        .collect();
    let store = Arc::new(FakeStore::default());
    let src = sp("big");
    store.add_valid(&src);
    store.meta.lock().insert(
        src.clone(),
        PathMeta {
            nar_size: 2_000_000_000,
            references: BTreeSet::new(),
            samples: Some(chunks.clone().into()),
        },
    );
    let a = FakeRemote::new("a", 1, 1.0);
    let b = FakeRemote::new("b", 1, 1.0);
    a.valid.lock().insert(src.clone());
    a.chunks.apply(true, chunks.clone(), [], [], []);
    b.chunks.apply(
        true,
        chunks.iter().take(180).copied().collect::<Vec<_>>(),
        [],
        [],
        [],
    );
    a.durations
        .lock()
        .insert("busy".into(), Duration::from_secs(30));
    let f = Fleet::new(1, vec![a, b], store);
    let busy = f.store.drv("busy", &[], &[&src]);
    let x = f.store.drv("x", &[], &[&src]);
    let h = f.sched.submit(request(vec![built(&busy)], no_local()));
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(f.remotes[0].running.load(Ordering::SeqCst), 1);
    assert_eq!(f.build(&[&x], no_local()).await, vec![BUILT]);
    h.finish().await.unwrap();
    let log: Vec<String> = f
        .sched
        .executors()
        .decisions()
        .iter()
        .map(ToString::to_string)
        .collect();
    assert_eq!(f.remotes[0].built("x"), 1, "{log:#?}");
    assert_eq!(f.remotes[1].staged_bytes.load(Ordering::SeqCst), 0);
}

/// The affine machine is busy: wait for it when shipping costs more than
/// the wait (plus its bounded-load penalty), ship to the free one
/// otherwise (`max(W, S) + R + Π`).
#[tokio::test(start_paused = true)]
async fn wait_ship_run() {
    for (size, expect) in [(2_000_000_000u64, 0usize), (100_000_000, 1)] {
        let store = Arc::new(FakeStore::default());
        let src = source(&store, "src", size);
        let r1 = FakeRemote::new("r1", 1, 1.0);
        let r2 = FakeRemote::new("r2", 1, 1.0);
        r1.valid.lock().insert(src.clone());
        r1.durations
            .lock()
            .insert("busy".into(), Duration::from_secs(30));
        let f = Fleet::new(1, vec![r1, r2], store);
        let busy = f.store.drv("busy", &[], &[&src]);
        let x = f.store.drv("x", &[], &[&src]);
        let h = f.sched.submit(request(vec![built(&busy)], no_local()));
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(f.remotes[0].running.load(Ordering::SeqCst), 1);
        assert_eq!(f.build(&[&x], no_local()).await, vec![BUILT]);
        h.finish().await.unwrap();
        let log: Vec<String> = f
            .sched
            .executors()
            .decisions()
            .iter()
            .map(ToString::to_string)
            .collect();
        assert_eq!(f.remotes[expect].built("x"), 1, "size {size}: {log:#?}");
    }
}

#[tokio::test(start_paused = true)]
async fn faster_machines_win() {
    let store = Arc::new(FakeStore::default());
    let slow = FakeRemote::new("slow", 1, 1.0);
    let fast = FakeRemote::new("fast", 1, 4.0);
    let f = Fleet::new(1, vec![slow, fast], store);
    let x = f.store.drv("x", &[], &[]);
    // Local (speed 1) and both remotes are free; the fast one wins.
    assert_eq!(f.build(&[&x], RequestOptions::default()).await, vec![BUILT]);
    assert_eq!(f.remotes[1].built("x"), 1);
    assert_eq!(f.local.stats.completed("x"), 0);
}

/// Decision 22: each machine has its own pool, local is the daemon-wide
/// one, and `max-jobs = 0` removes only local.
#[tokio::test(start_paused = true)]
async fn shared_pools() {
    let store = Arc::new(FakeStore::default());
    let r1 = FakeRemote::new("r1", 1, 1.0);
    let r2 = FakeRemote::new("r2", 2, 1.0);
    let f = Fleet::new(2, vec![r1, r2], store);
    let mut handles = Vec::new();
    for k in 0..3 {
        let drvs: Vec<StorePath> = (0..6)
            .map(|i| f.store.drv(&format!("j{k}-{i}"), &[], &[]))
            .collect();
        let opts = if k == 2 {
            no_local()
        } else {
            RequestOptions::default()
        };
        handles.push(
            f.sched
                .submit(request(drvs.iter().map(built).collect(), opts)),
        );
    }
    for h in handles {
        for r in h.finish().await.unwrap() {
            assert_eq!(r.unwrap().status(), BUILT);
        }
    }
    assert!(f.local.stats.peak.load(Ordering::SeqCst) <= 2);
    assert!(f.remotes[0].peak.load(Ordering::SeqCst) <= 1);
    assert!(f.remotes[1].peak.load(Ordering::SeqCst) <= 2);
    for i in 0..6 {
        assert_eq!(f.local.stats.completed(&format!("j2-{i}")), 0);
    }
    let remote: usize = f.remotes.iter().map(|r| r.built.lock().len()).sum();
    assert!(remote > 0);
    assert_eq!(
        remote + f.local.stats.completed.lock().values().sum::<usize>(),
        18
    );
    assert_eq!(f.sched.pool().in_use(), (0, 0));
}

/// A lost run is placed again, elsewhere when the connect failed.
#[tokio::test(start_paused = true)]
async fn lost_runs_move() {
    let store = Arc::new(FakeStore::default());
    let flaky = FakeRemote::new("flaky", 1, 4.0);
    flaky.lose.lock().push(LostAt::Connect);
    let steady = FakeRemote::new("steady", 1, 1.0);
    let f = Fleet::new(1, vec![flaky, steady], store);
    let x = f.store.drv("x", &[], &[]);
    let (res, events) = f
        .sched
        .submit(request(vec![built(&x)], no_local()))
        .finish_with_events()
        .await;
    assert_eq!(res.unwrap()[0].as_ref().unwrap().status(), BUILT);
    assert_eq!(f.remotes[0].built("x"), 0);
    assert_eq!(f.remotes[1].built("x"), 1);
    let warned = events
        .iter()
        .filter(|e| matches!(e, ekabuild_sched::RequestEvent::Warning(w) if w.contains("connection refused; retrying")))
        .count();
    assert_eq!(warned, 1);
    let h = f.sched.executors().health(1).unwrap();
    assert_eq!(h.consecutive_failures, 1);
    assert!(h.p_success.get() < 1.0);

    // Lost while running on the only machine: retried there, then
    // `TransientFailure` once retries are exhausted.
    let store = Arc::new(FakeStore::default());
    let only = FakeRemote::new("only", 1, 1.0);
    only.lose.lock().extend([LostAt::Running; 5]);
    let f = Fleet::new(1, vec![only], store);
    let x = f.store.drv("x", &[], &[]);
    assert_eq!(
        f.build(&[&x], no_local()).await,
        vec![BuildStatus::Failure(
            ekabuild_core::BuildFailureStatus::TransientFailure
        )]
    );
}

/// `external-builders` (Decision 42 (g)): a derivation that only an
/// external builder can build here goes to an eligible machine first, as
/// upstream tries the build hook before the external builder; with no
/// machine it is built locally.
#[tokio::test(start_paused = true)]
async fn external_builds_go_to_machines_first() {
    let store = Arc::new(FakeStore::default());
    let f = Fleet::new(4, vec![FakeRemote::new("r", 1, 1.0)], store);
    let plain = f.store.drv("plain", &[], &[]);
    assert_eq!(
        f.build(&[&plain], RequestOptions::default()).await,
        vec![BUILT]
    );
    // Placement keeps an ordinary derivation home (no transfer).
    assert_eq!(f.local.stats.completed.lock().get("plain"), Some(&1));
    f.local.after_remotes.store(true, Ordering::SeqCst);
    let ext = f.store.drv("ext", &[], &[]);
    assert_eq!(
        f.build(&[&ext], RequestOptions::default()).await,
        vec![BUILT]
    );
    assert_eq!(f.remotes[0].built("ext"), 1);
    assert_eq!(f.local.stats.completed.lock().get("ext"), None);

    let store = Arc::new(FakeStore::default());
    let f = Fleet::new(1, vec![], store);
    f.local.after_remotes.store(true, Ordering::SeqCst);
    let ext = f.store.drv("ext", &[], &[]);
    assert_eq!(
        f.build(&[&ext], RequestOptions::default()).await,
        vec![BUILT]
    );
    assert_eq!(f.local.stats.completed.lock().get("ext"), Some(&1));
}

#[tokio::test(start_paused = true)]
async fn machine_features() {
    let store = Arc::new(FakeStore::default());
    let kvm = FakeRemote::with_features("kvm", 1, 1.0, &["kvm"], &[]);
    let bench = FakeRemote::with_features("bench", 1, 8.0, &[], &["benchmark"]);
    let f = Fleet::new(1, vec![kvm, bench], store);
    let needs_kvm = f.store.drv("needs-kvm", &[], &[]);
    f.store.set_env(&needs_kvm, "requiredSystemFeatures", "kvm");
    let plain = f.store.drv("plain", &[], &[]);
    let benchmark = f.store.drv("benchmark", &[], &[]);
    f.store
        .set_env(&benchmark, "requiredSystemFeatures", "benchmark");
    assert_eq!(
        f.build(&[&needs_kvm, &plain, &benchmark], no_local()).await,
        vec![BUILT; 3]
    );
    assert_eq!(f.remotes[0].built("needs-kvm"), 1);
    // `mandatoryMet`: the fast bench machine takes only benchmark jobs.
    assert_eq!(f.remotes[0].built("plain"), 1);
    assert_eq!(f.remotes[1].built("benchmark"), 1);
    assert_eq!(f.remotes[1].built.lock().len(), 1);

    // Nothing eligible: upstream's `InputRejected` text, as before.
    let gpu = f.store.drv("gpu", &[], &[]);
    f.store.set_env(&gpu, "requiredSystemFeatures", "gpu");
    assert_eq!(
        f.build(&[&gpu], RequestOptions::default()).await,
        vec![BuildStatus::Failure(
            ekabuild_core::BuildFailureStatus::InputRejected
        )]
    );
}

/// A request's own machine set (D3) replaces the daemon's; a retired
/// machine takes no new jobs; with no machine fitting, the hook's
/// "Failed to find a machine" warning precedes `InputRejected`.
#[tokio::test(start_paused = true)]
async fn request_scoped_and_retired_machines() {
    let store = Arc::new(FakeStore::default());
    let daemon_m = FakeRemote::new("daemon-m", 1, 1.0);
    let f = Fleet::new(1, vec![daemon_m], store);
    let set = f.sched.executors();
    let client_m = FakeRemote::new("client-m", 1, 1.0);
    let ci = set.add_remote(Arc::clone(&client_m) as Arc<dyn Executor>, 1.0);
    assert_eq!(*set.default_remotes(), BTreeSet::from([1]));
    let own = RequestOptions {
        max_jobs: 0,
        remotes: ekabuild_sched::Remotes::Only(Arc::new(BTreeSet::from([ci]))),
        ..RequestOptions::default()
    };
    let x = f.store.drv("x", &[], &[]);
    assert_eq!(f.build(&[&x], own).await, vec![BUILT]);
    assert_eq!(client_m.built("x"), 1);
    assert_eq!(f.remotes[0].built("x"), 0);
    let y = f.store.drv("y", &[], &[]);
    assert_eq!(f.build(&[&y], no_local()).await, vec![BUILT]);
    assert_eq!(f.remotes[0].built("y"), 1);

    // Reload: the daemon machine goes away.
    set.retire(1);
    assert!(set.default_remotes().is_empty());
    let z = f.store.drv("z", &[], &[]);
    f.store.set_env(&z, "requiredSystemFeatures", "gpu");
    let (res, events) = f
        .sched
        .submit(request(
            vec![built(&z)],
            RequestOptions {
                max_jobs: 0,
                remotes: ekabuild_sched::Remotes::Only(Arc::new(BTreeSet::from([1, ci]))),
                ..RequestOptions::default()
            },
        ))
        .finish_with_events()
        .await;
    assert_eq!(
        res.unwrap()[0].as_ref().unwrap().status(),
        BuildStatus::Failure(ekabuild_core::BuildFailureStatus::InputRejected)
    );
    let warned: Vec<&String> = events
        .iter()
        .filter_map(|e| match e {
            ekabuild_sched::RequestEvent::Warning(w) => Some(w),
            _ => None,
        })
        .collect();
    // Only the live client machine is listed.
    assert_eq!(warned.len(), 1, "{events:?}");
    assert!(
        warned[0].starts_with("Failed to find a machine for remote build!\nderivation: "),
        "{}",
        warned[0]
    );
    assert_eq!(warned[0].matches("\n([").count(), 1, "{}", warned[0]);
}

/// Intermediates stay remote (Decision 8); a consumer placed at home
/// fetches them; a lost holder makes the producer rebuild.
#[tokio::test(start_paused = true)]
async fn lazy_copy_back_and_rebuild() {
    let store = Arc::new(FakeStore::default());
    let r1 = FakeRemote::new("r1", 1, 4.0);
    let f = Fleet::new(1, vec![r1], store);
    let x = f.store.drv("x", &[], &[]);
    let y = f.store.drv("y", &[&x], &[]);
    assert_eq!(f.build(&[&y], no_local()).await, vec![BUILT]);
    assert_eq!(f.remotes[0].built("x"), 1);
    assert_eq!(f.remotes[0].built("y"), 1);
    assert!(f.store.is_valid_now(&out_path("y", "out")));
    assert!(!f.store.is_valid_now(&out_path("x", "out")));
    assert_eq!(*f.sink.imported.lock(), vec![out_path("y", "out")]);

    // A consumer only home can build: x is fetched; the first holder
    // fails three times, so x is rebuilt (on r1 again) and then fetched.
    let z = f.store.drv("z", &[&x], &[]);
    f.store
        .set_env(&z, "requiredSystemFeatures", "ca-derivations");
    f.remotes[0].fetch_failures.store(3, Ordering::SeqCst);
    assert_eq!(f.build(&[&z], RequestOptions::default()).await, vec![BUILT]);
    assert_eq!(f.local.stats.completed("z"), 1);
    assert_eq!(f.remotes[0].built("x"), 2);
    assert!(f.store.is_valid_now(&out_path("x", "out")));
}

/// The staging plan lists what the remote lacks, with its source.
#[tokio::test(start_paused = true)]
async fn staging_plan_sources() {
    let store = Arc::new(FakeStore::default());
    let a = source(&store, "a", 10);
    let b = source(&store, "b", 20);
    let r1 = FakeRemote::new("r1", 1, 1.0);
    r1.valid.lock().insert(a.clone());
    let f = Fleet::new(0, vec![r1], store);
    let x = f.store.drv("x", &[], &[&a, &b]);
    assert_eq!(f.build(&[&x], RequestOptions::default()).await, vec![BUILT]);
    // Only b was shipped.
    assert_eq!(f.remotes[0].staged_bytes.load(Ordering::SeqCst), 20);
    let _ = StageSource::Home;
}

/// `docs/m6-design.md` §4.1: an intermediate held by another machine is
/// fetched directly when both are peers, relayed otherwise.
#[tokio::test(start_paused = true)]
async fn intermediates_come_from_peers_directly() {
    for peers in [true, false] {
        let store = Arc::new(FakeStore::default());
        let b = FakeRemote::with_features("b", 1, 1.0, &["on-b"], &[]);
        let a = FakeRemote::with_features("a", 1, 1.0, &["on-a"], &[]);
        a.peer.store(peers, Ordering::SeqCst);
        b.peer.store(peers, Ordering::SeqCst);
        let f = Fleet::new(0, vec![b, a], store);
        let x = f.store.drv("x", &[], &[]);
        f.store.set_env(&x, "requiredSystemFeatures", "on-b");
        let y = f.store.drv("y", &[&x], &[]);
        f.store.set_env(&y, "requiredSystemFeatures", "on-a");
        assert_eq!(f.build(&[&y], no_local()).await, vec![BUILT]);
        let plans = f.remotes[1].plans.lock().clone();
        let src = plans
            .iter()
            .flat_map(|p| p.missing.iter())
            .find(|m| m.path == out_path("x", "out"))
            .map(|m| m.source.clone())
            .unwrap();
        let id = ExecutorId("b".into());
        if peers {
            assert_eq!(src, StageSource::Peer(id));
        } else {
            assert_eq!(src, StageSource::Relay(id));
        }
        // The intermediate never came home.
        assert!(!f.store.is_valid_now(&out_path("x", "out")));
    }
}

/// E3: the holder of an intermediate is lost while it is staged to the
/// consumer's machine: it is dropped as a holder, the producer is rebuilt
/// and its output copied home, and the consumer runs.
#[tokio::test(start_paused = true)]
async fn a_lost_holder_rebuilds_the_intermediate() {
    let store = Arc::new(FakeStore::default());
    let b = FakeRemote::with_features("b", 1, 1.0, &["on-b"], &[]);
    let a = FakeRemote::with_features("a", 1, 1.0, &["on-a"], &[]);
    a.peer.store(true, Ordering::SeqCst);
    b.peer.store(true, Ordering::SeqCst);
    a.lose_holders.store(1, Ordering::SeqCst);
    let f = Fleet::new(0, vec![b, a], store);
    let x = f.store.drv("x", &[], &[]);
    f.store.set_env(&x, "requiredSystemFeatures", "on-b");
    let y = f.store.drv("y", &[&x], &[]);
    f.store.set_env(&y, "requiredSystemFeatures", "on-a");
    assert_eq!(f.build(&[&y], no_local()).await, vec![BUILT]);
    assert_eq!(f.remotes[0].built("x"), 2);
    assert_eq!(f.remotes[1].built("y"), 1);
    // Rebuilt, then home for the rebuild (the `Rebuild` transition).
    assert!(f.store.is_valid_now(&out_path("x", "out")));
}

/// A draining machine (a dial-in builder, concern 462): the outputs only
/// it holds are listed and copied home before it leaves, so no consumer
/// depends on it afterwards.
#[tokio::test(start_paused = true)]
async fn evacuate_copies_sole_held_outputs_home() {
    let store = Arc::new(FakeStore::default());
    let r1 = FakeRemote::new("r1", 1, 1.0);
    let f = Fleet::new(0, vec![r1], store);
    let x = f.store.drv("x", &[], &[]);
    let y = f.store.drv("y", &[&x], &[]);
    assert_eq!(f.build(&[&y], no_local()).await, vec![BUILT]);
    let r1 = ExecutorId("r1".into());
    // y is home (requested); x is only on r1.
    assert_eq!(
        f.sched.sole_held(&r1).await.unwrap(),
        vec![out_path("x", "out")]
    );
    assert!(!f.store.is_valid_now(&out_path("x", "out")));
    f.sched.evacuate(&r1).await.unwrap();
    assert!(f.store.is_valid_now(&out_path("x", "out")));
    assert!(f.sched.sole_held(&r1).await.unwrap().is_empty());
}

/// Concern 463: the background copy home of an intermediate
/// (`keep-intermediates`) fails because its only holder lost it. The path
/// stays known without a holder, so its consumer in the same request sees
/// it orphaned and rebuilds it (the `Rebuild` transition), instead of
/// staging it from home, where it is not, until its retries run out.
#[tokio::test(start_paused = true)]
async fn a_failed_background_copy_keeps_the_intermediate_rebuildable() {
    let store = Arc::new(FakeStore::default());
    let a = FakeRemote::with_features("a", 1, 1.0, &["on-a"], &[]);
    let b = FakeRemote::with_features("b", 1, 1.0, &["on-b"], &[]);
    // x's background copy: 3 attempts from its only holder, all failing.
    a.fetch_failures.store(3, Ordering::SeqCst);
    let cfg = PlaceConfig {
        keep_intermediates: KeepIntermediates::All,
        ..PlaceConfig::default()
    };
    let f = Fleet::with_config(0, vec![a, b], store, cfg);
    let x = f.store.drv("x", &[], &[]);
    f.store.set_env(&x, "requiredSystemFeatures", "on-a");
    // z waits for the slow w, so it is staged after the copy failed.
    let w = f.store.drv("w", &[], &[]);
    f.store.set_env(&w, "requiredSystemFeatures", "on-b");
    f.remotes[1]
        .durations
        .lock()
        .insert("w".into(), Duration::from_secs(10));
    let z = f.store.drv("z", &[&x, &w], &[]);
    f.store.set_env(&z, "requiredSystemFeatures", "on-b");
    // `a` loses x while the copy is attempted (a reset or a GC).
    let lost = Arc::clone(&f.remotes[0]);
    let x_out = out_path("x", "out");
    tokio::spawn(async move {
        while lost.built("x") == 0 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        lost.valid.lock().remove(&x_out);
    });
    assert_eq!(f.build(&[&z], no_local()).await, vec![BUILT]);
    assert_eq!(f.remotes[0].built("x"), 2, "x was not rebuilt");
    assert_eq!(f.remotes[1].built("z"), 1);
}

// ---------------------------------------------------------------------
// Verified machines, keep-intermediates, retries (§4.2, §5.1, §6, §7)

/// A `verified` machine's run counts only with a second run on another
/// machine (trusted or verified) that agrees; then the output is used.
#[tokio::test(start_paused = true)]
async fn verified_runs_need_a_second_machine() {
    let store = Arc::new(FakeStore::default());
    let v1 = FakeRemote::of_class("v1", TrustClass::Verified);
    let v2 = FakeRemote::of_class("v2", TrustClass::Verified);
    let f = Fleet::new(0, vec![v1, v2], store);
    let x = f.store.drv("x", &[], &[]);
    assert_eq!(f.build(&[&x], no_local()).await, vec![BUILT]);
    assert_eq!(f.remotes[0].built("x") + f.remotes[1].built("x"), 2);
    assert_eq!((f.remotes[0].built("x"), f.remotes[1].built("x")), (1, 1));
    assert!(f.store.is_valid_now(&out_path("x", "out")));

    // A verified machine and a trusted one: two runs, one on each.
    let store = Arc::new(FakeStore::default());
    let v1 = FakeRemote::of_class("v1", TrustClass::Verified);
    // Slower, so that the verified machine goes first.
    let t1 = FakeRemote::make("t1", 1, 0.01, &[], &[], TrustClass::Trusted);
    let f = Fleet::new(0, vec![v1, t1], store);
    let x = f.store.drv("x", &[], &[]);
    let y = f.store.drv("y", &[&x], &[]);
    assert_eq!(f.build(&[&y], no_local()).await, vec![BUILT]);
    assert_eq!(f.remotes[0].built("x"), 1);
    assert_eq!(f.remotes[1].built("x"), 1);
}

/// A verified machine alone is never used for a non-fixed-output job:
/// with nothing to confirm its run it is not a candidate. Local can be
/// the second run.
#[tokio::test(start_paused = true)]
async fn verified_alone_is_not_a_candidate() {
    let store = Arc::new(FakeStore::default());
    let v1 = FakeRemote::of_class("v1", TrustClass::Verified);
    let f = Fleet::new(1, vec![v1], store);
    let x = f.store.drv("x", &[], &[]);
    assert_eq!(
        f.build(&[&x], no_local()).await,
        vec![BuildStatus::Failure(BuildFailureStatus::InputRejected)]
    );
    assert_eq!(f.remotes[0].built("x"), 0);

    // With local: v1 (much faster) first, local confirms.
    let store = Arc::new(FakeStore::default());
    let v1 = FakeRemote::make("v1", 1, 100.0, &[], &[], TrustClass::Verified);
    let f = Fleet::new(1, vec![v1], store);
    let x = f.store.drv("x", &[], &[]);
    assert_eq!(f.build(&[&x], RequestOptions::default()).await, vec![BUILT]);
    assert_eq!(f.remotes[0].built("x"), 1);
    assert_eq!(f.local.stats.completed("x"), 1);
    assert!(f.store.is_valid_now(&out_path("x", "out")));
}

/// Two verified runs that disagree: a trusted machine reruns it; with
/// none, the derivation is reported as not deterministic.
#[tokio::test(start_paused = true)]
async fn verified_disagreement_goes_to_a_trusted_machine() {
    let store = Arc::new(FakeStore::default());
    let v1 = FakeRemote::of_class("v1", TrustClass::Verified);
    let v2 = FakeRemote::of_class("v2", TrustClass::Verified);
    *v2.salt.lock() = 1;
    // The trusted machine is the slowest, so the verified ones go first.
    let t1 = FakeRemote::make("t1", 1, 0.01, &[], &[], TrustClass::Trusted);
    let f = Fleet::new(0, vec![v1, v2, t1], store);
    let x = f.store.drv("x", &[], &[]);
    assert_eq!(f.build(&[&x], no_local()).await, vec![BUILT]);
    let runs: Vec<usize> = f.remotes.iter().map(|r| r.built("x")).collect();
    assert_eq!(runs, [1, 1, 1]);
    assert!(f.store.is_valid_now(&out_path("x", "out")));

    let store = Arc::new(FakeStore::default());
    let v1 = FakeRemote::of_class("v1", TrustClass::Verified);
    let v2 = FakeRemote::of_class("v2", TrustClass::Verified);
    *v2.salt.lock() = 1;
    let f = Fleet::new(0, vec![v1, v2], store);
    let x = f.store.drv("x", &[], &[]);
    assert_eq!(
        f.build(&[&x], no_local()).await,
        vec![BuildStatus::Failure(BuildFailureStatus::NotDeterministic)]
    );
    assert!(!f.store.is_valid_now(&out_path("x", "out")));
}

/// `remote-trusted-only` keeps matching derivations off verified
/// machines.
#[tokio::test(start_paused = true)]
async fn trusted_only_names() {
    let store = Arc::new(FakeStore::default());
    let v1 = FakeRemote::of_class("v1", TrustClass::Verified);
    let v2 = FakeRemote::of_class("v2", TrustClass::Verified);
    let cfg = PlaceConfig {
        trusted_only: vec!["secret-*".to_owned()],
        ..PlaceConfig::default()
    };
    let f = Fleet::with_config(1, vec![v1, v2], store, cfg);
    let s = f.store.drv("secret-x", &[], &[]);
    assert_eq!(
        f.build(&[&s], no_local()).await,
        vec![BuildStatus::Failure(BuildFailureStatus::InputRejected)]
    );
    assert_eq!(f.build(&[&s], RequestOptions::default()).await, vec![BUILT]);
    assert_eq!(f.local.stats.completed("secret-x"), 1);
    assert_eq!(
        f.remotes[0].built("secret-x") + f.remotes[1].built("secret-x"),
        0
    );
}

/// `keep-intermediates = all` copies intermediates home in the
/// background; `small` only those within the size limit; `none` none.
#[tokio::test(start_paused = true)]
async fn keep_intermediates_copies_home() {
    for (keep, want) in [
        (KeepIntermediates::None, false),
        (KeepIntermediates::Small(999), false),
        (KeepIntermediates::Small(1000), true),
        (KeepIntermediates::All, true),
    ] {
        let store = Arc::new(FakeStore::default());
        let r1 = FakeRemote::new("r1", 1, 4.0);
        let cfg = PlaceConfig {
            keep_intermediates: keep,
            ..PlaceConfig::default()
        };
        let f = Fleet::with_config(1, vec![r1], store, cfg);
        let x = f.store.drv("x", &[], &[]);
        let y = f.store.drv("y", &[&x], &[]);
        assert_eq!(f.build(&[&y], no_local()).await, vec![BUILT]);
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert!(f.store.is_valid_now(&out_path("y", "out")));
        assert_eq!(
            f.store.is_valid_now(&out_path("x", "out")),
            want,
            "{keep:?}"
        );
    }
}

/// An output that fails the import check is not rebuilt: the request
/// fails with the check's reason (§5.2).
#[tokio::test(start_paused = true)]
async fn rejected_imports_fail_with_the_reason() {
    let store = Arc::new(FakeStore::default());
    let r1 = FakeRemote::new("r1", 1, 1.0);
    let f = Fleet::new(0, vec![r1], store);
    *f.sink.reject.lock() = Some("lacks a valid signature".to_owned());
    let x = f.store.drv("x", &[], &[]);
    let res = f
        .sched
        .submit(request(vec![built(&x)], no_local()))
        .finish()
        .await
        .unwrap();
    let r = res[0].as_ref().unwrap();
    assert_eq!(
        r.status(),
        BuildStatus::Failure(BuildFailureStatus::MiscFailure)
    );
    let ekabuild_core::BuildOutcome::Failure(fl) = &r.outcome else {
        panic!()
    };
    assert_eq!(fl.msg, "lacks a valid signature");
    assert_eq!(f.remotes[0].built("x"), 1);
    assert!(!f.store.is_valid_now(&out_path("x", "out")));
}

/// With a `post-build-hook`, a remote build's outputs come home before the
/// hook runs at home (upstream's `build-remote` copies them back first),
/// intermediates too; a failing hook fails the build, its outputs valid.
#[tokio::test(start_paused = true)]
async fn post_build_hook_copies_outputs_home_first() {
    let store = Arc::new(FakeStore::default());
    let r1 = FakeRemote::new("r1", 1, 4.0);
    let f = Fleet::new(0, vec![r1], store);
    *f.local.hook.lock() = Some(false);
    let x = f.store.drv("x", &[], &[]);
    let y = f.store.drv("y", &[&x], &[]);
    assert_eq!(f.build(&[&y], no_local()).await, vec![BUILT]);
    assert!(f.store.is_valid_now(&out_path("x", "out")));
    assert!(f.store.is_valid_now(&out_path("y", "out")));
    assert_eq!(
        *f.local.hook_runs.lock(),
        vec![
            (x.clone(), vec![out_path("x", "out")], true),
            (y.clone(), vec![out_path("y", "out")], true),
        ]
    );

    *f.local.hook.lock() = Some(true);
    let z = f.store.drv("z", &[], &[]);
    let res = f
        .sched
        .submit(request(vec![built(&z)], no_local()))
        .finish()
        .await
        .unwrap();
    let r = res[0].as_ref().unwrap();
    assert_eq!(
        r.status(),
        BuildStatus::Failure(BuildFailureStatus::MiscFailure)
    );
    let ekabuild_core::BuildOutcome::Failure(fl) = &r.outcome else {
        panic!()
    };
    assert_eq!(fl.msg, "program \"hook\" failed with exit code 1");
    assert!(f.store.is_valid_now(&out_path("z", "out")));
}

/// A remote `TransientFailure` is retried on another machine,
/// `remote-transient-retries` times.
#[tokio::test(start_paused = true)]
async fn transient_failures_move() {
    let store = Arc::new(FakeStore::default());
    let r1 = FakeRemote::new("r1", 1, 4.0);
    let r2 = FakeRemote::new("r2", 1, 1.0);
    r1.transient.store(1, Ordering::SeqCst);
    let f = Fleet::new(0, vec![r1, r2], store);
    let x = f.store.drv("x", &[], &[]);
    assert_eq!(f.build(&[&x], no_local()).await, vec![BUILT]);
    assert_eq!(f.remotes[1].built("x"), 1);

    let store = Arc::new(FakeStore::default());
    let r1 = FakeRemote::new("r1", 1, 4.0);
    r1.transient.store(5, Ordering::SeqCst);
    let cfg = PlaceConfig {
        transient_retries: 1,
        ..PlaceConfig::default()
    };
    let f = Fleet::with_config(0, vec![r1], store, cfg);
    let x = f.store.drv("x", &[], &[]);
    assert_eq!(
        f.build(&[&x], no_local()).await,
        vec![BuildStatus::Failure(BuildFailureStatus::TransientFailure)]
    );
    assert_eq!(f.remotes[0].transient.load(Ordering::SeqCst), 3);
}

// ---------------------------------------------------------------------
// M7d estimates (`docs/m7-design.md` §5.1; concern 175)

/// `remote-defer-substitution` (`docs/m5-design.md` WP10): a fleet whose
/// one machine substitutes, home's substituter offering `offered` (not
/// valid at home), and a request using it.
fn deferring(defer: bool, offered: &[&StorePath]) -> (Fleet, Arc<FakeSubst>) {
    let store = Arc::new(FakeStore::default());
    let r1 = FakeRemote::new("r1", 1, 1.0);
    r1.subst.store(true, Ordering::SeqCst);
    let subst = FakeSubst::new("cache", &store);
    for p in offered {
        subst.offer(p, SubstBehaviour::Ok(Duration::from_secs(1)));
        r1.cache.lock().insert((*p).clone());
    }
    let f = Fleet::with_config(
        1,
        vec![r1],
        store,
        PlaceConfig {
            defer_substitution: defer,
            ..PlaceConfig::default()
        },
    );
    (f, subst)
}

/// What home substituted, but the target `x`'s output (which every
/// goal first tries to substitute).
fn inputs_substituted(subst: &FakeSubst) -> Vec<StorePath> {
    let x = out_path("x", "out");
    subst
        .calls
        .lock()
        .iter()
        .filter(|p| **p != x)
        .cloned()
        .collect()
}

async fn build_with(
    f: &Fleet,
    subst: &Arc<FakeSubst>,
    drvs: &[&StorePath],
    opts: RequestOptions,
) -> Vec<BuildStatus> {
    let mut req = request(drvs.iter().map(|d| built(d)).collect(), opts);
    req.substituter = Some(Arc::clone(subst) as Arc<dyn ekabuild_sched::Substitute>);
    let res = f.sched.submit(req).finish().await.unwrap();
    res.into_iter().map(|r| r.unwrap().status()).collect()
}

#[tokio::test(start_paused = true)]
async fn deferred_inputs_are_substituted_by_the_remote() {
    // An input source and an input derivation's output, both in the cache.
    let src = sp("src");
    let dep_out = out_path("dep", "out");
    let (f, subst) = deferring(true, &[&src, &dep_out]);
    let dep = f.store.drv("dep", &[], &[]);
    let x = f.store.drv("x", &[&dep], &[&src]);
    assert_eq!(build_with(&f, &subst, &[&x], no_local()).await, vec![BUILT]);
    let r1 = &f.remotes[0];
    assert_eq!(r1.built("x"), 1);
    // Neither was fetched home, nor was `dep` built anywhere.
    assert_eq!(inputs_substituted(&subst), Vec::<StorePath>::new());
    assert!(!f.store.is_valid_now(&src) && !f.store.is_valid_now(&dep_out));
    assert_eq!(r1.built("dep"), 0);
    let mut got = r1.self_substituted.lock().clone();
    got.sort();
    let mut want = vec![src.clone(), dep_out.clone()];
    want.sort();
    assert_eq!(got, want);
    let plan = r1.plans.lock().last().cloned().unwrap();
    assert!(
        plan.missing
            .iter()
            .filter(|m| m.path == src || m.path == dep_out)
            .all(|m| m.source == StageSource::SelfSubstitute)
    );
    // `x` itself (the target) is copied home.
    assert!(f.store.is_valid_now(&out_path("x", "out")));
}

#[tokio::test(start_paused = true)]
async fn deferral_off_substitutes_at_home() {
    let src = sp("src");
    let (f, subst) = deferring(false, &[&src]);
    let x = f.store.drv("x", &[], &[&src]);
    assert_eq!(build_with(&f, &subst, &[&x], no_local()).await, vec![BUILT]);
    assert_eq!(inputs_substituted(&subst), vec![src.clone()]);
    assert_eq!(subst.meta_calls.load(Ordering::SeqCst), 0);
    assert!(f.remotes[0].self_substituted.lock().is_empty());
}

#[tokio::test(start_paused = true)]
async fn a_remote_that_cannot_substitute_falls_back_to_home() {
    let src = sp("src");
    let (f, subst) = deferring(true, &[&src]);
    // The machine's caches lack it after all.
    f.remotes[0].cache.lock().clear();
    let x = f.store.drv("x", &[], &[&src]);
    assert_eq!(build_with(&f, &subst, &[&x], no_local()).await, vec![BUILT]);
    assert_eq!(inputs_substituted(&subst), vec![src.clone()]);
    assert!(f.store.is_valid_now(&src));
    assert_eq!(f.remotes[0].built("x"), 1);
    // Not the machine's fault: it is not backing off.
    assert!(
        f.sched
            .executors()
            .health(1)
            .unwrap()
            .usable(tokio::time::Instant::now())
    );
}

#[tokio::test(start_paused = true)]
async fn deferred_inputs_of_a_local_job_are_substituted_at_home() {
    let src = sp("src");
    let (f, subst) = deferring(true, &[&src]);
    let x = f.store.drv("x", &[], &[&src]);
    // `preferLocalBuild`: placed at home.
    f.store.set_env(&x, "preferLocalBuild", "1");
    assert_eq!(
        build_with(&f, &subst, &[&x], RequestOptions::default()).await,
        vec![BUILT]
    );
    assert_eq!(inputs_substituted(&subst), vec![src.clone()]);
    assert_eq!(f.remotes[0].built("x"), 0);
    assert!(f.remotes[0].self_substituted.lock().is_empty());
}

/// `remote-query-missing-threshold` (`docs/m5-design.md` §3.1): a 1 GB
/// input closure (over the 256 MiB threshold) that one machine can
/// substitute itself (a quarter of the bytes to download) goes there, and
/// that machine substitutes it instead of home shipping it.
#[tokio::test(start_paused = true)]
async fn query_missing_feeds_the_ship_cost() {
    let store = Arc::new(FakeStore::default());
    let big = source(&store, "big", 1_000_000_000);
    let r1 = FakeRemote::new("r1", 1, 1.0);
    let r2 = FakeRemote::new("r2", 1, 1.0);
    r2.subst.store(true, Ordering::SeqCst);
    r2.cache.lock().insert(big.clone());
    let f = Fleet::new(1, vec![r1, r2], store);
    let x = f.store.drv("x", &[], &[&big]);
    assert_eq!(f.build(&[&x], no_local()).await, vec![BUILT]);
    let (r1, r2) = (&f.remotes[0], &f.remotes[1]);
    assert_eq!(r2.built("x"), 1);
    assert_eq!(
        r1.missing_asked.load(Ordering::SeqCst),
        0,
        "r1 does not substitute"
    );
    assert_eq!(r2.missing_asked.load(Ordering::SeqCst), 1);
    assert_eq!(*r2.self_substituted.lock(), vec![big.clone()]);
    assert_eq!(r2.staged_bytes.load(Ordering::SeqCst), 0);
    let d = f.sched.executors().decisions();
    let line = d.last().unwrap().to_string();
    assert!(line.contains(" -> r2 "), "{line}");
}

/// Below the threshold, `QueryMissing` is not asked and home ships the
/// inputs (M5's behaviour).
#[tokio::test(start_paused = true)]
async fn small_closures_are_not_queried() {
    let store = Arc::new(FakeStore::default());
    let small = source(&store, "small", 1_000_000);
    let r1 = FakeRemote::new("r1", 1, 1.0);
    r1.subst.store(true, Ordering::SeqCst);
    r1.cache.lock().insert(small.clone());
    let f = Fleet::new(1, vec![r1], store);
    let x = f.store.drv("x", &[], &[&small]);
    assert_eq!(f.build(&[&x], no_local()).await, vec![BUILT]);
    let r1 = &f.remotes[0];
    assert_eq!(r1.missing_asked.load(Ordering::SeqCst), 0);
    assert!(r1.self_substituted.lock().is_empty());
    assert_eq!(r1.staged_bytes.load(Ordering::SeqCst), 1_000_000);
}

/// Concern 169 (b): a machine whose own report (`Ping`) says its slots are
/// taken (by its other clients) waits; one short of disk is avoided; with
/// both idle, the job goes to the one with the input, as before.
#[tokio::test(start_paused = true)]
async fn ping_load_feeds_the_wait() {
    let idle = ekabuild_sched::RemoteLoad {
        slots_free: 1,
        slots_total: 1,
        free_store: 100 << 30,
        free_build: 100 << 30,
        ..Default::default()
    };
    for (r2_load, want) in [
        (idle, "r2"),
        (
            ekabuild_sched::RemoteLoad {
                slots_free: 0,
                running: 1,
                queued: 4,
                ..idle
            },
            "r1",
        ),
        (
            ekabuild_sched::RemoteLoad {
                free_store: 1 << 20,
                ..idle
            },
            "r1",
        ),
    ] {
        let store = Arc::new(FakeStore::default());
        let src = source(&store, "src", 50_000_000);
        let r1 = FakeRemote::new("r1", 1, 1.0);
        let r2 = FakeRemote::new("r2", 1, 1.0);
        *r1.load.lock() = Some(idle);
        *r2.load.lock() = Some(r2_load);
        // r2 holds the input: without its load report it wins.
        r2.valid.lock().insert(src.clone());
        let f = Fleet::new(1, vec![r1, r2], store);
        let x = f.store.drv("x", &[], &[&src]);
        assert_eq!(f.build(&[&x], no_local()).await, vec![BUILT]);
        let d = f.sched.executors().decisions();
        let line = d.last().unwrap().to_string();
        assert!(
            line.contains(&format!(" -> {want} ")),
            "{r2_load:?}: {line}"
        );
    }
}

fn history_cfg() -> PlaceConfig {
    PlaceConfig {
        estimates: Estimates::History,
        ..PlaceConfig::default()
    }
}

/// A past run of derivation `name` (another `.drv`) taking `norm`
/// seconds at speed 1.
fn past_run(store: &FakeStore, name: &str, norm: f64) {
    store.history.lock().record(BuildRecord {
        key: HistoryKey::new("0000000000000000000000000000000z", name, SYSTEM),
        machine: "elsewhere".into(),
        secs: norm,
        norm,
        input_bytes: 0,
        speed: 1.0,
        speed_samples: 0,
        peak_mem: 0,
    });
}

/// A fleet where `fast` (speed 4) is busy for 10 s and `slow` (speed 1)
/// is free; then `job` is placed. Returns the machine that built it.
async fn place_after_busy(cfg: PlaceConfig, job: &str, run_on_fast: u64) -> &'static str {
    let store = Arc::new(FakeStore::default());
    past_run(&store, "busy-1.0", 40.0);
    past_run(&store, "long-1.0", 600.0);
    past_run(&store, "short-1.0", 4.0);
    let slow = FakeRemote::new("slow", 1, 1.0);
    let fast = FakeRemote::new("fast", 1, 4.0);
    fast.durations
        .lock()
        .insert("busy-1.0".into(), Duration::from_secs(10));
    for m in [&slow, &fast] {
        m.durations
            .lock()
            .insert(job.into(), Duration::from_secs(run_on_fast));
    }
    let f = Fleet::with_config(0, vec![slow, fast], store, cfg);
    let busy = f.store.drv("busy-1.0", &[], &[]);
    let x = f.store.drv(job, &[], &[]);
    let pin = RequestOptions {
        max_jobs: 0,
        ..RequestOptions::default()
    };
    // `busy` first: both free, it goes to `fast`.
    let h = f.sched.submit(request(vec![built(&busy)], pin));
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(f.remotes[1].running.load(Ordering::SeqCst), 1);
    assert_eq!(f.build(&[&x], no_local()).await, vec![BUILT]);
    h.finish().await.unwrap();
    let log: Vec<String> = f
        .sched
        .executors()
        .decisions()
        .iter()
        .map(ToString::to_string)
        .collect();
    match (f.remotes[0].built(job), f.remotes[1].built(job)) {
        (1, 0) => "slow",
        (0, 1) => "fast",
        other => panic!("{job}: {other:?} {log:#?}"),
    }
}

/// With history, a long job waits for the fast machine (`T = 10 + 150`
/// against 600 on the slow one) and a short one starts on the free slow
/// machine (`4` against `10 + 1`). Without estimates both are 60 s jobs
/// behind a 60 s one, and the long job lands on the slow machine.
#[tokio::test(start_paused = true)]
async fn estimates_send_long_jobs_to_fast_machines() {
    assert_eq!(
        place_after_busy(history_cfg(), "long-1.0", 150).await,
        "fast"
    );
    assert_eq!(
        place_after_busy(history_cfg(), "short-1.0", 1).await,
        "slow"
    );
    let off = PlaceConfig::default();
    assert_eq!(place_after_busy(off.clone(), "long-1.0", 150).await, "slow");
    assert_eq!(place_after_busy(off, "short-1.0", 1).await, "slow");
}

/// Every finished build is recorded under `history` (normalised by the
/// executor's speed), nothing under `off`; a machine's speed is learnt
/// from runs with a specific estimate and persisted, and a new executor
/// set starts from it.
#[tokio::test(start_paused = true)]
async fn speeds_are_learnt_and_persisted() {
    let store = Arc::new(FakeStore::default());
    past_run(&store, "job-1.0", 10.0);
    // Actually twice as fast as its speed factor says.
    let b = FakeRemote::new("b", 1, 1.0);
    for i in 1..5 {
        b.durations
            .lock()
            .insert(format!("job-1.{i}"), Duration::from_secs(5));
    }
    let f = Fleet::with_config(0, vec![b], Arc::clone(&store), history_cfg());
    for i in 1..5 {
        let src = source(&f.store, &format!("src{i}"), 1000);
        let x = f.store.drv(&format!("job-1.{i}"), &[], &[&src]);
        assert_eq!(f.build(&[&x], no_local()).await, vec![BUILT]);
    }
    tokio::task::yield_now().await;
    let h = f.sched.executors().health(1).unwrap();
    assert_eq!(h.speed.samples(), 4);
    assert!(h.speed.get() > 1.4, "{}", h.speed.get());
    let book = store.history.lock().clone();
    assert_eq!(book.len(), 5);
    let speeds = book.speeds();
    let (_, speed, n) = speeds.iter().find(|(m, _, _)| m == "b").unwrap();
    assert_eq!(*n, 4);
    assert!((speed - h.speed.get()).abs() < 1e-9);
    // The estimate now sits at the normalised run times (5 s × speed).
    let rows = book.rows(&HistoryKey::new("x", "job-1.7", SYSTEM));
    assert!(
        rows.family[0].norm > 5.0 && rows.family[0].norm < 10.0,
        "{rows:?}"
    );
    drop(f);

    // A restart: the learnt speed is seeded before the first placement.
    let b2 = FakeRemote::new("b", 1, 1.0);
    let f = Fleet::with_config(0, vec![b2], Arc::clone(&store), history_cfg());
    let x = f.store.drv("job-1.8", &[], &[]);
    assert_eq!(f.build(&[&x], no_local()).await, vec![BUILT]);
    let h2 = f.sched.executors().health(1).unwrap();
    assert!(h2.speed.samples() >= 4, "{h2:?}");

    // `off` records nothing.
    let store = Arc::new(FakeStore::default());
    let b3 = FakeRemote::new("b", 1, 1.0);
    let f = Fleet::new(0, vec![b3], Arc::clone(&store));
    let x = f.store.drv("job-1.0", &[], &[]);
    assert_eq!(f.build(&[&x], no_local()).await, vec![BUILT]);
    tokio::task::yield_now().await;
    assert!(store.history.lock().is_empty());
}

/// The lease drain rule sees the estimate: a gate on `JobShape.est`.
#[tokio::test(start_paused = true)]
async fn estimates_reach_the_job_shape() {
    let store = Arc::new(FakeStore::default());
    past_run(&store, "big-2.0", 7200.0);
    let r = FakeRemote::new("r", 1, 1.0);
    let f = Fleet::with_config(1, vec![r], store, history_cfg());
    let x = f.store.drv("big-2.0", &[], &[]);
    assert_eq!(f.build(&[&x], RequestOptions::default()).await, vec![BUILT]);
    let d = f.sched.executors().decisions();
    let last = d.last().unwrap();
    // `R` on the chosen speed-1 executor is the 2 h estimate.
    assert!((last.cost.r - 7200.0).abs() < 1.0, "{last}");
}

// ---------------------------------------------------------------------
// Properties

#[derive(Debug, Clone)]
struct Case {
    local: u32,
    /// `(maxJobs, speed)` per machine.
    machines: Vec<(u32, u32)>,
    /// Per node: dependencies (earlier nodes) and duration.
    nodes: Vec<(Vec<usize>, u64)>,
    requests: Vec<(Vec<usize>, bool)>,
    lost: Vec<usize>,
}

fn case() -> impl Strategy<Value = Case> {
    (
        0u32..3,
        prop::collection::vec((1u32..4, 1u32..5), 1..4),
        1usize..10,
    )
        .prop_flat_map(|(local, machines, n)| {
            let nodes = (0..n)
                .map(|i| {
                    (
                        prop::collection::btree_set(0..i.max(1), 0..=i.min(3)),
                        1u64..20,
                    )
                        .prop_map(move |(deps, d)| {
                            (deps.into_iter().filter(|&j| j < i).collect(), d)
                        })
                })
                .collect::<Vec<_>>();
            let requests =
                prop::collection::vec((prop::collection::vec(0..n, 1..4), any::<bool>()), 1..4);
            let lost = prop::collection::vec(0..machines.len(), 0..3);
            (Just(local), Just(machines), nodes, requests, lost)
        })
        .prop_map(|(local, machines, nodes, requests, lost)| Case {
            local,
            machines,
            nodes,
            requests,
            lost,
        })
}

fn run_case(c: &Case) -> Result<(), TestCaseError> {
    rt().block_on(async {
        let store = Arc::new(FakeStore::default());
        let remotes: Vec<_> = c
            .machines
            .iter()
            .enumerate()
            .map(|(i, (jobs, speed))| FakeRemote::new(&format!("m{i}"), *jobs, f64::from(*speed)))
            .collect();
        for &m in &c.lost {
            remotes[m].lose.lock().push(LostAt::Running);
        }
        let f = Fleet::new(c.local, remotes, store);
        let mut drvs = Vec::new();
        for (i, (deps, d)) in c.nodes.iter().enumerate() {
            let name = format!("n{i}");
            let ds: Vec<_> = deps.iter().map(|&j| &drvs[j]).collect();
            let p = f.store.drv(&name, &ds, &[]);
            for r in &f.remotes {
                r.durations
                    .lock()
                    .insert(name.clone(), Duration::from_secs(*d));
            }
            f.local
                .set(&name, Behaviour::Ok(Duration::from_secs(*d), vec![]));
            drvs.push(p);
        }
        let mut handles = Vec::new();
        for (r, local) in &c.requests {
            let targets = r.iter().map(|&i| built(&drvs[i])).collect();
            let opts = RequestOptions {
                max_jobs: u32::from(*local),
                keep_going: true,
                ..RequestOptions::default()
            };
            handles.push(f.sched.submit(request(targets, opts)));
        }
        for h in handles {
            let res = h.finish().await.map_err(TestCaseError::fail)?;
            for r in res {
                let r = r.ok_or_else(|| TestCaseError::fail("cancelled goal"))?;
                prop_assert_eq!(r.status(), BUILT);
            }
        }
        // Never over-commit a machine's `maxJobs` or the daemon pool.
        prop_assert!(f.local.stats.peak.load(Ordering::SeqCst) <= c.local as usize);
        for (r, (jobs, _)) in f.remotes.iter().zip(&c.machines) {
            prop_assert!(r.peak.load(Ordering::SeqCst) <= *jobs as usize);
            prop_assert_eq!(r.pool.in_use(), (0, 0));
        }
        prop_assert_eq!(f.sched.pool().in_use(), (0, 0));
        prop_assert_eq!(f.sched.live_goals(), 0);
        prop_assert!(f.sched.executors().queue().is_empty());
        // Every wanted target is home.
        for (r, _) in &c.requests {
            for &i in r {
                let out = out_path(&format!("n{i}"), "out");
                prop_assert!(f.store.is_valid_now(&out));
            }
        }
        Ok(())
    })
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(48))]

    /// Every ready job is eventually placed, and no pool is over-committed.
    #[test]
    fn placement_is_bounded_and_live(c in case()) {
        run_case(&c)?;
    }
}
