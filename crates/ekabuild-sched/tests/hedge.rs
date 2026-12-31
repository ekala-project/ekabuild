//! Speculative and duplicate execution (M7e, `docs/m7-design.md` §6):
//! stragglers get a second run elsewhere, the first run whose outputs
//! pass the import check wins, the loser is killed and nothing of it is
//! imported, two finished runs are compared, `verified` agreement runs
//! start at once, and hedges never starve real work.

#![allow(clippy::unwrap_used)]

mod common;

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use bytes::Bytes;
use common::*;
use ekabuild_core::UnkeyedValidPathInfo;
use ekabuild_core::{BuildStatus, BuildSuccessStatus, BuildTimings, Hash, HashAlgo, StorePath};
use ekabuild_sched::place::{
    BuildRecord, Estimates, ExecStats, HedgeConfig, HedgeEnd, HedgeEvent, HedgeWhy, HistoryKey,
    MachineSpec, PathInventory, PlaceConfig, Speculative, StagingPlan,
};
use ekabuild_sched::{
    BuildEvent, BuildJob, BuildMode, EventSink, Executor, ExecutorId, ExecutorSet, FetchError,
    Grant, ImportSink, JobShape, Lost, Rejection, RemoteExecutor, RemoteOutput, RequestOptions,
    RunOutcome, SchedConfig, Scheduler, StoreView, TokenPool, TrustClass,
};
use futures::FutureExt;
use futures::future::BoxFuture;
use futures::stream::BoxStream;
use parking_lot::Mutex;
use proptest::prelude::*;

/// Imports into the fake home store; refuses what `refuse` names at the
/// trust check (`vet` and `import` alike, as the daemon's gate does).
#[derive(Debug, Default)]
struct HomeSink {
    store: Arc<FakeStore>,
    imported: Mutex<Vec<(StorePath, ExecutorId)>>,
    refuse: Mutex<BTreeSet<String>>,
}

impl ImportSink for HomeSink {
    fn import(
        &self,
        from: &ExecutorId,
        _class: TrustClass,
        path: &StorePath,
        _info: &UnkeyedValidPathInfo,
        _nar: BoxStream<'static, std::io::Result<Bytes>>,
    ) -> BoxFuture<'static, Result<(), FetchError>> {
        if self.refuse.lock().contains(&from.0) {
            let why = format!("'{}' is not signed", from.0);
            return futures::future::ready(Err(FetchError::Rejected(why))).boxed();
        }
        self.store.add_valid(path);
        self.imported.lock().push((path.clone(), from.clone()));
        futures::future::ready(Ok(())).boxed()
    }

    fn vet(
        &self,
        from: &ExecutorId,
        _class: TrustClass,
        _path: &StorePath,
        _info: &UnkeyedValidPathInfo,
    ) -> Result<(), String> {
        if self.refuse.lock().contains(&from.0) {
            return Err(format!("'{}' is not signed", from.0));
        }
        Ok(())
    }
}

/// A remote machine whose runs take a scripted time; it counts runs
/// started, finished and killed, and the inputs it holds temp roots for
/// while a run is alive.
struct Machine {
    this: std::sync::Weak<Machine>,
    name: String,
    spec: MachineSpec,
    pool: TokenPool,
    inventory: PathInventory,
    valid: Mutex<BTreeSet<StorePath>>,
    /// Run time per derivation name (default 1 s).
    durations: Mutex<HashMap<String, Duration>>,
    salt: Mutex<u8>,
    running: AtomicUsize,
    peak: AtomicUsize,
    started: AtomicUsize,
    finished: Mutex<Vec<String>>,
    killed: Mutex<Vec<String>>,
    /// Temp roots held by live runs (released when a run is dropped).
    roots: AtomicUsize,
    /// Writes a log line every 5 s while running (resets
    /// `max-silent-time`); silent otherwise.
    chatty: std::sync::atomic::AtomicBool,
    /// Runs that wrote the build's log file directly (first runs).
    first_runs: AtomicUsize,
    /// Speculative runs' private logs, and how each was settled
    /// (`true`: it became the build's log; concern 232 (a)).
    spec_logs: Arc<Mutex<Vec<(String, bool)>>>,
}

impl Machine {
    fn new(name: &str, slots: u32, speed: f64, class: TrustClass) -> Arc<Self> {
        Self::featured(name, slots, speed, class, &[])
    }

    fn featured(
        name: &str,
        slots: u32,
        speed: f64,
        class: TrustClass,
        features: &[&str],
    ) -> Arc<Self> {
        Arc::new_cyclic(|this| Self {
            this: this.clone(),
            name: name.into(),
            spec: MachineSpec {
                systems: BTreeSet::from([SYSTEM.to_owned()]),
                supported_features: features.iter().map(|f| (*f).to_owned()).collect(),
                mandatory_features: BTreeSet::new(),
                max_jobs: slots,
                speed_factor: speed,
                class,
            },
            pool: TokenPool::new(slots, slots),
            inventory: PathInventory::new(),
            valid: Mutex::new(BTreeSet::new()),
            durations: Mutex::new(HashMap::new()),
            salt: Mutex::new(0),
            running: AtomicUsize::new(0),
            peak: AtomicUsize::new(0),
            started: AtomicUsize::new(0),
            finished: Mutex::new(Vec::new()),
            killed: Mutex::new(Vec::new()),
            roots: AtomicUsize::new(0),
            chatty: std::sync::atomic::AtomicBool::new(false),
            first_runs: AtomicUsize::new(0),
            spec_logs: Arc::default(),
        })
    }

    fn takes(&self, name: &str, secs: u64) {
        self.durations
            .lock()
            .insert(name.into(), Duration::from_secs(secs));
    }

    fn finished(&self, name: &str) -> usize {
        self.finished.lock().iter().filter(|n| *n == name).count()
    }

    fn killed(&self, name: &str) -> usize {
        self.killed.lock().iter().filter(|n| *n == name).count()
    }
}

/// A live run: dropping it before it finished is a kill (the process
/// tree, the job connection and the run's temp roots go with it).
struct Live {
    m: Arc<Machine>,
    name: String,
    roots: usize,
    done: bool,
}

impl Drop for Live {
    fn drop(&mut self) {
        self.m.running.fetch_sub(1, Ordering::SeqCst);
        self.m.roots.fetch_sub(self.roots, Ordering::SeqCst);
        if !self.done {
            self.m.killed.lock().push(self.name.clone());
        }
    }
}

fn info(salt: u8) -> UnkeyedValidPathInfo {
    let mut i = UnkeyedValidPathInfo::new(Hash::compute(HashAlgo::Sha256, &[salt]));
    i.nar_size = 1000;
    i
}

impl Executor for Machine {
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
            me.started.fetch_add(1, Ordering::SeqCst);
            let plan = job.staging.clone().unwrap();
            me.roots.fetch_add(plan.closure.len() + 1, Ordering::SeqCst);
            let mut live = Live {
                m: Arc::clone(&me),
                name: job.drv.name.clone(),
                roots: plan.closure.len() + 1,
                done: false,
            };
            {
                let mut v = me.valid.lock();
                v.extend(plan.missing.iter().map(|m| m.path.clone()));
            }
            events.send(BuildEvent::Started {
                machine: me.name.clone(),
            });
            match &job.speculative {
                None => {
                    me.first_runs.fetch_add(1, Ordering::SeqCst);
                }
                Some(log) => {
                    let (logs, name) = (Arc::clone(&me.spec_logs), job.drv.name.clone());
                    log.on_decided(move |won| logs.lock().push((name, won)));
                }
            }
            let d = me
                .durations
                .lock()
                .get(&job.drv.name)
                .copied()
                .unwrap_or(Duration::from_secs(1));
            if me.chatty.load(Ordering::SeqCst) {
                let end = tokio::time::Instant::now() + d;
                while tokio::time::Instant::now() < end {
                    events.log(Bytes::from_static(b"working\n"));
                    tokio::time::sleep_until(
                        end.min(tokio::time::Instant::now() + Duration::from_secs(5)),
                    )
                    .await;
                }
            } else {
                tokio::time::sleep(d).await;
            }
            let mut outs = BTreeMap::new();
            for (o, p) in &job.outputs {
                let p = p.clone().unwrap();
                me.valid.lock().insert(p.clone());
                outs.insert(
                    o.clone(),
                    RemoteOutput {
                        path: p,
                        info: info(*me.salt.lock()),
                        realisation: None,
                    },
                );
            }
            me.finished.lock().push(job.drv.name.clone());
            live.done = true;
            RunOutcome::BuiltRemote(outs, BuildTimings::default())
        }
        .boxed()
    }
}

impl RemoteExecutor for Machine {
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

    fn stage(&self, plan: StagingPlan, _: EventSink) -> BoxFuture<'static, Result<(), Lost>> {
        self.valid
            .lock()
            .extend(plan.missing.into_iter().map(|m| m.path));
        futures::future::ready(Ok(())).boxed()
    }

    fn fetch(
        &self,
        paths: Vec<StorePath>,
        sink: Arc<dyn ImportSink>,
    ) -> BoxFuture<'static, Result<(), FetchError>> {
        let id = self.id();
        let class = self.spec.class;
        let salt = *self.salt.lock();
        async move {
            for p in &paths {
                sink.import(
                    &id,
                    class,
                    p,
                    &info(salt),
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
        // ekabuildd peers: cancelling costs no reconnect.
        Some(format!("node-{}", self.name))
    }
}

struct Fleet {
    store: Arc<FakeStore>,
    local: Arc<FakeExecutor>,
    machines: Vec<Arc<Machine>>,
    sink: Arc<HomeSink>,
    sched: Scheduler,
}

fn cfg(mode: Speculative) -> PlaceConfig {
    PlaceConfig {
        estimates: Estimates::History,
        hedge: HedgeConfig {
            mode,
            ..HedgeConfig::default()
        },
        ..PlaceConfig::default()
    }
}

impl Fleet {
    fn new(local: u32, machines: Vec<Arc<Machine>>, config: PlaceConfig) -> Self {
        let store = Arc::new(FakeStore::default());
        let local = FakeExecutor::new(&store, local, local);
        let sink = Arc::new(HomeSink {
            store: Arc::clone(&store),
            ..HomeSink::default()
        });
        let mut set = ExecutorSet::new(Arc::clone(&local) as Arc<dyn Executor>)
            .with_import_sink(Arc::clone(&sink) as Arc<dyn ImportSink>)
            .with_config(config);
        for m in &machines {
            set = set.with_remote(Arc::clone(m) as Arc<dyn Executor>, m.spec.speed_factor);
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
            machines,
            sink,
            sched,
        }
    }

    /// A derivation `name` whose history says `norm` seconds at speed 1.
    fn job(&self, name: &str, norm: f64, deps: &[&StorePath]) -> StorePath {
        self.store.history.lock().record(BuildRecord {
            key: HistoryKey::new("0000000000000000000000000000000z", name, SYSTEM),
            machine: "elsewhere".into(),
            secs: norm,
            norm,
            input_bytes: 0,
            speed: 1.0,
            speed_samples: 0,
            peak_mem: 0,
        });
        self.store.drv(name, deps, &[])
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

    fn events(&self) -> Vec<HedgeEvent> {
        self.sched.executors().hedges().events()
    }

    fn assert_idle(&self) {
        for m in &self.machines {
            assert_eq!(m.pool.in_use(), (0, 0), "{}", m.name);
            assert_eq!(m.running.load(Ordering::SeqCst), 0, "{}", m.name);
            assert_eq!(m.roots.load(Ordering::SeqCst), 0, "{}", m.name);
        }
        assert_eq!(self.sched.executors().hedges().active(), 0);
    }
}

fn no_local() -> RequestOptions {
    RequestOptions {
        max_jobs: 0,
        ..RequestOptions::default()
    }
}

const BUILT: BuildStatus = BuildStatus::Success(BuildSuccessStatus::Built);

/// `slow` looks 4× faster than `fast` (its speed factor), so it gets the
/// job, but this time takes 300 s (an injected straggler); `fast` takes
/// the 10 s the history says.
fn straggler_fleet(mode: Speculative) -> (Fleet, StorePath) {
    let slow = Machine::new("slow", 1, 4.0, TrustClass::Trusted);
    let fast = Machine::new("fast", 1, 1.0, TrustClass::Trusted);
    slow.takes("x-1.0", 300);
    fast.takes("x-1.0", 10);
    let f = Fleet::new(0, vec![slow, fast], cfg(mode));
    let x = f.job("x-1.0", 10.0, &[]);
    (f, x)
}

/// With `speculative = off` nothing changes: one run, on the straggler.
#[tokio::test(start_paused = true)]
async fn off_never_hedges() {
    let (f, x) = straggler_fleet(Speculative::Off);
    let t0 = tokio::time::Instant::now();
    assert_eq!(f.build(&[&x], no_local()).await, vec![BUILT]);
    assert!(t0.elapsed() >= Duration::from_secs(300));
    assert_eq!(f.machines[0].finished("x-1.0"), 1);
    assert_eq!(f.machines[1].started.load(Ordering::SeqCst), 0);
    assert!(f.events().is_empty());
    assert_eq!(f.sched.executors().hedges().stats().started, 0);
    f.assert_idle();
}

/// A straggler gets a second run once past `2 × est + 30 s`; the hedge
/// finishes first and wins. The straggler's run is killed (its process,
/// its slot, its temp roots) and nothing is imported from it.
#[tokio::test(start_paused = true)]
async fn a_straggler_is_hedged_and_the_loser_cancelled() {
    let (f, x) = straggler_fleet(Speculative::Stragglers);
    let t0 = tokio::time::Instant::now();
    assert_eq!(f.build(&[&x], no_local()).await, vec![BUILT]);
    let took = t0.elapsed();
    // est on `slow` = 2.5 s: a straggler from 35 s, then 10 s on `fast`.
    assert!(
        took < Duration::from_secs(60),
        "took {took:?}: {:?}",
        f.events()
    );
    let (slow, fast) = (&f.machines[0], &f.machines[1]);
    assert_eq!(slow.killed("x-1.0"), 1);
    assert_eq!(slow.finished("x-1.0"), 0);
    assert_eq!(fast.finished("x-1.0"), 1);
    let out = out_path("x-1.0", "out");
    assert!(f.store.is_valid_now(&out));
    let imported = f.sink.imported.lock().clone();
    assert_eq!(imported, vec![(out, ExecutorId("fast".into()))]);
    let st = f.sched.executors().hedges().stats();
    assert_eq!((st.started, st.hedge_won), (1, 1));
    assert!(st.extra_ms >= 35_000, "{st:?}");
    assert!(matches!(
        &f.events()[0],
        HedgeEvent::Started { why: HedgeWhy::Straggler, hedge, .. } if hedge.0 == "fast"
    ));
    f.assert_idle();
}

/// The winner is the first run whose outputs pass the import check: the
/// hedge finishes first but its machine's outputs would be refused, so
/// the original run goes on and wins, and the outputs come from it.
#[tokio::test(start_paused = true)]
async fn the_winner_passes_the_import_check() {
    let (f, x) = straggler_fleet(Speculative::Stragglers);
    f.sink.refuse.lock().insert("fast".into());
    assert_eq!(f.build(&[&x], no_local()).await, vec![BUILT]);
    let (slow, fast) = (&f.machines[0], &f.machines[1]);
    assert_eq!((slow.finished("x-1.0"), fast.finished("x-1.0")), (1, 1));
    let imported = f.sink.imported.lock().clone();
    assert_eq!(
        imported,
        vec![(out_path("x-1.0", "out"), ExecutorId("slow".into()))]
    );
    let st = f.sched.executors().hedges().stats();
    assert_eq!((st.started, st.both_finished, st.mismatches), (1, 1, 0));
    // The original run's result counts: the hedge's log is removed.
    assert_eq!(slow.first_runs.load(Ordering::SeqCst), 1);
    assert_eq!(*fast.spec_logs.lock(), vec![("x-1.0".to_owned(), false)]);
    f.assert_idle();
}

/// Concern 232 (a): a hedge writes its own log, not the build's; when it
/// wins, its log becomes the build's (the straggler's partial log is not
/// served), and a losing hedge's log is removed.
#[tokio::test(start_paused = true)]
async fn the_winners_log_is_the_builds_log() {
    let (f, x) = straggler_fleet(Speculative::Stragglers);
    assert_eq!(f.build(&[&x], no_local()).await, vec![BUILT]);
    let (slow, fast) = (&f.machines[0], &f.machines[1]);
    assert_eq!(slow.killed("x-1.0"), 1);
    // The first run wrote the build's log; the hedge its own, committed.
    assert_eq!(slow.first_runs.load(Ordering::SeqCst), 1);
    assert!(slow.spec_logs.lock().is_empty());
    assert_eq!(fast.first_runs.load(Ordering::SeqCst), 0);
    assert_eq!(*fast.spec_logs.lock(), vec![("x-1.0".to_owned(), true)]);
    f.assert_idle();
}

/// Concern 232 (b): a hedge has its own `max-silent-time`, counted from
/// its own output. The straggler keeps writing and finishes; the hedge
/// hangs silently and is killed at its own deadline (freeing its slot)
/// instead of running until the straggler ends, and its log is removed.
#[tokio::test(start_paused = true)]
async fn a_hedge_has_its_own_max_silent_time() {
    let (f, x) = straggler_fleet(Speculative::Stragglers);
    let (slow, fast) = (&f.machines[0], &f.machines[1]);
    slow.chatty.store(true, Ordering::SeqCst);
    fast.takes("x-1.0", 1000);
    let opts = RequestOptions {
        max_silent_time: 60,
        ..no_local()
    };
    assert_eq!(f.build(&[&x], opts).await, vec![BUILT]);
    assert_eq!(slow.finished("x-1.0"), 1);
    assert_eq!(fast.finished("x-1.0"), 0);
    let failed = f
        .events()
        .iter()
        .filter(|e| {
            matches!(e, HedgeEvent::Ended { end: HedgeEnd::HedgeFailed, hedge, .. }
                if hedge.0 == "fast")
        })
        .count();
    let st = f.sched.executors().hedges().stats();
    // Each hedge started on `fast` was timed out (at most two attempts).
    assert!(failed >= 1, "{:?}", f.events());
    assert_eq!(st.hedge_failed, st.started, "{st:?}");
    assert_eq!(st.primary_won, 0, "{st:?}");
    let logs = fast.spec_logs.lock().clone();
    assert!(
        !logs.is_empty() && logs.iter().all(|(_, won)| !won),
        "{logs:?}"
    );
    f.assert_idle();
}

/// Both runs finished with different NARs: the mismatch is recorded (a
/// reproducibility check), the winner's output is kept and the other copy
/// is never a holder.
#[tokio::test(start_paused = true)]
async fn a_reproducibility_mismatch_is_recorded() {
    let (f, x) = straggler_fleet(Speculative::Stragglers);
    f.sink.refuse.lock().insert("fast".into());
    *f.machines[1].salt.lock() = 7;
    let y = f.job("y-1.0", 1.0, &[&x]);
    assert_eq!(f.build(&[&y], no_local()).await, vec![BUILT]);
    let st = f.sched.executors().hedges().stats();
    assert_eq!((st.both_finished, st.mismatches), (1, 1));
    assert!(f.events().iter().any(|e| matches!(
        e,
        HedgeEvent::Mismatch { a, b, .. } if a.0 == "slow" && b.0 == "fast"
    )));
    assert!(f.events().iter().any(|e| matches!(
        e,
        HedgeEvent::Ended {
            end: HedgeEnd::BothFinished { agree: Some(false) },
            ..
        }
    )));
    // `y` ran where `x`'s kept copy is, or got it from there.
    for (p, from) in f.sink.imported.lock().iter() {
        assert_ne!(from.0, "fast", "{p:?} imported from the refused copy");
    }
    assert!(
        f.sched
            .executors()
            .holders()
            .get(&out_path("x-1.0", "out"))
            .is_none_or(|h| { !h.holders.contains(&ExecutorId("fast".into())) })
    );
    f.assert_idle();
}

/// A `verified` run gets its confirming run at once, in parallel, as its
/// hedge; agreeing runs both count, a disagreeing trusted run wins.
#[tokio::test(start_paused = true)]
async fn verified_agreement_runs_in_parallel() {
    for (salt, trusted_wins) in [(0u8, false), (1, true)] {
        let v = Machine::new("v", 1, 4.0, TrustClass::Verified);
        let t = Machine::new("t", 1, 1.0, TrustClass::Trusted);
        v.takes("x-1.0", 10);
        t.takes("x-1.0", 20);
        *t.salt.lock() = salt;
        let f = Fleet::new(0, vec![v, t], cfg(Speculative::Stragglers));
        let x = f.job("x-1.0", 10.0, &[]);
        let t0 = tokio::time::Instant::now();
        assert_eq!(f.build(&[&x], no_local()).await, vec![BUILT]);
        // In parallel: 20 s and a poll, not 10 + 20.
        assert!(t0.elapsed() < Duration::from_secs(25), "{:?}", t0.elapsed());
        assert_eq!(f.machines[0].finished("x-1.0"), 1);
        assert_eq!(f.machines[1].finished("x-1.0"), 1);
        assert!(matches!(
            &f.events()[0],
            HedgeEvent::Started {
                why: HedgeWhy::Agreement,
                ..
            }
        ));
        let st = f.sched.executors().hedges().stats();
        assert_eq!(st.mismatches, u64::from(trusted_wins));
        let imported = f.sink.imported.lock().clone();
        assert_eq!(imported.len(), 1);
        if trusted_wins {
            assert_eq!(imported[0].1.0, "t");
        }
        f.assert_idle();
    }
}

/// A real job that waits for the hedge's slot pre-empts the hedge.
#[tokio::test(start_paused = true)]
async fn real_work_preempts_a_hedge() {
    let slow = Machine::new("slow", 1, 4.0, TrustClass::Trusted);
    let fast = Machine::featured("fast", 1, 1.0, TrustClass::Trusted, &["big"]);
    slow.takes("x-1.0", 300);
    fast.takes("x-1.0", 10);
    fast.takes("z-1.0", 5);
    let f = Fleet::new(0, vec![slow, fast], cfg(Speculative::Stragglers));
    let x = f.job("x-1.0", 10.0, &[]);
    // `z` can only run on `fast`.
    let z = f.job("z-1.0", 5.0, &[]);
    f.store.set_env(&z, "requiredSystemFeatures", "big");
    let h = f.sched.submit(request(vec![built(&x)], no_local()));
    // The hedge starts at ~35 s and would finish at ~45 s.
    tokio::time::sleep(Duration::from_secs(40)).await;
    assert_eq!(f.sched.executors().hedges().active(), 1);
    let t1 = tokio::time::Instant::now();
    assert_eq!(f.build(&[&z], no_local()).await, vec![BUILT]);
    // `z` did not wait for the hedge to finish: 5 s and at most a poll.
    assert!(t1.elapsed() <= Duration::from_secs(7), "{:?}", t1.elapsed());
    let st = f.sched.executors().hedges().stats();
    assert_eq!(st.preempted, 1, "{st:?} {:?}", f.events());
    assert_eq!(f.machines[1].killed("x-1.0"), 1);
    // `x` hedged again once `fast` was free, or finished on `slow`.
    assert_eq!(h.finish().await.unwrap().len(), 1);
    f.assert_idle();
}

/// `no-hedge` derivations and `--check` builds are never hedged; the
/// hedge log says why (the exit's decision-log assertion).
#[tokio::test(start_paused = true)]
async fn excluded_classes_are_never_hedged() {
    let slow = Machine::featured("slow", 1, 4.0, TrustClass::Trusted, &["no-hedge"]);
    let fast = Machine::featured("fast", 1, 1.0, TrustClass::Trusted, &["no-hedge"]);
    slow.takes("x-1.0", 300);
    fast.takes("x-1.0", 10);
    let f = Fleet::new(0, vec![slow, fast], cfg(Speculative::CriticalPath));
    let x = f.job("x-1.0", 10.0, &[]);
    f.store.set_env(&x, "requiredSystemFeatures", "no-hedge");
    assert_eq!(f.build(&[&x], no_local()).await, vec![BUILT]);
    assert_eq!(f.machines[0].finished("x-1.0"), 1);
    // A built path, checked: also never hedged.
    let y = f.job("y-1.0", 10.0, &[]);
    f.machines[0].takes("y-1.0", 300);
    f.machines[1].takes("y-1.0", 10);
    assert_eq!(f.build(&[&y], no_local()).await, vec![BUILT]);
    let before = f.sched.executors().hedges().stats().started;
    let res = f
        .sched
        .submit(ekabuild_sched::BuildRequest {
            mode: BuildMode::Check,
            ..request(vec![built(&y)], no_local())
        })
        .finish()
        .await
        .unwrap();
    assert_eq!(res.len(), 1);
    assert_eq!(f.sched.executors().hedges().stats().started, before);
    let excluded: Vec<String> = f
        .events()
        .iter()
        .filter_map(|e| match e {
            HedgeEvent::Excluded { why, .. } => Some(why.clone()),
            _ => None,
        })
        .collect();
    assert_eq!(excluded.len(), 2, "{:?}", f.events());
    assert!(excluded[0].contains("no-hedge"));
    assert!(excluded[1].contains("--check"));
    // No hedge was ever started for an excluded build.
    for e in f.events() {
        if let HedgeEvent::Started { drv, .. } = e {
            assert!(drv.contains("y-1.0"), "{drv}");
        }
    }
}

// ---------------------------------------------------------------------
// No starvation

#[derive(Debug, Clone)]
struct Case {
    local: u32,
    /// `(slots, speed, slowdown)` per machine: its runs take `slowdown ×`
    /// what its speed says (an injected straggler machine).
    machines: Vec<(u32, u32, u32)>,
    /// Per node: dependencies (earlier nodes), duration at speed 1.
    nodes: Vec<(Vec<usize>, u64)>,
    critical: bool,
}

fn case() -> impl Strategy<Value = Case> {
    (
        0u32..2,
        prop::collection::vec(
            (1u32..3, 1u32..4, prop::sample::select(vec![1u32, 1, 5])),
            2..4,
        ),
        1usize..10,
        any::<bool>(),
    )
        .prop_flat_map(|(local, machines, n, critical)| {
            let nodes = (0..n)
                .map(|i| {
                    (
                        prop::collection::btree_set(0..i.max(1), 0..=i.min(2)),
                        1u64..40,
                    )
                        .prop_map(move |(deps, d)| {
                            (deps.into_iter().filter(|&j| j < i).collect(), d)
                        })
                })
                .collect::<Vec<_>>();
            (Just(local), Just(machines), nodes, Just(critical))
        })
        .prop_map(|(local, machines, nodes, critical)| Case {
            local,
            machines,
            nodes,
            critical,
        })
}

fn run_case(c: &Case) -> Result<(), TestCaseError> {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .start_paused(true)
        .build()
        .unwrap();
    rt.block_on(async {
        let machines: Vec<_> = c
            .machines
            .iter()
            .enumerate()
            .map(|(i, (slots, speed, _))| {
                Machine::new(
                    &format!("m{i}"),
                    *slots,
                    f64::from(*speed),
                    TrustClass::Trusted,
                )
            })
            .collect();
        let mode = if c.critical {
            Speculative::CriticalPath
        } else {
            Speculative::Stragglers
        };
        let f = Fleet::new(c.local, machines, cfg(mode));
        let mut drvs = Vec::new();
        for (i, (deps, d)) in c.nodes.iter().enumerate() {
            let name = format!("n{i}-1.0");
            let ds: Vec<_> = deps.iter().map(|&j| &drvs[j]).collect();
            let p = f.job(&name, *d as f64, &ds);
            for (m, (_, speed, slow)) in f.machines.iter().zip(&c.machines) {
                m.takes(&name, (*d * u64::from(*slow)).div_ceil(u64::from(*speed)));
            }
            f.local
                .set(&name, Behaviour::Ok(Duration::from_secs(*d), vec![]));
            drvs.push(p);
        }
        let targets: Vec<&StorePath> = drvs.iter().collect();
        let opts = RequestOptions {
            max_jobs: c.local,
            keep_going: true,
            ..RequestOptions::default()
        };
        let res = f.build(&targets, opts).await;
        for r in res {
            prop_assert_eq!(r, BUILT);
        }
        // Never over-commit a machine or the daemon pool, hedges included.
        prop_assert!(f.local.stats.peak.load(Ordering::SeqCst) <= c.local as usize);
        for (m, (slots, _, _)) in f.machines.iter().zip(&c.machines) {
            prop_assert!(m.peak.load(Ordering::SeqCst) <= *slots as usize);
        }
        // The cap: 10% of the fleet's slots, at least one.
        let slots: u32 = c.local + c.machines.iter().map(|m| m.0).sum::<u32>();
        let cap = HedgeConfig {
            mode,
            ..HedgeConfig::default()
        }
        .cap(slots);
        let book = f.sched.executors().hedges();
        prop_assert!(book.peak() <= cap);
        // Every hedge ended, and every target is home.
        let st = book.stats();
        prop_assert_eq!(
            st.started,
            st.hedge_won
                + st.primary_won
                + st.both_finished
                + st.preempted
                + st.hedge_failed
                + st.primary_lost
        );
        for i in 0..c.nodes.len() {
            let out = out_path(&format!("n{i}-1.0"), "out");
            prop_assert!(f.store.is_valid_now(&out));
        }
        f.assert_idle();
        prop_assert_eq!(f.sched.pool().in_use(), (0, 0));
        prop_assert_eq!(f.sched.live_goals(), 0);
        Ok(())
    })
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(48))]

    /// Hedging never starves real work: every job finishes, no pool is
    /// over-committed, hedges stay under the cap and all end.
    #[test]
    fn hedges_never_starve_real_work(c in case()) {
        run_case(&c)?;
    }
}
