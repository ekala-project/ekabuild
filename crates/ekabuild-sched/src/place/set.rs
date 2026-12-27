//! The executors the scheduler places on (`docs/m5-design.md` §2.1):
//! the local executor (Decision 22's daemon-wide pool) plus the daemon's
//! machines, with what placement learns about them.

use std::collections::{BTreeSet, HashMap, HashSet, VecDeque};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use ekabuild_core::{DrvOutput, StorePath};
use parking_lot::{Mutex, RwLock};
use tokio::sync::watch;
use tokio::time::Instant;

use super::cost::{CostInput, ExecStats, PlaceConfig, Scored, choose_for, cost};
use super::estimate::Estimates;
use super::inventory::{
    ChunkSample, Holders, MIN_SAMPLES, PathMeta, Presence, SAMPLE_K, SampleEstimate, SampleKey,
    estimate_missing,
};
use super::log::Decision;
use super::machine::Health;
use super::plan::{StagePath, StageSource, StagingPlan};
use super::queue::ReadyQueue;
use crate::executor::{Executor, ExecutorId, FetchError, ImportSink, JobShape, RemoteOutputs};
use crate::store::StoreView;

/// How many decisions [`ExecutorSet::decisions`] keeps.
const DECISIONS_KEPT: usize = 1024;

/// One executor and its health.
struct Member {
    exec: Arc<dyn Executor>,
    health: Mutex<Health>,
    /// Removed from the configuration: no new placements; still a
    /// holder that outputs can be fetched from, and its running jobs
    /// finish (the machine drains).
    retired: AtomicBool,
    /// Its speed was seeded from persisted history (or there was none).
    seeded: AtomicBool,
}

impl Member {
    fn new(exec: Arc<dyn Executor>, speed_factor: f64) -> Arc<Self> {
        Arc::new(Self {
            exec,
            health: Mutex::new(Health::new(speed_factor)),
            retired: AtomicBool::new(false),
            seeded: AtomicBool::new(false),
        })
    }
}

/// Which remote executors a request may use (`docs/m5-design.md` D3).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum Remotes {
    /// The daemon's machines ([`ExecutorSet::set_default_remotes`]), as
    /// they are when a job is placed (a reload applies to waiting jobs).
    #[default]
    Daemon,
    /// Exactly these executors (a trusted client's own `builders`; empty
    /// for `builders = ""`: local builds only).
    Only(Arc<BTreeSet<usize>>),
}

/// The local executor plus remote ones. Index 0 is always the local
/// executor. Members are only ever appended, so indices are stable; a
/// machine removed by a reload is retired, not removed.
pub struct ExecutorSet {
    local: Arc<dyn Executor>,
    members: RwLock<Vec<Arc<Member>>>,
    /// The daemon's machines: what [`Remotes::Daemon`] means.
    default_remotes: RwLock<Arc<BTreeSet<usize>>>,
    holders: Holders,
    queue: ReadyQueue,
    config: PlaceConfig,
    import: Option<Arc<dyn ImportSink>>,
    tick: Arc<watch::Sender<u64>>,
    decisions: Mutex<VecDeque<Decision>>,
}

impl std::fmt::Debug for ExecutorSet {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ExecutorSet")
            .field(
                "members",
                &self
                    .members
                    .read()
                    .iter()
                    .map(|m| m.exec.id())
                    .collect::<Vec<_>>(),
            )
            .finish_non_exhaustive()
    }
}

/// A job as placement sees it.
pub(crate) struct PlaceJob<'a> {
    pub(crate) drv: &'a str,
    pub(crate) shape: &'a JobShape,
    /// Sizes and references known for closure paths.
    pub(crate) meta: &'a HashMap<StorePath, PathMeta>,
    /// Closure paths not valid at home (held remotely).
    pub(crate) home_missing: &'a BTreeSet<StorePath>,
    pub(crate) seq: u64,
    /// The pool the job is waiting in now, if any (not counted as load).
    pub(crate) waiting_in: Option<usize>,
}

/// Why outputs could not be copied home.
#[derive(Debug)]
pub(crate) enum MaterialiseError {
    /// No holder could deliver these paths: rebuild their producers.
    Lost(Vec<(StorePath, Option<DrvOutput>)>),
    /// Every holder of a path failed the import check (§5.2): the reason.
    /// Rebuilding on the same machines would fail the same way.
    Rejected(String),
    Error(String),
}

impl ExecutorSet {
    /// A set with only the local executor.
    pub fn new(local: Arc<dyn Executor>) -> Self {
        let tick = Arc::new(watch::Sender::new(0));
        local.pool().add_listener(Arc::clone(&tick));
        Self {
            members: RwLock::new(vec![Member::new(Arc::clone(&local), 1.0)]),
            local,
            default_remotes: RwLock::default(),
            holders: Holders::default(),
            queue: ReadyQueue::default(),
            config: PlaceConfig::default(),
            import: None,
            tick,
            decisions: Mutex::new(VecDeque::new()),
        }
    }

    /// Add a remote executor among the daemon's machines; `speed_factor`
    /// is the prior for its speed.
    pub fn with_remote(self, exec: Arc<dyn Executor>, speed_factor: f64) -> Self {
        let i = self.add_remote(exec, speed_factor);
        let mut d = (**self.default_remotes.read()).clone();
        d.insert(i);
        self.set_default_remotes(d);
        self
    }

    /// Add a remote executor, used only by requests that name it (see
    /// [`ExecutorSet::set_default_remotes`]). Returns its index.
    pub fn add_remote(&self, exec: Arc<dyn Executor>, speed_factor: f64) -> usize {
        exec.pool().add_listener(Arc::clone(&self.tick));
        let mut m = self.members.write();
        m.push(Member::new(exec, speed_factor));
        let i = m.len() - 1;
        drop(m);
        self.poke();
        i
    }

    /// Set the daemon's machines ([`Remotes::Daemon`]). Indices that are
    /// not remote members are ignored.
    pub fn set_default_remotes(&self, remotes: BTreeSet<usize>) {
        let n = self.len();
        let r: BTreeSet<usize> = remotes.into_iter().filter(|&i| i > 0 && i < n).collect();
        *self.default_remotes.write() = Arc::new(r);
        self.poke();
    }

    /// The daemon's machines.
    pub fn default_remotes(&self) -> Arc<BTreeSet<usize>> {
        Arc::clone(&self.default_remotes.read())
    }

    /// Retire remote `i`: no new placements (it leaves the daemon's
    /// machines); running jobs finish, and outputs it holds can still be
    /// fetched.
    pub fn retire(&self, i: usize) {
        if i == 0 {
            return;
        }
        if let Some(m) = self.member(i) {
            m.retired.store(true, Ordering::Relaxed);
        }
        let mut d = (**self.default_remotes.read()).clone();
        if d.remove(&i) {
            self.set_default_remotes(d);
        } else {
            self.poke();
        }
    }

    /// Whether remote `i` was retired.
    pub fn is_retired(&self, i: usize) -> bool {
        self.member(i)
            .is_some_and(|m| m.retired.load(Ordering::Relaxed))
    }

    /// The remote executors `remotes` names that may take new jobs.
    pub fn remotes(&self, remotes: &Remotes) -> BTreeSet<usize> {
        let set = match remotes {
            Remotes::Daemon => self.default_remotes(),
            Remotes::Only(s) => Arc::clone(s),
        };
        set.iter()
            .copied()
            .filter(|&i| {
                i > 0
                    && self
                        .member(i)
                        .is_some_and(|m| !m.retired.load(Ordering::Relaxed))
            })
            .collect()
    }

    /// The live remotes of the daemon's machines (if `daemon`) and of
    /// `only`.
    pub(crate) fn live_remotes(&self, daemon: bool, only: &BTreeSet<usize>) -> BTreeSet<usize> {
        let mut r: BTreeSet<usize> = if daemon {
            (*self.default_remotes()).clone()
        } else {
            BTreeSet::new()
        };
        r.extend(only.iter().copied());
        r.retain(|&i| {
            i > 0
                && self
                    .member(i)
                    .is_some_and(|m| !m.retired.load(Ordering::Relaxed))
        });
        r
    }

    fn member(&self, i: usize) -> Option<Arc<Member>> {
        self.members.read().get(i).cloned()
    }

    /// Member `i`, which must exist (indices come from this set).
    fn m(&self, i: usize) -> Arc<Member> {
        match self.member(i) {
            Some(m) => m,
            None => self
                .member(0)
                .unwrap_or_else(|| Member::new(Arc::clone(&self.local), 1.0)),
        }
    }

    pub fn with_config(mut self, config: PlaceConfig) -> Self {
        self.config = config;
        self
    }

    /// Where remote outputs are imported when there is home demand.
    pub fn with_import_sink(mut self, sink: Arc<dyn ImportSink>) -> Self {
        self.import = Some(sink);
        self
    }

    pub fn local(&self) -> &Arc<dyn Executor> {
        &self.local
    }

    /// Members, retired ones included.
    pub fn len(&self) -> usize {
        self.members.read().len()
    }

    /// Never: the local executor is always there.
    pub fn is_empty(&self) -> bool {
        false
    }

    pub fn get(&self, i: usize) -> Option<Arc<dyn Executor>> {
        self.member(i).map(|m| Arc::clone(&m.exec))
    }

    /// The newest member with this id (a reloaded machine replaces a
    /// retired one of the same URI).
    pub fn index_of(&self, id: &ExecutorId) -> Option<usize> {
        self.members.read().iter().rposition(|m| m.exec.id() == *id)
    }

    /// Whether some member pushes chunk samples (M6c): only then are
    /// home's samples of a job's inputs worth reading.
    pub fn wants_samples(&self) -> bool {
        self.members
            .read()
            .iter()
            .any(|m| m.exec.remote().and_then(|r| r.chunk_samples()).is_some())
    }

    pub fn holders(&self) -> &Holders {
        &self.holders
    }

    pub fn queue(&self) -> &ReadyQueue {
        &self.queue
    }

    pub fn config(&self) -> &PlaceConfig {
        &self.config
    }

    /// A copy of executor `i`'s health.
    pub fn health(&self, i: usize) -> Option<Health> {
        self.member(i).map(|m| m.health.lock().clone())
    }

    /// The most recent placement decisions, oldest first.
    pub fn decisions(&self) -> Vec<Decision> {
        self.decisions.lock().iter().cloned().collect()
    }

    /// Bumped when a slot is released or the limits change anywhere.
    pub fn subscribe(&self) -> watch::Receiver<u64> {
        self.tick.subscribe()
    }

    /// Bump the tick (an inventory change, a job leaving).
    pub(crate) fn poke(&self) {
        self.tick.send_modify(|n| *n = n.wrapping_add(1));
    }

    /// Whether executor `i` can take jobs now (not backing off or
    /// quarantined). The local executor always can.
    pub(crate) fn usable(&self, i: usize, now: Instant) -> bool {
        i == 0 || self.m(i).health.lock().usable(now)
    }

    /// A run on `i` ended with a verdict that took `took` (est known:
    /// learn the speed). Returns `i`'s speed and its sample count after.
    pub(crate) fn ran(
        &self,
        i: usize,
        est: Option<Duration>,
        took: Option<Duration>,
    ) -> (f64, u32) {
        let m = self.m(i);
        let mut h = m.health.lock();
        h.success();
        // The local executor is the unit of normalised times (M5 §3.2:
        // "local starts at 1.0") and does not learn: otherwise the speeds,
        // each learnt from the others' runs, drift together.
        if let (Some(est), Some(took)) = (est, took)
            && took > Duration::ZERO
            && i != 0
        {
            // One wild run (a cold cache, a stuck build) moves the EWMA
            // by at most 20% of a 10× ratio.
            h.speed
                .update((est.as_secs_f64() / took.as_secs_f64()).clamp(0.1, 10.0));
        }
        (h.speed.get(), h.speed.samples())
    }

    /// `i`'s current speed (est/actual; the speed factor as prior).
    pub(crate) fn speed(&self, i: usize) -> f64 {
        self.member(i).map_or(1.0, |m| m.health.lock().speed.get())
    }

    /// Whether some executor's speed was not seeded from persisted
    /// history yet ([`ExecutorSet::seed_speeds`]).
    pub fn unseeded(&self) -> bool {
        self.members
            .read()
            .iter()
            .any(|m| !m.seeded.load(Ordering::Relaxed))
    }

    /// Seed the learnt speeds of executors that have not measured any yet
    /// from persisted `(executor id, speed, samples)`, and mark every
    /// member seeded (`placement-estimates = history`).
    pub fn seed_speeds(&self, speeds: &[(String, f64, u32)]) {
        for m in self.members.read().iter() {
            if m.seeded.swap(true, Ordering::Relaxed) {
                continue;
            }
            let id = m.exec.id();
            if let Some((_, speed, n)) = speeds.iter().find(|(e, _, _)| *e == id.0) {
                let mut h = m.health.lock();
                if h.speed.samples() == 0 && *speed > 0.0 && speed.is_finite() {
                    h.speed.seed(*speed, *n);
                }
            }
        }
    }

    /// A run on `i` was lost.
    pub(crate) fn lost(&self, i: usize) {
        if i == 0 {
            return;
        }
        if let Some(r) = self.m(i).exec.remote() {
            r.inventory().invalidate(Instant::now());
        }
        self.m(i)
            .health
            .lock()
            .failure(Instant::now(), &self.config);
    }

    /// Outputs built on `i` that stay there (`AvailableRemote`).
    pub(crate) fn built_remote(&self, i: usize, drv_path: &StorePath, outs: &RemoteOutputs) {
        let id = self.m(i).exec.id();
        for (name, o) in outs {
            self.holders.add(
                &o.path,
                &id,
                PathMeta {
                    nar_size: o.info.nar_size,
                    references: o.info.references.clone(),
                    samples: None,
                },
                Some(DrvOutput {
                    drv_path: drv_path.clone(),
                    output_name: name.clone(),
                }),
            );
        }
        if let Some(r) = self.m(i).exec.remote() {
            r.inventory().mark_present(
                outs.values().map(|o| &o.path),
                super::inventory::ObservedSource::Built,
                Instant::now(),
            );
        }
        self.poke();
    }

    /// Optimistic inventory update: `plan` was staged on `i`.
    pub(crate) fn staged(&self, i: usize, plan: &StagingPlan) {
        if let Some(r) = self.m(i).exec.remote() {
            r.inventory().mark_present(
                plan.closure.iter(),
                super::inventory::ObservedSource::Staged,
                Instant::now(),
            );
        }
    }

    /// Probe the unknown closure paths on each remote candidate (one
    /// `QueryValidPaths` per executor).
    pub(crate) async fn probe(&self, cands: &[usize], closure: &[StorePath]) {
        let now = Instant::now();
        let ttl = self.config.inventory_ttl;
        let mut probes = Vec::new();
        for &i in cands {
            let m = self.m(i);
            let Some(r) = m.exec.remote() else {
                continue;
            };
            let ask = r.inventory().to_probe(closure.iter(), ttl, now);
            if ask.is_empty() {
                continue;
            }
            let fut = r.probe(ask.clone());
            probes.push(async move { (i, ask, fut.await) });
        }
        for (i, ask, res) in futures::future::join_all(probes).await {
            if let (Ok(valid), Some(r)) = (res, self.m(i).exec.remote()) {
                r.inventory().record_probe(&ask, &valid, Instant::now());
            }
        }
    }

    fn present_on(&self, i: usize, p: &StorePath, now: Instant) -> Presence {
        let id = self.m(i).exec.id();
        if self.holders.get(p).is_some_and(|h| h.holders.contains(&id)) {
            return Presence::Present;
        }
        match self.m(i).exec.remote() {
            Some(r) => r.inventory().presence(p, self.config.inventory_ttl, now),
            None => Presence::Unknown,
        }
    }

    fn size_of(&self, job: &PlaceJob<'_>, p: &StorePath) -> u64 {
        job.meta
            .get(p)
            .map(|m| m.nar_size)
            .or_else(|| self.holders.get(p).map(|h| h.meta.nar_size))
            .unwrap_or(0)
    }

    /// The staging terms for remote candidate `i`: expected missing
    /// paths, NAR bytes over home's link, seconds of direct peer fetches,
    /// the chunk-sample estimate of CAS bytes over home's link (M6c), and
    /// the calibration.
    fn remote_ship(
        &self,
        job: &PlaceJob<'_>,
        i: usize,
        now: Instant,
    ) -> (f64, f64, f64, Option<f64>, ExecStats) {
        let m = &self.m(i);
        let stats = m.exec.remote().map(|r| r.stats()).unwrap_or_default();
        let mut n = 0.0;
        // (path, weight, NAR bytes, direct source)
        let mut missing: Vec<(&StorePath, f64, f64, Option<usize>)> = Vec::new();
        for p in job.shape.input_closure.iter() {
            let w = match self.present_on(i, p, now) {
                Presence::Present => 0.0,
                Presence::Absent => 1.0,
                Presence::Unknown => 1.0 - self.config.unknown_present,
            };
            if w == 0.0 {
                continue;
            }
            n += w;
            let src = match self.source_for(job, i, p) {
                StageSource::Peer(e) => self.index_of(&e),
                _ => None,
            };
            missing.push((p, w, w * self.size_of(job, p) as f64, src));
        }
        // M6c (`docs/m6-design.md` §5): with the candidate's chunk sample,
        // the missing inputs that have samples are costed by the sample
        // estimate instead of `narSize × (1 − ρ)`. An unknown path counts
        // whole: if `e` has it, the sample says so.
        let samples = m
            .exec
            .remote()
            .and_then(|r| r.chunk_samples())
            .filter(|s| self.config.chunk_affinity && s.is_ready());
        let mut ks: Vec<Option<Vec<ChunkSample>>> = Vec::new();
        if samples.is_some() {
            ks = missing
                .iter()
                .map(|(p, ..)| self.samples_of(job, p))
                .collect();
            let mut distinct: HashSet<SampleKey> = HashSet::new();
            for k in ks.iter().flatten() {
                distinct.extend(k.iter().map(|c| c.key));
            }
            if distinct.len() < MIN_SAMPLES {
                ks.clear();
            }
        }
        let use_samples = !ks.is_empty();
        let keep = 1.0 - stats.dedup.clamp(0.0, 1.0);
        let mut bytes = 0.0;
        let mut cas = 0.0;
        // NAR bytes (at ρ) and CAS bytes (as is) fetched directly from
        // each holder (§4.1).
        let mut direct: HashMap<usize, f64> = HashMap::new();
        let mut seen: HashSet<SampleKey> = HashSet::new();
        let mut est = SampleEstimate::default();
        for (j, &(_, _, b, src)) in missing.iter().enumerate() {
            let sampled = if use_samples { ks[j].as_ref() } else { None };
            match (sampled, samples) {
                (Some(k), Some(s)) => {
                    let e = s.with(|has| {
                        estimate_missing(k.iter().filter(|c| seen.insert(c.key)), has, SAMPLE_K)
                    });
                    est.needed += e.needed;
                    est.missing += e.missing;
                    est.missing_bytes += e.missing_bytes;
                    match src {
                        Some(k) => *direct.entry(k).or_default() += e.missing_bytes,
                        None => cas += e.missing_bytes,
                    }
                }
                _ => match src {
                    Some(k) => *direct.entry(k).or_default() += b * keep,
                    None => bytes += b,
                },
            }
        }
        let peer_secs = direct
            .iter()
            .map(|(&k, b)| {
                let bw = m
                    .exec
                    .remote()
                    .and_then(|r| r.bw_from(&self.m(k).exec.id()))
                    .unwrap_or(ExecStats::default().bw_in);
                b / bw.max(1.0)
            })
            .sum();
        if use_samples {
            tracing::debug!(
                target: "ekabuild::place",
                "affinity {} on {}: est=sample n={} missing={} bytes={:.0}",
                job.drv,
                m.exec.id().0,
                est.needed,
                est.missing,
                est.missing_bytes
            );
        }
        (n, bytes, peer_secs, use_samples.then_some(cas), stats)
    }

    /// `K_p`: the sampled chunks of `p`, from home's store if home holds
    /// it, else from a holder's pushed samples.
    fn samples_of(&self, job: &PlaceJob<'_>, p: &StorePath) -> Option<Vec<ChunkSample>> {
        if let Some(k) = job.meta.get(p).and_then(|m| m.samples.as_ref()) {
            return Some(k.to_vec());
        }
        let held = self.holders.get(p)?;
        held.holders.iter().find_map(|h| {
            let k = self.index_of(h)?;
            self.m(k).exec.remote()?.chunk_samples()?.path_samples(p)
        })
    }

    /// `T(j, e)`'s inputs for candidate `i`.
    fn cost_input(
        &self,
        job: &PlaceJob<'_>,
        i: usize,
        cands: &[usize],
        placed: &[usize],
        now: Instant,
    ) -> (CostInput, u32) {
        let m = &self.m(i);
        let pool = m.exec.pool();
        let (slots, cpus) = pool.limits();
        let (used, used_cpus) = pool.in_use();
        let waiting = pool
            .waiting()
            .saturating_sub(usize::from(job.waiting_in == Some(i)));
        let free_slot = used < slots && waiting == 0;
        let h = m.health.lock().clone();
        let history = self.config.estimates == Estimates::History;
        let load = if history {
            self.queue.load_at(i, job.seq, now, h.speed.get())
        } else {
            self.queue.load(i, job.seq, now)
        };
        let (missing_paths, missing_bytes, peer_secs, missing_cas_bytes, stats) =
            if m.exec.remote().is_none() {
                let bytes: u64 = job.home_missing.iter().map(|p| self.size_of(job, p)).sum();
                (
                    job.home_missing.len() as f64,
                    bytes as f64,
                    0.0,
                    None,
                    ExecStats::default(),
                )
            } else {
                self.remote_ship(job, i, now)
            };
        let crowding = if m.exec.remote().is_none() && cpus > 0 {
            (f64::from(used_cpus) / f64::from(cpus)).max(1.0)
        } else {
            1.0
        };
        let total: usize = placed.iter().sum();
        let mine = cands
            .iter()
            .position(|c| *c == i)
            .and_then(|k| placed.get(k))
            .copied()
            .unwrap_or(0);
        let input = CostInput {
            free_slot,
            earliest_end: load.earliest_end,
            queued_work: load.queued_ahead,
            slots,
            missing_paths,
            missing_bytes,
            peer_secs,
            missing_cas_bytes,
            stats,
            est: job
                .shape
                .est
                .unwrap_or(self.config.default_est)
                .as_secs_f64(),
            speed: h.speed.get(),
            crowding,
            // `B` needs to know whether the job's outputs are wanted at
            // home on the critical path; not tracked yet.
            copy_back_bytes: 0.0,
            p_success: h.p_success.get(),
            share: if total == 0 {
                0.0
            } else {
                mine as f64 / total as f64
            },
            n_eligible: cands.len(),
        };
        (input, slots.saturating_sub(used))
    }

    /// Pick an executor among `cands` (§3.3 steps 2–4), logging the
    /// decision if `log` (re-evaluations of a waiting job are not
    /// logged unless they move it). With one candidate, nothing is
    /// computed.
    pub(crate) fn decide(&self, job: &PlaceJob<'_>, cands: &[usize], log: bool) -> usize {
        if cands.len() <= 1 {
            return cands.first().copied().unwrap_or(0);
        }
        let scored = self.score(job, cands);
        let Some(c) = choose_for(&scored, &self.config, job.seq, job.shape.est.is_some()) else {
            return cands[0];
        };
        if !log {
            return cands[c.chosen];
        }
        let d = Decision {
            drv: job.drv.to_owned(),
            exec: scored[c.chosen].exec.clone(),
            cost: scored[c.chosen].cost,
            alt: c
                .runner_up
                .map(|r| (scored[r].exec.clone(), scored[r].cost.total())),
        };
        tracing::debug!(target: "ekabuild::place", "{d}");
        let mut log = self.decisions.lock();
        if log.len() >= DECISIONS_KEPT {
            log.pop_front();
        }
        log.push_back(d);
        cands[c.chosen]
    }

    /// `T(j, e)` for every candidate.
    fn score(&self, job: &PlaceJob<'_>, cands: &[usize]) -> Vec<Scored> {
        let now = Instant::now();
        let placed = self.queue.placed(cands, job.seq);
        cands
            .iter()
            .map(|&i| {
                let (input, free_slots) = self.cost_input(job, i, cands, &placed, now);
                Scored {
                    exec: self.m(i).exec.id(),
                    cost: cost(&input, &self.config),
                    free_slots,
                }
            })
            .collect()
    }

    /// Re-evaluation of a job waiting (tentatively) on `current` (§3.3
    /// step 3): whether it should be placed again. Only when `current` is
    /// no longer a candidate, or another candidate can start it *now*
    /// (a free slot, `W = 0`) and its `T` beats `current`'s by more than
    /// the near-tie window (and by at least one debounce period). Without
    /// this, the waiting jobs of a burst all saw the same shorter queue at
    /// once, moved there together, and moved back on the next tick (the
    /// M5 benchmark's fan-out logged ~420 moves/s for 200 builds).
    pub(crate) fn should_move(&self, job: &PlaceJob<'_>, cands: &[usize], current: usize) -> bool {
        let Some(k) = cands.iter().position(|&c| c == current) else {
            return true;
        };
        if cands.len() <= 1 {
            return false;
        }
        let scored = self.score(job, cands);
        let mine = scored[k].cost.total();
        let best = scored
            .iter()
            .filter(|s| s.free_slots > 0 && s.cost.w <= 0.0)
            .map(|s| s.cost.total())
            .fold(f64::INFINITY, f64::min);
        let margin = (mine * self.config.tie).max(self.config.debounce.as_secs_f64());
        best < mine - margin
    }

    /// Where remote `i` gets `p` from (§4.1 of `docs/m6-design.md`): home
    /// if it is valid there; else from a holder, directly when both are
    /// ekabuildd peers ([`StageSource::Peer`], preferring a usable holder
    /// that is a peer), relayed through home otherwise.
    fn source_for(&self, job: &PlaceJob<'_>, i: usize, p: &StorePath) -> StageSource {
        if !job.home_missing.contains(p) {
            return StageSource::Home;
        }
        let me = self.m(i).exec.id();
        let Some(held) = self.holders.get(p) else {
            return StageSource::Home;
        };
        let others: Vec<ExecutorId> = held.holders.into_iter().filter(|e| *e != me).collect();
        let direct = self
            .m(i)
            .exec
            .remote()
            .and_then(|r| r.peer_node())
            .is_some();
        let now = Instant::now();
        if direct {
            let peer = others.iter().find(|e| {
                self.index_of(e).is_some_and(|k| {
                    let m = self.m(k);
                    m.exec.remote().and_then(|r| r.peer_node()).is_some()
                        && !m.health.lock().quarantined(now)
                })
            });
            if let Some(e) = peer {
                return StageSource::Peer(e.clone());
            }
        }
        others
            .into_iter()
            .next()
            .map_or(StageSource::Home, StageSource::Relay)
    }

    /// The staging plan for running `job` on remote `i`.
    pub(crate) fn plan(&self, job: &PlaceJob<'_>, i: usize) -> StagingPlan {
        let now = Instant::now();
        let missing = job
            .shape
            .input_closure
            .iter()
            .filter(|p| self.present_on(i, p, now) != Presence::Present)
            .map(|p| StagePath {
                path: p.clone(),
                source: self.source_for(job, i, p),
                nar_size: self.size_of(job, p),
            })
            .collect();
        StagingPlan {
            closure: job.shape.input_closure.to_vec(),
            missing,
        }
    }

    /// Copy the remote-only paths among `paths` and their references
    /// home (home demand, §4.2): references first, from the first holder
    /// up to 3 times with backoff, then from any other holder.
    pub(crate) async fn materialise(
        &self,
        store: &Arc<dyn StoreView>,
        paths: &[StorePath],
    ) -> Result<(), MaterialiseError> {
        if self.holders.is_empty() {
            return Ok(());
        }
        // Post-order walk over the held, not-at-home part of the closure.
        let mut order: Vec<StorePath> = Vec::new();
        let mut seen: HashSet<StorePath> = HashSet::new();
        let mut stack: Vec<(StorePath, bool)> =
            paths.iter().rev().map(|p| (p.clone(), false)).collect();
        while let Some((p, expanded)) = stack.pop() {
            if expanded {
                order.push(p);
                continue;
            }
            if !seen.insert(p.clone()) {
                continue;
            }
            let Some(held) = self.holders.get(&p) else {
                continue;
            };
            if store.is_valid(&p).await.map_err(MaterialiseError::Error)? {
                self.holders.forget(&p);
                continue;
            }
            stack.push((p.clone(), true));
            for r in held.meta.references.iter().rev() {
                if *r != p {
                    stack.push((r.clone(), false));
                }
            }
        }
        if order.is_empty() {
            return Ok(());
        }
        let Some(sink) = &self.import else {
            return Err(MaterialiseError::Error(
                "internal error: remote outputs to copy home, but no import sink".to_owned(),
            ));
        };
        let mut lost: Vec<(StorePath, Option<DrvOutput>)> = Vec::new();
        let mut lost_set: HashSet<StorePath> = HashSet::new();
        for p in order {
            let Some(held) = self.holders.get(&p) else {
                continue;
            };
            if held.meta.references.iter().any(|r| lost_set.contains(r)) {
                lost_set.insert(p.clone());
                lost.push((p, held.producer));
                continue;
            }
            let mut ok = false;
            let mut rejected: Option<String> = None;
            for (k, h) in held.holders.iter().enumerate() {
                let Some(i) = self.index_of(h) else {
                    continue;
                };
                let m = self.m(i);
                let Some(r) = m.exec.remote() else {
                    continue;
                };
                if self.m(i).health.lock().quarantined(Instant::now()) {
                    continue;
                }
                let attempts = if k == 0 { 3 } else { 1 };
                for a in 0..attempts {
                    match r.fetch(vec![p.clone()], Arc::clone(sink)).await {
                        Ok(()) => {
                            ok = true;
                            break;
                        }
                        Err(FetchError::Rejected(why)) => {
                            self.m(i)
                                .health
                                .lock()
                                .quarantine(Instant::now(), &self.config);
                            rejected.get_or_insert(why);
                            break;
                        }
                        Err(FetchError::Lost(_)) => {
                            if a + 1 < attempts {
                                tokio::time::sleep(Duration::from_millis(100 << a)).await;
                            }
                        }
                    }
                }
                if ok {
                    break;
                }
                self.holders.drop_holder(&p, h);
            }
            if !ok {
                if let Some(why) = rejected {
                    self.holders.forget(&p);
                    return Err(MaterialiseError::Rejected(why));
                }
                lost_set.insert(p.clone());
                lost.push((p, held.producer));
            }
        }
        if lost.is_empty() {
            Ok(())
        } else {
            for (p, _) in &lost {
                self.holders.forget(p);
            }
            Err(MaterialiseError::Lost(lost))
        }
    }
}
