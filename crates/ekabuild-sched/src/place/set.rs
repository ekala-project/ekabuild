//! The executors the scheduler places on (`docs/m5-design.md` §2.1):
//! the local executor (Decision 22's daemon-wide pool) plus the daemon's
//! machines, with what placement learns about them.

use std::collections::{BTreeSet, HashMap, HashSet, VecDeque};
use std::sync::Arc;
use std::time::Duration;

use ekabuild_core::{DrvOutput, StorePath};
use parking_lot::Mutex;
use tokio::sync::watch;
use tokio::time::Instant;

use super::cost::{CostInput, ExecStats, PlaceConfig, Scored, choose, cost};
use super::inventory::{Holders, PathMeta, Presence};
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
}

/// The local executor plus remote ones. Index 0 is always the local
/// executor.
pub struct ExecutorSet {
    members: Vec<Member>,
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
                &self.members.iter().map(|m| m.exec.id()).collect::<Vec<_>>(),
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
    Error(String),
}

impl ExecutorSet {
    /// A set with only the local executor.
    pub fn new(local: Arc<dyn Executor>) -> Self {
        let tick = Arc::new(watch::Sender::new(0));
        local.pool().add_listener(Arc::clone(&tick));
        Self {
            members: vec![Member {
                exec: local,
                health: Mutex::new(Health::new(1.0)),
            }],
            holders: Holders::default(),
            queue: ReadyQueue::default(),
            config: PlaceConfig::default(),
            import: None,
            tick,
            decisions: Mutex::new(VecDeque::new()),
        }
    }

    /// Add a remote executor; `speed_factor` is the prior for its speed.
    pub fn with_remote(mut self, exec: Arc<dyn Executor>, speed_factor: f64) -> Self {
        exec.pool().add_listener(Arc::clone(&self.tick));
        self.members.push(Member {
            exec,
            health: Mutex::new(Health::new(speed_factor)),
        });
        self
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
        &self.members[0].exec
    }

    pub fn len(&self) -> usize {
        self.members.len()
    }

    /// Never: the local executor is always there.
    pub fn is_empty(&self) -> bool {
        false
    }

    pub fn get(&self, i: usize) -> Option<&Arc<dyn Executor>> {
        self.members.get(i).map(|m| &m.exec)
    }

    pub fn index_of(&self, id: &ExecutorId) -> Option<usize> {
        self.members.iter().position(|m| m.exec.id() == *id)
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
        self.members.get(i).map(|m| m.health.lock().clone())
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
        i == 0 || self.members[i].health.lock().usable(now)
    }

    /// A run on `i` ended with a verdict that took `took` (est known:
    /// learn the speed).
    pub(crate) fn ran(&self, i: usize, est: Option<Duration>, took: Option<Duration>) {
        let mut h = self.members[i].health.lock();
        h.success();
        if let (Some(est), Some(took)) = (est, took)
            && took > Duration::ZERO
        {
            h.speed.update(est.as_secs_f64() / took.as_secs_f64());
        }
    }

    /// A run on `i` was lost.
    pub(crate) fn lost(&self, i: usize) {
        if i == 0 {
            return;
        }
        if let Some(r) = self.members[i].exec.remote() {
            r.inventory().invalidate(Instant::now());
        }
        self.members[i]
            .health
            .lock()
            .failure(Instant::now(), &self.config);
    }

    /// Outputs built on `i` that stay there (`AvailableRemote`).
    pub(crate) fn built_remote(&self, i: usize, drv_path: &StorePath, outs: &RemoteOutputs) {
        let id = self.members[i].exec.id();
        for (name, o) in outs {
            self.holders.add(
                &o.path,
                &id,
                PathMeta {
                    nar_size: o.info.nar_size,
                    references: o.info.references.clone(),
                },
                Some(DrvOutput {
                    drv_path: drv_path.clone(),
                    output_name: name.clone(),
                }),
            );
        }
        if let Some(r) = self.members[i].exec.remote() {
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
        if let Some(r) = self.members[i].exec.remote() {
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
            let Some(r) = self.members[i].exec.remote() else {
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
            if let (Ok(valid), Some(r)) = (res, self.members[i].exec.remote()) {
                r.inventory().record_probe(&ask, &valid, Instant::now());
            }
        }
    }

    fn present_on(&self, i: usize, p: &StorePath, now: Instant) -> Presence {
        let id = self.members[i].exec.id();
        if self.holders.get(p).is_some_and(|h| h.holders.contains(&id)) {
            return Presence::Present;
        }
        match self.members[i].exec.remote() {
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

    /// `T(j, e)`'s inputs for candidate `i`.
    fn cost_input(
        &self,
        job: &PlaceJob<'_>,
        i: usize,
        cands: &[usize],
        placed: &[usize],
        now: Instant,
    ) -> (CostInput, u32) {
        let m = &self.members[i];
        let pool = m.exec.pool();
        let (slots, cpus) = pool.limits();
        let (used, used_cpus) = pool.in_use();
        let waiting = pool
            .waiting()
            .saturating_sub(usize::from(job.waiting_in == Some(i)));
        let free_slot = used < slots && waiting == 0;
        let load = self.queue.load(i, job.seq, now);
        let (missing_paths, missing_bytes, stats) = if m.exec.remote().is_none() {
            let bytes: u64 = job.home_missing.iter().map(|p| self.size_of(job, p)).sum();
            (
                job.home_missing.len() as f64,
                bytes as f64,
                ExecStats::default(),
            )
        } else {
            let mut n = 0.0;
            let mut bytes = 0.0;
            for p in job.shape.input_closure.iter() {
                let w = match self.present_on(i, p, now) {
                    Presence::Present => 0.0,
                    Presence::Absent => 1.0,
                    Presence::Unknown => 1.0 - self.config.unknown_present,
                };
                n += w;
                bytes += w * self.size_of(job, p) as f64;
            }
            let stats = m.exec.remote().map(|r| r.stats()).unwrap_or_default();
            (n, bytes, stats)
        };
        let h = m.health.lock().clone();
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
        let now = Instant::now();
        let placed = self.queue.placed(cands, job.seq);
        let scored: Vec<Scored> = cands
            .iter()
            .map(|&i| {
                let (input, free_slots) = self.cost_input(job, i, cands, &placed, now);
                Scored {
                    exec: self.members[i].exec.id(),
                    cost: cost(&input, &self.config),
                    free_slots,
                }
            })
            .collect();
        let Some(c) = choose(&scored, &self.config, job.seq) else {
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

    /// The staging plan for running `job` on remote `i`.
    pub(crate) fn plan(&self, job: &PlaceJob<'_>, i: usize) -> StagingPlan {
        let now = Instant::now();
        let me = self.members[i].exec.id();
        let missing = job
            .shape
            .input_closure
            .iter()
            .filter(|p| self.present_on(i, p, now) != Presence::Present)
            .map(|p| {
                let source = if job.home_missing.contains(p) {
                    self.holders
                        .get(p)
                        .and_then(|h| h.holders.into_iter().find(|e| *e != me))
                        .map_or(StageSource::Home, StageSource::Relay)
                } else {
                    StageSource::Home
                };
                StagePath {
                    path: p.clone(),
                    source,
                    nar_size: self.size_of(job, p),
                }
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
            for (k, h) in held.holders.iter().enumerate() {
                let Some(i) = self.index_of(h) else {
                    continue;
                };
                let Some(r) = self.members[i].exec.remote() else {
                    continue;
                };
                if self.members[i].health.lock().quarantined(Instant::now()) {
                    continue;
                }
                let attempts = if k == 0 { 3 } else { 1 };
                for a in 0..attempts {
                    match r.fetch(vec![p.clone()], Arc::clone(sink)).await {
                        Ok(()) => {
                            ok = true;
                            break;
                        }
                        Err(FetchError::Rejected(_)) => {
                            self.members[i]
                                .health
                                .lock()
                                .quarantine(Instant::now(), &self.config);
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
