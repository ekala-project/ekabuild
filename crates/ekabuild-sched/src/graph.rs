//! The daemon-wide goal graph: deduplicated nodes, each a spawned task,
//! with an *interest set* of requests (`docs/m3-design.md` §3.1).
//!
//! Every node tracks, per request, how many ways that request reaches it:
//! once per parent node the request is interested in, plus once per
//! top-level goal of the request. Interest flows down edges, so
//! `reqs(child) ⊇ reqs(parent)` for every live edge. A node whose
//! interest set becomes empty before it finishes is cancelled: its task
//! is aborted, which drops its own edges and so cancels, transitively,
//! whatever no other request still wants. That is how a client
//! disconnect, or a request detaching after a sibling failure without
//! `keep-going`, stops only the work nobody else needs.
//!
//! **Finished nodes** are kept for the requests that were interested when
//! they finished (`seen`), until those requests end, for their results
//! and failure reports ([`GraphState::failed_roots`]); a later lookup
//! never reuses one. Upstream removes a goal from its `Worker`'s goal maps
//! when it finishes (`Worker::removeGoal`), so a goal asked for again,
//! within the same client request or not, is a new one: a failed build is
//! tried again, a finished one finds its outputs valid (concern 55).
//!
//! **Slot holds** (concern 245, Decision 38). A failed build keeps its
//! build slot ([`crate::SlotLatch`]) until the failure has reached the
//! goals waiting for it, as upstream frees the slot only behind the
//! notifications it posts (`nix:src/libstore/build/goal.cc:88-96`), so
//! that without `keep-going` the next build in line is cancelled before it
//! could be admitted (`build.sh`'s `-j1` "only x1 fails"). The hold
//! travels with a stopping failure: when a node finishes with one, its
//! holds go to every waiter (parent node or request) that still has an
//! edge to it ([`Holds`]). A waiter that does not stop on it
//! (`keep-going`) lets go at once ([`Dep::consumed`]); one that stops
//! keeps it until it finishes itself, passing it on if that is a failure
//! too, or is cancelled; a request keeps it until its top-level join has
//! returned and detached the other targets. The holds are dropped (the
//! slots freed) only once every task cancelled so far has stopped: an
//! abort only takes effect at the task's next yield, and a task that is
//! being polled on another thread when it is aborted would otherwise
//! still take the freed slot and start its build ([`with_state`]).

use std::collections::{BTreeSet, HashMap};
use std::sync::Arc;

use ekabuild_core::{BuildResult, OutputsSpec, SingleDerivedPath, StorePath};
use futures::future::BoxFuture;
use parking_lot::Mutex;
use tokio::sync::{mpsc, watch};
use tokio::task::AbortHandle;

use crate::executor::BuildEvent;
use crate::store::SubstRef;
use crate::{BuildMode, Priority, RequestEvent, RequestOptions};

pub(crate) type NodeId = u64;
pub(crate) type RequestId = u64;

/// A node's result: a `BuildResult`, or an `Error` thrown inside a goal,
/// which fails the whole operation upstream.
pub(crate) type Outcome = Result<BuildResult, String>;
pub(crate) type Shared = Arc<Outcome>;

/// What a request's goals are keyed by besides the thing they realise.
/// Requests with different profiles get their own orchestration nodes
/// (so `keep-going` and `fallback` keep their exact per-request meaning)
/// but share substitutions (by substituter) and builds.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) struct Profile {
    pub(crate) mode: BuildMode,
    pub(crate) keep_going: bool,
    pub(crate) fallback: bool,
    /// The `substitute` setting.
    pub(crate) use_substitutes: bool,
    pub(crate) subst: Option<SubstRef>,
}

impl Profile {
    /// The same profile in normal mode (obtaining derivations and inputs).
    pub(crate) fn normal(&self) -> Self {
        Self {
            mode: BuildMode::Normal,
            ..self.clone()
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) enum NodeKey {
    /// `StoreObjectSubstitutionGoal`.
    Path {
        path: StorePath,
        repair: bool,
        subst: Option<SubstRef>,
    },
    /// `DerivationTrampolineGoal` for a derivation in the store.
    Goal {
        drv: SingleDerivedPath,
        outputs: OutputsSpec,
        profile: Profile,
    },
    /// `DerivationTrampolineGoal` for an in-memory derivation
    /// (`BuildDerivation`).
    Inline {
        drv_path: StorePath,
        profile: Profile,
    },
    /// `BuildTraceEntrySubstitutionGoal`: the build-trace entry of one
    /// derivation output, locally or from the substituters.
    TraceEntry {
        id: ekabuild_core::DrvOutput,
        subst: Option<SubstRef>,
    },
    /// `BuildTraceTrampolineGoal`: the path of a derivation output,
    /// statically or from the build trace (of the resolved derivation).
    Trace {
        drv_path: StorePath,
        output: String,
        profile: Profile,
    },
    /// `DerivationGoal`. `inline`: the derivation came with the request
    /// (or from resolution) rather than from the store.
    Output {
        drv_path: StorePath,
        output: String,
        profile: Profile,
        inline: bool,
    },
    /// `DerivationBuildingGoal`. `bmCheck` and `bmRepair` never share with
    /// `bmNormal`.
    Build {
        drv_path: StorePath,
        mode: BuildMode,
    },
}

/// The remote executors some interested request allows (the union).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct RemoteScope {
    /// Some request uses the daemon's machines.
    pub(crate) daemon: bool,
    /// Executors named by requests with their own `builders`.
    pub(crate) only: BTreeSet<usize>,
}

impl RemoteScope {
    fn of(r: &crate::Remotes) -> Self {
        match r {
            crate::Remotes::Daemon => Self {
                daemon: true,
                only: BTreeSet::new(),
            },
            crate::Remotes::Only(s) => Self {
                daemon: false,
                only: (**s).clone(),
            },
        }
    }

    fn union(mut self, other: Self) -> Self {
        self.daemon |= other.daemon;
        self.only.extend(other.only);
        self
    }
}

/// Aggregated options of the requests interested in a build node.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Policy {
    /// Remote executors some interested request allows.
    pub(crate) remotes: RemoteScope,
    /// Some interested request allows local builds (`max-jobs` ≠ 0).
    pub(crate) local_builds: bool,
    /// 0 = unlimited; the most permissive wins.
    pub(crate) max_silent_time: u64,
    pub(crate) build_timeout: u64,
    pub(crate) max_log_size: u64,
    pub(crate) log_lines: usize,
    /// The most urgent.
    pub(crate) priority: Priority,
    /// 0 = all.
    pub(crate) cores: u32,
    /// The executor context of the oldest interested request.
    pub(crate) context: Option<crate::JobContext>,
    /// Some interested request comes from a running build (recursive
    /// Nix): admit without waiting for a slot.
    pub(crate) nested: bool,
    /// The local pool shares of the interested requests that allow local
    /// builds, by request id (Decision 40 (c), [`crate::pool`] docs).
    pub(crate) shares: Vec<crate::pool::Share>,
}

/// Most permissive of two limits where 0 is "unlimited".
fn permissive(a: u64, b: u64) -> u64 {
    if a == 0 || b == 0 { 0 } else { a.max(b) }
}

impl Policy {
    fn aggregate<'a>(opts: impl Iterator<Item = (RequestId, &'a RequestOptions)>) -> Self {
        let mut p: Option<Policy> = None;
        for (id, o) in opts {
            let q = Policy {
                remotes: RemoteScope::of(&o.remotes),
                local_builds: o.max_jobs != 0,
                max_silent_time: o.max_silent_time,
                build_timeout: o.build_timeout,
                max_log_size: o.max_log_size,
                log_lines: o.log_lines,
                priority: o.priority,
                cores: o.cores,
                context: o.context.clone(),
                nested: o.nested,
                shares: (o.max_jobs != 0)
                    .then_some(crate::pool::Share {
                        account: id,
                        jobs: o.max_jobs,
                    })
                    .into_iter()
                    .collect(),
            };
            p = Some(match p {
                None => q,
                Some(p) => Policy {
                    remotes: p.remotes.union(q.remotes),
                    local_builds: p.local_builds || q.local_builds,
                    max_silent_time: permissive(p.max_silent_time, q.max_silent_time),
                    build_timeout: permissive(p.build_timeout, q.build_timeout),
                    max_log_size: permissive(p.max_log_size, q.max_log_size),
                    log_lines: p.log_lines.max(q.log_lines),
                    priority: p.priority.min(q.priority),
                    cores: if p.cores == 0 || q.cores == 0 {
                        0
                    } else {
                        p.cores.max(q.cores)
                    },
                    context: p.context.or(q.context),
                    nested: p.nested || q.nested,
                    shares: {
                        let mut v = p.shares;
                        v.extend(q.shares);
                        v
                    },
                },
            });
        }
        p.unwrap_or(Policy {
            remotes: RemoteScope::default(),
            local_builds: false,
            max_silent_time: 0,
            build_timeout: 0,
            max_log_size: 0,
            log_lines: 0,
            priority: Priority::Batch,
            cores: 0,
            context: None,
            nested: false,
            shares: Vec::new(),
        })
    }
}

/// A node's task: the handle that aborts it, and a receiver that closes
/// once the task's future is gone (completed or dropped by the abort).
#[derive(Debug)]
struct Task {
    abort: AbortHandle,
    alive: watch::Receiver<()>,
}

/// A slot a failed build keeps while its failure travels (module docs).
pub(crate) type Hold = Arc<crate::pool::SlotLatch>;

/// The slot holds a waiter (node or request) carries.
#[derive(Debug, Default)]
pub(crate) struct Holds {
    /// Received from a child that finished with a stopping failure, while
    /// the edge to it is still there.
    by_child: HashMap<NodeId, Vec<Hold>>,
    /// The waiter's own (a build node's latch), or from children it has
    /// let go of: kept until the waiter finishes.
    kept: Vec<Hold>,
}

impl Holds {
    /// The edge to `child` is gone: keep what came through it.
    fn unlinked(&mut self, child: NodeId) {
        if let Some(h) = self.by_child.remove(&child) {
            self.kept.extend(h);
        }
    }

    fn take_all(&mut self) -> Vec<Hold> {
        let mut v = std::mem::take(&mut self.kept);
        for (_, h) in self.by_child.drain() {
            v.extend(h);
        }
        v
    }
}

#[derive(Debug)]
struct Entry {
    key: NodeKey,
    reqs: HashMap<RequestId, u32>,
    /// One element per live edge (a multiset).
    children: Vec<NodeId>,
    tx: watch::Sender<Option<Shared>>,
    abort: Option<Task>,
    finished: bool,
    seen: BTreeSet<RequestId>,
    policy: Option<watch::Sender<Policy>>,
    /// For events: the derivation a build node builds.
    drv_path: Option<StorePath>,
    /// Requests for which this node is a top-level goal (edge count).
    top: HashMap<RequestId, u32>,
    /// Position in a depth-first walk from the request that created the
    /// node: upstream's worker starts goals in this order, so admission
    /// follows it ([`crate::TokenPool::set_rank`]).
    rank: Vec<u64>,
    /// Children created so far (the next child's last rank component).
    nchild: u64,
    holds: Holds,
}

#[derive(Debug)]
pub(crate) struct ReqInfo {
    pub(crate) opts: RequestOptions,
    pub(crate) events: mpsc::UnboundedSender<RequestEvent>,
    seen: Vec<NodeId>,
    /// Top-level goals created so far.
    ntop: u64,
    holds: Holds,
}

impl ReqInfo {
    pub(crate) fn new(opts: RequestOptions, events: mpsc::UnboundedSender<RequestEvent>) -> Self {
        Self {
            opts,
            events,
            seen: Vec::new(),
            ntop: 0,
            holds: Holds::default(),
        }
    }
}

/// Who wants a node.
#[derive(Debug, Clone, Copy)]
pub(crate) enum Parent {
    Request(RequestId),
    Node(NodeId),
}

#[derive(Debug, Default)]
pub(crate) struct GraphState {
    entries: HashMap<NodeId, Entry>,
    by_key: HashMap<NodeKey, NodeId>,
    pub(crate) requests: HashMap<RequestId, ReqInfo>,
    next_id: NodeId,
    /// Build nodes whose interest set changed.
    dirty: Vec<NodeId>,
    /// Tasks to abort once the lock is released.
    aborts: Vec<AbortHandle>,
    /// Aborted tasks that may still be running (their `alive` receivers):
    /// a slot hold is dropped only once all of them have stopped.
    stopping: Vec<watch::Receiver<()>>,
    /// Slot holds to drop once the lock is released, after the aborts.
    releases: Vec<Hold>,
}

impl GraphState {
    fn add_req(&mut self, node: NodeId, r: RequestId) {
        let mut stack = vec![node];
        while let Some(id) = stack.pop() {
            let Some(e) = self.entries.get_mut(&id) else {
                continue;
            };
            let c = e.reqs.entry(r).or_insert(0);
            *c += 1;
            if *c == 1 {
                stack.extend(e.children.iter().copied());
                if e.policy.is_some() {
                    self.dirty.push(id);
                }
                if e.finished
                    && e.seen.insert(r)
                    && let Some(info) = self.requests.get_mut(&r)
                {
                    info.seen.push(id);
                }
            }
        }
    }

    fn del_req(&mut self, node: NodeId, r: RequestId) {
        let mut stack = vec![node];
        while let Some(id) = stack.pop() {
            let Some(e) = self.entries.get_mut(&id) else {
                continue;
            };
            let Some(c) = e.reqs.get_mut(&r) else {
                continue;
            };
            *c -= 1;
            if *c > 0 {
                continue;
            }
            e.reqs.remove(&r);
            stack.extend(e.children.iter().copied());
            if e.policy.is_some() {
                self.dirty.push(id);
            }
            if e.reqs.is_empty() && !e.finished {
                self.cancel(id);
            }
        }
    }

    /// Remove an unfinished node nobody wants. Its receivers see the
    /// channel close without a value.
    fn cancel(&mut self, id: NodeId) {
        if let Some(mut e) = self.entries.remove(&id) {
            if self.by_key.get(&e.key) == Some(&id) {
                self.by_key.remove(&e.key);
            }
            if let Some(t) = e.abort {
                self.aborts.push(t.abort);
                self.stopping.push(t.alive);
            }
            self.releases.extend(e.holds.take_all());
        }
    }

    fn reqs_of(&self, parent: Parent) -> Vec<RequestId> {
        match parent {
            Parent::Request(r) => vec![r],
            Parent::Node(p) => self
                .entries
                .get(&p)
                .map(|e| e.reqs.keys().copied().collect())
                .unwrap_or_default(),
        }
    }

    fn link(&mut self, parent: Parent, child: NodeId) {
        match parent {
            Parent::Request(r) => {
                if let Some(e) = self.entries.get_mut(&child) {
                    *e.top.entry(r).or_insert(0) += 1;
                }
                self.add_req(child, r);
            }
            Parent::Node(p) => {
                let Some(e) = self.entries.get_mut(&p) else {
                    return;
                };
                e.children.push(child);
                for r in self.reqs_of(parent) {
                    self.add_req(child, r);
                }
            }
        }
    }

    fn unlink(&mut self, parent: Parent, child: NodeId) {
        match parent {
            Parent::Request(r) => {
                if let Some(info) = self.requests.get_mut(&r) {
                    info.holds.unlinked(child);
                }
                if let Some(e) = self.entries.get_mut(&child)
                    && let Some(n) = e.top.get_mut(&r)
                {
                    *n -= 1;
                    if *n == 0 {
                        e.top.remove(&r);
                    }
                }
                self.del_req(child, r);
            }
            Parent::Node(p) => {
                let Some(e) = self.entries.get_mut(&p) else {
                    return;
                };
                if let Some(i) = e.children.iter().position(|c| *c == child) {
                    e.children.swap_remove(i);
                    if !e.children.contains(&child) {
                        e.holds.unlinked(child);
                    }
                    for r in self.reqs_of(parent) {
                        self.del_req(child, r);
                    }
                }
            }
        }
    }

    /// A node that can serve `parent`: an unfinished one. A finished node
    /// is never reused, as upstream's `Goal::finish` removes the goal from
    /// the worker's goal maps (`Worker::removeGoal`,
    /// `nix:src/libstore/build/goal.cc`), so the next `make*Goal` for the
    /// same key, in the same request or another, starts afresh (concern
    /// 55): a failure is tried again, a success finds its outputs valid.
    fn lookup(&self, key: &NodeKey, _parent: Parent) -> Option<NodeId> {
        let id = *self.by_key.get(key)?;
        let e = self.entries.get(&id)?;
        (!e.finished).then_some(id)
    }

    /// Recompute the policies of build nodes whose interest changed.
    fn flush_policies(&mut self) {
        let dirty = std::mem::take(&mut self.dirty);
        for id in dirty {
            let Some(e) = self.entries.get(&id) else {
                continue;
            };
            let Some(tx) = &e.policy else {
                continue;
            };
            // Oldest request first, so the executor context is stable.
            let mut ids: Vec<RequestId> = e.reqs.keys().copied().collect();
            ids.sort_unstable();
            let p = Policy::aggregate(
                ids.iter()
                    .filter_map(|r| self.requests.get(r).map(|i| (*r, &i.opts))),
            );
            tx.send_if_modified(|old| {
                if *old == p {
                    false
                } else {
                    *old = p;
                    true
                }
            });
        }
    }

    /// Log `msg` as an error (`logError`) for every request interested in
    /// node `id`.
    pub(crate) fn log_error(&mut self, id: NodeId, msg: &str) {
        let Some(e) = self.entries.get(&id) else {
            return;
        };
        for r in e.reqs.keys() {
            if let Some(info) = self.requests.get(r) {
                let _ = info.events.send(RequestEvent::Error(msg.to_owned()));
            }
        }
    }

    fn finish(&mut self, id: NodeId, out: Shared) {
        // A build node's end reaches the requests before its waiters
        // proceed (`BuildEvent::Finished`).
        if self.entries.get(&id).is_some_and(|e| e.drv_path.is_some()) {
            let status = match out.as_ref() {
                Ok(r) => match &r.outcome {
                    ekabuild_core::BuildOutcome::Success(s) => Ok(s.status),
                    ekabuild_core::BuildOutcome::Failure(f) => Err(f.status),
                },
                Err(_) => Err(ekabuild_core::BuildFailureStatus::MiscFailure),
            };
            let result = match out.as_ref() {
                Ok(r) => r.clone(),
                Err(e) => ekabuild_core::BuildResult::failure(
                    ekabuild_core::BuildFailureStatus::MiscFailure,
                    e.to_string(),
                ),
            };
            self.emit(id, &BuildEvent::Outcome(result));
            self.emit(id, &BuildEvent::Finished(status));
        }
        let Some(e) = self.entries.get_mut(&id) else {
            return;
        };
        e.finished = true;
        // `Goal::finish`: a failed goal that is not a top-level goal of a
        // request logs its error there (not for a mere lack of
        // substituters). Only goals whose failure upstream does not
        // preserve for a parent: trampolines and substitutions.
        if let Ok(r) = out.as_ref()
            && let ekabuild_core::BuildOutcome::Failure(f) = &r.outcome
            && f.status != ekabuild_core::BuildFailureStatus::NoSubstituters
            && matches!(
                e.key,
                NodeKey::Goal { .. }
                    | NodeKey::Inline { .. }
                    | NodeKey::Path { .. }
                    | NodeKey::TraceEntry { .. }
            )
        {
            for r in e.reqs.keys() {
                if !e.top.contains_key(r)
                    && let Some(info) = self.requests.get(r)
                {
                    let _ = info.events.send(RequestEvent::Error(f.msg.clone()));
                }
            }
        }
        let holds = e.holds.take_all();
        let top: Vec<RequestId> = e.top.keys().copied().collect();
        let stopping = match out.as_ref() {
            Err(_) => true,
            Ok(r) => matches!(&r.outcome,
                ekabuild_core::BuildOutcome::Failure(f)
                    if f.status != ekabuild_core::BuildFailureStatus::NoSubstituters),
        };
        e.tx.send_replace(Some(out));
        if stopping && !holds.is_empty() {
            for p in self.entries.values_mut() {
                if !p.finished && p.children.contains(&id) {
                    p.holds
                        .by_child
                        .entry(id)
                        .or_default()
                        .extend(holds.iter().cloned());
                }
            }
            for r in top {
                if let Some(info) = self.requests.get_mut(&r) {
                    info.holds
                        .by_child
                        .entry(id)
                        .or_default()
                        .extend(holds.iter().cloned());
                }
            }
        }
        self.releases.extend(holds);
        let Some(e) = self.entries.get_mut(&id) else {
            return;
        };
        e.seen = e.reqs.keys().copied().collect();
        let seen: Vec<RequestId> = e.seen.iter().copied().collect();
        if seen.is_empty() {
            self.cancel(id);
            return;
        }
        for r in seen {
            if let Some(info) = self.requests.get_mut(&r) {
                info.seen.push(id);
            }
        }
    }

    /// A request ended: forget it, and drop finished nodes only it kept.
    pub(crate) fn end_request(&mut self, r: RequestId) {
        let Some(mut info) = self.requests.remove(&r) else {
            return;
        };
        self.releases.extend(info.holds.take_all());
        for id in info.seen {
            let Some(e) = self.entries.get_mut(&id) else {
                continue;
            };
            e.seen.remove(&r);
            if e.seen.is_empty() && e.finished {
                let e = self.entries.remove(&id);
                if let Some(e) = e
                    && self.by_key.get(&e.key) == Some(&id)
                {
                    self.by_key.remove(&e.key);
                }
            }
        }
    }

    pub(crate) fn emit(&self, id: NodeId, event: &BuildEvent) {
        let Some(e) = self.entries.get(&id) else {
            return;
        };
        let Some(drv_path) = &e.drv_path else {
            return;
        };
        for r in e.reqs.keys() {
            if let Some(info) = self.requests.get(r) {
                let _ = info.events.send(RequestEvent::Build {
                    drv_path: drv_path.clone(),
                    event: event.clone(),
                });
            }
        }
    }

    /// Send a warning to every request interested in `id`.
    pub(crate) fn warn(&self, id: NodeId, msg: &str) {
        let Some(e) = self.entries.get(&id) else {
            return;
        };
        for r in e.reqs.keys() {
            if let Some(info) = self.requests.get(r) {
                let _ = info.events.send(RequestEvent::Warning(msg.to_owned()));
            }
        }
    }

    /// The `Rebuild` transition (`docs/m5-design.md` §6): forget the
    /// finished nodes that realised `drv_path`'s outputs, or obtained
    /// `path`, so that the next lookup creates fresh ones. Used when every
    /// holder of a remote-only output is gone. The entries stay for the
    /// requests that saw them.
    pub(crate) fn reopen(&mut self, drv_path: &StorePath, path: &StorePath) {
        let entries = &self.entries;
        self.by_key.retain(|k, id| {
            let finished = entries.get(id).is_some_and(|e| e.finished);
            let hit = match k {
                NodeKey::Build { drv_path: d, .. }
                | NodeKey::Output { drv_path: d, .. }
                | NodeKey::Inline { drv_path: d, .. }
                | NodeKey::Trace { drv_path: d, .. } => d == drv_path,
                NodeKey::Goal {
                    drv: SingleDerivedPath::Opaque(d),
                    ..
                } => d == drv_path,
                NodeKey::Goal { .. } | NodeKey::TraceEntry { .. } => false,
                NodeKey::Path { path: p, .. } => p == path,
            };
            !(finished && hit)
        });
    }

    /// The derivations whose own goals failed among the nodes request `r`
    /// has seen finish: builds (and orchestration nodes) that failed for a
    /// reason of their own, not because a dependency failed or there was
    /// nothing to substitute. These are where a request's dependency
    /// failures come from (see `nodes::join_targets`).
    pub(crate) fn failed_roots(&self, r: RequestId) -> BTreeSet<StorePath> {
        use ekabuild_core::{BuildFailureStatus, BuildOutcome};
        let mut roots = BTreeSet::new();
        let Some(info) = self.requests.get(&r) else {
            return roots;
        };
        for id in &info.seen {
            let Some(e) = self.entries.get(id) else {
                continue;
            };
            let drv = match &e.key {
                NodeKey::Build { drv_path, .. }
                | NodeKey::Output { drv_path, .. }
                | NodeKey::Inline { drv_path, .. }
                | NodeKey::Goal {
                    drv: SingleDerivedPath::Opaque(drv_path),
                    ..
                } => drv_path,
                _ => continue,
            };
            let out = e.tx.borrow();
            if let Some(o) = out.as_deref()
                && let Ok(res) = o
                && let BuildOutcome::Failure(f) = &res.outcome
                && !matches!(
                    f.status,
                    BuildFailureStatus::DependencyFailed | BuildFailureStatus::NoSubstituters
                )
            {
                roots.insert(drv.clone());
            }
        }
        roots
    }

    /// Keep `hold` until node `id` finishes (a failed build's latch).
    pub(crate) fn hold(&mut self, id: NodeId, hold: Hold) {
        match self.entries.get_mut(&id) {
            Some(e) if !e.finished => e.holds.kept.push(hold),
            _ => self.releases.push(hold),
        }
    }

    /// `parent` saw `child`'s result and goes on without stopping
    /// (`keep-going`): let go of what came with it.
    fn consumed(&mut self, parent: Parent, child: NodeId) {
        let holds = match parent {
            Parent::Request(r) => self.requests.get_mut(&r).map(|i| &mut i.holds),
            Parent::Node(p) => self.entries.get_mut(&p).map(|e| &mut e.holds),
        };
        if let Some(h) = holds.and_then(|h| h.by_child.remove(&child)) {
            self.releases.extend(h);
        }
    }

    /// Request `r`'s top-level join has returned (and detached the
    /// targets it no longer wants): let go of its holds.
    pub(crate) fn joined(&mut self, r: RequestId) {
        if let Some(info) = self.requests.get_mut(&r) {
            let h = info.holds.take_all();
            self.releases.extend(h);
        }
    }

    pub(crate) fn live_nodes(&self) -> usize {
        self.entries.values().filter(|e| !e.finished).count()
    }
}

/// The graph and its lock.
#[derive(Debug, Default)]
pub(crate) struct Graph {
    pub(crate) state: Mutex<GraphState>,
}

/// What a node computes, given its context.
pub(crate) type Make = Box<dyn FnOnce(NodeCx) -> BoxFuture<'static, Outcome> + Send>;

/// A node's handle to the graph.
#[derive(Clone)]
pub(crate) struct NodeCx {
    pub(crate) id: NodeId,
    pub(crate) graph: Arc<Graph>,
    pub(crate) policy: Option<watch::Receiver<Policy>>,
    /// See `Entry::rank`.
    pub(crate) rank: Vec<u64>,
}

impl std::fmt::Debug for NodeCx {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NodeCx").field("id", &self.id).finish()
    }
}

impl NodeCx {
    pub(crate) fn emit(&self, event: &BuildEvent) {
        self.graph.state.lock().emit(self.id, event);
    }

    pub(crate) fn warn(&self, msg: &str) {
        self.graph.state.lock().warn(self.id, msg);
    }

    /// `printError` for every request interested in this node.
    pub(crate) fn error(&self, msg: &str) {
        self.graph.state.lock().log_error(self.id, msg);
    }
}

/// Run `f` on the state, then flush policy changes and abort cancelled
/// tasks outside the lock. Slot holds let go of are dropped once every
/// cancelled task has stopped (module docs, "Slot holds").
pub(crate) fn with_state<T>(graph: &Graph, f: impl FnOnce(&mut GraphState) -> T) -> T {
    let (t, aborts, releases, stopping) = {
        let mut st = graph.state.lock();
        let t = f(&mut st);
        st.flush_policies();
        // Forget the cancelled tasks that have stopped.
        st.stopping.retain(|a| a.has_changed().is_ok());
        let releases = std::mem::take(&mut st.releases);
        let stopping = if releases.is_empty() {
            Vec::new()
        } else {
            st.stopping.clone()
        };
        (t, std::mem::take(&mut st.aborts), releases, stopping)
    };
    for a in aborts {
        a.abort();
    }
    // Only now may a freed slot go to the next build in line, and only
    // once the goals cancelled so far are gone: `abort` does not stop a
    // task that is being polled on another thread, which could otherwise
    // still be admitted into the freed slot and start its build (as
    // upstream, which removes cancelled goals before it frees the slot,
    // `nix:src/libstore/build/goal.cc:88-96`).
    if releases.is_empty() || stopping.is_empty() {
        drop(releases);
    } else if let Ok(rt) = tokio::runtime::Handle::try_current() {
        rt.spawn(async move {
            for mut a in stopping {
                while a.changed().await.is_ok() {}
            }
            drop(releases);
        });
    } else {
        drop(releases);
    }
    t
}

/// An edge from a parent (a node or a request) to a child node, removed on
/// drop.
#[derive(Debug)]
struct EdgeGuard {
    graph: Arc<Graph>,
    parent: Parent,
    child: Option<NodeId>,
}

impl Drop for EdgeGuard {
    fn drop(&mut self) {
        if let Some(child) = self.child {
            with_state(&self.graph, |st| st.unlink(self.parent, child));
        }
    }
}

/// Interest in a node, and the way to its result.
#[derive(Debug)]
pub(crate) struct Dep {
    rx: watch::Receiver<Option<Shared>>,
    edge: EdgeGuard,
}

impl Dep {
    /// The node's result, or `None` if it was cancelled.
    pub(crate) async fn wait(&mut self) -> Option<Shared> {
        wait_rx(&mut self.rx).await
    }

    pub(crate) fn receiver(&self) -> watch::Receiver<Option<Shared>> {
        self.rx.clone()
    }

    /// The waiter saw this node's result and does not stop on it
    /// (`keep-going`): any slot hold that came with it is let go.
    pub(crate) fn consumed(&self) {
        if let Some(child) = self.edge.child {
            let parent = self.edge.parent;
            with_state(&self.edge.graph, |st| st.consumed(parent, child));
        }
    }

    /// The result if the node has finished.
    pub(crate) fn peek(&self) -> Option<Shared> {
        self.rx.borrow().clone()
    }
}

pub(crate) async fn wait_rx(rx: &mut watch::Receiver<Option<Shared>>) -> Option<Shared> {
    loop {
        if let Some(v) = rx.borrow_and_update().clone() {
            return Some(v);
        }
        if rx.changed().await.is_err() {
            return rx.borrow().clone();
        }
    }
}

/// Find or create the node for `key` on behalf of `parent`, and add the
/// edge. `make` runs only if a new node is created; `build_drv` marks a
/// build node (it gets a policy and routes build events).
pub(crate) fn depend(
    graph: &Arc<Graph>,
    parent: Parent,
    key: NodeKey,
    build_drv: Option<StorePath>,
    make: Make,
) -> Dep {
    with_state(graph, |st| {
        if let Some(id) = st.lookup(&key, parent) {
            let rx = st.entries.get(&id).map(|e| e.tx.subscribe());
            if let Some(rx) = rx {
                st.link(parent, id);
                return Dep {
                    rx,
                    edge: EdgeGuard {
                        graph: Arc::clone(graph),
                        parent,
                        child: Some(id),
                    },
                };
            }
        }
        st.next_id += 1;
        let id = st.next_id;
        let rank = match parent {
            Parent::Request(r) => {
                let n = st.requests.get_mut(&r).map_or(0, |i| {
                    i.ntop += 1;
                    i.ntop
                });
                vec![r, n]
            }
            Parent::Node(p) => match st.entries.get_mut(&p) {
                Some(pe) => {
                    pe.nchild += 1;
                    let mut v = pe.rank.clone();
                    v.push(pe.nchild);
                    v
                }
                None => vec![u64::MAX],
            },
        };
        let (tx, rx) = watch::channel(None);
        let (policy_tx, policy_rx) = match build_drv {
            Some(_) => {
                let (t, r) = watch::channel(Policy::aggregate(std::iter::empty()));
                (Some(t), Some(r))
            }
            None => (None, None),
        };
        st.entries.insert(
            id,
            Entry {
                key: key.clone(),
                reqs: HashMap::new(),
                children: Vec::new(),
                tx,
                abort: None,
                finished: false,
                seen: BTreeSet::new(),
                policy: policy_tx,
                drv_path: build_drv,
                top: HashMap::new(),
                rank: rank.clone(),
                nchild: 0,
                holds: Holds::default(),
            },
        );
        st.by_key.insert(key, id);
        if policy_rx.is_some() {
            st.dirty.push(id);
        }
        st.link(parent, id);
        let wanted = st.entries.get(&id).is_some_and(|e| !e.reqs.is_empty());
        if !wanted {
            // The parent is being cancelled: so is this.
            st.cancel(id);
            return Dep {
                rx,
                edge: EdgeGuard {
                    graph: Arc::clone(graph),
                    parent,
                    child: None,
                },
            };
        }
        // The policy must be current before the node first looks at it.
        st.flush_policies();
        let cx = NodeCx {
            id,
            graph: Arc::clone(graph),
            policy: policy_rx,
            rank,
        };
        let g = Arc::clone(graph);
        let fut = make(cx);
        let (alive_tx, alive) = watch::channel(());
        let task = tokio::spawn(async move {
            let _alive = alive_tx;
            let out = fut.await;
            with_state(&g, |st| st.finish(id, Arc::new(out)));
        });
        if let Some(e) = st.entries.get_mut(&id) {
            e.abort = Some(Task {
                abort: task.abort_handle(),
                alive,
            });
        }
        Dep {
            rx,
            edge: EdgeGuard {
                graph: Arc::clone(graph),
                parent,
                child: Some(id),
            },
        }
    })
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;
    use crate::pool::{Priority, Ticket, TokenPool};

    /// A cancelled node whose task is being polled on another thread when
    /// it is aborted keeps running until its next yield. A slot hold let
    /// go of meanwhile must stay taken until that task has stopped, or the
    /// task could still be admitted into the slot and start its build
    /// (the "only x1 fails" race behind concern 245, Decision 38).
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_hold_outlives_the_cancelled_tasks() {
        let graph = Arc::new(Graph::default());
        let (events, _rx) = mpsc::unbounded_channel();
        let r: RequestId = 1;
        graph
            .state
            .lock()
            .requests
            .insert(r, ReqInfo::new(RequestOptions::default(), events));
        let pool = TokenPool::new(1, 1);
        let grant = pool.acquire(Ticket::new(), Priority::Interactive, 0).await;
        let (grant, latch) = grant.latched();
        // The failed build's executor dropped its grant: parked.
        drop(grant);
        assert_eq!(pool.in_use().0, 1);

        let (entered_tx, entered_rx) = std::sync::mpsc::channel::<()>();
        let (go_tx, go_rx) = std::sync::mpsc::channel::<()>();
        let (seen_tx, seen_rx) = std::sync::mpsc::channel::<u32>();
        let p = pool.clone();
        let key = NodeKey::Build {
            drv_path: StorePath::from_base_name("g1w7hy3qg1w7hy3qg1w7hy3qg1w7hy3q-x2").unwrap(),
            mode: BuildMode::Normal,
        };
        let dep = depend(
            &graph,
            Parent::Request(r),
            key,
            None,
            Box::new(move |_cx| {
                Box::pin(async move {
                    // Mid-poll on a worker thread while it is cancelled.
                    entered_tx.send(()).unwrap();
                    go_rx.recv().unwrap();
                    // What a waiting build would find now.
                    seen_tx.send(p.in_use().0).unwrap();
                    futures::future::pending::<Outcome>().await
                })
            }),
        );
        tokio::task::spawn_blocking(move || entered_rx.recv().unwrap())
            .await
            .unwrap();
        graph
            .state
            .lock()
            .requests
            .get_mut(&r)
            .unwrap()
            .holds
            .kept
            .push(Arc::new(latch));
        // The request detaches the target (aborting its task), then lets go
        // of its holds.
        drop(dep);
        with_state(&graph, |st| st.joined(r));
        go_tx.send(()).unwrap();
        let seen = tokio::task::spawn_blocking(move || seen_rx.recv().unwrap())
            .await
            .unwrap();
        assert_eq!(seen, 1, "the slot was freed while a cancelled task ran");
        // Once the task has stopped, the slot is free.
        for _ in 0..1000 {
            if pool.in_use() == (0, 0) {
                return;
            }
            tokio::time::sleep(std::time::Duration::from_millis(1)).await;
        }
        panic!("the slot is still held: {:?}", pool.in_use());
    }
}
