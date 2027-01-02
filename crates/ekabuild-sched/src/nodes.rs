//! The goals: what each node does once created (`graph` handles sharing
//! and cancellation). Upstream references are to
//! `nix:src/libstore/build/` at 2.37.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::Arc;

use ekabuild_core::derivation::options::DerivationOptions;
use ekabuild_core::derivation::resolution::{should_resolve, try_resolve, unresolve};
use ekabuild_core::derivation::{
    BasicDerivation, Derivation, DerivationOutput, ExperimentalFeature,
};
use ekabuild_core::{
    BuildFailure, BuildFailureStatus, BuildOutcome, BuildResult, BuildSuccess, BuildSuccessStatus,
    ContentAddress, ContentAddressMethod, DrvOutput, OutputsSpec, SingleDerivedPath, StorePath,
    UnkeyedRealisation,
};
use futures::StreamExt;
use futures::stream::FuturesUnordered;

use crate::executor::{
    BuildEvent, BuildJob, BuiltOutputs, EventSink, JobShape, Lost, LostAt, Rejection, RunFailure,
    TrustClass,
};
use crate::graph::{self, Dep, NodeCx, NodeKey, Outcome, Parent, Policy, Profile, Shared};
use crate::locks::LockKey;
use crate::monitor::{self, Monitored, Tail};
use crate::place::hedge::{self, HedgeEnd, HedgeEvent, HedgeSlot, Speculative};
use crate::place::{
    BuildRecord, Estimate, Estimates, HistoryKey, HistoryRows, PathMeta, PlaceJob, estimate,
    memory_estimate, speed_reference,
};
use crate::store::{SubstOutcome, SubstRef};
use crate::{BuildMode, Inner, RequestResult, RootGuard, Target, msg};

// ---------------------------------------------------------------------
// Results

fn success(status: BuildSuccessStatus, built_outputs: BuiltOutputs) -> BuildResult {
    BuildResult {
        outcome: BuildOutcome::Success(BuildSuccess {
            status,
            built_outputs,
        }),
        timings: Default::default(),
    }
}

fn failure(status: BuildFailureStatus, msg: impl Into<String>) -> BuildResult {
    BuildResult::failure(status, msg)
}

fn is_failure(r: &BuildResult) -> bool {
    matches!(r.outcome, BuildOutcome::Failure(_))
}

/// A failure that stops siblings without `keep-going`: anything but a mere
/// lack of substituters, and errors (`goal.cc:172-218`).
fn stops(o: &Outcome) -> bool {
    match o {
        Err(_) => true,
        Ok(r) => {
            matches!(&r.outcome, BuildOutcome::Failure(f) if f.status != BuildFailureStatus::NoSubstituters)
        }
    }
}

/// The node is being cancelled (a dependency was cancelled, which only
/// happens when nobody wants this node either). The value is never seen.
fn cancelled() -> Outcome {
    Err("cancelled".to_owned())
}

fn priority(s: BuildSuccessStatus) -> u8 {
    match s {
        BuildSuccessStatus::Built => 0,
        BuildSuccessStatus::Substituted => 1,
        BuildSuccessStatus::AlreadyValid => 2,
        BuildSuccessStatus::ResolvesToAlreadyValid => 3,
    }
}

// ---------------------------------------------------------------------
// Joining

/// The results of waiting for several dependencies (`Goal::await`).
struct Joined {
    /// Per dependency; `None` if it was cancelled before finishing.
    results: Vec<Option<Shared>>,
    /// The first `Error` in completion order, re-thrown by the waiter.
    error: Option<String>,
}

impl Joined {
    /// `nrFailed`: dependencies that finished with a failure.
    fn nr_failed(&self) -> usize {
        self.results
            .iter()
            .flatten()
            .filter(|r| matches!(&***r, Ok(r) if is_failure(r)))
            .count()
    }
}

/// `Goal::join`: wait for all `deps`; without `keep_going`, stop at the
/// first failure that is not `NoSubstituters` and drop the rest (they are
/// cancelled if nothing else wants them). Results of dependencies that
/// had already finished are kept, except other stopping failures: upstream
/// handles one finished goal at a time and stops at the first failure, so
/// a sibling that failed at the same moment counts as cancelled (with
/// `-j1`-like expectations such as `build.sh`'s "only x1 fails").
async fn join(deps: Vec<Dep>, keep_going: bool) -> Joined {
    let mut results: Vec<Option<Shared>> = vec![None; deps.len()];
    let mut error = None;
    let mut stopped = false;
    {
        let mut pending: FuturesUnordered<_> = deps
            .iter()
            .enumerate()
            .map(|(i, d)| {
                let mut rx = d.receiver();
                async move { (i, graph::wait_rx(&mut rx).await) }
            })
            .collect();
        while let Some((i, r)) = pending.next().await {
            let stop = r.as_deref().is_some_and(stops);
            if let Some(o) = &r
                && let Err(e) = &**o
            {
                error.get_or_insert_with(|| e.clone());
            }
            results[i] = r;
            if stop && !keep_going {
                stopped = true;
                break;
            }
            if stop {
                // `keep-going`: a failed build's slot is not held for us.
                deps[i].consumed();
            }
        }
    }
    for (i, d) in deps.iter().enumerate() {
        if results[i].is_none() {
            results[i] = d.peek().filter(|r| !(stopped && stops(r)));
        }
    }
    drop(deps);
    Joined { results, error }
}

/// Bound on the derivations [`drv_distance`] reads.
const DISTANCE_SCAN: usize = 4096;

/// `Worker::run` over a request's top-level goals without `keep-going`
/// (`Goal::join`, `nix:src/libstore/build/goal.cc:172-218`): the first top
/// goal to fail cancels the others, and a cancelled goal has no result
/// (`nix:src/libstore/build/entry-points.cc:105-115`), so the client
/// reports only that failure (`build.sh`'s `cancelled-builds` check).
///
/// Which goal fails first is not a matter of timing upstream: one thread
/// runs every goal, and a failure reaches the waiters of a goal one
/// posted completion per hop (`Goal::finish`), so of the top goals that a
/// failure dooms, the one with the fewest hops to it fails first and
/// cancels the rest at once, while their own failures are still under
/// way. Asking for `fast-fail` and `depends-on-fail` (which needs it), the
/// top goal of `fast-fail` always fails first and `depends-on-fail` is
/// cancelled. Here nodes are tasks on a multi-threaded runtime, and the
/// node of `depends-on-fail` may finish first (concern 244). So when the
/// first failure is a dependency failure, the request also waits for the
/// unfinished top goals that are closer, in derivation edges, to a
/// derivation whose goal failed of its own accord (a root, from
/// [`graph::GraphState::failed_roots`]); the failure of the closest one
/// (ties: the earlier target) is the one upstream reports. Those goals
/// are already failing, without `keep-going`, so the wait is short. Only
/// this request's view changes: shared nodes are left alone.
async fn join_targets(
    inner: &Arc<Inner>,
    request: graph::RequestId,
    deps: Vec<Dep>,
    drvs: &[Option<StorePath>],
) -> Joined {
    let n = deps.len();
    let mut results: Vec<Option<Shared>> = vec![None; n];
    let mut done = vec![false; n];
    // The failure to report, with its distance to a root (`usize::MAX`
    // when it is not a dependency failure, or the distance is unknown,
    // and so nothing else is waited for).
    let mut first: Option<(usize, usize)> = None;
    // Unfinished goals that would fail before it: (index, distance).
    let mut closer: Vec<(usize, usize)> = Vec::new();
    {
        let mut pending: FuturesUnordered<_> = deps
            .iter()
            .enumerate()
            .map(|(i, d)| {
                let mut rx = d.receiver();
                async move { (i, graph::wait_rx(&mut rx).await) }
            })
            .collect();
        while let Some((i, r)) = pending.next().await {
            done[i] = true;
            let stop = r.as_deref().is_some_and(stops);
            results[i] = r;
            match first {
                Some((f, fd)) => {
                    let Some(pos) = closer.iter().position(|(j, _)| *j == i) else {
                        continue;
                    };
                    let (_, d) = closer.swap_remove(pos);
                    if stop && (d, i) < (fd, f) {
                        first = Some((i, d));
                        closer.retain(|&(j, dj)| (dj, j) < (d, i));
                    }
                }
                None if stop => {
                    let dependency_failed = matches!(
                        results[i].as_deref(),
                        Some(Ok(BuildResult {
                            outcome: BuildOutcome::Failure(f),
                            ..
                        })) if f.status == BuildFailureStatus::DependencyFailed
                    );
                    let mut fd = usize::MAX;
                    if dependency_failed
                        && done.iter().any(|d| !d)
                        && let Some(drv) = &drvs[i]
                    {
                        let roots = inner.graph.state.lock().failed_roots(request);
                        if let Some(d) = drv_distance(inner, drv, &roots, usize::MAX).await {
                            fd = d;
                            for (j, dj) in drvs.iter().enumerate() {
                                if done[j] {
                                    continue;
                                }
                                let Some(dj) = dj else { continue };
                                // Closer, or as close and an earlier target.
                                let max = match (j < i, d) {
                                    (true, d) => d,
                                    (false, 0) => continue,
                                    (false, d) => d - 1,
                                };
                                if let Some(dist) = drv_distance(inner, dj, &roots, max).await {
                                    closer.push((j, dist));
                                }
                            }
                        }
                    }
                    first = Some((i, fd));
                }
                None => {}
            }
            if first.is_some() && closer.is_empty() {
                break;
            }
        }
    }
    let winner = first.map(|(i, _)| i);
    for (i, d) in deps.iter().enumerate() {
        if Some(i) == winner {
            continue;
        }
        if !done[i] {
            results[i] = d.peek();
        }
        if winner.is_some() && results[i].as_deref().is_some_and(stops) {
            results[i] = None;
        }
    }
    drop(deps);
    let error = winner
        .and_then(|i| results[i].as_deref())
        .and_then(|o| o.as_ref().err().cloned());
    Joined { results, error }
}

/// The fewest input-derivation edges from `from` to one of `roots`, if at
/// most `max` (reading at most [`DISTANCE_SCAN`] derivations).
async fn drv_distance(
    inner: &Inner,
    from: &StorePath,
    roots: &BTreeSet<StorePath>,
    max: usize,
) -> Option<usize> {
    if roots.is_empty() {
        return None;
    }
    let mut seen: BTreeSet<StorePath> = BTreeSet::from([from.clone()]);
    let mut level = vec![from.clone()];
    let mut depth = 0;
    while !level.is_empty() {
        if level.iter().any(|d| roots.contains(d)) {
            return Some(depth);
        }
        if depth >= max {
            return None;
        }
        let mut next = Vec::new();
        for d in &level {
            if seen.len() >= DISTANCE_SCAN {
                return None;
            }
            let Ok(drv) = inner.store.read_derivation(d).await else {
                continue;
            };
            for i in drv.inputs.drvs.keys() {
                if seen.insert(i.clone()) {
                    next.push(i.clone());
                }
            }
        }
        level = next;
        depth += 1;
    }
    None
}

// ---------------------------------------------------------------------
// Creating nodes

/// A `StoreObjectSubstitutionGoal` for `path`. Like upstream's
/// `makeStoreObjectSubstitutionGoal`, the node is keyed by the path (and
/// repair and substituters), not `ca`: the first request's `ca` serves all.
fn path_dep(
    inner: &Arc<Inner>,
    parent: Parent,
    path: StorePath,
    repair: bool,
    subst: Option<SubstRef>,
    ca: Option<ContentAddress>,
) -> Dep {
    let key = NodeKey::Path {
        path: path.clone(),
        repair,
        subst: subst.clone(),
    };
    let i = Arc::clone(inner);
    graph::depend(
        &inner.graph,
        parent,
        key,
        None,
        Box::new(move |cx| Box::pin(path_node(i, cx, path, repair, subst, ca))),
    )
}

fn goal_dep(
    inner: &Arc<Inner>,
    parent: Parent,
    drv: SingleDerivedPath,
    outputs: OutputsSpec,
    profile: Profile,
) -> Dep {
    let key = NodeKey::Goal {
        drv: drv.clone(),
        outputs: outputs.clone(),
        profile: profile.clone(),
    };
    let i = Arc::clone(inner);
    graph::depend(
        &inner.graph,
        parent,
        key,
        None,
        Box::new(move |cx| Box::pin(goal_node(i, cx, drv, outputs, profile))),
    )
}

fn inline_dep(
    inner: &Arc<Inner>,
    parent: Parent,
    drv_path: StorePath,
    drv: Arc<Derivation>,
    profile: Profile,
) -> Dep {
    let key = NodeKey::Inline {
        drv_path: drv_path.clone(),
        profile: profile.clone(),
    };
    let i = Arc::clone(inner);
    graph::depend(
        &inner.graph,
        parent,
        key,
        None,
        Box::new(move |cx| {
            Box::pin(async move {
                fan_out(&i, &cx, drv_path, drv, OutputsSpec::All, &profile, true).await
            })
        }),
    )
}

#[allow(clippy::too_many_arguments)]
fn output_dep(
    inner: &Arc<Inner>,
    parent: Parent,
    drv_path: StorePath,
    drv: Arc<Derivation>,
    output: String,
    profile: Profile,
    inline: bool,
    store_drv: bool,
    origins: Arc<Origins>,
) -> Dep {
    let key = NodeKey::Output {
        drv_path: drv_path.clone(),
        output: output.clone(),
        profile: profile.clone(),
        inline,
    };
    let i = Arc::clone(inner);
    graph::depend(
        &inner.graph,
        parent,
        key,
        None,
        Box::new(move |cx| {
            Box::pin(output_node(
                i, cx, drv_path, drv, output, profile, store_drv, origins,
            ))
        }),
    )
}

fn build_dep(
    inner: &Arc<Inner>,
    parent: Parent,
    drv_path: StorePath,
    drv: Arc<BasicDerivation>,
    options: Arc<DerivationOptions<StorePath>>,
    mode: BuildMode,
) -> Dep {
    let key = NodeKey::Build {
        drv_path: drv_path.clone(),
        mode,
    };
    let i = Arc::clone(inner);
    let shown = drv_path.clone();
    graph::depend(
        &inner.graph,
        parent,
        key,
        Some(shown),
        Box::new(move |cx| Box::pin(build_node(i, cx, drv_path, drv, options, mode))),
    )
}

fn trace_entry_dep(
    inner: &Arc<Inner>,
    parent: Parent,
    id: DrvOutput,
    subst: Option<SubstRef>,
) -> Dep {
    let key = NodeKey::TraceEntry {
        id: id.clone(),
        subst: subst.clone(),
    };
    let i = Arc::clone(inner);
    graph::depend(
        &inner.graph,
        parent,
        key,
        None,
        Box::new(move |cx| Box::pin(trace_entry_node(i, cx, id, subst))),
    )
}

fn trace_dep(
    inner: &Arc<Inner>,
    parent: Parent,
    drv_path: StorePath,
    output: String,
    profile: Profile,
) -> Dep {
    let profile = profile.normal();
    let key = NodeKey::Trace {
        drv_path: drv_path.clone(),
        output: output.clone(),
        profile: profile.clone(),
    };
    let i = Arc::clone(inner);
    graph::depend(
        &inner.graph,
        parent,
        key,
        None,
        Box::new(move |cx| Box::pin(trace_node(i, cx, drv_path, output, profile))),
    )
}

// ---------------------------------------------------------------------
// Requests

/// Realise a request's targets (`Worker::run` over the top goals): the
/// same goal once, however often requested, reported for each request.
pub(crate) async fn run_targets(
    inner: &Arc<Inner>,
    parent: Parent,
    profile: &Profile,
    targets: &[Target],
) -> RequestResult {
    let mut keys: Vec<String> = Vec::new();
    let mut index = Vec::with_capacity(targets.len());
    let mut deps = Vec::new();
    let mut inline = Vec::new();
    // Per key: a result known without a node (`already_valid`).
    let mut ready: Vec<Option<BuildResult>> = Vec::new();
    // Per node: the derivation the target builds, if any.
    let mut drvs: Vec<Option<StorePath>> = Vec::new();
    let sd = inner.store_dir();
    for t in targets {
        let k = match t {
            Target::Path(p) => format!("p:{}", p.render_with(sd)),
            Target::Derivation { drv_path, .. } => format!("d:{}", sd.display(drv_path)),
        };
        if let Some(i) = keys.iter().position(|x| *x == k) {
            index.push(i);
            continue;
        }
        index.push(keys.len());
        keys.push(k);
        if profile.mode == BuildMode::Normal
            && let Target::Path(ekabuild_core::DerivedPath::Built {
                drv_path: SingleDerivedPath::Opaque(p),
                outputs,
            }) = t
            && let Some(r) = already_valid(inner, p, outputs).await?
        {
            inline.push(false);
            ready.push(Some(r));
            continue;
        }
        ready.push(None);
        drvs.push(match t {
            Target::Path(ekabuild_core::DerivedPath::Built {
                drv_path: SingleDerivedPath::Opaque(p),
                ..
            })
            | Target::Derivation { drv_path: p, .. } => Some(p.clone()),
            _ => None,
        });
        let dep = match t {
            Target::Path(ekabuild_core::DerivedPath::Opaque(p)) => {
                inline.push(false);
                path_dep(
                    inner,
                    parent,
                    p.clone(),
                    profile.mode == BuildMode::Repair,
                    profile.subst.clone(),
                    None,
                )
            }
            Target::Path(ekabuild_core::DerivedPath::Built { drv_path, outputs }) => {
                inline.push(false);
                goal_dep(
                    inner,
                    parent,
                    drv_path.clone(),
                    outputs.clone(),
                    profile.clone(),
                )
            }
            Target::Derivation { drv_path, drv } => {
                inline.push(true);
                inline_dep(
                    inner,
                    parent,
                    drv_path.clone(),
                    Arc::new(unresolve(drv)),
                    profile.clone(),
                )
            }
        };
        deps.push(dep);
    }
    let joined = match parent {
        Parent::Request(r) if !profile.keep_going => join_targets(inner, r, deps, &drvs).await,
        _ => join(deps, profile.keep_going).await,
    };
    // The targets no longer wanted are detached: a failed build's slot
    // may go to the next build in line (concern 245).
    if let Parent::Request(r) = parent {
        graph::with_state(&inner.graph, |st| st.joined(r));
    }
    let mut out = Vec::with_capacity(targets.len());
    let mut error = None;
    let mut from_nodes = joined.results.into_iter();
    let merged: Vec<Option<Shared>> = ready
        .into_iter()
        .map(|r| match r {
            Some(r) => Some(Arc::new(Ok(r))),
            None => from_nodes.next().flatten(),
        })
        .collect();
    let results: Vec<Option<BuildResult>> = merged
        .iter()
        .zip(&inline)
        .map(|(r, inline)| match r.as_deref() {
            None => None,
            Some(Ok(r)) => Some(r.clone()),
            // `Worker::buildDerivation` turns errors into results.
            Some(Err(e)) if *inline => Some(failure(BuildFailureStatus::MiscFailure, e.clone())),
            Some(Err(e)) => {
                error.get_or_insert_with(|| e.clone());
                None
            }
        })
        .collect();
    if let Some(e) = error {
        return Err(e);
    }
    let mut results = results;
    if !inner.executors.holders().is_empty() {
        // Home demand (a): a request's targets are valid at home when it
        // returns (`docs/m5-design.md` §4.2).
        for (r, t) in results.iter_mut().zip(targets_by_key(targets, &index)) {
            let Some(res) = r else { continue };
            let BuildOutcome::Success(s) = &res.outcome else {
                continue;
            };
            let paths: Vec<StorePath> = match t {
                Target::Path(ekabuild_core::DerivedPath::Opaque(p)) => vec![p.clone()],
                _ => s
                    .built_outputs
                    .values()
                    .map(|o| o.out_path.clone())
                    .collect(),
            };
            if let Some(f) = ensure_home(inner, parent, &paths, None).await? {
                *r = Some(f);
            }
        }
    }
    for i in index {
        out.push(results[i].clone());
    }
    Ok(out)
}

/// A request's target `drv^outputs` whose wanted outputs are all valid
/// here: `AlreadyValid`, without a node (`None`: let the goal decide).
///
/// Upstream's goals belong to one client's `Worker`, and each starts with
/// `checkPathValidity` (`derivation-goal.cc`), so a client asking for a
/// derivation whose outputs another client's build has just registered is
/// done at once. Here goal nodes are shared between requests, and a request
/// that joined the other build's unfinished node would wait for all of it,
/// including its `post-build-hook`. A hook that asks the daemon for its own
/// `$DRV_PATH^*` (as upstream's `post-hook.sh` does with `nix copy`) then
/// waited for itself: a deadlock (concern 236). The outputs are registered
/// before the hook runs, so this check answers the hook. Valid at home
/// only (a remote holder still goes through the goal), and as the output
/// node would answer, including recording a valid output's build-trace
/// entry under `ca-derivations`.
async fn already_valid(
    inner: &Inner,
    drv_path: &StorePath,
    outputs: &OutputsSpec,
) -> Result<Option<BuildResult>, String> {
    if !inner.store.is_valid(drv_path).await? {
        return Ok(None);
    }
    let drv = inner.store.read_derivation(drv_path).await?;
    if drv.drv_type().map_or(true, |t| t.is_impure()) {
        return Ok(None);
    }
    let names: BTreeSet<String> = match outputs {
        OutputsSpec::All => drv.outputs.keys().cloned().collect(),
        OutputsSpec::Names(n) => n.clone(),
    };
    if names.is_empty() {
        return Ok(None);
    }
    let mut built = BTreeMap::new();
    for o in &names {
        let Some(p) = output_path(inner, drv_path, &drv, o).await? else {
            return Ok(None);
        };
        if !inner.store.is_valid(&p).await? {
            return Ok(None);
        }
        built.insert(o.clone(), p);
    }
    if inner.config.xp.ca_derivations {
        for (o, p) in &built {
            let id = DrvOutput {
                drv_path: drv_path.clone(),
                output_name: o.clone(),
            };
            inner.store.register_trace_entry(&id, p).await?;
        }
    }
    Ok(Some(success(
        BuildSuccessStatus::AlreadyValid,
        built
            .into_iter()
            .map(|(o, p)| (o, UnkeyedRealisation::new(p)))
            .collect(),
    )))
}

/// The first target of each distinct key, in key order.
fn targets_by_key<'a>(targets: &'a [Target], index: &[usize]) -> Vec<&'a Target> {
    let mut firsts: Vec<Option<&Target>> = vec![None; index.iter().max().map_or(0, |m| m + 1)];
    for (t, &i) in targets.iter().zip(index) {
        if firsts[i].is_none() {
            firsts[i] = Some(t);
        }
    }
    firsts.into_iter().flatten().collect()
}

/// The profile of a `Rebuild`: build the lost output again, without
/// substitution.
fn rebuild_profile() -> Profile {
    Profile {
        mode: BuildMode::Normal,
        keep_going: false,
        fallback: false,
        use_substitutes: false,
        subst: None,
    }
}

/// Copy `paths` (and their remote-only references) home. When no holder
/// can deliver a path, its producer is rebuilt (the `Rebuild`
/// transition), up to `max_lost_retries` times; then the result is
/// `TransientFailure`. `Ok(None)` when the paths are home.
async fn ensure_home(
    inner: &Arc<Inner>,
    parent: Parent,
    paths: &[StorePath],
    drv_path: Option<&StorePath>,
) -> Result<Option<BuildResult>, String> {
    let sd = inner.store_dir();
    // References of the remote outputs whose substitution was deferred
    // (`remote-defer-substitution`) must be valid at home first.
    let deferred = deferred_closure(inner, paths).await?;
    if !deferred.is_empty()
        && let Err(n) = obtain_deferred(inner, parent, &deferred).await?
    {
        let shown = drv_path.or(paths.first());
        return Ok(Some(failure(
            BuildFailureStatus::DependencyFailed,
            format!(
                "{n} deferred inputs{} could not be substituted at home",
                shown.map_or_else(String::new, |d| format!(" of '{}'", msg::m(sd.display(d))))
            ),
        )));
    }
    let mut attempts = 0;
    loop {
        let lost = match inner.executors.materialise(&inner.store, paths).await {
            Ok(()) => return Ok(None),
            Err(crate::place::MaterialiseError::Error(e)) => return Err(e),
            Err(crate::place::MaterialiseError::Rejected(why)) => {
                return Ok(Some(failure(BuildFailureStatus::MiscFailure, why)));
            }
            Err(crate::place::MaterialiseError::Lost(lost)) => lost,
        };
        attempts += 1;
        let what = lost
            .iter()
            .map(|(p, _)| format!("'{}'", sd.display(p)))
            .collect::<Vec<_>>()
            .join(", ");
        let reason = format!("no remote holder of {what} is reachable");
        let fail = |reason: &str| {
            let shown = drv_path.or(lost.first().map(|(p, _)| p));
            Some(failure(
                BuildFailureStatus::TransientFailure,
                shown.map_or_else(|| reason.to_owned(), |d| msg::lost(sd, d, reason)),
            ))
        };
        if attempts > inner.config.max_lost_retries || lost.iter().any(|(_, o)| o.is_none()) {
            return Ok(fail(&reason));
        }
        let mut deps = Vec::new();
        for (p, o) in &lost {
            let Some(o) = o else { continue };
            graph::with_state(&inner.graph, |st| st.reopen(&o.drv_path, p));
            deps.push(goal_dep(
                inner,
                parent,
                SingleDerivedPath::Opaque(o.drv_path.clone()),
                OutputsSpec::names([o.output_name.clone()]),
                rebuild_profile(),
            ));
        }
        let j = join(deps, false).await;
        if let Some(e) = j.error {
            return Err(e);
        }
        if j.nr_failed() != 0 || j.results.iter().any(Option::is_none) {
            return Ok(fail(&format!("{reason}, and rebuilding failed")));
        }
    }
}

// ---------------------------------------------------------------------
// Store helpers

/// Valid at home, or (outside repair) valid on a remote holder
/// (`AvailableRemote`, Decision 8): fetched home only on home demand.
async fn valid(inner: &Inner, path: &StorePath, repair: bool) -> Result<bool, String> {
    if !inner.store.is_valid(path).await? {
        return Ok(!repair && inner.executors.holders().holds(path));
    }
    if repair {
        return inner.store.contents_good(path).await;
    }
    Ok(true)
}

/// Valid at home or on a remote holder.
async fn available(inner: &Inner, path: &StorePath) -> Result<bool, String> {
    Ok(inner.store.is_valid(path).await? || inner.executors.holders().holds(path))
}

/// The path of `output`: static, or from the local build trace whether or
/// not it is valid (`DerivationGoal::checkPathValidity`).
async fn output_path<I>(
    inner: &Inner,
    drv_path: &StorePath,
    drv: &Derivation<I>,
    output: &str,
) -> Result<Option<StorePath>, String> {
    let Some(o) = drv.outputs.get(output) else {
        return Ok(None);
    };
    if let Some(p) = o
        .path(inner.store_dir(), &drv.name, output)
        .map_err(|e| e.to_string())?
    {
        return Ok(Some(p));
    }
    if inner.config.xp.ca_derivations {
        return inner.store.trace_entry(drv_path, output).await;
    }
    Ok(None)
}

/// Like [`output_path`], but a build-trace entry only counts if its path
/// is valid (what a build may treat as already there).
async fn valid_output_path<I>(
    inner: &Inner,
    drv_path: &StorePath,
    drv: &Derivation<I>,
    output: &str,
) -> Result<Option<StorePath>, String> {
    let Some(o) = drv.outputs.get(output) else {
        return Ok(None);
    };
    if let Some(p) = o
        .path(inner.store_dir(), &drv.name, output)
        .map_err(|e| e.to_string())?
    {
        return Ok(Some(p));
    }
    if inner.config.xp.ca_derivations {
        return inner.store.realisation(drv_path, output).await;
    }
    Ok(None)
}

/// `getDerivationCA` (`nix:src/libstore/misc.cc:79-87`): the content
/// address of a fixed-output derivation's `out`.
fn derivation_ca<I>(drv: &Derivation<I>) -> Option<ContentAddress> {
    match drv.outputs.get("out")? {
        DerivationOutput::CaFixed { ca } => Some(ca.clone()),
        _ => None,
    }
}

/// Statically known output paths, for messages (`showKnownOutputs`).
fn known_outputs<I>(inner: &Inner, drv: &Derivation<I>) -> BTreeSet<StorePath> {
    drv.outputs_and_opt_paths(inner.store_dir())
        .map(|m| m.into_values().filter_map(|(_, p)| p).collect())
        .unwrap_or_default()
}

/// `DerivationGoal::repairClosure` (`derivation-goal.cc:384-470`): our
/// output is good; repair the other paths of its closure that are
/// corrupted or missing, by rebuilding the derivation (of the input
/// closure) that produced each, once, all outputs, in repair mode, or else
/// by a repairing substitution.
async fn repair_closure(
    inner: &Arc<Inner>,
    cx: &NodeCx,
    drv_path: &StorePath,
    drv: &Derivation,
    path: &StorePath,
    profile: &Profile,
) -> Result<(), String> {
    let sd = inner.store_dir();
    let mut own: Vec<StorePath> = known_outputs(inner, drv).into_iter().collect();
    own.push(path.clone());
    let bad = inner.store.closure_to_repair(drv_path, path, own).await?;
    if bad.is_empty() {
        return Ok(());
    }
    let me = Parent::Node(cx.id);
    let mut deps = Vec::new();
    let mut rebuild = BTreeSet::new();
    for (p, deriver) in bad {
        cx.error(&format!(
            "found corrupted or missing path '{}' in the output closure of '{}'",
            sd.display(&p),
            sd.display(drv_path)
        ));
        match deriver {
            Some(d) => {
                rebuild.insert(d);
            }
            None => deps.push(path_dep(inner, me, p, true, profile.subst.clone(), None)),
        }
    }
    for d in rebuild {
        deps.push(goal_dep(
            inner,
            me,
            SingleDerivedPath::Opaque(d),
            OutputsSpec::All,
            profile.clone(),
        ));
    }
    let joined = join(deps, profile.keep_going).await;
    if let Some(e) = joined.error {
        return Err(e);
    }
    if joined.nr_failed() > 0 || joined.results.iter().any(Option::is_none) {
        return Err(format!(
            "some paths in the output closure of derivation '{}' could not be repaired",
            sd.display(drv_path)
        ));
    }
    Ok(())
}

// ---------------------------------------------------------------------
// Path node

/// `StoreObjectSubstitutionGoal` (`store-object-substitution-goal.cc`).
async fn path_node(
    inner: Arc<Inner>,
    _cx: NodeCx,
    path: StorePath,
    repair: bool,
    subst: Option<SubstRef>,
    ca: Option<ContentAddress>,
) -> Outcome {
    let _root = inner.root(&path).await;
    if !repair && available(&inner, &path).await? {
        return Ok(success(BuildSuccessStatus::AlreadyValid, BTreeMap::new()));
    }
    let Some(s) = subst else {
        return Ok(failure(
            BuildFailureStatus::NoSubstituters,
            msg::no_substituters(inner.store_dir(), &path),
        ));
    };
    let _permit = match &inner.subst_jobs {
        Some(sem) => Some(sem.acquire().await.map_err(|e| e.to_string())?),
        None => None,
    };
    Ok(match s.0.substitute(&path, repair, ca.as_ref()).await {
        Ok(SubstOutcome::AlreadyValid) => {
            success(BuildSuccessStatus::AlreadyValid, BTreeMap::new())
        }
        Ok(SubstOutcome::Substituted) => success(BuildSuccessStatus::Substituted, BTreeMap::new()),
        Err(f) => failure(f.status, f.msg),
    })
}

// ---------------------------------------------------------------------
// Goal (trampoline) node

/// `DerivationTrampolineGoal` (`derivation-trampoline-goal.cc:60-237`).
async fn goal_node(
    inner: Arc<Inner>,
    cx: NodeCx,
    drv: SingleDerivedPath,
    outputs: OutputsSpec,
    profile: Profile,
) -> Outcome {
    let sd = inner.store_dir();
    let me = Parent::Node(cx.id);
    let shown = drv.render_with(sd);
    let obtain_failed = || {
        Ok(failure(
            BuildFailureStatus::DependencyFailed,
            msg::obtain_failed(&shown),
        ))
    };
    let drv_path = match &drv {
        SingleDerivedPath::Opaque(p) => {
            if !inner.store.is_valid(p).await? {
                let mut d = path_dep(&inner, me, p.clone(), false, profile.subst.clone(), None);
                match d.wait().await.as_deref() {
                    None => return cancelled(),
                    Some(Err(e)) => return Err(e.clone()),
                    Some(Ok(r)) if is_failure(r) => return obtain_failed(),
                    Some(Ok(_)) => {}
                }
            }
            p.clone()
        }
        SingleDerivedPath::Built {
            drv_path: inner_drv,
            output,
        } => {
            inner
                .config
                .xp
                .require(ExperimentalFeature::DynamicDerivations, None)
                .map_err(|e| e.to_string())?;
            let mut d = goal_dep(
                &inner,
                me,
                (**inner_drv).clone(),
                OutputsSpec::names([output.clone()]),
                profile.normal(),
            );
            match d.wait().await.as_deref() {
                None => return cancelled(),
                Some(Err(e)) => return Err(e.clone()),
                Some(Ok(r)) => match &r.outcome {
                    BuildOutcome::Failure(_) => return obtain_failed(),
                    BuildOutcome::Success(s) => match s.built_outputs.get(output) {
                        Some(real) => real.out_path.clone(),
                        None => return Err(format!("output '{output}' of '{shown}' is unknown")),
                    },
                },
            }
        }
    };
    let _root = inner.root(&drv_path).await;
    let parsed = inner.store.read_derivation(&drv_path).await?;
    fan_out(
        &inner,
        &cx,
        drv_path,
        Arc::new(parsed),
        outputs,
        &profile,
        false,
    )
    .await
}

/// `DerivationTrampolineGoal::haveDerivation`: one output node per wanted
/// output; aggregate.
async fn fan_out(
    inner: &Arc<Inner>,
    cx: &NodeCx,
    drv_path: StorePath,
    drv: Arc<Derivation>,
    outputs: OutputsSpec,
    profile: &Profile,
    inline: bool,
) -> Outcome {
    let me = Parent::Node(cx.id);
    let names: BTreeSet<String> = match outputs {
        OutputsSpec::All => drv.outputs.keys().cloned().collect(),
        OutputsSpec::Names(n) => n,
    };
    if names.is_empty() {
        return Err(format!(
            "derivation '{}' has no wanted outputs",
            msg::m(inner.store_dir().display(&drv_path))
        ));
    }
    let deps: Vec<Dep> = names
        .iter()
        .map(|o| {
            output_dep(
                inner,
                me,
                drv_path.clone(),
                Arc::clone(&drv),
                o.clone(),
                profile.clone(),
                inline,
                false,
                Arc::new(Origins::new()),
            )
        })
        .collect();
    let j = join(deps, profile.keep_going).await;
    if let Some(e) = j.error {
        return Err(e);
    }
    // Report the first failing output (in output order) with its stats.
    for r in j.results.iter().flatten() {
        if let Ok(r) = &**r
            && is_failure(r)
        {
            return Ok(r.clone());
        }
    }
    let mut ok: Vec<&BuildResult> = Vec::new();
    for r in &j.results {
        match r.as_deref() {
            Some(Ok(r)) => ok.push(r),
            _ => return cancelled(),
        }
    }
    let mut built = BTreeMap::new();
    let mut status = BuildSuccessStatus::ResolvesToAlreadyValid;
    for r in &ok {
        if let BuildOutcome::Success(s) = &r.outcome {
            built.extend(s.built_outputs.clone());
            if priority(s.status) < priority(status) {
                status = s.status;
            }
        }
    }
    // The statistics of the output that was built the most (the first
    // such, as `std::ranges::max_element`).
    let mut most = ok[0];
    for r in &ok[1..] {
        if r.timings.times_built > most.timings.times_built {
            most = r;
        }
    }
    let mut res = (*most).clone();
    res.outcome = BuildOutcome::Success(BuildSuccess {
        status,
        built_outputs: built,
    });
    Ok(res)
}

// ---------------------------------------------------------------------
// Output node

/// `DerivationGoal` (`derivation-goal.cc:46-382`). `input_origins`: for a
/// resolved derivation, where its inputs came from (`inputOrigins`).
#[allow(clippy::too_many_arguments)]
async fn output_node(
    inner: Arc<Inner>,
    cx: NodeCx,
    drv_path: StorePath,
    drv: Arc<Derivation>,
    output: String,
    profile: Profile,
    store_drv: bool,
    input_origins: Arc<Origins>,
) -> Outcome {
    let sd = inner.store_dir();
    let xp = inner.config.xp;
    let me = Parent::Node(cx.id);
    let mode = profile.mode;
    let repair = mode == BuildMode::Repair;

    if !drv.outputs.contains_key(&output) {
        return Ok(failure(
            BuildFailureStatus::MiscFailure,
            msg::no_wanted_output(sd, &drv_path, &output),
        ));
    }
    let (options, warnings) = drv.options(sd, xp).map_err(|e| e.to_string())?;
    for w in &warnings {
        cx.warn(w);
    }
    let drv_type = drv.drv_type().map_err(|e| e.to_string())?;
    if !drv_type.has_known_output_paths() {
        xp.require(ExperimentalFeature::CaDerivations, None)
            .map_err(|e| e.to_string())?;
    }
    // Upstream refuses a `git:` output when it parses the derivation
    // (`ContentAddressMethod::parsePrefix`, `nix:src/libstore/content-address.cc`).
    if drv.outputs.values().any(|o| {
        matches!(
            o,
            DerivationOutput::CaFixed { ca } if ca.method == ContentAddressMethod::Git
        ) || matches!(
            o,
            DerivationOutput::CaFloating {
                method: ContentAddressMethod::Git,
                ..
            } | DerivationOutput::Impure {
                method: ContentAddressMethod::Git,
                ..
            }
        )
    }) {
        xp.require(ExperimentalFeature::GitHashing, None)
            .map_err(|e| e.to_string())?;
    }
    let _roots: Vec<RootGuard> = inner
        .root_all(known_outputs(&inner, &drv).into_iter().collect())
        .await;

    // `checkPathValidity`: with `ca-derivations`, a valid output gets its
    // build-trace entry recorded (a static output built or substituted
    // without one), so clients can look the output up by derivation.
    let wanted_status = |path: Option<StorePath>| {
        let inner = Arc::clone(&inner);
        let id = DrvOutput {
            drv_path: drv_path.clone(),
            output_name: output.clone(),
        };
        async move {
            match path {
                None => Ok::<_, String>(None),
                Some(p) => {
                    let v = valid(&inner, &p, repair).await?;
                    if v && inner.config.xp.ca_derivations {
                        inner.store.register_trace_entry(&id, &p).await?;
                    }
                    Ok(Some((p, v)))
                }
            }
        }
    };
    let built_one =
        |p: &StorePath| BTreeMap::from([(output.clone(), UnkeyedRealisation::new(p.clone()))]);

    if drv_type.is_impure() {
        xp.require(ExperimentalFeature::ImpureDerivations, None)
            .map_err(|e| e.to_string())?;
    } else {
        let path = output_path(&inner, &drv_path, &drv, &output).await?;
        let status = wanted_status(path.clone()).await?;
        if let Some((p, true)) = &status
            && mode == BuildMode::Normal
        {
            return Ok(success(BuildSuccessStatus::AlreadyValid, built_one(p)));
        }
        let mut substituter_failed = false;
        if profile.use_substitutes
            && options.substitutes_allowed(inner.config.always_allow_substitutes)
        {
            let failed = |r: &BuildResult| {
                matches!(&r.outcome,
                    BuildOutcome::Failure(f) if f.status != BuildFailureStatus::NoSubstituters)
            };
            // Without a known path, substitute the build-trace entry
            // first, then the object it names; a known path is substituted
            // with the derivation's content address, if fixed-output
            // (`derivation-goal.cc:94-128`, `getDerivationCA`).
            let mut ca = None;
            let path = match &path {
                Some(p) => {
                    ca = derivation_ca(&drv);
                    Some(p.clone())
                }
                None => {
                    let id = DrvOutput {
                        drv_path: drv_path.clone(),
                        output_name: output.clone(),
                    };
                    let mut d = trace_entry_dep(&inner, me, id, profile.subst.clone());
                    match d.wait().await.as_deref() {
                        None => return cancelled(),
                        Some(Err(e)) => return Err(e.clone()),
                        Some(Ok(r)) => {
                            substituter_failed |= failed(r);
                            match &r.outcome {
                                BuildOutcome::Success(s) => {
                                    s.built_outputs.get(&output).map(|r| r.out_path.clone())
                                }
                                BuildOutcome::Failure(_) => None,
                            }
                        }
                    }
                }
            };
            if let Some(p) = &path {
                let mut d = path_dep(&inner, me, p.clone(), repair, profile.subst.clone(), ca);
                match d.wait().await.as_deref() {
                    None => return cancelled(),
                    Some(Err(e)) => return Err(e.clone()),
                    Some(Ok(r)) => substituter_failed |= failed(r),
                }
            }
        }
        if substituter_failed && !profile.fallback {
            return Ok(failure(
                BuildFailureStatus::TransientFailure,
                msg::substituter_failed(sd, &drv_path),
            ));
        }
        let path = output_path(&inner, &drv_path, &drv, &output).await?;
        let status = wanted_status(path).await?;
        let all_valid = matches!(status, Some((_, true)));
        if let Some((p, true)) = &status {
            match mode {
                BuildMode::Normal => {
                    return Ok(success(BuildSuccessStatus::Substituted, built_one(p)));
                }
                BuildMode::Repair => {
                    return repair_closure(&inner, &cx, &drv_path, &drv, p, &profile)
                        .await
                        .map(|()| success(BuildSuccessStatus::AlreadyValid, built_one(p)));
                }
                BuildMode::Check => {}
            }
        }
        if mode == BuildMode::Check && !all_valid {
            return Err(msg::check_not_valid(sd, &drv_path));
        }
    }

    if should_resolve(&drv, xp).map_err(|e| e.to_string())? {
        return resolve(&inner, &cx, &drv_path, &drv, &output, &profile).await;
    }

    // Project down to the `BasicDerivation` the builder consumes, adding
    // the input derivations' outputs to the sources.
    let mut srcs = drv.inputs.srcs.clone();
    // Where inputs come from, to obtain them if they are not valid: the
    // input derivations' outputs, and for a resolved derivation the
    // origins its resolution recorded.
    let mut origins: Vec<(StorePath, SingleDerivedPath, String)> = srcs
        .iter()
        .filter_map(|p| {
            input_origins
                .get(p)
                .map(|(d, o)| (p.clone(), d.clone(), o.clone()))
        })
        .collect();
    for (idrv_path, node) in &drv.inputs.drvs {
        // Dynamic inputs (`drv^out^…`) always go through resolution
        // (`should_resolve`), which obtains them with their goals.
        if !node.dynamic_outputs.is_empty() {
            return Err(format!(
                "internal error: derivation '{}' depends on outputs of a dynamic derivation but was not resolved",
                msg::m(sd.display(&drv_path))
            ));
        }
        let idrv = inner.store.read_derivation(idrv_path).await?;
        for o in &node.outputs {
            if !idrv.outputs.contains_key(o) {
                return Err(msg::missing_input_output(sd, &drv_path, o, idrv_path));
            }
            let Some(p) = output_path(&inner, idrv_path, &idrv, o).await? else {
                return Err(format!(
                    "output '{}' of derivation '{}' is not known yet",
                    msg::m(o),
                    msg::m(sd.display(idrv_path))
                ));
            };
            srcs.insert(p.clone());
            origins.push((p, SingleDerivedPath::Opaque(idrv_path.clone()), o.clone()));
        }
    }
    let known = known_outputs(&inner, &drv);
    let _input_roots: Vec<RootGuard> = inner.root_all(srcs.iter().cloned().collect()).await;

    // Obtain the inputs that came from derivation outputs.
    let input_profile = if repair {
        profile.clone()
    } else {
        profile.normal()
    };
    let mut deps = Vec::new();
    for (p, idrv, o) in &origins {
        if available(&inner, p).await? {
            continue;
        }
        // `remote-defer-substitution`: an output its derivation lets be
        // substituted, left for a remote to substitute.
        if !store_drv
            && !repair
            && let SingleDerivedPath::Opaque(idrv_path) = idrv
            && inner.executors.defers_substitution()
            && substitutes_allowed(&inner, idrv_path).await
            && defer(
                &inner,
                &input_profile,
                p,
                Obtain::Goal {
                    drv: idrv.clone(),
                    output: o.clone(),
                    profile: input_profile.clone(),
                },
            )
            .await?
        {
            continue;
        }
        deps.push(goal_dep(
            &inner,
            me,
            idrv.clone(),
            OutputsSpec::names([o.clone()]),
            input_profile.clone(),
        ));
    }
    let j = join(deps, profile.keep_going).await;
    if let Some(e) = j.error {
        return Err(e);
    }
    if j.nr_failed() != 0 {
        return Ok(failure(
            BuildFailureStatus::DependencyFailed,
            msg::dependencies_failed(sd, &drv_path, &known, j.nr_failed()),
        ));
    }
    if j.results.iter().any(Option::is_none) {
        return cancelled();
    }
    // Inputs whose every holder was lost after their goals finished (a
    // holder that left, a failed copy home; concern 463): the goals report
    // success, but the outputs are nowhere. They are rebuilt and copied
    // home (the `Rebuild` transition, as placement does for orphaned
    // inputs) instead of being looked for in the substituters.
    if !inner.executors.holders().is_empty() {
        let mut orphans = Vec::new();
        for (p, _, _) in &origins {
            if inner.executors.holders().get(p).is_some() && !available(&inner, p).await? {
                orphans.push(p.clone());
            }
        }
        if !orphans.is_empty()
            && let Some(f) = ensure_home(&inner, me, &orphans, Some(&drv_path)).await?
        {
            return Ok(f);
        }
    }

    let basic: BasicDerivation = (*drv).clone().map_inputs(|_| srcs);
    // The resolved `.drv` stays rooted while this goal lives (concern 67):
    // upstream's `writeDerivation` takes a temp root (`addTempRoot` in
    // `LocalStore::addToStoreFromDump`) that lasts for the worker.
    let _resolved_root = if store_drv {
        match unresolve(&basic).store_path(sd) {
            Ok(p) => Some(inner.root(&p).await),
            Err(e) => return Err(e.to_string()),
        }
    } else {
        None
    };
    if store_drv {
        // The resolved `.drv` references its inputs, which must then be
        // valid at home: copy remote-only ones back first (home demand;
        // a floating-CA chain loses lazy copy-back here, docs/concerns.md).
        let held: Vec<StorePath> = basic
            .inputs
            .iter()
            .filter(|p| inner.executors.holders().holds(p))
            .cloned()
            .collect();
        if !held.is_empty()
            && let Some(f) = ensure_home(&inner, me, &held, Some(&drv_path)).await?
        {
            return Ok(f);
        }
        inner.store.write_derivation(&basic).await?;
    }

    // `DerivationBuildingGoal::realiseInputs`: substitute missing sources.
    let mut deps = Vec::new();
    for p in &basic.inputs {
        if available(&inner, p).await? {
            continue;
        }
        if !profile.use_substitutes {
            return Err(msg::no_substitution(sd, p, &drv_path));
        }
        if !store_drv
            && !repair
            && inner.executors.defers_substitution()
            && defer(
                &inner,
                &profile,
                p,
                Obtain::Path {
                    subst: profile.subst.clone(),
                },
            )
            .await?
        {
            continue;
        }
        deps.push(path_dep(
            &inner,
            me,
            p.clone(),
            false,
            profile.subst.clone(),
            None,
        ));
    }
    let j = join(deps, profile.keep_going).await;
    if let Some(e) = j.error {
        return Err(e);
    }
    if j.nr_failed() != 0 {
        return Ok(failure(
            BuildFailureStatus::DependencyFailed,
            msg::dependencies_failed(sd, &drv_path, &known, j.nr_failed()),
        ));
    }
    if j.results.iter().any(Option::is_none) {
        return cancelled();
    }

    let (bopts, _) = basic.options(sd, xp).map_err(|e| e.to_string())?;
    let mut b = build_dep(
        &inner,
        me,
        drv_path.clone(),
        Arc::new(basic),
        Arc::new(bopts),
        mode,
    );
    let Some(res) = b.wait().await else {
        return cancelled();
    };
    let mut res = match &*res {
        Err(e) => return Err(e.clone()),
        Ok(r) => r.clone(),
    };
    if let BuildOutcome::Success(s) = &mut res.outcome {
        // Keep only the wanted output; add it if the builder did not
        // report it (already valid, or check mode).
        s.built_outputs.retain(|k, _| *k == output);
        if mode == BuildMode::Check || !s.built_outputs.contains_key(&output) {
            let p = output_path(&inner, &drv_path, &drv, &output).await?;
            match p {
                Some(p) if available(&inner, &p).await? => {
                    s.built_outputs = built_one(&p);
                }
                _ => {
                    return Err(format!(
                        "some outputs of '{}' are not valid after building it",
                        msg::m(sd.display(&drv_path))
                    ));
                }
            }
        }
    }
    Ok(res)
}

/// Where the inputs of a resolved derivation came from: the output of
/// which derivation (`inputOrigins`).
pub(crate) type Origins = BTreeMap<StorePath, (SingleDerivedPath, String)>;

/// The result of [`resolve_inputs`].
enum Resolved {
    Done {
        path: StorePath,
        drv: Derivation,
        origins: Origins,
    },
    /// Some input could not be obtained (`dependenciesFailed`).
    Failed(BuildResult),
    Cancelled,
}

/// `DerivationResolutionGoal` (`derivation-resolution-goal.cc`): learn
/// the path of every input output as `DerivedOutputGoal` does, from the
/// build trace (statically, locally or from the substituters, without
/// fetching contents), else by building it; then resolve.
async fn resolve_inputs(
    inner: &Arc<Inner>,
    me: Parent,
    drv_path: &StorePath,
    drv: &Derivation,
    profile: &Profile,
) -> Result<Resolved, String> {
    let sd = inner.store_dir();
    let xp = inner.config.xp;
    xp.require(ExperimentalFeature::CaDerivations, None)
        .map_err(|e| e.to_string())?;
    let repair = profile.mode == BuildMode::Repair;
    let input_profile = if repair {
        profile.clone()
    } else {
        profile.normal()
    };
    let inputs: Vec<(SingleDerivedPath, String)> = drv
        .inputs
        .to_set()
        .into_iter()
        .filter_map(|i| match i {
            SingleDerivedPath::Built { drv_path, output } => Some((*drv_path, output)),
            SingleDerivedPath::Opaque(_) => None,
        })
        .collect();
    let mut paths: BTreeMap<(SingleDerivedPath, String), StorePath> = BTreeMap::new();

    // The build trace (`BuildTraceTrampolineGoal`). Dynamic inputs
    // (`drv^out^…`) go straight to their goals below, whose trampolines
    // obtain the inner derivation first.
    let mut traced = Vec::new();
    let mut deps = Vec::new();
    for (d, o) in &inputs {
        if let SingleDerivedPath::Opaque(p) = d {
            deps.push(trace_dep(inner, me, p.clone(), o.clone(), profile.clone()));
            traced.push((d.clone(), o.clone()));
        }
    }
    let j = join(deps, true).await;
    if let Some(e) = j.error {
        return Err(e);
    }
    for ((d, o), r) in traced.into_iter().zip(&j.results) {
        let Some(r) = r.as_deref() else {
            return Ok(Resolved::Cancelled);
        };
        if let Ok(BuildResult {
            outcome: BuildOutcome::Success(s),
            ..
        }) = r
            && let Some(real) = s.built_outputs.get(&o)
            // When repairing, obtaining the contents is the point.
            && (!repair || inner.store.is_valid(&real.out_path).await?)
        {
            paths.insert((d, o), real.out_path.clone());
        }
    }

    // No entry: obtain the output by building (`DerivedOutputGoal`).
    let mut built = Vec::new();
    let mut deps = Vec::new();
    for (d, o) in &inputs {
        if paths.contains_key(&(d.clone(), o.clone())) {
            continue;
        }
        deps.push(goal_dep(
            inner,
            me,
            d.clone(),
            OutputsSpec::names([o.clone()]),
            input_profile.clone(),
        ));
        built.push((d.clone(), o.clone()));
    }
    let j = join(deps, profile.keep_going).await;
    if let Some(e) = j.error {
        return Err(e);
    }
    if j.nr_failed() != 0 {
        return Ok(Resolved::Failed(failure(
            BuildFailureStatus::DependencyFailed,
            msg::dependencies_failed(sd, drv_path, &known_outputs(inner, drv), j.nr_failed()),
        )));
    }
    for ((d, o), r) in built.into_iter().zip(&j.results) {
        let Some(r) = r.as_deref() else {
            return Ok(Resolved::Cancelled);
        };
        if let Ok(BuildResult {
            outcome: BuildOutcome::Success(s),
            ..
        }) = r
            && let Some(real) = s.built_outputs.get(&o)
        {
            paths.insert((d, o), real.out_path.clone());
        }
    }

    let attempt = try_resolve(drv, sd, xp, |d, o| {
        paths.get(&(d.clone(), o.to_owned())).cloned()
    })
    .map_err(|e| e.to_string())?;
    let Some((resolved, _)) = attempt else {
        return Err(format!(
            "derivation '{}' could not be resolved",
            msg::m(sd.display(drv_path))
        ));
    };
    let resolved = unresolve(&resolved);
    let path = resolved.store_path(sd).map_err(|e| e.to_string())?;
    let origins = paths.into_iter().map(|((d, o), p)| (p, (d, o))).collect();
    Ok(Resolved::Done {
        path,
        drv: resolved,
        origins,
    })
}

/// The resolved-derivation branch of `DerivationGoal`
/// (`derivation-goal.cc:157-227`).
async fn resolve(
    inner: &Arc<Inner>,
    cx: &NodeCx,
    drv_path: &StorePath,
    drv: &Derivation,
    output: &str,
    profile: &Profile,
) -> Outcome {
    let sd = inner.store_dir();
    let me = Parent::Node(cx.id);
    let (path_resolved, resolved_full, origins) =
        match resolve_inputs(inner, me, drv_path, drv, profile).await? {
            Resolved::Done { path, drv, origins } => (path, drv, origins),
            Resolved::Failed(r) => return Ok(r),
            Resolved::Cancelled => return cancelled(),
        };
    let mut d = output_dep(
        inner,
        me,
        path_resolved.clone(),
        Arc::new(resolved_full),
        output.to_owned(),
        profile.clone(),
        true,
        true,
        Arc::new(origins),
    );
    let Some(r) = d.wait().await else {
        return cancelled();
    };
    let r = match &*r {
        Err(e) => return Err(e.clone()),
        Ok(r) => r.clone(),
    };
    Ok(match r.outcome {
        BuildOutcome::Success(mut s) => {
            if s.status == BuildSuccessStatus::AlreadyValid {
                s.status = BuildSuccessStatus::ResolvesToAlreadyValid;
            }
            s.built_outputs.retain(|k, _| k == output);
            BuildResult {
                outcome: BuildOutcome::Success(s),
                timings: r.timings,
            }
        }
        BuildOutcome::Failure(f) => {
            // Upstream's resolved `DerivationGoal` does not preserve its
            // failure for this goal, so it logs it (`Goal::finish`), e.g.
            // "Cannot build '…-x4.drv'. Reason: 1 dependency failed.".
            if f.status != BuildFailureStatus::NoSubstituters {
                graph::with_state(&cx.graph, |st| st.log_error(cx.id, &f.msg));
            }
            BuildResult {
                outcome: BuildOutcome::Failure(BuildFailure {
                    status: BuildFailureStatus::DependencyFailed,
                    msg: msg::resolved_failed(sd, &path_resolved),
                    is_non_deterministic: false,
                }),
                timings: r.timings,
            }
        }
    })
}

// ---------------------------------------------------------------------
// Build-trace nodes

/// `BuildTraceEntrySubstitutionGoal`
/// (`build-trace-entry-substitution-goal.cc`): the local entry, else one
/// from the substituters, which registers it.
async fn trace_entry_node(
    inner: Arc<Inner>,
    _cx: NodeCx,
    id: DrvOutput,
    subst: Option<SubstRef>,
) -> Outcome {
    let sd = inner.store_dir();
    let one = |r: UnkeyedRealisation| BTreeMap::from([(id.output_name.clone(), r)]);
    if let Some(p) = inner
        .store
        .trace_entry(&id.drv_path, &id.output_name)
        .await?
    {
        return Ok(success(
            BuildSuccessStatus::AlreadyValid,
            one(UnkeyedRealisation::new(p)),
        ));
    }
    let Some(s) = subst else {
        return Ok(failure(
            BuildFailureStatus::NoSubstituters,
            msg::trace_entry_missing(sd, &id, false),
        ));
    };
    Ok(match s.0.substitute_trace_entry(&id).await {
        Ok(r) => {
            let _root = inner.root(&r.out_path).await;
            success(BuildSuccessStatus::Substituted, one(r))
        }
        Err(f) => match f.status {
            BuildFailureStatus::NoSubstituters | BuildFailureStatus::TransientFailure => failure(
                f.status,
                msg::trace_entry_missing(sd, &id, f.status == BuildFailureStatus::TransientFailure),
            ),
            _ => return Err(f.msg),
        },
    })
}

/// `BuildTraceTrampolineGoal` (`build-trace-trampoline-goal.cc`): the
/// path of a derivation output, statically or from the build trace; a
/// derivation that may be resolved is looked up under its resolved path.
/// A `NoSubstituters` failure means "no entry" (whoever needs the output
/// builds it).
async fn trace_node(
    inner: Arc<Inner>,
    cx: NodeCx,
    drv_path: StorePath,
    output: String,
    profile: Profile,
) -> Outcome {
    let sd = inner.store_dir();
    let xp = inner.config.xp;
    let me = Parent::Node(cx.id);
    let no_entry = |msg: String| Ok(failure(BuildFailureStatus::NoSubstituters, msg));
    let _root = inner.root(&drv_path).await;
    let mut key = drv_path.clone();
    if inner.store.is_valid(&drv_path).await? {
        let drv = inner.store.read_derivation(&drv_path).await?;
        let Some(o) = drv.outputs.get(&output) else {
            return Ok(failure(
                BuildFailureStatus::MiscFailure,
                msg::no_output_named(sd, &drv_path, &output),
            ));
        };
        if let Some(p) = o.path(sd, &drv.name, &output).map_err(|e| e.to_string())? {
            return Ok(success(
                BuildSuccessStatus::AlreadyValid,
                BTreeMap::from([(output.clone(), UnkeyedRealisation::new(p))]),
            ));
        }
        if drv.drv_type().map_err(|e| e.to_string())?.is_impure() {
            return no_entry(msg::impure_no_trace(sd, &drv_path));
        }
        if should_resolve(&drv, xp).map_err(|e| e.to_string())? {
            match resolve_inputs(&inner, me, &drv_path, &drv, &profile).await? {
                Resolved::Done { path, .. } => key = path,
                Resolved::Failed(_) => return no_entry(msg::cannot_resolve_trace(sd, &drv_path)),
                Resolved::Cancelled => return cancelled(),
            }
        }
    }
    let id = DrvOutput {
        drv_path: key,
        output_name: output,
    };
    let mut d = trace_entry_dep(&inner, me, id, profile.subst.clone());
    match d.wait().await {
        None => cancelled(),
        Some(r) => (*r).clone(),
    }
}

// ---------------------------------------------------------------------
// Build node

/// `est(j)` from the build history (`placement-estimates = history`),
/// seeding the executors' learnt speeds from the store first. A failing
/// lookup only costs the estimate.
async fn job_estimate(
    inner: &Inner,
    set: &crate::ExecutorSet,
    key: &HistoryKey,
    input_bytes: u64,
) -> (Option<Estimate>, Option<HistoryRows>) {
    if set.unseeded() {
        match inner.store.machine_speeds().await {
            Ok(speeds) => set.seed_speeds(&speeds),
            Err(e) => tracing::warn!(target: "ekabuild::place", "reading machine speeds: {e}"),
        }
    }
    match inner.store.build_history(key.clone()).await {
        Ok(rows) => {
            let e = estimate(&rows, input_bytes);
            tracing::debug!(
                target: "ekabuild::place",
                "estimate {}/{}: {:?}",
                key.system,
                key.pname,
                e
            );
            (e, Some(rows))
        }
        Err(e) => {
            tracing::warn!(target: "ekabuild::place", "reading build history: {e}");
            (None, None)
        }
    }
}

/// `DerivationBuildingGoal::tryToBuild` after the inputs are realised
/// (`derivation-building-goal.cc:512-820`), without the build hook
/// (Decision 27): local capability, locks, the "someone beat us to it"
/// re-check, admission, the run.
async fn build_node(
    inner: Arc<Inner>,
    cx: NodeCx,
    drv_path: StorePath,
    drv: Arc<BasicDerivation>,
    options: Arc<DerivationOptions<StorePath>>,
    mode: BuildMode,
) -> Outcome {
    let sd = inner.store_dir();
    let Some(mut policy) = cx.policy.clone() else {
        return Err("internal error: a build node without a policy".to_owned());
    };
    let drv_type = drv.drv_type().map_err(|e| e.to_string())?;
    let _roots: Vec<RootGuard> = inner
        .root_all(
            std::iter::once(&drv_path)
                .chain(drv.inputs.iter())
                .cloned()
                .collect(),
        )
        .await;

    let mut outputs: BTreeMap<String, Option<StorePath>> = BTreeMap::new();
    for name in drv.outputs.keys() {
        let p = if drv_type.is_impure() {
            None
        } else {
            valid_output_path(&inner, &drv_path, &drv, name).await?
        };
        outputs.insert(name.clone(), p);
    }
    let known = known_outputs(&inner, &drv);

    let set = Arc::clone(&inner.executors);
    // Remote executors matter only when some interested request may use
    // one (`max-jobs = 0` with no machine is still rejected below).
    let multi = {
        let p = policy.borrow();
        set.len() > 1
            && !set
                .live_remotes(p.remotes.daemon, &p.remotes.only)
                .is_empty()
    };
    // The input closure and its sizes matter only when there is a choice.
    let mut meta: HashMap<StorePath, PathMeta> = HashMap::new();
    let closure = if multi {
        input_closure(&inner, &drv.inputs, &mut meta).await?
    } else {
        Vec::new()
    };
    // M6c: home's chunk samples of the closure, when some machine pushes
    // its own (`docs/m6-design.md` §5).
    if multi && set.wants_samples() {
        let have: Vec<StorePath> = meta.keys().cloned().collect();
        for (p, k) in inner.store.path_samples(have).await? {
            if let Some(m) = meta.get_mut(&p) {
                m.samples = Some(k);
            }
        }
    }
    // M7d (`docs/m7-design.md` §5.1): `est(j)` from the build history,
    // needed only when there is a choice (and for a lease's drain rule).
    let system = String::from_utf8_lossy(&drv.platform).into_owned();
    // Memory admission (Decision 42 (e)) records and reads the history too,
    // for the local pool, whether or not placement uses it.
    let local_pool = set.local().pool();
    let history_on = set.config().estimates == Estimates::History;
    let mem_gated = local_pool.memory_gated();
    let history_key = (history_on || mem_gated)
        .then(|| HistoryKey::new(drv_path.hash_part(), &drv.name, &system));
    let input_bytes: u64 = meta.values().map(|m| m.nar_size).sum();
    let (est, rows): (Option<Estimate>, Option<HistoryRows>) = match &history_key {
        Some(k) if multi && history_on => job_estimate(&inner, &set, k, input_bytes).await,
        _ => (None, None),
    };
    // Peak memory (concern 227): from the rows placement read, else (memory
    // admission without a choice of executor) read for it.
    let peak_mem = match (&rows, &history_key) {
        (Some(r), _) => memory_estimate(r),
        (None, Some(k)) if mem_gated => match inner.store.build_history(k.clone()).await {
            Ok(r) => memory_estimate(&r),
            Err(e) => {
                tracing::warn!(target: "ekabuild::place", "reading build history: {e}");
                None
            }
        },
        _ => None,
    };
    let shape = JobShape {
        system,
        required_features: options.get_required_system_features(drv_type),
        prefer_local_build: options.prefer_local_build,
        is_builtin: drv.is_builtin(),
        is_fod: drv_type.is_fixed(),
        trusted_only: options.no_chroot
            || (drv_type.is_fixed() && !options.impure_env_vars.is_empty())
            || set.config().is_trusted_only(&drv.name),
        no_chroot: options.no_chroot,
        input_closure: Arc::from(closure),
        est: est.map(|e| e.duration()),
        peak_mem,
    };
    // `speed(e)` learns from the same derivation's (or family's) runs on
    // other executors.
    let teach = |idx: usize| {
        let id = set.get(idx)?.id();
        speed_reference(rows.as_ref()?, &id.0).map(std::time::Duration::from_secs_f64)
    };
    let record = |idx: usize,
                  took: std::time::Duration,
                  speed_before: f64,
                  after: (f64, u32),
                  peak_mem: Option<u64>| {
        let (Some(key), Some(exec)) = (&history_key, set.get(idx)) else {
            return;
        };
        let secs = took.as_secs_f64();
        let rec = BuildRecord {
            key: key.clone(),
            machine: exec.id().0,
            secs,
            norm: secs * speed_before,
            input_bytes,
            speed: after.0,
            speed_samples: after.1,
            peak_mem: peak_mem.unwrap_or(0),
        };
        let fut = inner.store.record_build(rec);
        tokio::spawn(async move {
            if let Err(e) = fut.await {
                tracing::warn!(target: "ekabuild::place", "recording build history: {e}");
            }
        });
    };
    // Static eligibility: platform, features, trust class (Decision 7).
    let local_elig = set.local().eligible(&shape);
    let remote_ok = |i: usize| -> bool {
        set.get(i)
            .is_some_and(|e| e.eligible(&shape).is_ok() && e.class().admits(&shape))
    };
    let shown = sd.display(&drv_path);
    // `verified` executors (§5.1): their outputs count only once a second
    // executor of another machine agrees. Fixed-output derivations are
    // checked by their hash instead, and `--check` runs keep nothing.
    let needs_agreement = !drv_type.is_fixed() && mode != BuildMode::Check;
    let verify: parking_lot::Mutex<Verify> = parking_lot::Mutex::default();
    let class_of = |i: usize| {
        if i == 0 {
            TrustClass::Trusted
        } else {
            set.get(i).map_or(TrustClass::Untrusted, |e| e.class())
        }
    };
    let id_of = |i: usize| set.get(i).map(|e| e.id());
    // `preferLocalBuild` with local capability never goes remote; a
    // request with `max-jobs = 0` removes only the local executor.
    // `external-builders`: a derivation only an external builder can build
    // here goes to a machine first, as upstream tries the hook first.
    let local_last = local_elig.is_ok() && set.local().after_remotes(&shape);
    let base_cands = |p: &Policy| -> Vec<usize> {
        let local_ok = local_elig.is_ok() && p.local_builds && local_pool.limits().0 != 0;
        if local_ok && shape.prefer_local_build && !local_last {
            return vec![0];
        }
        let mut c = Vec::new();
        if multi {
            c.extend(
                set.live_remotes(p.remotes.daemon, &p.remotes.only)
                    .into_iter()
                    .filter(|&i| remote_ok(i)),
            );
        }
        if local_ok && !(local_last && !c.is_empty()) {
            c.insert(0, 0);
        }
        c
    };
    // Whether `i` can confirm a run on `first`: another machine, not
    // `untrusted`.
    let confirms = |i: usize, first: usize| {
        i != first && class_of(i) != TrustClass::Untrusted && id_of(i) != id_of(first)
    };
    let static_cands = |p: &Policy| -> Vec<usize> {
        let mut c = base_cands(p);
        if !needs_agreement {
            return c;
        }
        let v = verify.lock();
        if v.trusted_rerun {
            c.retain(|&i| class_of(i) == TrustClass::Trusted);
        } else if let Some(first) = &v.first {
            c.retain(|&i| confirms(i, first.idx));
        } else {
            // A `verified` executor only when a second run can be placed.
            let all = c.clone();
            c.retain(|&i| {
                class_of(i) != TrustClass::Verified || all.iter().any(|&j| confirms(j, i))
            });
        }
        c
    };
    let rejected = |p: &Policy| -> Option<BuildResult> {
        if !static_cands(p).is_empty() {
            return None;
        }
        // With machines but none fitting, the hook's message first
        // (`build-remote.cc:217-243`; local cannot build here).
        let execs: Vec<_> = set
            .live_remotes(p.remotes.daemon, &p.remotes.only)
            .into_iter()
            .filter_map(|i| set.get(i))
            .collect();
        let machines: Vec<_> = execs.iter().filter_map(|e| e.spec()).collect();
        if !machines.is_empty() {
            cx.warn(&msg::no_machine(
                &drv_path.to_string(),
                &shape.system,
                &shape.required_features,
                &machines,
            ));
        }
        let zero = !p.local_builds || local_pool.limits().0 == 0;
        Some(failure(
            BuildFailureStatus::InputRejected,
            match &local_elig {
                Ok(()) => msg::reject(&shown, true, &Rejection::default()),
                Err(r) => msg::reject(&shown, zero, r),
            },
        ))
    };
    // Healthy candidates not excluded for this job; failing that, the
    // healthy ones; failing that, all (so a job is never stranded).
    let live = |p: &Policy, excluded: &BTreeSet<usize>| -> Vec<usize> {
        let all = static_cands(p);
        let now = tokio::time::Instant::now();
        let healthy: Vec<usize> = all
            .iter()
            .copied()
            .filter(|&i| set.usable(i, now))
            .collect();
        let c: Vec<usize> = healthy
            .iter()
            .copied()
            .filter(|i| !excluded.contains(i))
            .collect();
        if !c.is_empty() {
            c
        } else if !healthy.is_empty() {
            healthy
        } else {
            all
        }
    };
    if let Some(r) = rejected(&policy.borrow()) {
        return Ok(r);
    }

    // Output locks.
    let mut keys = Vec::new();
    let mut lock_names = Vec::new();
    for (name, p) in &outputs {
        match p {
            Some(p) => {
                lock_names.push(sd.display(p));
                keys.push(LockKey::Path(p.clone()));
            }
            None => {
                lock_names.push(format!("{shown}.{name}"));
                keys.push(LockKey::Output(drv_path.clone(), name.clone()));
            }
        }
    }
    let _held = inner
        .locks
        .lock(keys, || {
            cx.emit(&BuildEvent::Waiting(msg::waiting_for_lock(&lock_names)));
        })
        .await;

    // Someone may have built the outputs while we waited for the locks.
    if mode != BuildMode::Check && !drv_type.is_impure() {
        let mut valid_outputs = BTreeMap::new();
        let mut all = true;
        for (name, p) in &outputs {
            match p {
                Some(p) if valid(&inner, p, mode == BuildMode::Repair).await? => {
                    valid_outputs.insert(name.clone(), UnkeyedRealisation::new(p.clone()));
                }
                _ => all = false,
            }
        }
        if all {
            return Ok(success(BuildSuccessStatus::AlreadyValid, valid_outputs));
        }
    }

    // M7e (`docs/m7-design.md` §6): a second run elsewhere for
    // stragglers, the critical-path head and `verified` agreement; never
    // for the excluded classes (logged once, for the exit's assertion).
    let hedgeable = multi
        && set.config().hedge.mode != Speculative::Off
        && match hedge::excluded(mode, drv_type.is_impure(), &shape.required_features) {
            Some(why) => {
                set.hedges().record(HedgeEvent::Excluded {
                    drv: shown.clone(),
                    why: why.to_owned(),
                });
                false
            }
            None => true,
        };

    let ticket = local_pool.ticket();
    local_pool.set_rank(ticket, cx.rank.clone());
    let entry = multi.then(|| {
        set.queue().enter(
            ticket,
            policy.borrow().priority,
            cx.rank.clone(),
            shape.est.unwrap_or(set.config().default_est),
        )
    });
    let mut ticks = set.subscribe();
    let mut excluded: BTreeSet<usize> = BTreeSet::new();
    let mut home_missing: BTreeSet<StorePath> = BTreeSet::new();
    // Inputs left for a remote to substitute (`remote-defer-substitution`).
    let mut deferred: BTreeSet<StorePath>;
    let mut lost = 0;
    let mut transient = 0;
    let lost_msg = |l: &Lost| msg::lost(sd, &drv_path, &l.reason);
    loop {
        if multi {
            home_missing = missing_at_home(&inner, &shape.input_closure).await?;
        }
        deferred = deferred_closure(&inner, drv.inputs.iter()).await?;
        if !deferred.is_empty() && !set.defers_substitution() {
            // No machine substitutes any more (a reload): home does.
            if let Err(n) = obtain_deferred(&inner, Parent::Node(cx.id), &deferred).await? {
                return Ok(failure(
                    BuildFailureStatus::DependencyFailed,
                    msg::dependencies_failed(sd, &drv_path, &known, n),
                ));
            }
            deferred.clear();
        }
        // Placement and admission; re-evaluated when the interested
        // requests change and, with a choice, on every tick.
        // A grant late binding holds for this attempt (cancelled when the
        // job is placed again, or when the attempt ends unbound).
        let mut held: Option<crate::place::HeldReservation> = None;
        let (idx, grant) = 'admit: loop {
            let _ = held.take();
            if multi {
                // Inputs whose every holder was lost (a staging source
                // gone, `docs/m6-design.md` §4.2): their producers are
                // rebuilt and the outputs copied home (the `Rebuild`
                // transition), then the job is placed again.
                let orphans = orphaned(&inner, &shape.input_closure).await?;
                if !orphans.is_empty() {
                    if let Some(f) =
                        ensure_home(&inner, Parent::Node(cx.id), &orphans, Some(&drv_path)).await?
                    {
                        return Ok(f);
                    }
                    home_missing = missing_at_home(&inner, &shape.input_closure).await?;
                }
            }
            let p = policy.borrow_and_update().clone();
            if needs_agreement && static_cands(&p).is_empty() {
                let v = verify.lock();
                if let Some(first) = &v.first {
                    return Ok(failure(
                        BuildFailureStatus::MiscFailure,
                        msg::unconfirmed(sd, &drv_path, &first.uri),
                    ));
                }
                if v.trusted_rerun {
                    return Ok(failure(
                        BuildFailureStatus::NotDeterministic,
                        msg::verified_disagree(sd, &drv_path, &v.disagreement),
                    ));
                }
            }
            if let Some(r) = rejected(&p) {
                return Ok(r);
            }
            let cands = live(&p, &excluded);
            if p.nested && cands.contains(&0) {
                if !deferred.is_empty() {
                    if let Err(n) = obtain_deferred(&inner, Parent::Node(cx.id), &deferred).await? {
                        return Ok(failure(
                            BuildFailureStatus::DependencyFailed,
                            msg::dependencies_failed(sd, &drv_path, &known, n),
                        ));
                    }
                    deferred.clear();
                }
                break 'admit (0, local_pool.acquire_nested(p.cores));
            }
            let pj = PlaceJob {
                drv: &shown,
                shape: &shape,
                meta: &meta,
                home_missing: &home_missing,
                deferred: &deferred,
                seq: ticket.seq(),
                waiting_in: None,
            };
            if multi {
                set.probe(&cands, &shape.input_closure).await;
                set.query_missing(&pj, &cands).await;
            }
            let mut idx = set.decide(&pj, &cands, true);
            // Late binding (`peer-reservations`, M7d): reserve on the best
            // two near-tied machines and run where the first grant comes
            // from; the other reservation is cancelled.
            let targets = if p.nested {
                Vec::new()
            } else {
                set.late_targets(&pj, &cands, idx)
            };
            if !targets.is_empty() {
                let bound = tokio::select! {
                    b = set.late_bind(&shown, &targets, &shape) => b,
                    r = policy.changed() => {
                        if r.is_ok() {
                            continue 'admit;
                        }
                        set.late_bind(&shown, &targets, &shape).await
                    }
                };
                if let Some((winner, h)) = bound {
                    idx = winner;
                    held = Some(h);
                }
            }
            // Deferred inputs: placed where the machine does not
            // substitute them itself, home substitutes them first.
            if !deferred.is_empty() && !set.substitutes(idx) {
                if let Err(n) = obtain_deferred(&inner, Parent::Node(cx.id), &deferred).await? {
                    return Ok(failure(
                        BuildFailureStatus::DependencyFailed,
                        msg::dependencies_failed(sd, &drv_path, &known, n),
                    ));
                }
                deferred.clear();
                continue 'admit;
            }
            let Some(exec) = set.get(idx) else {
                return Err("internal error: placement chose no executor".to_owned());
            };
            let pool = exec.pool();
            let mut stage = None;
            if multi {
                if let Some(e) = &entry {
                    e.assign(idx);
                }
                if exec.remote().is_none() && !home_missing.is_empty() {
                    // Home demand (b): a consumer placed at home.
                    let paths: Vec<StorePath> = home_missing.iter().cloned().collect();
                    if let Some(f) =
                        ensure_home(&inner, Parent::Node(cx.id), &paths, Some(&drv_path)).await?
                    {
                        return Ok(f);
                    }
                    home_missing = missing_at_home(&inner, &shape.input_closure).await?;
                    continue 'admit;
                }
                // Stage while waiting for a slot: `max(W, S)`.
                if let Some(r) = exec.remote()
                    && pool.wait_reason().is_some()
                {
                    let plan = set.plan(&pj, idx);
                    if !plan.missing.is_empty() {
                        stage = Some(r.stage(plan, EventSink::channel().0));
                    }
                }
            }
            // Decision 40 (c): on the local pool, each interested request
            // runs at most its `max-jobs` builds and contended slots are
            // shared in proportion to them; remote machines keep only
            // their own `max-jobs` (upstream's `-jN` limits local builds).
            let shares: &[crate::pool::Share] = if exec.remote().is_none() {
                &p.shares
            } else {
                &[]
            };
            // Memory admission (Decision 42 (e)) on the local pool only;
            // a remote builder hears the estimate in its reservation.
            let mem = if exec.remote().is_none() {
                shape.peak_mem
            } else {
                None
            };
            // Again on every pass: leaving the queue (a policy change, which
            // the requests' shares make more frequent) forgets the rank.
            pool.set_rank(ticket, cx.rank.clone());
            if let Some(reason) = pool.wait_reason_with(shares, mem) {
                cx.emit(&BuildEvent::Waiting(reason.to_owned()));
            }
            let acq = pool.acquire_with(ticket, p.priority, p.cores, shares, mem);
            tokio::pin!(acq);
            loop {
                tokio::select! {
                    g = &mut acq => break 'admit (idx, g),
                    r = policy.changed() => {
                        if r.is_err() {
                            break 'admit (idx, (&mut acq).await);
                        }
                        continue 'admit;
                    }
                    _ = ticks.changed(), if multi => {
                        tokio::time::sleep(set.config().debounce).await;
                        let p = policy.borrow().clone();
                        let cands = live(&p, &excluded);
                        let pj = PlaceJob {
                            drv: &shown,
                            shape: &shape,
                            meta: &meta,
                            home_missing: &home_missing,
                            deferred: &deferred,
                            seq: ticket.seq(),
                            waiting_in: Some(idx),
                        };
                        if set.should_move(&pj, &cands, idx) {
                            continue 'admit;
                        }
                    }
                    r = async {
                        match stage.as_mut() {
                            Some(f) => f.await,
                            None => futures::future::pending().await,
                        }
                    } => {
                        stage = None;
                        if let Err(l) = r {
                            // The machine could not substitute a deferred
                            // input: home obtains them, and places again.
                            if !deferred.is_empty() && l.at == LostAt::Staging {
                                drop_lost_holders(&set, idx, &l);
                                not_staged(&set, idx, &deferred);
                                cx.warn(&format!(
                                    "{}; substituting the inputs here",
                                    lost_msg(&l)
                                ));
                                if let Err(n) = obtain_deferred(
                                    &inner,
                                    Parent::Node(cx.id),
                                    &deferred,
                                )
                                .await?
                                {
                                    return Ok(failure(
                                        BuildFailureStatus::DependencyFailed,
                                        msg::dependencies_failed(sd, &drv_path, &known, n),
                                    ));
                                }
                                deferred.clear();
                                continue 'admit;
                            }
                            if !drop_lost_holders(&set, idx, &l) {
                                set.lost(idx);
                            }
                            lost += 1;
                            if lost > inner.config.max_lost_retries {
                                return Ok(failure(
                                    BuildFailureStatus::TransientFailure,
                                    lost_msg(&l),
                                ));
                            }
                            cx.warn(&format!("{}; retrying", lost_msg(&l)));
                            continue 'admit;
                        }
                    }
                }
            }
        };
        // Held through registration (Decision 38): whenever the executor
        // drops the grant, the slot stays taken until this latch goes,
        // which for a failed build is once its failure has reached the
        // goals waiting for it (below, and `graph` "Slot holds"). The
        // local executor frees it itself before the post-build hook. Not
        // for a hedged run (M7e): its first run may finish long before the
        // race is decided, and must not keep that machine's slot idle.
        let (grant, mut latch) = if hedgeable {
            (grant, None)
        } else {
            let (g, l) = grant.latched();
            (g, Some(l))
        };
        let Some(exec) = set.get(idx) else {
            return Err("internal error: placement chose no executor".to_owned());
        };
        let staging = exec.remote().map(|_| {
            let pj = PlaceJob {
                drv: &shown,
                shape: &shape,
                meta: &meta,
                home_missing: &home_missing,
                deferred: &deferred,
                seq: ticket.seq(),
                waiting_in: None,
            };
            let plan = set.plan(&pj, idx);
            set.staged(idx, &plan);
            plan
        });
        if let Some(e) = &entry {
            e.start(idx, tokio::time::Instant::now());
        }
        let job = BuildJob {
            drv_path: drv_path.clone(),
            drv: Arc::clone(&drv),
            options: Arc::clone(&options),
            mode,
            outputs: outputs.clone(),
            context: policy.borrow().context.clone(),
            path_locks: crate::locks::PathLocks::new(Arc::clone(&inner.locks)),
            staging,
            speculative: None,
            reservation: held
                .as_mut()
                .filter(|h| set.index_of(&h.exec().id()) == Some(idx))
                .and_then(|h| h.take()),
            peak_mem: shape.peak_mem,
        };
        drop(held);
        let mut tail = Tail::default();
        let started = tokio::time::Instant::now();
        let (idx, exec, res, started) = if hedgeable {
            // A run that needs a confirming run (a `verified` executor's
            // first run) gets it as its hedge (concern 162).
            let agreement = needs_agreement && {
                let v = verify.lock();
                v.first.is_none() && !v.trusted_rerun
            };
            let others: Vec<usize> = live(&policy.borrow().clone(), &excluded)
                .into_iter()
                .filter(|&i| {
                    i != idx
                        && (deferred.is_empty() || set.substitutes(i))
                        && id_of(i) != id_of(idx)
                        && (!agreement || class_of(idx) != TrustClass::Verified || confirms(i, idx))
                })
                .collect();
            let pj = PlaceJob {
                drv: &shown,
                shape: &shape,
                meta: &meta,
                home_missing: &home_missing,
                deferred: &deferred,
                seq: ticket.seq(),
                waiting_in: None,
            };
            let cores = policy.borrow().cores;
            let raced = run_hedged(
                &inner,
                &cx,
                &mut policy,
                job,
                grant,
                &mut tail,
                Race {
                    set: &set,
                    idx,
                    exec: &exec,
                    others,
                    pj: &pj,
                    agreement,
                    cores,
                    drv_path: &drv_path,
                },
            )
            .await;
            // The hedge's result counts: so does its `log-lines` tail.
            if let Some(t) = raced.tail {
                tail = t;
            }
            let Some(winner) = set.get(raced.idx) else {
                return Err("internal error: a hedge on no executor".to_owned());
            };
            // Both runs finished: with a `verified` run among them, it is
            // the first run and the other its confirming run, compared
            // below as two sequential runs would be.
            let (ridx, res, started) = match (raced.res, raced.second) {
                (
                    Monitored::Done(crate::RunOutcome::BuiltRemote(a, ta)),
                    Some((idx2, Monitored::Done(crate::RunOutcome::BuiltRemote(b, tb)), s2)),
                ) if agreement
                    && (class_of(raced.idx) == TrustClass::Verified
                        || class_of(idx2) == TrustClass::Verified) =>
                {
                    let ((fi, fo), (ci, co, ct, cs)) = if class_of(idx2) == TrustClass::Verified {
                        ((idx2, b), (raced.idx, a, ta, raced.started))
                    } else {
                        ((raced.idx, a), (idx2, b, tb, s2))
                    };
                    verify.lock().first = Some(FirstRun {
                        idx: fi,
                        uri: id_of(fi).map_or_else(String::new, |e| e.0),
                        outs: fo,
                    });
                    let _ = set.ran(fi, None, None);
                    (
                        ci,
                        Monitored::Done(crate::RunOutcome::BuiltRemote(co, ct)),
                        cs,
                    )
                }
                (res, _) => (raced.idx, res, raced.started),
            };
            let exec = if ridx == raced.idx {
                winner
            } else {
                match set.get(ridx) {
                    Some(e) => e,
                    None => return Err("internal error: a hedge on no executor".to_owned()),
                }
            };
            (ridx, exec, res, started)
        } else {
            let res = monitor::run(
                &inner,
                exec.as_ref(),
                &cx,
                &mut policy,
                job,
                grant,
                &mut tail,
            )
            .await;
            (idx, exec, res, started)
        };
        if let Some(e) = &entry {
            e.requeue();
        }
        let log_lines = policy.borrow().log_lines;
        // A failure keeps the slot until it has reached the waiters; one
        // retried on another machine (below) does not.
        let retried = matches!(&res,
            Monitored::Done(crate::RunOutcome::Failed(RunFailure::Other(o), _))
                if o.status == BuildFailureStatus::TransientFailure
                    && exec.remote().is_some()
                    && transient < set.config().transient_retries);
        if !retried
            && matches!(
                res,
                Monitored::Done(crate::RunOutcome::Failed(..))
                    | Monitored::TimedOut(..)
                    | Monitored::LogLimit(..)
            )
        {
            if let Some(l) = latch.take() {
                graph::with_state(&cx.graph, |st| st.hold(cx.id, Arc::new(l)));
            }
        } else {
            drop(latch.take());
        }
        return Ok(match res {
            Monitored::Done(crate::RunOutcome::Registered(outs, timings)) => {
                let took = started.elapsed();
                let speed = set.speed(idx);
                record(
                    idx,
                    took,
                    speed,
                    set.ran(idx, teach(idx), Some(took)),
                    tail.memory_peak,
                );
                // A local run confirms (or, being trusted, overrides) a
                // verified run: its outputs are home already.
                verify.lock().first = None;
                BuildResult {
                    outcome: BuildOutcome::Success(BuildSuccess {
                        status: BuildSuccessStatus::Built,
                        built_outputs: outs,
                    }),
                    timings,
                }
            }
            Monitored::Done(crate::RunOutcome::BuiltRemote(outs, timings)) => {
                let took = started.elapsed();
                let speed = set.speed(idx);
                record(
                    idx,
                    took,
                    speed,
                    set.ran(idx, teach(idx), Some(took)),
                    tail.memory_peak,
                );
                let class = exec.class();
                // `verified` agreement (§5.1): hold the first verified run
                // back until a second executor of another machine agrees.
                let mut agreed = false;
                if needs_agreement {
                    let first = verify.lock().first.take();
                    match first {
                        None if class == TrustClass::Verified => {
                            cx.emit(&BuildEvent::Waiting(msg::confirming(
                                sd,
                                &drv_path,
                                &exec_uri(&exec),
                            )));
                            verify.lock().first = Some(FirstRun {
                                idx,
                                uri: exec_uri(&exec),
                                outs,
                            });
                            continue;
                        }
                        None => {}
                        Some(first) => match disagreement(sd, &first.outs, &outs) {
                            None => {
                                set.built_remote(first.idx, &drv_path, &first.outs);
                                agreed = true;
                            }
                            Some(d) => {
                                let d = format!(
                                    "'{}' and '{}' disagree: {d}",
                                    first.uri,
                                    exec_uri(&exec)
                                );
                                cx.warn(&msg::verified_disagree(sd, &drv_path, &d));
                                if class != TrustClass::Trusted {
                                    // Two verified runs differ: rerun on a
                                    // trusted executor.
                                    let mut v = verify.lock();
                                    v.trusted_rerun = true;
                                    v.disagreement = d;
                                    continue;
                                }
                                // A trusted run settles it.
                            }
                        },
                    }
                }
                set.built_remote(idx, &drv_path, &outs);
                keep_intermediates(&inner, &set, &outs);
                let mut built = BTreeMap::new();
                for (name, o) in &outs {
                    // A floating output's path is a claim of the remote,
                    // recorded only from trusted executors, or after
                    // `verified` agreement (§5.2).
                    if outputs.get(name).is_some_and(Option::is_none)
                        && (class == TrustClass::Trusted || agreed)
                    {
                        let id = DrvOutput {
                            drv_path: drv_path.clone(),
                            output_name: name.clone(),
                        };
                        inner.store.register_trace_entry(&id, &o.path).await?;
                    }
                    built.insert(
                        name.clone(),
                        o.realisation
                            .clone()
                            .unwrap_or_else(|| UnkeyedRealisation::new(o.path.clone())),
                    );
                }
                // The client's `post-build-hook` runs at home, with the
                // outputs valid here, as after upstream's `build-remote`
                // (`derivation-building-goal.cc:990-1017`): with a hook,
                // the outputs are copied back now instead of lazily. The
                // slots are free (Decision 38), and the outputs are valid
                // before the hook runs, so a hook asking the daemon for
                // them is answered at once (`already_valid`, concern 236).
                let paths: Vec<StorePath> = outs.values().map(|o| o.path.clone()).collect();
                let context = policy.borrow().context.clone();
                let (hook_events, hook_rx) = EventSink::channel();
                if let Some(hook) =
                    set.local()
                        .post_build_hook(&drv_path, context.as_ref(), &paths, hook_events)
                {
                    match inner.executors.materialise(&inner.store, &paths).await {
                        Ok(()) => {}
                        Err(crate::place::MaterialiseError::Error(e)) => return Err(e),
                        Err(crate::place::MaterialiseError::Rejected(why)) => {
                            return Ok(failure(BuildFailureStatus::MiscFailure, why));
                        }
                        // This build's own outputs are gone with their
                        // holder: a run lost after the build (re-placed).
                        Err(crate::place::MaterialiseError::Lost(l))
                            if l.iter().any(|(_, o)| {
                                o.as_ref().is_some_and(|o| o.drv_path == drv_path)
                            }) =>
                        {
                            let l = Lost::new(
                                LostAt::AfterBuild,
                                "its outputs could not be copied back for the post-build hook",
                            );
                            set.lost(idx);
                            lost += 1;
                            if lost > inner.config.max_lost_retries {
                                return Ok(failure(
                                    BuildFailureStatus::TransientFailure,
                                    lost_msg(&l),
                                ));
                            }
                            cx.warn(&format!("{}; retrying", lost_msg(&l)));
                            continue;
                        }
                        // Remote-only references whose holders are gone:
                        // their producers are rebuilt.
                        Err(crate::place::MaterialiseError::Lost(_)) => {
                            if let Some(f) =
                                ensure_home(&inner, Parent::Node(cx.id), &paths, Some(&drv_path))
                                    .await?
                            {
                                return Ok(f);
                            }
                        }
                    }
                    if let Err(f) = forward_events(&cx, hook, hook_rx).await {
                        let f = match f {
                            RunFailure::Other(f) => f,
                            RunFailure::Builder { builder_status, .. } => BuildFailure {
                                status: BuildFailureStatus::MiscFailure,
                                msg: builder_status,
                                is_non_deterministic: false,
                            },
                        };
                        return Ok(BuildResult {
                            outcome: BuildOutcome::Failure(f),
                            timings,
                        });
                    }
                }
                BuildResult {
                    outcome: BuildOutcome::Success(BuildSuccess {
                        status: BuildSuccessStatus::Built,
                        built_outputs: built,
                    }),
                    timings,
                }
            }
            Monitored::Done(crate::RunOutcome::Failed(f, timings)) => {
                let _ = set.ran(idx, None, None);
                // A remote `TransientFailure` is retried on another
                // executor, `remote-transient-retries` times (§6).
                if let RunFailure::Other(o) = &f
                    && o.status == BuildFailureStatus::TransientFailure
                    && exec.remote().is_some()
                    && transient < set.config().transient_retries
                {
                    transient += 1;
                    excluded.insert(idx);
                    cx.warn(&format!("{}; retrying on another machine", o.msg));
                    continue;
                }
                let f = match f {
                    RunFailure::Builder {
                        status,
                        builder_status,
                        extra_msg_after,
                    } => BuildFailure {
                        status,
                        msg: msg::builder_failed(
                            sd,
                            &drv_path,
                            &builder_status,
                            &known,
                            &tail.lines(log_lines),
                            inner.config.nix_command,
                            &extra_msg_after,
                        ),
                        is_non_deterministic: false,
                    },
                    RunFailure::Other(f) => f,
                };
                BuildResult {
                    outcome: BuildOutcome::Failure(f),
                    timings,
                }
            }
            Monitored::Done(crate::RunOutcome::Lost(l))
                if !deferred.is_empty() && l.at == LostAt::Staging =>
            {
                // The machine could not substitute a deferred input
                // (`remote-defer-substitution`): home obtains them, and
                // the job is placed again; the machine is not at fault.
                drop_lost_holders(&set, idx, &l);
                not_staged(&set, idx, &deferred);
                cx.warn(&format!("{}; substituting the inputs here", lost_msg(&l)));
                if let Err(n) = obtain_deferred(&inner, Parent::Node(cx.id), &deferred).await? {
                    failure(
                        BuildFailureStatus::DependencyFailed,
                        msg::dependencies_failed(sd, &drv_path, &known, n),
                    )
                } else {
                    continue;
                }
            }
            Monitored::Done(crate::RunOutcome::Lost(l)) => {
                // Re-placed with the executor penalised (§6); a failed
                // connect excludes it for this job. When a staging source
                // was lost instead, that holder is dropped (and an input
                // no holder is left for is rebuilt), not the executor.
                if !drop_lost_holders(&set, idx, &l) {
                    set.lost(idx);
                }
                if l.at == LostAt::Connect {
                    excluded.insert(idx);
                }
                lost += 1;
                if lost > inner.config.max_lost_retries {
                    failure(BuildFailureStatus::TransientFailure, lost_msg(&l))
                } else {
                    cx.warn(&format!("{}; retrying", lost_msg(&l)));
                    continue;
                }
            }
            Monitored::TimedOut(limit, timings) => BuildResult {
                outcome: BuildOutcome::Failure(BuildFailure {
                    status: BuildFailureStatus::TimedOut,
                    msg: msg::timed_out(limit),
                    is_non_deterministic: false,
                }),
                timings,
            },
            Monitored::LogLimit(limit, timings) => BuildResult {
                outcome: BuildOutcome::Failure(BuildFailure {
                    status: BuildFailureStatus::LogLimitExceeded,
                    msg: msg::log_limit(sd, &drv_path, limit),
                    is_non_deterministic: false,
                }),
                timings,
            },
        });
    }
}

/// Run `fut` (a post-build hook run at home), passing what it reports on
/// `rx` to the node's requests.
async fn forward_events(
    cx: &NodeCx,
    fut: futures::future::BoxFuture<'static, Result<(), RunFailure>>,
    mut rx: tokio::sync::mpsc::UnboundedReceiver<BuildEvent>,
) -> Result<(), RunFailure> {
    let mut fut = fut;
    loop {
        tokio::select! {
            biased;
            r = &mut fut => {
                while let Ok(ev) = rx.try_recv() {
                    cx.emit(&ev);
                }
                return r;
            }
            Some(ev) = rx.recv() => cx.emit(&ev),
        }
    }
}

/// A run that may be hedged (M7e, `docs/m7-design.md` §6).
struct Race<'a> {
    set: &'a Arc<crate::ExecutorSet>,
    idx: usize,
    exec: &'a Arc<dyn crate::Executor>,
    /// Where a second run may go: eligible for the job, another machine
    /// (and one that can confirm a `verified` run).
    others: Vec<usize>,
    pj: &'a PlaceJob<'a>,
    /// The run is a `verified` executor's first run, which needs a
    /// confirming run anyway.
    agreement: bool,
    cores: u32,
    drv_path: &'a StorePath,
}

/// How a race ended: the run whose result counts, and the other run's
/// result if both finished.
struct Raced {
    idx: usize,
    res: Monitored,
    started: tokio::time::Instant,
    second: Option<(usize, Monitored, tokio::time::Instant)>,
    /// The `log-lines` tail of the run whose result counts, when that is
    /// the hedge (the first run's is the caller's).
    tail: Option<Tail>,
}

/// The speculative second run, watched as a first run is
/// ([`monitor::run_speculative`]: its own timeouts and tail), with its
/// own log file.
struct HedgeRun<'a> {
    idx: usize,
    started: tokio::time::Instant,
    fut: Option<futures::future::BoxFuture<'a, (Monitored, Tail)>>,
    done: Option<Monitored>,
    tail: Option<Tail>,
    log: HedgeLog,
    _slot: HedgeSlot,
}

impl HedgeRun<'_> {
    /// This run's result is the build's: its log file becomes the build's
    /// log (replacing the cancelled first run's, concern 232 (a)), and its
    /// tail the build's tail.
    fn take_win(&mut self) -> Option<Tail> {
        self.log.0.commit();
        self.tail.take()
    }
}

/// A hedge's log, discarded unless committed (a losing, failed,
/// pre-empted or cancelled hedge leaves no log behind).
struct HedgeLog(crate::SpeculativeLog);

impl Drop for HedgeLog {
    fn drop(&mut self) {
        self.0.discard();
    }
}

/// A run's outputs if it succeeded: `Some(None)` for a local run (valid
/// at home), `Some(Some(outs))` for a remote one.
fn succeeded(m: &Monitored) -> Option<Option<&crate::RemoteOutputs>> {
    match m {
        Monitored::Done(crate::RunOutcome::Registered(..)) => Some(None),
        Monitored::Done(crate::RunOutcome::BuiltRemote(outs, _)) => Some(Some(outs)),
        _ => None,
    }
}

/// Whether run `m` on `idx` succeeded with outputs that pass the import
/// check (the winner rule): a local run's are home already.
fn passes(set: &crate::ExecutorSet, idx: usize, m: &Monitored) -> bool {
    match succeeded(m) {
        None => false,
        Some(None) => true,
        Some(Some(outs)) => {
            let (Some(exec), Some(sink)) = (set.get(idx), set.import_sink()) else {
                return true;
            };
            let (id, class) = (exec.id(), exec.class());
            outs.values()
                .all(|o| match sink.vet(&id, class, &o.path, &o.info) {
                    Ok(()) => true,
                    Err(e) => {
                        tracing::info!(target: "ekabuild::hedge", "not a winner: {e}");
                        false
                    }
                })
        }
    }
}

/// Whether cancelling a run on `i` closes a stock `ssh-ng` session.
fn costs_reconnect(set: &crate::ExecutorSet, i: usize) -> bool {
    i != 0
        && set
            .get(i)
            .and_then(|e| e.remote().map(|r| r.peer_node().is_none()))
            .unwrap_or(false)
}

/// Run `job` on `r.exec` as [`monitor::run`] does, and race a second run
/// elsewhere when the hedging policy says so (`docs/m7-design.md` §6):
///
/// - the hedge takes only a free slot nobody waits for, under the
///   fleet-wide cap, and is cancelled when a real build starts waiting in
///   its pool (Decision 22);
/// - the first run to succeed with outputs that pass the import check
///   ([`crate::ImportSink::vet`]) wins; a `verified` run is not a winner
///   while its confirming run is still going. The other run is cancelled
///   by dropping it (its build killed, its remote connection, temp roots
///   and slot released), so nothing of it is ever imported;
/// - when both finish, their outputs are compared, and a mismatch is
///   recorded (a reproducibility check, as `verified` agreement);
/// - a lost original run is dropped and the hedge carries on.
///
/// The hedge is a run of its own (concern 232): it has its own
/// `max-silent-time`/`timeout`/`max-build-log-size` from its own start, and
/// its own log file, which becomes the build's log (`nix log`) only when
/// the hedge's result is the build's; a losing hedge's log is removed. Its
/// events are not forwarded: clients follow the original run live.
#[allow(clippy::too_many_arguments)]
async fn run_hedged(
    inner: &Inner,
    cx: &NodeCx,
    policy: &mut tokio::sync::watch::Receiver<Policy>,
    job: BuildJob,
    grant: crate::pool::Grant,
    tail: &mut Tail,
    r: Race<'_>,
) -> Raced {
    use futures::FutureExt;
    use tokio::time::Instant;

    let set = r.set;
    let book = set.hedges().clone();
    let cfg = set.config().hedge.clone();
    let sd = inner.store_dir();
    let shown = sd.display(r.drv_path);
    let started = Instant::now();
    let class = |i: usize| set.get(i).map_or(TrustClass::Untrusted, |e| e.class());
    let id = |i: usize| {
        set.get(i)
            .map_or_else(|| crate::ExecutorId(String::new()), |e| e.id())
    };
    let expected =
        r.pj.shape
            .est
            .map(|e| e.as_secs_f64() / set.speed(r.idx).max(1e-3));
    let _head = expected.map(|e| book.running(started, e));
    let mut hedge_job = job.clone();
    hedge_job.reservation = None;
    let hedge_policy = policy.clone();
    let mut primary = Some(Box::pin(monitor::run(
        inner,
        r.exec.as_ref(),
        cx,
        policy,
        job,
        grant,
        tail,
    )));
    let mut p_done: Option<Monitored> = None;
    let mut primary_lost = false;
    let mut hedge: Option<HedgeRun> = None;
    let mut attempts = 0;
    // A `verified` run is no winner while its confirming run goes on.
    let awaits = |i: usize, other_running: bool| {
        r.agreement && other_running && class(i) == TrustClass::Verified
    };
    loop {
        tokio::select! {
            biased;
            out = async {
                match primary.as_mut() {
                    Some(f) => f.await,
                    None => futures::future::pending().await,
                }
            }, if primary.is_some() => {
                primary = None;
                if hedge.is_none() {
                    return Raced { idx: r.idx, res: out, started, second: None, tail: None };
                }
                if let Monitored::Done(crate::RunOutcome::Lost(l)) = &out {
                    // "If a hedge is running elsewhere, just drop this run"
                    // (OR §6).
                    if !drop_lost_holders(set, r.idx, l) {
                        set.lost(r.idx);
                    }
                    primary_lost = true;
                    if let Some(h) = &hedge {
                        book.record(HedgeEvent::Ended {
                            drv: shown.clone(),
                            hedge: id(h.idx),
                            end: HedgeEnd::PrimaryLost,
                        });
                    }
                } else {
                    p_done = Some(out);
                }
            }
            out = async {
                match hedge.as_mut().and_then(|h| h.fut.as_mut()) {
                    Some(f) => f.await,
                    None => futures::future::pending().await,
                }
            }, if hedge.as_ref().is_some_and(|h| h.fut.is_some()) => {
                if let Some(h) = hedge.as_mut() {
                    h.fut = None;
                    h.done = Some(out.0);
                    h.tail = Some(out.1);
                }
            }
            () = tokio::time::sleep(cfg.poll) => {
                let now = Instant::now();
                if let Some(h) = &hedge
                    && h.fut.is_some()
                    && set.get(h.idx).is_some_and(|e| e.pool().waiting() > 0)
                {
                    // A real build waits for the hedge's slot: give it back.
                    book.add_extra(now.saturating_duration_since(h.started));
                    book.record(HedgeEvent::Ended {
                        drv: shown.clone(),
                        hedge: id(h.idx),
                        end: HedgeEnd::Preempted,
                    });
                    hedge = None;
                    if let Some(res) = p_done.take() {
                        // The original run finished; it stands alone.
                        return Raced { idx: r.idx, res, started, second: None, tail: None };
                    }
                    if primary.is_none() {
                        // The original run was lost: re-place.
                        return Raced {
                            idx: r.idx,
                            res: Monitored::Done(crate::RunOutcome::Lost(Lost::new(
                                LostAt::Running,
                                "the run was lost and its hedge pre-empted",
                            ))),
                            started,
                            second: None,
                            tail: None,
                        };
                    }
                    continue;
                }
                if hedge.is_none()
                    && primary.is_some()
                    && attempts < 2
                    && let Some(h) = start_hedge(
                        inner, &hedge_policy, &r, &cfg, &book, &hedge_job, expected, started,
                        now, &shown,
                    )
                {
                    attempts += 1;
                    hedge = Some(h);
                }
                continue;
            }
        }

        // Settle: is there a winner?
        let h_running = hedge.as_ref().is_some_and(|h| h.fut.is_some());
        let p_running = primary.is_some();
        let p_wins = p_done
            .as_ref()
            .is_some_and(|m| passes(set, r.idx, m) && !awaits(r.idx, h_running));
        let h_wins = !p_wins
            && hedge.as_ref().is_some_and(|h| {
                h.done
                    .as_ref()
                    .is_some_and(|m| passes(set, h.idx, m) && !awaits(h.idx, p_running))
            });
        if p_wins {
            let Some(mut h) = hedge.take() else {
                continue;
            };
            let res = p_done.take().unwrap_or_else(cancelled_run);
            // Done at the same moment?
            if h.done.is_none()
                && let Some(f) = h.fut.as_mut()
                && let Some(o) = f.now_or_never()
            {
                h.done = Some(o.0);
                h.tail = Some(o.1);
            }
            return match h.done.take() {
                Some(other) => finish_both(
                    set,
                    cx,
                    sd,
                    &book,
                    &shown,
                    r.drv_path,
                    r.agreement,
                    (r.idx, res, started),
                    (h.idx, other, h.started),
                ),
                None => {
                    book.add_extra(Instant::now().saturating_duration_since(h.started));
                    book.record(HedgeEvent::Ended {
                        drv: shown.clone(),
                        hedge: id(h.idx),
                        end: HedgeEnd::PrimaryWon,
                    });
                    drop(h);
                    Raced {
                        idx: r.idx,
                        res,
                        started,
                        second: None,
                        tail: None,
                    }
                }
            };
        }
        if h_wins {
            let Some(mut h) = hedge.take() else {
                continue;
            };
            let res = h.done.take().unwrap_or_else(cancelled_run);
            if p_done.is_none()
                && let Some(f) = primary.as_mut()
                && let Some(o) = f.now_or_never()
            {
                p_done = Some(o);
            }
            drop(primary.take());
            // The hedge's result is the build's: so is its log, which
            // replaces the cancelled run's (concern 232 (a)).
            let won_tail = h.take_win();
            return match p_done.take() {
                Some(other) => Raced {
                    tail: won_tail,
                    ..finish_both(
                        set,
                        cx,
                        sd,
                        &book,
                        &shown,
                        r.drv_path,
                        r.agreement,
                        (h.idx, res, h.started),
                        (r.idx, other, started),
                    )
                },
                None => {
                    if !primary_lost {
                        let elapsed = Instant::now().saturating_duration_since(started);
                        // A cancelled straggler teaches its machine's speed
                        // with its expected total (`hedge::remaining`: twice
                        // its elapsed time); otherwise a machine that only
                        // ever loses races would never look slow.
                        if expected.is_some_and(|e| elapsed.as_secs_f64() >= e) {
                            let _ = set.ran(r.idx, r.pj.shape.est, Some(elapsed * 2));
                        }
                        book.add_extra(elapsed);
                        book.record(HedgeEvent::Ended {
                            drv: shown.clone(),
                            hedge: id(h.idx),
                            end: HedgeEnd::HedgeWon,
                        });
                    }
                    Raced {
                        idx: h.idx,
                        res,
                        started: h.started,
                        second: None,
                        tail: won_tail,
                    }
                }
            };
        }
        // No winner yet.
        if let Some(h) = &hedge
            && let Some(m) = &h.done
            && !passes(set, h.idx, m)
            && (succeeded(m).is_none() || p_done.is_none())
        {
            // The hedge failed (or its outputs would not be imported):
            // the original run goes on alone.
            if primary_lost {
                // The original run was lost: the hedge's verdict is the
                // build's, and so are its log and tail.
                let Some(mut h) = hedge.take() else { continue };
                let tail = h.take_win();
                return Raced {
                    idx: h.idx,
                    res: h.done.take().unwrap_or_else(cancelled_run),
                    started: h.started,
                    second: None,
                    tail,
                };
            }
            if succeeded(m).is_none() {
                if let Monitored::Done(crate::RunOutcome::Lost(l)) = m
                    && !drop_lost_holders(set, h.idx, l)
                {
                    set.lost(h.idx);
                }
                book.add_extra(Instant::now().saturating_duration_since(h.started));
                book.record(HedgeEvent::Ended {
                    drv: shown.clone(),
                    hedge: id(h.idx),
                    end: HedgeEnd::HedgeFailed,
                });
                hedge = None;
            }
        }
        if let Some(m) = &p_done {
            let h_running = hedge.as_ref().is_some_and(|h| h.fut.is_some());
            if succeeded(m).is_none() || !h_running {
                // The original run's verdict stands (a failure, or no
                // hedge left to win): cancel the hedge.
                let res = p_done.take().unwrap_or_else(cancelled_run);
                match hedge.take() {
                    Some(h) if h.done.is_some() => {
                        let other = h.done.unwrap_or_else(cancelled_run);
                        return finish_both(
                            set,
                            cx,
                            sd,
                            &book,
                            &shown,
                            r.drv_path,
                            r.agreement,
                            (r.idx, res, started),
                            (h.idx, other, h.started),
                        );
                    }
                    Some(h) => {
                        book.add_extra(Instant::now().saturating_duration_since(h.started));
                        book.record(HedgeEvent::Ended {
                            drv: shown.clone(),
                            hedge: id(h.idx),
                            end: HedgeEnd::PrimaryWon,
                        });
                    }
                    None => {}
                }
                return Raced {
                    idx: r.idx,
                    res,
                    started,
                    second: None,
                    tail: None,
                };
            }
        }
    }
}

fn cancelled_run() -> Monitored {
    Monitored::Done(crate::RunOutcome::Lost(Lost::new(
        LostAt::Running,
        "internal error: a hedged run without a result",
    )))
}

/// Start the second run if the policy, the cap and idle capacity allow.
#[allow(clippy::too_many_arguments)]
fn start_hedge<'a>(
    inner: &'a Inner,
    policy: &tokio::sync::watch::Receiver<Policy>,
    r: &Race<'_>,
    cfg: &hedge::HedgeConfig,
    book: &crate::place::HedgeBook,
    job: &BuildJob,
    expected: Option<f64>,
    started: tokio::time::Instant,
    now: tokio::time::Instant,
    shown: &str,
) -> Option<HedgeRun<'a>> {
    let set = r.set;
    // Spare capacity only: no build waits anywhere (Decision 22).
    if set.any_waiting() {
        return None;
    }
    let free: Vec<usize> = r
        .others
        .iter()
        .copied()
        .filter(|&i| {
            !set.is_retired(i)
                && set.usable(i, now)
                && set.get(i).is_some_and(|e| {
                    let p = e.pool();
                    p.in_use().0 < p.limits().0 && p.waiting() == 0
                })
        })
        .collect();
    if free.is_empty() {
        return None;
    }
    let ts = set.expected(r.pj, &free);
    let (k, target) = ts
        .iter()
        .copied()
        .enumerate()
        .min_by(|a, b| a.1.total_cmp(&b.1))?;
    let best = free[k];
    let primary_class = set.get(r.idx).map(|e| e.class());
    let run = hedge::RunView {
        elapsed: now.saturating_duration_since(started).as_secs_f64(),
        expected,
        is_fod: r.pj.shape.is_fod,
        needs_agreement: r.agreement && primary_class == Some(TrustClass::Verified),
        costs_reconnect: costs_reconnect(set, r.idx) || costs_reconnect(set, best),
    };
    let fleet = hedge::FleetView {
        target,
        top_remaining: book.top_remaining(now),
    };
    let why = hedge::decide(cfg, &run, &fleet)?;
    let slot = book.try_slot(
        cfg.cap(set.fleet_slots()),
        r.pj.shape.is_fod.then_some(cfg.fod_max),
    )?;
    let exec = set.get(best)?;
    let grant = exec.pool().try_acquire(r.cores)?;
    let mut job = job.clone();
    let log = crate::SpeculativeLog::new();
    job.speculative = Some(log.clone());
    job.staging = exec.remote().map(|_| {
        let plan = set.plan(r.pj, best);
        set.staged(best, &plan);
        plan
    });
    tracing::info!(
        target: "ekabuild::hedge",
        "hedging {shown} ({why}) on '{}' (T={target:.1}s) beside '{}'",
        exec.id().0,
        set.get(r.idx).map(|e| e.id().0).unwrap_or_default()
    );
    book.record(HedgeEvent::Started {
        drv: shown.to_owned(),
        primary: set.get(r.idx).map(|e| e.id())?,
        hedge: exec.id(),
        why,
    });
    // Watched as a first run, with its own deadlines and log; its events
    // are not forwarded (concern 232).
    let policy = policy.clone();
    let fut = Box::pin(async move {
        monitor::run_speculative(inner, exec.as_ref(), policy, job, grant).await
    });
    Some(HedgeRun {
        idx: best,
        started: now,
        fut: Some(fut),
        done: None,
        tail: None,
        log: HedgeLog(log),
        _slot: slot,
    })
}

/// Both runs finished: `win` counts. Compare their outputs (a
/// reproducibility check); with a `verified` run among them the build
/// node compares them as agreement instead.
#[allow(clippy::too_many_arguments)]
fn finish_both(
    set: &crate::ExecutorSet,
    cx: &NodeCx,
    sd: &ekabuild_core::StoreDir,
    book: &crate::place::HedgeBook,
    shown: &str,
    drv_path: &StorePath,
    agreement: bool,
    win: (usize, Monitored, tokio::time::Instant),
    other: (usize, Monitored, tokio::time::Instant),
) -> Raced {
    let id = |i: usize| {
        set.get(i)
            .map_or_else(|| crate::ExecutorId(String::new()), |e| e.id())
    };
    let class = |i: usize| set.get(i).map_or(TrustClass::Untrusted, |e| e.class());
    let hedge_idx = if win.2 > other.2 { win.0 } else { other.0 };
    let agree = match (succeeded(&win.1), succeeded(&other.1)) {
        (Some(Some(a)), Some(Some(b))) => {
            let verified =
                class(win.0) == TrustClass::Verified || class(other.0) == TrustClass::Verified;
            match disagreement(sd, a, b) {
                None => {
                    // Both copies are the same: both are holders (if the
                    // other's would be imported too).
                    if !(agreement && verified) && passes(set, other.0, &other.1) {
                        set.built_remote(other.0, drv_path, b);
                    }
                    Some(true)
                }
                Some(d) => {
                    let d = format!("'{}' and '{}' disagree: {d}", id(win.0).0, id(other.0).0);
                    book.record(HedgeEvent::Mismatch {
                        drv: shown.to_owned(),
                        a: id(win.0),
                        b: id(other.0),
                        why: d.clone(),
                    });
                    if !(agreement && verified) {
                        cx.warn(&format!(
                            "warning: hedged runs of '{shown}' differ, the derivation is not \
                             deterministic: {d}; keeping the output of '{}'",
                            id(win.0).0
                        ));
                        // The other copy is not used, nor a staging source.
                        if let Some(r) = set.get(other.0).as_ref().and_then(|e| e.remote()) {
                            r.inventory().mark_absent(
                                b.values().map(|o| &o.path),
                                tokio::time::Instant::now(),
                            );
                        }
                    }
                    Some(false)
                }
            }
        }
        (Some(_), Some(_)) => None,
        _ => None,
    };
    if let (Some(_), Some(_)) = (succeeded(&win.1), succeeded(&other.1)) {
        let loser_secs = other.2.elapsed();
        book.add_extra(loser_secs);
    }
    book.record(HedgeEvent::Ended {
        drv: shown.to_owned(),
        hedge: id(hedge_idx),
        end: HedgeEnd::BothFinished { agree },
    });
    Raced {
        tail: None,
        idx: win.0,
        res: win.1,
        started: win.2,
        second: Some(other),
    }
}

/// The first run of a derivation on a `verified` executor, held back
/// until another executor agrees (`docs/m5-design.md` §5.1).
struct FirstRun {
    idx: usize,
    uri: String,
    outs: crate::RemoteOutputs,
}

/// A build node's `verified` agreement state.
#[derive(Default)]
struct Verify {
    /// A verified run waiting for a second one.
    first: Option<FirstRun>,
    /// Two verified runs disagreed: only `trusted` executors now.
    trusted_rerun: bool,
    disagreement: String,
}

/// How an executor is named in messages (a machine's store URI).
fn exec_uri(e: &Arc<dyn crate::Executor>) -> String {
    e.id().0
}

/// Why two runs' outputs differ, if they do: the same outputs at the same
/// paths, with the same narHash, narSize and references.
fn disagreement(
    sd: &ekabuild_core::StoreDir,
    a: &crate::RemoteOutputs,
    b: &crate::RemoteOutputs,
) -> Option<String> {
    if a.keys().ne(b.keys()) {
        return Some("they built different outputs".to_owned());
    }
    for (name, x) in a {
        let y = &b[name];
        if x.path != y.path {
            return Some(format!(
                "output '{name}' is '{}' on one and '{}' on the other",
                sd.display(&x.path),
                sd.display(&y.path)
            ));
        }
        if x.info.nar_hash != y.info.nar_hash
            || x.info.nar_size != y.info.nar_size
            || x.info.references != y.info.references
        {
            return Some(format!(
                "output '{}' differs (narHash {} vs {})",
                sd.display(&x.path),
                x.info
                    .nar_hash
                    .to_string_as(ekabuild_core::HashFormat::Sri, true),
                y.info
                    .nar_hash
                    .to_string_as(ekabuild_core::HashFormat::Sri, true)
            ));
        }
    }
    None
}

/// `keep-intermediates` (§4.2): copy remote outputs home in the
/// background, without home demand.
fn keep_intermediates(
    inner: &Arc<Inner>,
    set: &Arc<crate::ExecutorSet>,
    outs: &crate::RemoteOutputs,
) {
    let keep = set.config().keep_intermediates;
    let paths: Vec<StorePath> = outs
        .values()
        .filter(|o| keep.keeps(o.info.nar_size))
        .map(|o| o.path.clone())
        .collect();
    if paths.is_empty() {
        return;
    }
    let (set, store) = (Arc::clone(set), Arc::clone(&inner.store));
    tokio::spawn(async move {
        if let Err(e) = set.materialise(&store, &paths).await {
            tracing::debug!("keep-intermediates: copying outputs home: {e:?}");
        }
    });
}

// ---------------------------------------------------------------------
// Deferred substitution (`remote-defer-substitution`, `docs/m5-design.md`
// WP10, upstream issue #13475)

/// An input whose substitution at home was deferred.
#[derive(Debug, Clone)]
pub(crate) struct Deferred {
    /// Its NAR size and references, from the substituters.
    pub(crate) meta: PathMeta,
    /// How home obtains it after all.
    pub(crate) obtain: Obtain,
}

/// How home obtains a deferred input after all.
#[derive(Debug, Clone)]
pub(crate) enum Obtain {
    /// The goal of the derivation output it is, as without deferral: it
    /// substitutes the output or, failing that, builds it.
    Goal {
        drv: SingleDerivedPath,
        output: String,
        profile: Profile,
    },
    /// Its substitution (an input source, or a reference of a deferred
    /// input).
    Path { subst: Option<SubstRef> },
}

/// Whether derivation `drv_path` lets its outputs be substituted
/// (`allowSubstitutes`, or `always-allow-substitutes`).
async fn substitutes_allowed(inner: &Inner, drv_path: &StorePath) -> bool {
    let Ok(drv) = inner.store.read_derivation(drv_path).await else {
        return false;
    };
    drv.options(inner.store_dir(), inner.config.xp)
        .is_ok_and(|(o, _)| o.substitutes_allowed(inner.config.always_allow_substitutes))
}

/// Defer the substitution of input `p` (not valid at home, held by no
/// remote) if `profile` substitutes and its substituters know `p` and
/// every reference of it that home lacks: then the closure is recorded in
/// [`Inner::deferred`] (`p` with `obtain`, the references with their
/// substitution) and `true` is returned. Any error asking means `false`:
/// the input is substituted at home as upstream does.
async fn defer(
    inner: &Arc<Inner>,
    profile: &Profile,
    p: &StorePath,
    obtain: Obtain,
) -> Result<bool, String> {
    if !profile.use_substitutes || profile.mode == BuildMode::Repair {
        return Ok(false);
    }
    let Some(sub) = &profile.subst else {
        return Ok(false);
    };
    let mut found: BTreeMap<StorePath, PathMeta> = BTreeMap::new();
    let mut ask = vec![p.clone()];
    while !ask.is_empty() {
        let got = match sub.0.query_meta(ask.clone()).await {
            Ok(g) => g,
            Err(e) => {
                tracing::debug!(
                    target: "ekabuild::place",
                    "not deferring '{}': {e}",
                    inner.store_dir().display(p)
                );
                return Ok(false);
            }
        };
        let mut next: Vec<StorePath> = Vec::new();
        for q in ask {
            let Some(m) = got.get(&q) else {
                return Ok(false);
            };
            for r in &m.references {
                let known = *r == q
                    || found.contains_key(r)
                    || next.contains(r)
                    || got.contains_key(r)
                    || inner.deferred.lock().contains_key(r);
                if !known && !available(inner, r).await? {
                    next.push(r.clone());
                }
            }
            found.insert(q, m.clone());
        }
        ask = next;
    }
    let mut d = inner.deferred.lock();
    for (q, meta) in found {
        let o = if q == *p {
            obtain.clone()
        } else {
            Obtain::Path {
                subst: profile.subst.clone(),
            }
        };
        match d.get_mut(&q) {
            // A goal (which may build) beats a plain substitution.
            Some(e) if matches!(e.obtain, Obtain::Path { .. }) => e.obtain = o,
            Some(_) => {}
            None => {
                d.insert(q, Deferred { meta, obtain: o });
            }
        }
    }
    tracing::debug!(
        target: "ekabuild::place",
        "deferred substituting '{}' to the machine that builds with it",
        inner.store_dir().display(p)
    );
    Ok(true)
}

/// The deferred inputs, not valid at home, in the closure of `roots`
/// (through deferred inputs' and remote holders' references). Entries
/// that became valid at home are forgotten.
async fn deferred_closure<'a>(
    inner: &Inner,
    roots: impl IntoIterator<Item = &'a StorePath>,
) -> Result<BTreeSet<StorePath>, String> {
    let mut out = BTreeSet::new();
    if inner.deferred.lock().is_empty() {
        return Ok(out);
    }
    let mut seen: BTreeSet<StorePath> = BTreeSet::new();
    let mut stack: Vec<StorePath> = roots.into_iter().cloned().collect();
    while let Some(p) = stack.pop() {
        if !seen.insert(p.clone()) {
            continue;
        }
        let refs = inner
            .deferred
            .lock()
            .get(&p)
            .map(|d| d.meta.references.clone());
        if let Some(refs) = refs {
            if inner.store.is_valid(&p).await? {
                inner.deferred.lock().remove(&p);
            } else {
                out.insert(p);
                stack.extend(refs);
            }
            continue;
        }
        if let Some(h) = inner.executors.holders().get(&p)
            && !inner.store.is_valid(&p).await?
        {
            stack.extend(h.meta.references);
        }
    }
    Ok(out)
}

/// Obtain the deferred inputs `paths` at home after all: first those that
/// are derivation outputs (their goals substitute or build them, with
/// their references), then whatever is still missing by substitution.
/// `Err(n)`: `n` of them could not be obtained.
async fn obtain_deferred(
    inner: &Arc<Inner>,
    parent: Parent,
    paths: &BTreeSet<StorePath>,
) -> Result<Result<(), usize>, String> {
    for goals in [true, false] {
        let mut deps = Vec::new();
        for p in paths {
            let Some(d) = inner.deferred.lock().get(p).cloned() else {
                continue;
            };
            if inner.store.is_valid(p).await? {
                continue;
            }
            match (d.obtain, goals) {
                (
                    Obtain::Goal {
                        drv,
                        output,
                        profile,
                    },
                    true,
                ) => deps.push(goal_dep(
                    inner,
                    parent,
                    drv,
                    OutputsSpec::names([output]),
                    profile,
                )),
                (Obtain::Path { subst }, false) => {
                    deps.push(path_dep(inner, parent, p.clone(), false, subst, None));
                }
                _ => {}
            }
        }
        let j = join(deps, false).await;
        if let Some(e) = j.error {
            return Err(e);
        }
        if j.nr_failed() != 0 {
            return Ok(Err(j.nr_failed()));
        }
        if j.results.iter().any(Option::is_none) {
            return Err("cancelled".to_owned());
        }
    }
    let mut d = inner.deferred.lock();
    for p in paths {
        d.remove(p);
    }
    Ok(Ok(()))
}

/// The closure of `inputs`, as far as the store (and the holders) know
/// references; fills `meta` with what is known of each path.
async fn input_closure(
    inner: &Inner,
    inputs: &BTreeSet<StorePath>,
    meta: &mut HashMap<StorePath, PathMeta>,
) -> Result<Vec<StorePath>, String> {
    let mut seen: BTreeSet<StorePath> = BTreeSet::new();
    let mut stack: Vec<StorePath> = inputs.iter().cloned().collect();
    while let Some(p) = stack.pop() {
        if !seen.insert(p.clone()) {
            continue;
        }
        let m = match inner.store.path_meta(&p).await? {
            Some(m) => Some(m),
            None => match inner.executors.holders().get(&p) {
                Some(h) => Some(h.meta),
                None => inner.deferred.lock().get(&p).map(|d| d.meta.clone()),
            },
        };
        if let Some(m) = m {
            stack.extend(m.references.iter().filter(|r| !seen.contains(*r)).cloned());
            meta.insert(p, m);
        }
    }
    Ok(seen.into_iter().collect())
}

/// The paths of `closure` that are only on remote holders.
/// Closure paths that were held remotely, whose holders are all gone,
/// and that are not valid at home.
async fn orphaned(inner: &Inner, closure: &[StorePath]) -> Result<Vec<StorePath>, String> {
    let mut out = Vec::new();
    if inner.executors.holders().is_empty() {
        return Ok(out);
    }
    for p in closure {
        if inner
            .executors
            .holders()
            .get(p)
            .is_some_and(|h| h.holders.is_empty())
            && !inner.store.is_valid(p).await?
        {
            out.push(p.clone());
        }
    }
    Ok(out)
}

/// Drop the holders a staging to `idx` could not read from
/// (`l.holders_lost`); those paths are not on `idx` either (the plan
/// marked them present optimistically). Whether there were any (then `idx`
/// is not at fault).
fn drop_lost_holders(set: &crate::ExecutorSet, idx: usize, l: &Lost) -> bool {
    for (p, e) in &l.holders_lost {
        tracing::info!(
            "'{}' could not deliver '{p}' for staging; dropping it as a holder",
            e.0
        );
        set.holders().drop_holder(p, e);
    }
    if let Some(exec) = set.get(idx)
        && let Some(r) = exec.remote()
    {
        r.inventory().mark_absent(
            l.holders_lost.iter().map(|(p, _)| p),
            tokio::time::Instant::now(),
        );
    }
    !l.holders_lost.is_empty()
}

/// The deferred inputs a lost staging to `idx` did not deliver: not on
/// `idx` after all (the plan marked them present optimistically).
fn not_staged(set: &crate::ExecutorSet, idx: usize, deferred: &BTreeSet<StorePath>) {
    if let Some(exec) = set.get(idx)
        && let Some(r) = exec.remote()
    {
        r.inventory()
            .mark_absent(deferred.iter(), tokio::time::Instant::now());
    }
}

async fn missing_at_home(
    inner: &Inner,
    closure: &[StorePath],
) -> Result<BTreeSet<StorePath>, String> {
    let mut out = BTreeSet::new();
    if inner.executors.holders().is_empty() {
        return Ok(out);
    }
    for p in closure {
        if inner.executors.holders().holds(p) && !inner.store.is_valid(p).await? {
            out.insert(p.clone());
        }
    }
    Ok(out)
}
