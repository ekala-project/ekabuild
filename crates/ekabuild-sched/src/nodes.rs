//! The goals: what each node does once created (`graph` handles sharing
//! and cancellation). Upstream references are to
//! `nix:src/libstore/build/` at 2.37.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use ekabuild_core::derivation::options::DerivationOptions;
use ekabuild_core::derivation::resolution::{should_resolve, try_resolve, unresolve};
use ekabuild_core::derivation::{
    BasicDerivation, Derivation, DerivationOutput, ExperimentalFeature,
};
use ekabuild_core::{
    BuildFailure, BuildFailureStatus, BuildOutcome, BuildResult, BuildSuccess, BuildSuccessStatus,
    ContentAddress, DrvOutput, OutputsSpec, SingleDerivedPath, StorePath, UnkeyedRealisation,
};
use futures::StreamExt;
use futures::stream::FuturesUnordered;

use crate::executor::{BuildEvent, BuildJob, BuiltOutputs, JobShape, Rejection, RunFailure};
use crate::graph::{self, Dep, NodeCx, NodeKey, Outcome, Parent, Policy, Profile, Shared};
use crate::locks::LockKey;
use crate::monitor::{self, Monitored, Tail};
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
    let joined = join(deps, profile.keep_going).await;
    let mut out = Vec::with_capacity(targets.len());
    let mut error = None;
    let results: Vec<Option<BuildResult>> = joined
        .results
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
    for i in index {
        out.push(results[i].clone());
    }
    Ok(out)
}

// ---------------------------------------------------------------------
// Store helpers

async fn valid(inner: &Inner, path: &StorePath, repair: bool) -> Result<bool, String> {
    if !inner.store.is_valid(path).await? {
        return Ok(false);
    }
    if repair {
        return inner.store.contents_good(path).await;
    }
    Ok(true)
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
    let _root = inner.root(&path);
    if !repair && inner.store.is_valid(&path).await? {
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
    let _root = inner.root(&drv_path);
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
    let _roots: Vec<RootGuard> = known_outputs(&inner, &drv)
        .iter()
        .map(|p| inner.root(p))
        .collect();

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
                // `repairClosure` (repairing the rest of the output
                // closure) is not implemented yet: concern.
                BuildMode::Repair => {
                    return Ok(success(BuildSuccessStatus::AlreadyValid, built_one(p)));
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
    let _input_roots: Vec<RootGuard> = srcs.iter().map(|p| inner.root(p)).collect();

    // Obtain the inputs that came from derivation outputs.
    let input_profile = if repair {
        profile.clone()
    } else {
        profile.normal()
    };
    let mut deps = Vec::new();
    for (p, idrv, o) in &origins {
        if inner.store.is_valid(p).await? {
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

    let basic: BasicDerivation = (*drv).clone().map_inputs(|_| srcs);
    if store_drv {
        inner.store.write_derivation(&basic).await?;
    }

    // `DerivationBuildingGoal::realiseInputs`: substitute missing sources.
    let mut deps = Vec::new();
    for p in &basic.inputs {
        if inner.store.is_valid(p).await? {
            continue;
        }
        if !profile.use_substitutes {
            return Err(msg::no_substitution(sd, p, &drv_path));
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
                Some(p) if inner.store.is_valid(&p).await? => {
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
            let _root = inner.root(&r.out_path);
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
    let _root = inner.root(&drv_path);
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
    let _roots: Vec<RootGuard> = std::iter::once(&drv_path)
        .chain(drv.inputs.iter())
        .map(|p| inner.root(p))
        .collect();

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

    let shape = JobShape {
        system: String::from_utf8_lossy(&drv.platform).into_owned(),
        required_features: options.get_required_system_features(drv_type),
        prefer_local_build: options.prefer_local_build,
        is_builtin: drv.is_builtin(),
    };
    let executor = &inner.executor;
    let eligible = executor.eligible(&shape);
    let pool = executor.pool();
    let shown = sd.display(&drv_path);
    let rejected = |p: &Policy| -> Option<BuildResult> {
        let zero = !p.local_builds || pool.limits().0 == 0;
        match (&eligible, zero) {
            (Ok(()), false) => None,
            (Ok(()), true) => Some(failure(
                BuildFailureStatus::InputRejected,
                msg::reject(&shown, true, &Rejection::default()),
            )),
            (Err(r), z) => Some(failure(
                BuildFailureStatus::InputRejected,
                msg::reject(&shown, z, r),
            )),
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

    let ticket = pool.ticket();
    pool.set_rank(ticket, cx.rank.clone());
    let mut lost = 0;
    loop {
        // Admission; re-evaluated when the interested requests change.
        let grant = loop {
            let p = policy.borrow_and_update().clone();
            if let Some(r) = rejected(&p) {
                return Ok(r);
            }
            if p.nested {
                break pool.acquire_nested(p.cores);
            }
            if let Some(reason) = pool.wait_reason() {
                cx.emit(&BuildEvent::Waiting(reason.to_owned()));
            }
            tokio::select! {
                g = pool.acquire(ticket, p.priority, p.cores) => break g,
                r = policy.changed() => {
                    if r.is_err() {
                        break pool.acquire(ticket, p.priority, p.cores).await;
                    }
                }
            }
        };
        let job = BuildJob {
            drv_path: drv_path.clone(),
            drv: Arc::clone(&drv),
            options: Arc::clone(&options),
            mode,
            outputs: outputs.clone(),
            context: policy.borrow().context.clone(),
            path_locks: crate::locks::PathLocks::new(Arc::clone(&inner.locks)),
        };
        let mut tail = Tail::default();
        let res = monitor::run(&inner, &cx, &mut policy, job, grant, &mut tail).await;
        let log_lines = policy.borrow().log_lines;
        return Ok(match res {
            Monitored::Done(crate::RunOutcome::Registered(outs, timings)) => BuildResult {
                outcome: BuildOutcome::Success(BuildSuccess {
                    status: BuildSuccessStatus::Built,
                    built_outputs: outs,
                }),
                timings,
            },
            Monitored::Done(crate::RunOutcome::Failed(f, timings)) => {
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
            Monitored::Done(crate::RunOutcome::Lost(reason)) => {
                lost += 1;
                if lost > inner.config.max_lost_retries {
                    failure(
                        BuildFailureStatus::TransientFailure,
                        msg::lost(sd, &drv_path, &reason),
                    )
                } else {
                    cx.warn(&format!("{}; retrying", msg::lost(sd, &drv_path, &reason)));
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
