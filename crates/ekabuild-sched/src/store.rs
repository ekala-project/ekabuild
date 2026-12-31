//! What the scheduler needs from the rest of the daemon: the store, the
//! substituters and a clock. All are traits so that the scheduler does no
//! I/O itself; `ekabuildd` implements them over `ekabuild-store` and
//! `ekabuild-subst`, the tests over in-memory fakes.

use std::fmt;
use std::hash::{Hash, Hasher};
use std::sync::Arc;

use ekabuild_core::derivation::{BasicDerivation, Derivation};
use ekabuild_core::{BuildFailureStatus, ContentAddress, DrvOutput, StorePath, UnkeyedRealisation};
use futures::future::BoxFuture;

/// A store error: its message, reported as upstream reports an `Error`
/// thrown inside a goal (the whole operation fails).
pub type StoreResult<T> = Result<T, String>;

/// Paths to repair, each with the derivation that outputs it
/// ([`StoreView::closure_to_repair`]).
pub type ToRepair = Vec<(StorePath, Option<StorePath>)>;

/// Sampled chunks of paths ([`StoreView::path_samples`]).
pub type PathSamples = Vec<(StorePath, Arc<[crate::place::ChunkSample]>)>;

/// What [`StoreView::hold_root`] returns: a temp root, released on drop.
pub type RootHold = Box<dyn std::any::Any + Send + Sync>;

/// The store as the scheduler sees it. Methods return `'static` futures so
/// that implementations can move blocking work to a blocking thread.
pub trait StoreView: Send + Sync + 'static {
    /// `isValidPath`.
    fn is_valid(&self, path: &StorePath) -> BoxFuture<'static, StoreResult<bool>>;

    /// `Worker::pathContentsGood`, used in repair mode: valid, and the
    /// contents still hash to the registered NAR hash.
    fn contents_good(&self, path: &StorePath) -> BoxFuture<'static, StoreResult<bool>> {
        self.is_valid(path)
    }

    /// `DerivationGoal::repairClosure`'s check: the paths of the closure
    /// of the valid `path` (without `exclude`, the derivation's own
    /// outputs) whose contents are not good ([`contents_good`](Self::contents_good)),
    /// each with the derivation of `drv_path`'s closure (if it is valid)
    /// that outputs it, if any. The default finds none.
    fn closure_to_repair(
        &self,
        drv_path: &StorePath,
        path: &StorePath,
        exclude: Vec<StorePath>,
    ) -> BoxFuture<'static, StoreResult<ToRepair>> {
        let _ = (drv_path, path, exclude);
        Box::pin(futures::future::ready(Ok(Vec::new())))
    }

    /// `addTempRoot(path)` for a goal (the GC's view of the scheduler's
    /// roots: a goal's path, derivation, inputs and known outputs), held
    /// while the returned value lives. Once the future resolves, a running
    /// GC does not delete `path`; if it was deleting it, the future waits
    /// for that, so the caller's validity check that follows is current.
    /// The default holds nothing (a store without a GC).
    fn hold_root(&self, path: &StorePath) -> BoxFuture<'static, Option<RootHold>> {
        let _ = path;
        Box::pin(futures::future::ready(None))
    }

    /// `readDerivation` of a valid `.drv`.
    fn read_derivation(&self, drv_path: &StorePath) -> BoxFuture<'static, StoreResult<Derivation>>;

    /// The build-trace entry (realisation) of a derivation output whose
    /// path is not known statically (floating CA, deferred). `None` if the
    /// output was never built here.
    fn realisation(
        &self,
        drv_path: &StorePath,
        output: &str,
    ) -> BoxFuture<'static, StoreResult<Option<StorePath>>> {
        let _ = (drv_path, output);
        Box::pin(futures::future::ready(Ok(None)))
    }

    /// The raw build-trace entry of a derivation output
    /// (`queryRealisation`): its output path whether or not that path is
    /// valid. The default asks [`StoreView::realisation`], which only
    /// knows valid ones.
    fn trace_entry(
        &self,
        drv_path: &StorePath,
        output: &str,
    ) -> BoxFuture<'static, StoreResult<Option<StorePath>>> {
        self.realisation(drv_path, output)
    }

    /// `registerDrvOutput(…, NoCheckSigs)`: record that `id` is realised
    /// by the valid `path` (merging with an existing, identical entry).
    /// The default does nothing.
    fn register_trace_entry(
        &self,
        id: &DrvOutput,
        path: &StorePath,
    ) -> BoxFuture<'static, StoreResult<()>> {
        let _ = (id, path);
        Box::pin(futures::future::ready(Ok(())))
    }

    /// NAR size and references of a valid path, for placement (input
    /// closures and the shipping cost). `None` when unknown; the default
    /// knows nothing, which makes closures their roots only.
    fn path_meta(
        &self,
        path: &StorePath,
    ) -> BoxFuture<'static, StoreResult<Option<crate::place::PathMeta>>> {
        let _ = path;
        Box::pin(futures::future::ready(Ok(None)))
    }

    /// The sampled chunks (`K_p`, `docs/m6-design.md` §5) of those of
    /// `paths` that are valid with content here, for the chunk-level
    /// placement estimate. The default knows none (placement uses `ρ`).
    fn path_samples(&self, paths: Vec<StorePath>) -> BoxFuture<'static, StoreResult<PathSamples>> {
        let _ = paths;
        Box::pin(futures::future::ready(Ok(Vec::new())))
    }

    /// Past runs for a job (`placement-estimates = history`,
    /// `docs/m7-design.md` §5.1). The default knows none.
    fn build_history(
        &self,
        key: crate::place::HistoryKey,
    ) -> BoxFuture<'static, StoreResult<crate::place::HistoryRows>> {
        let _ = key;
        Box::pin(futures::future::ready(Ok(
            crate::place::HistoryRows::default(),
        )))
    }

    /// Record a finished build into the history, with its executor's
    /// learnt speed. The default forgets it.
    fn record_build(
        &self,
        record: crate::place::BuildRecord,
    ) -> BoxFuture<'static, StoreResult<()>> {
        let _ = record;
        Box::pin(futures::future::ready(Ok(())))
    }

    /// The persisted learnt speeds: `(executor id, speed, samples)`.
    fn machine_speeds(&self) -> BoxFuture<'static, StoreResult<Vec<(String, f64, u32)>>> {
        Box::pin(futures::future::ready(Ok(Vec::new())))
    }

    /// `writeDerivation` of a resolved derivation, before it is built
    /// (`nix:src/libstore/build/derivation-goal.cc:322-338`).
    fn write_derivation(&self, drv: &BasicDerivation)
    -> BoxFuture<'static, StoreResult<StorePath>>;
}

/// Result of a successful [`Substitute::substitute`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SubstOutcome {
    AlreadyValid,
    Substituted,
}

/// A failed substitution, with upstream's status (`NoSubstituters`,
/// `TransientFailure`, `DependencyFailed`, …) and message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SubstFailure {
    pub status: BuildFailureStatus,
    pub msg: String,
}

/// One client configuration's substituters (`ekabuild-subst`'s
/// `Substituter` plus the daemon's sink, in `ekabuildd`). It substitutes
/// a path and its missing references, verifying before it commits.
///
/// The daemon-wide `max-substitution-jobs` limit belongs to the
/// implementation (`ekabuild-subst` shares one semaphore between all its
/// substituters); [`crate::SchedConfig::max_substitution_jobs`] can bound
/// whole substitutions on top of that.
pub trait Substitute: Send + Sync + 'static {
    /// Identity: substitutions of one path are shared between requests
    /// whose substituters have equal keys (the same caches, keys and
    /// trust settings).
    fn key(&self) -> &str;

    /// Substitute `path` (`StoreObjectSubstitutionGoal`). With `repair`,
    /// substitute it even if it is valid. `ca` is the path's content
    /// address if known (a fixed-output derivation's output): caches for
    /// another store dir can serve it then.
    fn substitute(
        &self,
        path: &StorePath,
        repair: bool,
        ca: Option<&ContentAddress>,
    ) -> BoxFuture<'static, Result<SubstOutcome, SubstFailure>>;

    /// Substitute the build-trace entry (realisation) of `id`, without
    /// the object it names (`BuildTraceEntrySubstitutionGoal` after its
    /// local lookup): ask the caches in priority order, ignore entries
    /// lacking a trusted signature (unless the cache is trusted), and
    /// register the one found locally with signature checks. A
    /// `NoSubstituters` failure means no cache had it; `TransientFailure`
    /// that some cache failed to answer.
    fn substitute_trace_entry(
        &self,
        id: &DrvOutput,
    ) -> BoxFuture<'static, Result<UnkeyedRealisation, SubstFailure>> {
        let _ = id;
        Box::pin(futures::future::ready(Err(SubstFailure {
            status: BuildFailureStatus::NoSubstituters,
            msg: String::new(),
        })))
    }

    /// `querySubstitutablePathInfos` for placement: the NAR size and
    /// references of those of `paths` some substituter has, without
    /// fetching anything (`remote-defer-substitution`, `docs/m5-design.md`
    /// WP10). The default knows none, so nothing is deferred.
    fn query_meta(
        &self,
        paths: Vec<StorePath>,
    ) -> BoxFuture<
        'static,
        Result<std::collections::BTreeMap<StorePath, crate::place::PathMeta>, String>,
    > {
        let _ = paths;
        Box::pin(futures::future::ready(
            Ok(std::collections::BTreeMap::new()),
        ))
    }
}

/// A substituter compared and hashed by its [`Substitute::key`].
#[derive(Clone)]
pub(crate) struct SubstRef(pub(crate) Arc<dyn Substitute>);

impl PartialEq for SubstRef {
    fn eq(&self, other: &Self) -> bool {
        self.0.key() == other.0.key()
    }
}

impl Eq for SubstRef {}

impl Hash for SubstRef {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.0.key().hash(state);
    }
}

impl fmt::Debug for SubstRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("SubstRef").field(&self.0.key()).finish()
    }
}

/// Wall-clock time for `startTime`/`stopTime` (seconds since the epoch).
/// Timeouts use `tokio::time`, not this.
pub trait Clock: Send + Sync + 'static {
    fn now(&self) -> i64;
}

/// The system clock.
#[derive(Debug, Clone, Copy, Default)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now(&self) -> i64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
            .unwrap_or(0)
    }
}
