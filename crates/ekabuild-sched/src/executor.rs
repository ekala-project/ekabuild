//! The executor seam (`docs/m3-design.md` §3.3; `research/orchestrator.md`
//! §4.4, §5).
//!
//! An [`Executor`] runs one build of a resolved derivation whose inputs are
//! valid at home or at a holder named in the job's [`StagingPlan`]. The
//! local executor is `ekabuild-build`'s `LocalExecutor`; remote machines
//! (stock `ssh-ng`/`ssh` daemons, ekabuild peers) implement
//! [`RemoteExecutor`] too, and placement ([`crate::place`]) picks one per
//! job (`docs/m5-design.md` §2.1).
//!
//! The scheduler, not the executor, owns the log sink, `max-silent-time`,
//! `timeout`, `max-build-log-size` and the `log-lines` tail: it watches the
//! [`BuildEvent`]s and drops the [`Executor::run`] future to kill the
//! build. Remote executors thus get the same enforcement as local ones, and
//! logs always stream home (Decision 8).

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use ekabuild_core::derivation::{BasicDerivation, DerivationOptions};
use ekabuild_core::{
    BuildFailure, BuildFailureStatus, BuildSuccessStatus, BuildTimings, StorePath,
    UnkeyedRealisation, UnkeyedValidPathInfo,
};
use futures::future::BoxFuture;
use futures::stream::BoxStream;
use tokio::sync::mpsc;

use crate::BuildMode;
use crate::locks::PathLocks;
use crate::place::{ExecStats, PathInventory, StagingPlan};
use crate::pool::{Grant, TokenPool};

/// Identifies an executor in logs and in placement decisions.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ExecutorId(pub String);

/// An executor's trust class (Decision 7, `docs/m5-design.md` §5.1).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum TrustClass {
    /// All jobs; imports need a machine signature or a verified CA.
    #[default]
    Trusted,
    /// Jobs that are not `trusted_only`; outputs need a second executor's
    /// agreement before they are used.
    Verified,
    /// Fixed-output derivations only.
    Untrusted,
}

impl TrustClass {
    /// Whether an executor of this class may run `job` (§5.1).
    pub fn admits(self, job: &JobShape) -> bool {
        match self {
            Self::Trusted => true,
            Self::Verified => !job.trusted_only,
            Self::Untrusted => job.is_fod && !job.trusted_only,
        }
    }
}

/// What placement looks at (OR §6 (a)): system, features, locality
/// preference, trust needs, the input closure and the expected duration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JobShape {
    /// The derivation's `system`.
    pub system: String,
    /// `getRequiredSystemFeatures` (including `ca-derivations` for
    /// derivations without statically known output paths).
    pub required_features: BTreeSet<String>,
    pub prefer_local_build: bool,
    /// `builtin:` builders run on any platform.
    pub is_builtin: bool,
    /// A fixed-output derivation (the only jobs `untrusted` executors take).
    pub is_fod: bool,
    /// Must stay on `trusted` executors (§5.1: FODs with `impureEnvVars`,
    /// `__noChroot`, `remote-trusted-only`).
    pub trusted_only: bool,
    /// `__noChroot`: ekabuildd peers and leases refuse it (they always
    /// sandbox builds they serve, `docs/m6-design.md` §8.4), so it is
    /// never placed on them.
    pub no_chroot: bool,
    /// The inputs' closure, as far as the store knows the references
    /// (computed only when there is more than one executor; empty
    /// otherwise).
    pub input_closure: Arc<[StorePath]>,
    /// Expected duration from build history, if any.
    pub est: Option<Duration>,
    /// Estimated peak memory from build history, bytes, if any
    /// (`place::memory_estimate`): memory admission on the local pool and
    /// the `memory` of reservations on remote builders.
    pub peak_mem: Option<u64>,
}

impl JobShape {
    /// A shape with only system and features (tests, simple callers).
    pub fn new(system: impl Into<String>, required_features: BTreeSet<String>) -> Self {
        Self {
            system: system.into(),
            required_features,
            prefer_local_build: false,
            is_builtin: false,
            is_fod: false,
            trusted_only: false,
            no_chroot: false,
            input_closure: Arc::from(Vec::new()),
            est: None,
            peak_mem: None,
        }
    }
}

/// Why an executor cannot run a job: upstream's `WrongLocalStore`
/// (`nix:src/libstore/build/derivation-building-goal.cc:403-429`). The
/// scheduler formats the `InputRejected` message.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Rejection {
    /// `(derivation system, executor system)`.
    pub bad_platform: Option<(String, String)>,
    /// `(required features, available features)`.
    pub missing_features: Option<(BTreeSet<String>, BTreeSet<String>)>,
}

/// Opaque per-request settings for the executor (the client's
/// `keep-failed`, `post-build-hook`, `build-dir`, …), set by the daemon in
/// [`RequestOptions::context`](crate::RequestOptions::context). A build
/// shared by several requests gets the context of the oldest one.
/// Compared by identity.
#[derive(Clone)]
pub struct JobContext(pub Arc<dyn std::any::Any + Send + Sync>);

impl JobContext {
    pub fn new<T: std::any::Any + Send + Sync>(value: T) -> Self {
        Self(Arc::new(value))
    }

    /// The context as `T`, if it is one.
    pub fn get<T: std::any::Any>(&self) -> Option<&T> {
        self.0.downcast_ref()
    }
}

impl PartialEq for JobContext {
    fn eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }
}

impl Eq for JobContext {}

impl std::fmt::Debug for JobContext {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("JobContext(..)")
    }
}

/// One build to run.
#[derive(Debug, Clone)]
pub struct BuildJob {
    pub drv_path: StorePath,
    /// The resolved derivation: every input is a store path.
    pub drv: Arc<BasicDerivation>,
    pub options: Arc<DerivationOptions<StorePath>>,
    pub mode: BuildMode,
    /// Each output's path, where known before the build
    /// (`initialOutputs`).
    pub outputs: BTreeMap<String, Option<StorePath>>,
    /// The requesting client's executor settings, if any.
    pub context: Option<JobContext>,
    /// The scheduler's output locks, for an output that ends up at a path
    /// the job did not lock.
    pub path_locks: PathLocks,
    /// What a remote executor must make present before it builds (from
    /// placement, §3.3). `None` for the local executor, whose inputs are
    /// valid at home.
    pub staging: Option<StagingPlan>,
    /// A speculative second run of a build that is already running
    /// elsewhere (`docs/m7-design.md` §6): it writes its own log file
    /// beside the build's, which becomes the build's log only if this run
    /// wins the race (concern 232 (a), [`SpeculativeLog`]). `None` for a
    /// build's first run, which writes the build's log file directly.
    pub speculative: Option<SpeculativeLog>,
    /// A reservation the executor granted for this job before it was
    /// placed there (late binding, `docs/m7-design.md` §5.2): the remote
    /// binds the build to it instead of reserving anew. `None` otherwise.
    pub reservation: Option<ReservationToken>,
    /// Estimated peak memory, bytes ([`JobShape::peak_mem`]): stated in
    /// the remote's slot reservation.
    pub peak_mem: Option<u64>,
}

/// The log file of a speculative run (M7e, concern 232 (a)).
///
/// A build's first run writes the build's log file (`nix log`) as any
/// build does. A hedge writes its own, at a private name beside it
/// ([`SpeculativeLog::suffix`]); once the race is decided the scheduler
/// either commits it (the hedge's result is the build's: its log replaces
/// the cancelled run's, atomically, by rename) or discards it. The
/// executor that creates the file says what committing and discarding
/// mean with [`SpeculativeLog::on_decided`], so the scheduler needs no
/// knowledge of log files. Undecided at the last clone's drop means
/// discarded.
#[derive(Clone)]
pub struct SpeculativeLog(Arc<SpecLogInner>);

struct SpecLogInner {
    tag: u64,
    state: parking_lot::Mutex<SpecState>,
}

type Finisher = Box<dyn FnOnce(bool) + Send>;

enum SpecState {
    Open(Vec<Finisher>),
    Committed,
    Discarded,
}

impl std::fmt::Debug for SpeculativeLog {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let state = match &*self.0.state.lock() {
            SpecState::Open(v) => format!("open ({} pending)", v.len()),
            SpecState::Committed => "committed".to_owned(),
            SpecState::Discarded => "discarded".to_owned(),
        };
        f.debug_struct("SpeculativeLog")
            .field("tag", &self.0.tag)
            .field("state", &state)
            .finish()
    }
}

impl Default for SpeculativeLog {
    fn default() -> Self {
        Self::new()
    }
}

impl SpeculativeLog {
    /// A new, undecided log with a tag unique in this process.
    pub fn new() -> Self {
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
        Self(Arc::new(SpecLogInner {
            tag: NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed),
            state: parking_lot::Mutex::new(SpecState::Open(Vec::new())),
        }))
    }

    /// The suffix of this run's private log file name,
    /// `.hedge-<pid>-<tag>`: distinct from the build's log and from other
    /// hedges' (`nix log` never reads it).
    pub fn suffix(&self) -> String {
        format!(".hedge-{}-{}", std::process::id(), self.0.tag)
    }

    /// Run `f(true)` when this run's log becomes the build's, `f(false)`
    /// when it is dropped; at once if that is decided already.
    pub fn on_decided(&self, f: impl FnOnce(bool) + Send + 'static) {
        let mut st = self.0.state.lock();
        match &mut *st {
            SpecState::Open(v) => v.push(Box::new(f)),
            SpecState::Committed => {
                drop(st);
                f(true);
            }
            SpecState::Discarded => {
                drop(st);
                f(false);
            }
        }
    }

    fn decide(&self, won: bool) {
        let pending = {
            let mut st = self.0.state.lock();
            if !matches!(&*st, SpecState::Open(_)) {
                // Decided once only.
                return;
            }
            let next = if won {
                SpecState::Committed
            } else {
                SpecState::Discarded
            };
            match std::mem::replace(&mut *st, next) {
                SpecState::Open(v) => v,
                _ => Vec::new(),
            }
        };
        for f in pending {
            f(won);
        }
    }

    /// This run's result is the build's: its log becomes the build's log.
    pub fn commit(&self) {
        self.decide(true);
    }

    /// This run lost (or was cancelled): its log is removed.
    pub fn discard(&self) {
        self.decide(false);
    }

    /// Whether [`SpeculativeLog::commit`] was called.
    pub fn is_committed(&self) -> bool {
        matches!(&*self.0.state.lock(), SpecState::Committed)
    }
}

impl Drop for SpecLogInner {
    fn drop(&mut self) {
        if let SpecState::Open(v) = std::mem::replace(self.state.get_mut(), SpecState::Discarded) {
            for f in v {
                f(false);
            }
        }
    }
}

/// A structured `@nix` log line or activity (`LogJson` in the design);
/// passed through verbatim.
pub type LogJson = String;

/// What a running build reports. Sent through the [`EventSink`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BuildEvent {
    /// The builder started on `machine` (empty for the local machine).
    Started {
        machine: String,
    },
    /// Builder output (merged stdout and stderr). Counts towards
    /// `max-build-log-size` and resets `max-silent-time`.
    Log(Bytes),
    /// A `setPhase` from the builder.
    Phase(String),
    Json(LogJson),
    /// `actBuildWaiting`: why the build is not running yet.
    Waiting(String),
    /// The build node ended with this status (after registration and the
    /// post-build hook). Sent by the scheduler, never by executors: the
    /// end of upstream's `DerivationBuildingGoal::tryToBuild`, where its
    /// `actBuild` activity stops and `Worker::updateProgress` counts the
    /// build as done or failed (`derivation-building-goal.cc`, `init`).
    /// Not sent for a cancelled build.
    Finished(Result<BuildSuccessStatus, BuildFailureStatus>),
    /// The node's whole result, sent just before [`BuildEvent::Finished`]
    /// (Determinate's `nix.build.result`, concern 423).
    Outcome(ekabuild_core::BuildResult),
    /// The build's peak memory in bytes (its cgroup's `memory.peak`), sent
    /// by the local executor when the builder is gone. The scheduler keeps
    /// it for the build history (Decision 42 (e)) and does not forward it
    /// to requests.
    MemoryPeak(u64),
}

/// Where an executor sends a build's [`BuildEvent`]s.
#[derive(Debug, Clone)]
pub struct EventSink(pub(crate) mpsc::UnboundedSender<BuildEvent>);

impl EventSink {
    /// A sink and the receiving end, for executors that wrap others and
    /// for tests.
    pub fn channel() -> (Self, mpsc::UnboundedReceiver<BuildEvent>) {
        let (tx, rx) = mpsc::unbounded_channel();
        (Self(tx), rx)
    }

    /// Send an event. Events after the scheduler stopped listening (the
    /// build was killed) are dropped.
    pub fn send(&self, event: BuildEvent) {
        let _ = self.0.send(event);
    }

    pub fn log(&self, data: impl Into<Bytes>) {
        self.send(BuildEvent::Log(data.into()));
    }
}

/// How a build failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RunFailure {
    /// The builder exited unsuccessfully (`BuilderFailureError`). The
    /// scheduler formats upstream's "Cannot build … Reason: builder …"
    /// message with the log tail
    /// (`derivation-building-goal.cc:1335-1365`).
    Builder {
        /// `PermanentFailure`, or `TransientFailure` for unsandboxed
        /// builds and full disks.
        status: BuildFailureStatus,
        /// `statusToString`, e.g. `failed with exit code 1`.
        builder_status: String,
        /// Appended after the log tail (the disk-full note).
        extra_msg_after: String,
    },
    /// Any other failure (output checks, hash mismatch, registration),
    /// passed to clients as is.
    Other(BuildFailure),
}

/// The outputs a build registered, by output name.
pub type BuiltOutputs = BTreeMap<String, UnkeyedRealisation>;

/// An output valid on a remote executor but not (yet) at home
/// (Decision 8, lazy copy-back).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemoteOutput {
    pub path: StorePath,
    /// The remote's path info: narHash, narSize, references, CA, sigs.
    pub info: UnkeyedValidPathInfo,
    /// For floating CA outputs, the build-trace entry the remote claims.
    pub realisation: Option<UnkeyedRealisation>,
}

/// A remote build's outputs, by output name.
pub type RemoteOutputs = BTreeMap<String, RemoteOutput>;

/// Where a run was lost (`docs/m5-design.md` §6).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum LostAt {
    /// Connecting or handshaking failed: re-placed without this executor.
    Connect,
    /// Making the inputs present failed.
    Staging,
    /// The connection went while the builder ran.
    Running,
    /// The outputs were built but could not be fetched.
    AfterBuild,
}

/// A run lost without a verdict (machine gone, connection dropped).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Lost {
    pub at: LostAt,
    /// For the warning and, after the last retry, the failure message.
    pub reason: String,
    /// Staging could not read these paths from these holders (another
    /// executor gone, `docs/m6-design.md` §4.2): the scheduler drops them
    /// as holders, and rebuilds a path no holder is left for, instead of
    /// blaming the executor that was being staged.
    pub holders_lost: Vec<(StorePath, ExecutorId)>,
}

impl Lost {
    pub fn new(at: LostAt, reason: impl Into<String>) -> Self {
        Self {
            at,
            reason: reason.into(),
            holders_lost: Vec::new(),
        }
    }

    /// With the holders that could not deliver.
    pub fn with_holders_lost(mut self, lost: Vec<(StorePath, ExecutorId)>) -> Self {
        self.holders_lost = lost;
        self
    }
}

impl std::fmt::Display for Lost {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.reason)
    }
}

/// The end of a run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RunOutcome {
    /// The outputs are registered and valid at home. In check mode nothing
    /// is registered and the map may be empty.
    Registered(BuiltOutputs, BuildTimings),
    /// The outputs are valid on the executor, not at home: they are
    /// fetched when there is home demand (§4.2).
    BuiltRemote(RemoteOutputs, BuildTimings),
    Failed(RunFailure, BuildTimings),
    /// The run was lost without a verdict. Re-placed; never reaches
    /// clients unless retries are exhausted.
    Lost(Lost),
}

/// A place builds run: the local machine, or a remote one.
pub trait Executor: Send + Sync + 'static {
    fn id(&self) -> ExecutorId;

    /// The trust class (the local executor is [`TrustClass::Trusted`]).
    fn class(&self) -> TrustClass;

    /// System and feature eligibility (`canBuildLocally`, or upstream's
    /// `Machine` predicates for a remote). Trust class and health are
    /// checked by the scheduler.
    fn eligible(&self, job: &JobShape) -> Result<(), Rejection>;

    /// This executor's slots: local `max-jobs`/`build-cpus` (Decision
    /// 22), or a remote machine's `maxJobs`.
    fn pool(&self) -> &TokenPool;

    /// Whether this (eligible) executor takes `job` only when no remote
    /// machine is eligible: the local executor for a derivation only an
    /// `external-builders` entry can build, which upstream tries after the
    /// build hook (`nix:src/libstore/build/derivation-building-goal.cc`).
    fn after_remotes(&self, _job: &JobShape) -> bool {
        false
    }

    /// The remote side, `None` for the local executor.
    fn remote(&self) -> Option<&dyn RemoteExecutor> {
        None
    }

    /// A remote machine's `builders` columns (for upstream's "Failed to
    /// find a machine" message and the status); `None` for the local
    /// executor.
    fn spec(&self) -> Option<&crate::place::MachineSpec> {
        None
    }

    /// Run `job`. Its inputs are valid at home, or (remote executors) at
    /// a holder named in `job.staging`, which the executor makes present
    /// first. The slot is held through output registration, as upstream
    /// holds it (Decision 38, concern 245): the scheduler [latches](Grant::latched)
    /// `grant`, so whenever the executor drops it, the slot stays taken
    /// until the run's outcome is in, and for a failure until it has
    /// reached the goals waiting for it (not for a hedged run, M7e, whose
    /// first run must not keep its slot idle while the race goes on). The local executor registers the
    /// outputs, then [releases](Grant::release) the grant and runs the
    /// post-build hook (upstream holds the slot through the hook too; a
    /// hook building through the daemon must not wait for its own
    /// build's slot), and deletes present-but-invalid outputs first, as
    /// upstream's local builder does. A remote executor's slot (the
    /// machine's `maxJobs`) is likewise held until the remote's result
    /// and output path infos are in; copying the outputs home is not under
    /// any slot (lazy, `docs/m5-design.md` §4.2), whereas upstream's
    /// `build-remote` holds the machine's slot lock through the copy.
    /// Dropping the future kills the build.
    fn run(&self, job: BuildJob, grant: Grant, events: EventSink)
    -> BoxFuture<'static, RunOutcome>;

    /// The client's `post-build-hook` for a build that ran on a remote
    /// executor, run here at home: asked of the local executor, which
    /// reads the hook from the job's `context`. `None` when no hook is
    /// set (the default). Upstream runs the hook after `build-remote` has
    /// copied the outputs back and they are valid locally
    /// (`nix:src/libstore/build/derivation-building-goal.cc:990-1017`),
    /// so the scheduler copies `outputs` home first: a hook disables lazy
    /// copy-back for the builds it runs for (`docs/m5-design.md` §4.2).
    /// The slots are free by then (Decision 38). A failure fails the
    /// build, as for a local build.
    fn post_build_hook(
        &self,
        drv_path: &StorePath,
        context: Option<&JobContext>,
        outputs: &[StorePath],
        events: EventSink,
    ) -> Option<BoxFuture<'static, Result<(), RunFailure>>> {
        let _ = (drv_path, context, outputs, events);
        None
    }
}

/// Why a fetch from a remote failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FetchError {
    /// The connection or the remote path went away.
    Lost(Lost),
    /// The import check refused it (§5.2): the machine is quarantined.
    Rejected(String),
}

/// Where fetched paths go: the daemon's import path (`NarIngest`, with
/// the trust check of §5 before anything becomes valid).
pub trait ImportSink: Send + Sync + 'static {
    /// Import one path, whose references are already valid at home.
    fn import(
        &self,
        from: &ExecutorId,
        class: TrustClass,
        path: &StorePath,
        info: &UnkeyedValidPathInfo,
        nar: BoxStream<'static, std::io::Result<Bytes>>,
    ) -> BoxFuture<'static, Result<(), FetchError>>;

    /// The sink's CAS side, for copy-back from ekabuildd builders by CAS
    /// delta (`docs/m5-design.md` §2.4); `None` (the default) means NARs
    /// only.
    fn cas(&self) -> Option<Arc<dyn CasImport>> {
        None
    }

    /// Whether [`ImportSink::import`] would accept `path` from `from` on
    /// its metadata (the trust check alone, nothing ingested): how a
    /// speculative race picks its winner, the first run whose outputs
    /// pass (`docs/m7-design.md` §6). Accepts everything by default.
    fn vet(
        &self,
        from: &ExecutorId,
        class: TrustClass,
        path: &StorePath,
        info: &UnkeyedValidPathInfo,
    ) -> Result<(), String> {
        let _ = (from, class, path, info);
        Ok(())
    }
}

/// Copy-back by CAS delta (`docs/m5-design.md` §2.4): the executor diffs a
/// path's objects against home's CAS, fetches the missing ones, and asks
/// for the path to be adopted, with the same trust check as
/// [`ImportSink::import`] first. Object keys are 33 bytes: the object
/// kind, then its BLAKE3 digest (`ekabuild_wire::cas::ObjectKey`).
/// A byte delta to ask for (`docs/m6-design.md` §7): base blob digest,
/// target blob digest, and the largest record worth receiving.
pub type DeltaPair = ([u8; 32], [u8; 32], u64);

/// Have hints of a sync: paths with their root ids (`ekabuild-cas-sync-1`).
pub type SyncHints = Vec<(StorePath, [u8; 32])>;

/// A resolved sync manifest: the complete `ekm.v1` manifest and the
/// object keys of its tree.
pub type ResolvedManifest = (Bytes, Vec<[u8; 33]>);

pub trait CasImport: Send + Sync {
    /// Of `keys`, those home's CAS does not have.
    fn missing(&self, keys: Vec<[u8; 33]>) -> BoxFuture<'static, Result<Vec<[u8; 33]>, String>>;

    /// Verify and store the records of a published pack (not valid until a
    /// path is adopted with them).
    fn ingest_pack(&self, pack: Bytes) -> BoxFuture<'static, Result<(), String>>;

    /// Import one path from its encoded `ekm.v1` manifest, whose objects
    /// are in home's CAS and whose references are valid at home: the
    /// trust check, then the tree is rendered and checked against the
    /// manifest's narHash before the path becomes valid.
    fn adopt(
        &self,
        from: &ExecutorId,
        class: TrustClass,
        path: &StorePath,
        manifest: Bytes,
    ) -> BoxFuture<'static, Result<(), FetchError>>;

    /// On-demand deltas (`docs/m6-design.md` §7, M6c): for the paths
    /// `manifests` (encoded `ekm.v1`), of whose objects home lacks
    /// `missing`, the `(base blob, target blob, budget)` pairs worth
    /// asking the remote for (a base home holds; a budget below what the
    /// target's missing chunks cost). None by default.
    fn delta_wants(
        &self,
        manifests: Vec<(StorePath, Bytes)>,
        missing: Vec<[u8; 33]>,
    ) -> BoxFuture<'static, Result<Vec<DeltaPair>, String>> {
        let _ = (manifests, missing);
        Box::pin(async { Ok(Vec::new()) })
    }

    /// Verify a `delta.v1` record for a pair of [`Self::delta_wants`],
    /// apply it to the base and store the target's objects durably (not
    /// valid until a path is adopted with them). An error leaves them
    /// missing: they are fetched as chunks.
    fn apply_delta(
        &self,
        pair: DeltaPair,
        record: Vec<u8>,
    ) -> BoxFuture<'static, Result<(), String>> {
        let _ = (pair, record);
        Box::pin(async { Err("deltas are not supported here".to_owned()) })
    }

    /// Whether this sink can take part in single-round-trip sync
    /// (`ekabuild-cas-sync-1`, `research/cas/single-round-trip-sync.md`):
    /// [`Self::sync_hints`] and [`Self::sync_resolve`]. No by default.
    fn syncs(&self) -> bool {
        false
    }

    /// Have hints for `want`: base candidates home holds, by name, with
    /// their root ids (BLAKE3 of the `CASRoot` text).
    fn sync_hints(&self, want: Vec<StorePath>) -> BoxFuture<'static, Result<SyncHints, String>> {
        let _ = want;
        Box::pin(async { Ok(Vec::new()) })
    }

    /// Resolve a received `ekm.v2` manifest of `path` against home's CAS:
    /// the complete `ekm.v1` manifest and every object key of its tree. An
    /// error means "not here" (the complete manifest is fetched instead).
    fn sync_resolve(
        &self,
        path: StorePath,
        manifest: Bytes,
    ) -> BoxFuture<'static, Result<ResolvedManifest, String>> {
        let _ = (path, manifest);
        Box::pin(async { Err("sync is not supported here".to_owned()) })
    }
}

/// The remote half of an executor (`docs/m5-design.md` §2.1). All
/// transfers are the executor's; the scheduler decides only what moves.
pub trait RemoteExecutor: Send + Sync {
    /// What the remote is known to hold (§3.1).
    fn inventory(&self) -> &PathInventory;

    /// Which of `paths` are valid on the remote (`QueryValidPaths`
    /// without substitution). Updates the inventory.
    fn probe(&self, paths: Vec<StorePath>)
    -> BoxFuture<'static, Result<BTreeSet<StorePath>, Lost>>;

    /// Make the plan's paths present on the remote (idempotent: staging
    /// always re-queries).
    fn stage(&self, plan: StagingPlan, events: EventSink) -> BoxFuture<'static, Result<(), Lost>>;

    /// Copy `paths` (references first) home through `sink`.
    fn fetch(
        &self,
        paths: Vec<StorePath>,
        sink: Arc<dyn ImportSink>,
    ) -> BoxFuture<'static, Result<(), FetchError>>;

    /// Keep `paths` alive on the remote while there is demand (§4.3).
    fn pin(&self, paths: &[StorePath]);

    /// The transfer calibration for the cost model.
    fn stats(&self) -> ExecStats;

    /// `QueryMissing` of `paths` on the remote
    /// (`remote-query-missing-threshold`, `docs/m5-design.md` §3.1): what
    /// it would substitute and the download size. `None` (the default)
    /// when the remote cannot say (no `QueryMissing`: `ssh://`).
    fn query_missing(
        &self,
        paths: Vec<StorePath>,
    ) -> BoxFuture<'static, Result<Option<RemoteMissing>, Lost>> {
        let _ = paths;
        Box::pin(async { Ok(None) })
    }

    /// The remote's load from its last `Ping` (`ekabuild-peer-1`,
    /// concern 169 (b)), if it answered one recently; `None` (the default)
    /// otherwise. Placement adds it to `W`.
    fn load(&self) -> Option<RemoteLoad> {
        None
    }

    /// `Ping` the remote if its last answer is stale (at most once every
    /// few seconds; failures are ignored). Ready at once by default.
    fn refresh_load(&self) -> BoxFuture<'static, ()> {
        Box::pin(async {})
    }

    /// Whether the remote substitutes [`StageSource::SelfSubstitute`]
    /// paths itself (`builders-use-substitutes`): only then may a job's
    /// inputs be left unsubstituted at home for it
    /// (`remote-defer-substitution`). `false` (the default).
    ///
    /// [`StageSource::SelfSubstitute`]: crate::place::StageSource::SelfSubstitute
    fn substitutes(&self) -> bool {
        false
    }

    /// The remote's peer node id (lowercase hex) if it is an ekabuildd
    /// peer that can fetch directly from other peers
    /// ([`StageSource::Peer`](crate::place::StageSource::Peer),
    /// `docs/m6-design.md` §4.1); `None` (the default) otherwise.
    fn peer_node(&self) -> Option<String> {
        None
    }

    /// The measured throughput of direct fetches from `source` to this
    /// remote, bytes per second (`bw(e'→e)`, §4.1); `None` (the default)
    /// before any.
    fn bw_from(&self, _source: &ExecutorId) -> Option<f64> {
        None
    }

    /// The remote's chunk sample, if it is an ekabuildd peer that pushes
    /// one (`InventoryWatch` with samples, `docs/m6-design.md` §5);
    /// `None` (the default) otherwise: placement uses `ρ(e)`.
    fn chunk_samples(&self) -> Option<&crate::place::ChunkSamples> {
        None
    }

    /// Whether the remote may take slot reservations for late binding
    /// (`peer-reservations`, `docs/m7-design.md` §5.2, M7d; concern 225).
    /// `false` (the default): the job is placed on one machine as before.
    fn reserves(&self) -> bool {
        false
    }

    /// Reserve a slot for a job of `shape` on the remote and wait until it
    /// is granted, without binding it: the grant's token, or `None` when
    /// the remote refused (or does not take reservations). Dropping the
    /// future before it resolves cancels a queued reservation.
    fn reserve(
        &self,
        shape: &JobShape,
    ) -> BoxFuture<'static, Result<Option<ReservationToken>, Lost>> {
        let _ = shape;
        Box::pin(async { Ok(None) })
    }

    /// Give back a granted reservation the job did not bind (best effort,
    /// in the background).
    fn cancel_reservation(&self, token: ReservationToken) {
        let _ = token;
    }
}

/// A remote's load as its `Ping` reports it (`docs/m6-design.md` §2.3).
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct RemoteLoad {
    pub slots_free: u64,
    pub slots_total: u64,
    pub running: u64,
    /// Builds waiting for a slot there.
    pub queued: u64,
    /// PSI `some avg10`, as fractions (0–1).
    pub psi_cpu: f64,
    pub psi_mem: f64,
    pub psi_io: f64,
    /// Free bytes on its store's and build directory's file systems.
    pub free_store: u64,
    pub free_build: u64,
}

/// What a remote's `QueryMissing` says about a job's inputs
/// (`nix:src/libstore/misc.cc` `Store::queryMissing`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RemoteMissing {
    /// `willSubstitute`: what its substituters have.
    pub will_substitute: BTreeSet<StorePath>,
    /// `downloadSize` and `narSize` of those.
    pub download_size: u64,
    pub nar_size: u64,
}

/// A slot reservation granted by a remote (`ekabuild-reserve-1`).
pub type ReservationToken = crate::place::reserve::Token;
