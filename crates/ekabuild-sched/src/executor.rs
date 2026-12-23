//! The executor seam (`docs/m3-design.md` §3.3; `research/orchestrator.md`
//! §4.4, §5).
//!
//! An [`Executor`] runs one build of a resolved derivation whose inputs are
//! valid locally. In M3 the only executor is `ekabuild-build`'s
//! `LocalExecutor`; in M5 remote machines (stock `ssh-ng` daemons, ekabuild
//! peers, leases) become executors too, and placement picks one.
//!
//! The scheduler, not the executor, owns the log sink, `max-silent-time`,
//! `timeout`, `max-build-log-size` and the `log-lines` tail: it watches the
//! [`BuildEvent`]s and drops the [`Executor::run`] future to kill the
//! build. Remote executors thus get the same enforcement as local ones, and
//! logs always stream home (Decision 8).

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use bytes::Bytes;
use ekabuild_core::derivation::{BasicDerivation, DerivationOptions};
use ekabuild_core::{
    BuildFailure, BuildFailureStatus, BuildTimings, StorePath, UnkeyedRealisation,
};
use futures::future::BoxFuture;
use tokio::sync::mpsc;

use crate::BuildMode;
use crate::locks::PathLocks;
use crate::pool::{Grant, TokenPool};

/// Identifies an executor in logs and in placement decisions.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ExecutorId(pub String);

/// What placement looks at (OR §6 (a)): system, features, locality
/// preference. Trust needs and closure size join in M5.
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

/// The end of a run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RunOutcome {
    /// The outputs are registered and valid (a remote executor's come from
    /// signature-checked copy-back). In check mode nothing is registered
    /// and the map may be empty.
    Registered(BuiltOutputs, BuildTimings),
    Failed(RunFailure, BuildTimings),
    /// The run was lost (machine gone, connection dropped) without a
    /// verdict. Retried; never reaches clients.
    Lost(String),
}

/// A place builds run: the local machine now, remote machines in M5.
pub trait Executor: Send + Sync + 'static {
    fn id(&self) -> ExecutorId;

    /// System, feature and (M5) trust-class eligibility (Decision 7).
    fn eligible(&self, job: &JobShape) -> Result<(), Rejection>;

    /// This executor's slots: local `max-jobs`/`build-cpus`, or a remote
    /// machine's capacity.
    fn pool(&self) -> &TokenPool;

    /// Run `job`. Inputs are valid locally; a remote executor stages them.
    /// The executor drops `grant` when the builder exits, so that output
    /// registration and the post-build hook do not hold a slot. It
    /// registers the outputs, runs the post-build hook and deletes
    /// present-but-invalid outputs first, as upstream's local builder does.
    /// Dropping the future kills the build.
    fn run(&self, job: BuildJob, grant: Grant, events: EventSink)
    -> BoxFuture<'static, RunOutcome>;
}
