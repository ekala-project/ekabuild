//! The local executor (WP6, `docs/m3-design.md` §3.3, §4.2, §5, §6):
//! [`LocalExecutor`] runs a [`BuildJob`] on this machine through the
//! `ekabuild-sandbox` helper and registers its outputs.
//!
//! Per build, mirroring upstream's `DerivationBuildingGoal::buildLocally`
//! and `UnixDerivationBuilderImpl` (`nix:src/libstore/build/derivation-building-goal.cc:1033-1330`,
//! `nix:src/libstore/unix/build/unix-derivation-builder.cc:240-400,960-1000`):
//!
//! 1. the initial outputs: valid, present-but-invalid (deleted, as
//!    upstream's "removing invalid path"), or absent;
//! 2. the input closure, the build directory (`build-dir`, `nix-<pid>-<n>`),
//!    the scratch outputs and `inputRewrites` ([`ScratchOutputs`]), the
//!    desugared environment ([`DesugaredEnv`]) and the builder environment
//!    ([`BuilderEnv`]); the extra files are written into the build dir;
//! 3. the helper is spawned with a [`SandboxSpec`] on stdin (kept open as
//!    the lifeline: dropping the run future closes it, and the helper kills
//!    the whole tree) and a PTY as stderr. The setup protocol (`"\2\n"`,
//!    `"\1"` + error) is consumed; the rest of the stream is the build log,
//!    written raw to the [`LogFile`] and sent as [`BuildEvent::Log`]. The
//!    scheduler parses lines, enforces the limits and keeps the tail;
//! 4. when the builder exits, a failure keeps the build dir with
//!    `keep-failed` (not for builtins);
//! 5. [`register_outputs`]; the [`Grant`] is held through it, as upstream
//!    holds its build slot (`nix:src/libstore/build/derivation-building-goal.cc:613-621`),
//!    and released before the `post-build-hook` (§7), which upstream also
//!    runs under the slot: a hook that builds through this daemon must not
//!    wait for the slot its own build holds (Decision 38, concern 245). On
//!    a failure (a registration error such as an FOD hash mismatch
//!    included) the grant is dropped with the run, and the scheduler keeps
//!    the slot until the failure has reached the waiting goals.
//!
//! Messages for the client that do not come from the builder (the
//! `keep-failed` note, registration errors logged by upstream, the
//! post-build hook activity) are sent as [`BuildEvent::Json`] in upstream's
//! `@nix` JSON-log shape, without the prefix: `msg`, and `start`/`result`/
//! `stop` with executor-local ids. They are *trusted*: the daemon honours
//! every action, unlike `@nix` lines in the builder's own log.
//!
//! **Sandbox** (M3b, upstream's `makeDerivationBuilder` table): `sandbox =
//! true` (or `relaxed` for a sandboxable derivation without `__noChroot`),
//! and always for a relocated store, runs the builder in the namespace
//! sandbox ([`Isolation::Namespaces`]): a chroot in
//! `<real store>/<drv>.chroot` holding the input closure (read-only),
//! `sandbox-paths` with the closure of their store paths, the build
//! directory at `sandbox-build-dir`, allowed impure host deps and the
//! `pre-build-hook`'s paths ([`crate::sandbox::paths_in_chroot`]); outputs
//! are built at their final paths inside it and renamed out at
//! registration. Without namespaces (`sandbox = false`, `relaxed`, or when
//! the startup [kernel probe](crate::sandbox::SandboxSupport) failed and
//! `sandbox-fallback` is set, with a warning per build) the builder runs
//! as the daemon uid with only the [`Hardening`] (BE §3.10).
//!
//! **Build uids** come from a [`UidBroker`] (Decision 26): [`SingleUid`],
//! where every build runs as the daemon's own uid, or
//! [`crate::uids::NewUidMap`] (M7a), where each sandboxed build runs as its
//! own slot of the daemon's subordinate range through the anchor user
//! namespace: the helper gets the anchor fd and an [`IdMap`], hands the
//! build dir and the chroot to the slot before the build and everything
//! back to the daemon afterwards. Unsandboxed builds still run as the
//! daemon uid (nothing else could write the store).
//!
//! **Recursive Nix** (`recursive-nix`, `builder-rpc-v0`): the build gets a
//! daemon socket in its build directory, served by the
//! [`RecursiveDaemon`] the daemon installed
//! ([`LocalExecutor::set_recursive_daemon`]); see [`crate::recursive`].

use std::collections::{BTreeMap, BTreeSet};
use std::io::Read;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};

use ekabuild_core::derivation::{
    BasicDerivation, ByteString, Derivation, DerivationOptions, DerivationOutput, DerivationType,
    ExperimentalFeatures,
};
use ekabuild_core::path_info::UnkeyedValidPathInfo;
use ekabuild_core::store_path::{StoreDir, StorePath};
use ekabuild_core::{BuildFailure, BuildFailureStatus, BuildTimings, UnkeyedRealisation};
use ekabuild_db::PathState;
use ekabuild_sandbox::{
    Hardening, IdMap, Isolation, Personality, Report, SPEC_VERSION, SandboxSpec,
};
use ekabuild_sched::{
    BuildEvent, BuildJob, BuildMode as SchedMode, BuiltOutputs, EventSink, Executor, ExecutorId,
    Grant, JobContext, JobShape, Rejection, RunFailure, RunOutcome, TokenPool,
};
use ekabuild_store::Store;
use futures::future::BoxFuture;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt};
use tokio::sync::mpsc;

use crate::builddir::BuildDir;
use crate::env::{
    BuildDirLayout, BuilderEnv, DesugaredEnv, EnvError, EnvParams, EnvStore, KnownOutput,
    PathStatus, ScratchOutputs,
};
use crate::hooks::{PostBuildHook, ProcStatus, run_post_build_hook, status_to_string};
use crate::log::{LogFile, LogFileSettings};
use crate::recursive::{
    RecursiveDaemon, RecursiveHandle, RecursiveMode, RestrictionContext, bind_socket,
    check_submitted_outputs,
};
use crate::register::{
    BuildMode as RegMode, CanonOptions, InitialOutput, RegisterError, RegisterRequest, Signer,
    magenta, path_fmt, register_outputs,
};
use crate::sandbox::{
    ChrootInputs, HelperControl, PathsInChroot, SandboxStatus, SandboxSupport, paths_in_chroot,
    run_pre_build_hook,
};

/// The context file of a builtin builder, in its build directory.
pub const BUILTIN_CONTEXT_FILE: &str = ".ekabuild-builtin-context.json";

/// `lvlError`, `lvlWarn`, `lvlInfo`, `lvlTalkative` (`nix:src/libutil/include/nix/util/logging.hh`).
pub const LVL_ERROR: u64 = 0;
pub const LVL_WARN: u64 = 1;
pub const LVL_INFO: u64 = 3;
pub const LVL_TALKATIVE: u64 = 4;
pub const LVL_CHATTY: u64 = 5;
pub const LVL_DEBUG: u64 = 6;
pub const LVL_VOMIT: u64 = 7;
/// `actPostBuildHook`, `resPostBuildLogLine`.
pub const ACT_POST_BUILD_HOOK: u64 = 110;
pub const RES_POST_BUILD_LOG_LINE: u64 = 107;

pub use crate::uids::{BuildUid, Reclaim, SingleUid, UidBroker, UidLease};

/// `sandbox`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SandboxMode {
    #[default]
    Enabled,
    Relaxed,
    Disabled,
}

/// What a builtin builder takes from the settings (its `Context`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BuiltinSettings {
    pub hashed_mirrors: Vec<String>,
    /// `netrc-file`.
    pub netrc_file: Option<PathBuf>,
    /// `ssl-cert-file`.
    pub ssl_cert_file: Option<PathBuf>,
    pub user_agent_suffix: String,
    pub connect_timeout_secs: u64,
    pub stalled_download_timeout_secs: u64,
    pub download_attempts: u32,
    /// `download-speed` (KiB/s, 0: unlimited).
    pub download_speed: u64,
    /// Resolves the daemon's AWS credentials for an `s3://` `url`, which
    /// the builtin cannot do in the sandbox (upstream's
    /// `preResolveAwsCredentials`, `nix:src/libstore/unix/build/unix-derivation-builder.cc`).
    pub aws_credentials: Option<AwsResolver>,
}

/// AWS credentials (access key id, secret key, session token).
pub type AwsCredentials = (String, String, Option<String>);

/// See [`BuiltinSettings::aws_credentials`]: from an `s3://` URL to its
/// credentials, `None` for anonymous access.
#[derive(Clone)]
pub struct AwsResolver(pub Arc<AwsResolveFn>);

/// The function of an [`AwsResolver`].
pub type AwsResolveFn = dyn Fn(&str) -> Option<AwsCredentials> + Send + Sync;

impl std::fmt::Debug for AwsResolver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("AwsResolver")
    }
}

impl PartialEq for AwsResolver {
    fn eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }
}

impl Eq for AwsResolver {}

/// Temp-roots paths in the requesting client's session (blocking).
pub type RootsFn = Arc<dyn Fn(&[StorePath]) + Send + Sync>;

/// Told a finished build's CPU time from its cgroup (`cpu.stat` user +
/// system, microseconds): a lease's usage counter (`docs/m6-design.md`
/// §3.3).
pub type CpuFn = Arc<dyn Fn(u64) + Send + Sync>;

/// The requesting client's settings for a build, passed through
/// [`ekabuild_sched::RequestOptions::context`] as an `Arc<JobSettings>`.
#[derive(Clone, Default)]
pub struct JobSettings {
    /// The client's effective `cores` (0 = unset). An explicit value caps
    /// the builder's `NIX_BUILD_CORES`, as upstream, within the CPU tokens
    /// the pool granted (Decision 27, D4 (b), Decision 40 (c)); otherwise
    /// it is the grant.
    pub cores: u32,
    pub keep_failed: bool,
    /// `build-dir`; default `<state-dir>/builds`.
    pub build_dir: Option<PathBuf>,
    pub sandbox: SandboxMode,
    pub sandbox_fallback: bool,
    /// `post-build-hook`; empty for none.
    pub post_build_hook: String,
    /// `diff-hook`, if `run-diff-hook` is set.
    pub diff_hook: Option<PathBuf>,
    /// `impure-env`.
    pub impure_env: BTreeMap<String, String>,
    pub filter_syscalls: bool,
    pub allow_new_privileges: bool,
    /// `sandbox-landlock-filesystem` (ekabuild's own, off by default;
    /// concern 237): Landlock filesystem rules in the namespace sandbox,
    /// [`ekabuild_sandbox::Hardening::landlock_filesystem`].
    pub landlock_filesystem: bool,
    /// `sandbox-paths` (with `extra-sandbox-paths`), parsed.
    pub sandbox_paths: PathsInChroot,
    /// `allowed-impure-host-deps`.
    pub allowed_impure_host_deps: Vec<String>,
    /// `sandbox-build-dir`; `None`: `/build`.
    pub sandbox_build_dir: Option<PathBuf>,
    /// `sandbox-dev-shm-size`; `None`: `50%`.
    pub sandbox_dev_shm_size: Option<String>,
    /// `pre-build-hook`; empty for none.
    pub pre_build_hook: String,
    /// `NIX_CONFIG` for the post-build hook.
    pub nix_config: String,
    pub builtins: BuiltinSettings,
    /// Temp-roots outputs and inputs in the client's session.
    pub roots: Option<RootsFn>,
    /// Signs outputs with the client's `secret-key-files` (a trusted
    /// client may set them); `None`: the daemon's.
    pub signer: Option<Arc<dyn Signer + Send + Sync>>,
    /// `auto-optimise-store`: hard-link new outputs to `<store>/.links`.
    pub auto_optimise_store: bool,
    /// `fod-network` (Decision 27): the network of fixed-output and impure
    /// builds in the namespace sandbox.
    pub fod_network: FodNetwork,
    /// A build requested by a peer or a lease (`docs/m6-design.md` §2.6,
    /// §8.4): always in the namespace sandbox, whatever `sandbox` says,
    /// and a `__noChroot` derivation is refused.
    pub peer_job: bool,
    /// Told the CPU time of each build that ran with a cgroup (a lease's
    /// usage; `None` otherwise). Builds without a cgroup (`use-cgroups`
    /// off) report nothing, as upstream reports no CPU times then.
    pub cpu_usage: Option<CpuFn>,
    /// Record Determinate Nix's `build` provenance for the outputs of a
    /// successful build (`experimental-features = provenance`); `None`:
    /// record nothing.
    pub provenance: Option<BuildProvenance>,
}

/// What a `build` provenance record says besides the derivation
/// (`ekabuild_core::provenance::build`; Determinate records it when it
/// registers a build's outputs, `det:src/libstore/build/derivation-builder-impl.cc:644`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BuildProvenance {
    /// `host-name` (Determinate's setting), else the machine's host name.
    pub build_host: Option<String>,
    /// `build-provenance-tags`.
    pub tags: BTreeMap<String, String>,
}

/// The `fod-network` setting (Decision 27; `docs/m7-design.md` M7b WP6).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum FodNetwork {
    /// `host`: the host's network namespace, as upstream.
    Host,
    /// The default (setting unset): `pasta` when the daemon found it at
    /// startup, else the host's network (the daemon warned once at
    /// startup). The default since the nixpkgs fixed-output sample was
    /// green with `pasta` (Decision 27, 2026-12-26).
    #[default]
    Auto,
    /// `pasta`: an own network namespace connected by rootless `pasta`
    /// ([`ekabuild_sandbox::pasta`]). Without `pasta`, the host's
    /// network with a warning per build, or a failure with
    /// `sandbox-fallback = false`.
    Pasta,
    /// `pasta` or a refusal, whatever `sandbox-fallback` says, and never
    /// without the namespace sandbox: builds requested by peers and
    /// leases (`docs/m6-design.md` §8.4). Their builder cannot reach
    /// private, link-local or shared address ranges either
    /// ([`ekabuild_sandbox::pasta::PastaSpec::block_private`]).
    PastaRequired,
}

impl FodNetwork {
    /// The setting's value: `host` or `pasta`.
    pub fn parse(s: &str) -> Option<Self> {
        match s.trim() {
            "host" => Some(Self::Host),
            "pasta" => Some(Self::Pasta),
            _ => None,
        }
    }
}

impl std::fmt::Debug for JobSettings {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("JobSettings")
            .field("keep_failed", &self.keep_failed)
            .field("build_dir", &self.build_dir)
            .field("sandbox", &self.sandbox)
            .field("post_build_hook", &self.post_build_hook)
            .finish_non_exhaustive()
    }
}

impl JobSettings {
    /// Upstream's defaults.
    pub fn upstream() -> Self {
        Self {
            sandbox_fallback: true,
            filter_syscalls: true,
            ..Self::default()
        }
    }
}

/// The daemon side the executor needs.
pub trait BuildHost: Send + Sync + 'static {
    fn store(&self) -> &Store;
    /// Signs with `secret-key-files`.
    fn signer(&self) -> &dyn Signer;
}

/// Daemon-wide executor configuration.
#[derive(Debug, Clone)]
pub struct LocalConfig {
    pub store_dir: StoreDir,
    /// Where store paths live on disk (`realStoreDir`).
    pub real_store_dir: PathBuf,
    /// The default `build-dir`: `<state-dir>/builds`.
    pub default_build_dir: PathBuf,
    pub log: LogFileSettings,
    /// The `ekabuild-sandbox` helper binary.
    pub helper: PathBuf,
    /// The `ekabuild-builtins` binary.
    pub builtins: PathBuf,
    /// `system`.
    pub system: String,
    /// `extra-platforms`.
    pub extra_platforms: BTreeSet<String>,
    /// `system-features` (with `ca-derivations` etc. added for enabled
    /// experimental features, as upstream's store config).
    pub system_features: BTreeSet<String>,
    pub xp: ExperimentalFeatures,
    /// `configurable-impure-env` is enabled.
    pub configurable_impure_env: bool,
    /// The `recursive-nix` experimental feature is enabled.
    pub recursive_nix: bool,
    /// `external-builders` ([`ekabuild_config::external`]): a derivation
    /// whose `system` one of them lists is built by that program instead
    /// of the sandbox ([`crate::external`]).
    pub external_builders: Vec<ekabuild_config::ExternalBuilder>,
    /// The `external-builders` experimental feature is enabled; without it
    /// a build an external builder would run fails as upstream's.
    pub external_builders_xp: bool,
    /// `ignored-acls`.
    pub ignored_acls: BTreeSet<String>,
    /// Extra environment of the post-build hook. The daemon sets
    /// `NIX_REMOTE` to its own socket when its environment would make a
    /// `nix` in the hook open the store directly: ekabuild's store is not
    /// the C++ local store, so such a hook would not see its outputs.
    pub hook_env: Vec<(String, String)>,
    /// Whether the namespace sandbox works here (the startup kernel probe).
    pub sandbox_support: SandboxSupport,
    /// Host paths to bind (read-only) into a builtin derivation's sandbox:
    /// the `ekabuild-builtins` binary and its libraries
    /// ([`crate::elfdeps`]). Empty: computed on first use.
    pub builtins_host_paths: Vec<PathBuf>,
    /// Where per-build cgroups go (`use-cgroups` with a delegated cgroup,
    /// [`crate::cgroup`]); `None`: builds get no cgroup.
    pub cgroups: Option<Arc<crate::cgroup::CgroupRoot>>,
    /// The `pasta` for `fod-network = pasta` (`pasta-path`, else the
    /// default search of [`ekabuild_sandbox::pasta::find`]); `None`: not
    /// found.
    pub pasta: Option<PathBuf>,
}

/// The local machine as an [`Executor`].
#[derive(Clone)]
pub struct LocalExecutor {
    inner: Arc<Inner>,
}

struct Inner {
    config: LocalConfig,
    host: Arc<dyn BuildHost>,
    uids: Arc<dyn UidBroker>,
    pool: TokenPool,
    active: parking_lot::Mutex<BTreeMap<u64, ActiveBuild>>,
    recursive: OnceLock<Arc<dyn RecursiveDaemon>>,
}

/// A build running now (`QueryActiveBuilds`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActiveBuild {
    pub drv_path: StorePath,
    /// Seconds since the epoch.
    pub start_time: i64,
    /// The sandbox helper's pid.
    pub pid: Option<u32>,
    /// How it is isolated; `None` while it is being prepared.
    pub sandbox: Option<SandboxStatus>,
    /// Its cgroup, if it has one ([`crate::cgroup`]).
    pub cgroup: Option<PathBuf>,
}

/// Removes an [`ActiveBuild`] entry on drop.
struct ActiveGuard {
    inner: Arc<Inner>,
    id: u64,
}

impl Drop for ActiveGuard {
    fn drop(&mut self) {
        self.inner.active.lock().remove(&self.id);
    }
}

impl std::fmt::Debug for LocalExecutor {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LocalExecutor")
            .field("config", &self.inner.config)
            .finish_non_exhaustive()
    }
}

impl LocalExecutor {
    pub fn new(
        config: LocalConfig,
        host: Arc<dyn BuildHost>,
        uids: Arc<dyn UidBroker>,
        pool: TokenPool,
    ) -> Self {
        Self {
            inner: Arc::new(Inner {
                config,
                host,
                uids,
                pool,
                active: parking_lot::Mutex::new(BTreeMap::new()),
                recursive: OnceLock::new(),
            }),
        }
    }

    /// Install the daemon that serves recursive builds' sockets (once).
    pub fn set_recursive_daemon(&self, d: Arc<dyn RecursiveDaemon>) {
        let _ = self.inner.recursive.set(d);
    }

    pub fn config(&self) -> &LocalConfig {
        &self.inner.config
    }

    /// The builds running now.
    pub fn active_builds(&self) -> Vec<ActiveBuild> {
        self.inner.active.lock().values().cloned().collect()
    }
}

impl Executor for LocalExecutor {
    fn id(&self) -> ExecutorId {
        ExecutorId("local".to_owned())
    }

    fn class(&self) -> ekabuild_sched::TrustClass {
        ekabuild_sched::TrustClass::Trusted
    }

    /// `canBuildLocally` (`derivation-building-goal.cc:574-611`): an
    /// `external-builders` entry lists the platform (then nothing else is
    /// checked, `findExternalDerivationBuilderIfSupported`), or the
    /// platform is `system` or one of `extra-platforms` (any for
    /// builtins), and every required feature is in `system-features`.
    fn eligible(&self, job: &JobShape) -> Result<(), Rejection> {
        let c = &self.inner.config;
        if ekabuild_config::find_external_builder(&c.external_builders, &job.system).is_some() {
            return Ok(());
        }
        let mut r = Rejection::default();
        if !job.is_builtin && job.system != c.system && !c.extra_platforms.contains(&job.system) {
            r.bad_platform = Some((job.system.clone(), c.system.clone()));
        }
        if !job.required_features.is_subset(&c.system_features) {
            r.missing_features = Some((job.required_features.clone(), c.system_features.clone()));
        }
        if r == Rejection::default() {
            Ok(())
        } else {
            Err(r)
        }
    }

    fn pool(&self) -> &TokenPool {
        &self.inner.pool
    }

    /// Upstream tries the build hook (remote machines) before an external
    /// builder: the "semi-local build" is chosen only once no machine
    /// would take the derivation (`derivation-building-goal.cc:581-591`).
    /// A derivation the host builds natively is not affected.
    fn after_remotes(&self, job: &JobShape) -> bool {
        let c = &self.inner.config;
        ekabuild_config::find_external_builder(&c.external_builders, &job.system).is_some()
            && !((job.is_builtin
                || job.system == c.system
                || c.extra_platforms.contains(&job.system))
                && job.required_features.is_subset(&c.system_features))
    }

    fn run(
        &self,
        job: BuildJob,
        grant: Grant,
        events: EventSink,
    ) -> BoxFuture<'static, RunOutcome> {
        let inner = Arc::clone(&self.inner);
        Box::pin(async move { run(inner, job, grant, events).await })
    }

    fn post_build_hook(
        &self,
        drv_path: &StorePath,
        context: Option<&JobContext>,
        outputs: &[StorePath],
        events: EventSink,
    ) -> Option<BoxFuture<'static, Result<(), RunFailure>>> {
        let settings = context.and_then(|c| c.get::<Arc<JobSettings>>().cloned())?;
        if settings.post_build_hook.is_empty() {
            return None;
        }
        let c = &self.inner.config;
        let drv_shown = c.store_dir.display(drv_path);
        let out_paths = outputs.iter().map(|p| c.store_dir.display(p)).collect();
        let hook_env = c.hook_env.clone();
        Some(Box::pin(async move {
            post_build_hook(&settings, drv_shown, out_paths, hook_env, events).await
        }))
    }
}

fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
        .unwrap_or(0)
}

/// Executor-local activity ids for [`BuildEvent::Json`].
static NEXT_ID: AtomicU64 = AtomicU64::new(1);

/// A `msg` for the client.
pub fn json_msg(level: u64, msg: &str) -> String {
    serde_json::json!({"action": "msg", "level": level, "msg": msg}).to_string()
}

fn send_msg(events: &EventSink, level: u64, msg: &str) {
    events.send(BuildEvent::Json(json_msg(level, msg)));
}

fn misc(msg: impl Into<String>) -> RunFailure {
    RunFailure::Other(BuildFailure {
        status: BuildFailureStatus::MiscFailure,
        msg: msg.into(),
        is_non_deterministic: false,
    })
}

fn timings(start: i64) -> BuildTimings {
    timings_cpu(start, None)
}

/// [`timings`] with the CPU times of the build's cgroup, if it had one
/// (upstream reports them only then).
fn timings_cpu(start: i64, cg: Option<crate::cgroup::CgroupStats>) -> BuildTimings {
    let us = |v: Option<u64>| v.and_then(|v| i64::try_from(v).ok());
    BuildTimings {
        times_built: 1,
        start_time: start,
        stop_time: now(),
        cpu_user: cg.and_then(|c| us(c.cpu_user_usec)),
        cpu_system: cg.and_then(|c| us(c.cpu_system_usec)),
    }
}

/// The store as `DesugaredEnv` needs it.
struct HostEnvStore<'a> {
    store: &'a Store,
    store_dir: &'a StoreDir,
    real: &'a Path,
    xp: ExperimentalFeatures,
}

impl EnvStore for HostEnvStore<'_> {
    fn store_dir(&self) -> &StoreDir {
        self.store_dir
    }

    fn query_path_info(&self, path: &StorePath) -> Result<UnkeyedValidPathInfo, EnvError> {
        match self.store.path_record(path) {
            Ok(Some(r)) if r.state == PathState::Materialised => Ok(r.info.info),
            Ok(_) => Err(EnvError::Store(format!(
                "path '{}' is not valid",
                self.store_dir.display(path)
            ))),
            Err(e) => Err(EnvError::Store(e.to_string())),
        }
    }

    fn read_derivation(&self, drv_path: &StorePath) -> Result<Derivation, EnvError> {
        read_derivation(self.store_dir, self.real, drv_path, self.xp).map_err(EnvError::Store)
    }
}

/// `readDerivation` from the store dir.
pub fn read_derivation(
    store_dir: &StoreDir,
    real: &Path,
    drv_path: &StorePath,
    xp: ExperimentalFeatures,
) -> Result<Derivation, String> {
    let file = real.join(drv_path.base_name());
    let bytes = std::fs::read(&file).map_err(|e| format!("reading \"{}\": {e}", file.display()))?;
    let name = ekabuild_core::derivation::name_from_path(drv_path).map_err(|e| e.to_string())?;
    Derivation::parse_aterm(store_dir, &bytes, name, xp).map_err(|e| {
        format!(
            "error parsing derivation '{}': {e}",
            store_dir.display(drv_path)
        )
    })
}

fn is_valid(store: &Store, p: &StorePath) -> Result<bool, String> {
    Ok(store
        .path_record(p)
        .map_err(|e| e.to_string())?
        .is_some_and(|r| r.state == PathState::Materialised))
}

/// `Worker::pathContentsGood` of a valid path: its tree at `real` hashes
/// to its registered narHash.
fn contents_good(store: &Store, real: &Path, p: &StorePath) -> Result<bool, String> {
    let Some(rec) = store.path_record(p).map_err(|e| e.to_string())? else {
        return Ok(false);
    };
    Ok(ekabuild_store::dump_digest(real).is_ok_and(|got| got.hash == rec.info.info.nar_hash))
}

/// The closure of `paths` over references (`computeFSClosure`).
fn closure(
    store: &Store,
    paths: &BTreeSet<StorePath>,
    sd: &StoreDir,
) -> Result<BTreeSet<StorePath>, String> {
    let mut out = BTreeSet::new();
    let mut todo: Vec<StorePath> = paths.iter().cloned().collect();
    while let Some(p) = todo.pop() {
        if !out.insert(p.clone()) {
            continue;
        }
        match store.path_record(&p).map_err(|e| e.to_string())? {
            Some(r) if r.state == PathState::Materialised => {
                todo.extend(
                    r.info
                        .info
                        .references
                        .into_iter()
                        .filter(|r| !out.contains(r)),
                );
            }
            _ => return Err(format!("path '{}' is not valid", sd.display(&p))),
        }
    }
    Ok(out)
}

fn bytes_to_string(b: &[u8]) -> String {
    String::from_utf8_lossy(b).into_owned()
}

/// Upstream's output lock files, `<output>.lock` in the store dir: the
/// scheduler locks outputs in memory, but builders and tests look for the
/// files (`gc-concurrent`). Removed on drop, as upstream deletes them once
/// the outputs are valid.
struct LockFiles(Vec<PathBuf>);

impl Drop for LockFiles {
    fn drop(&mut self) {
        for p in &self.0 {
            let _ = std::fs::remove_file(p);
        }
    }
}

/// Everything prepared before the builder starts.
struct Prepared {
    locks: LockFiles,
    build_dir: BuildDir,
    layout: BuildDirLayout,
    scratch: ScratchOutputs,
    initial: BTreeMap<String, InitialOutput>,
    input_paths: BTreeSet<StorePath>,
    spec: SandboxSpec,
    log: LogFile,
    drv_type: DerivationType,
    /// Held until the helper is gone and the build's files are back.
    uid: UidLease,
    /// The recursive daemon's context and socket.
    recursive: Option<(Arc<RestrictionContext>, std::os::unix::net::UnixListener)>,
    sandbox_status: SandboxStatus,
    /// The chroot (`<real store>/<drv>.chroot`), deleted after the build.
    chroot: Option<PathBuf>,
    /// Where each output is built on the host, if not in the store dir.
    output_locations: BTreeMap<String, PathBuf>,
    /// The helper's control channel (namespace sandbox only).
    control: Option<Arc<HelperControl>>,
    /// `executing builder …` and the like: level and text, for the client.
    builder_msgs: Vec<(u64, String)>,
    /// What upstream's child logs during setup, without the
    /// `sandbox setup: ` prefix.
    child_setup: Vec<String>,
    /// Run by an `external-builders` program ([`crate::external`]): its
    /// own `"\2\n"` ends the setup phase, after the helper's.
    external: bool,
}

/// `pasta` for a fixed-output or impure build in the namespace sandbox,
/// per `fod-network`; `None` shares the host's network namespace. Without
/// a usable `pasta`: the host's network when `fod-network` is unset (the
/// daemon warned at startup); for `fod-network = pasta` a loud warning
/// per build and the host's network (Decision 27's fallback), or an error
/// with `sandbox-fallback = false`; always an error for peers' builds.
fn fod_pasta(
    c: &LocalConfig,
    settings: &JobSettings,
    impure_env_vars: &BTreeSet<String>,
    pdrv: &str,
    events: &EventSink,
) -> Result<Option<ekabuild_sandbox::pasta::PastaSpec>, RunFailure> {
    if settings.fod_network == FodNetwork::Host {
        return Ok(None);
    }
    if let Some(path) = &c.pasta {
        let peer = settings.fod_network == FodNetwork::PastaRequired;
        return Ok(Some(ekabuild_sandbox::pasta::PastaSpec {
            path: path.clone(),
            block_private: peer,
            tcp_ns: proxy_forwards(
                std::env::vars_os(),
                impure_env_vars,
                &settings.impure_env,
                peer,
            ),
        }));
    }
    if settings.fod_network == FodNetwork::Auto {
        return Ok(None);
    }
    if settings.fod_network == FodNetwork::PastaRequired || !settings.sandbox_fallback {
        return Err(misc(format!(
            "cannot build {}: 'fod-network = pasta' needs pasta (from passt), which was not \
             found; set 'pasta-path'",
            magenta(format!("'{pdrv}'"))
        )));
    }
    tracing::warn!("building '{pdrv}' with the host's network: pasta was not found");
    send_msg(
        events,
        LVL_WARN,
        &format!(
            "{}'fod-network = pasta', but pasta (from passt) was not found; building '{pdrv}' \
             with the host's network instead. Set 'pasta-path', or 'fod-network = host' to \
             silence this warning",
            "\x1b[35;1mwarning:\x1b[0m "
        ),
    );
    Ok(None)
}

/// The TCP ports `pasta` forwards from the build's loopback to the host's
/// (Decision 40 (a), concern 249): those of the loopback proxies in the
/// daemon's environment (`daemon_env`) and, for the daemon's own builds,
/// in the `impure-env` values the build gets through `impureEnvVars` (as
/// `nix:src/libstore/unix/build/unix-derivation-builder.cc`
/// `initEnv`). A derivation's own `http_proxy` attribute forwards
/// nothing, and a peer's or lease's `impure-env` cannot open the lender's
/// loopback.
fn proxy_forwards<K, V>(
    daemon_env: impl IntoIterator<Item = (K, V)>,
    impure_env_vars: &BTreeSet<String>,
    impure_env: &BTreeMap<String, String>,
    peer: bool,
) -> Vec<u16>
where
    K: AsRef<std::ffi::OsStr>,
    V: AsRef<std::ffi::OsStr>,
{
    use ekabuild_sandbox::pasta::proxy_ports;
    let mut ports = proxy_ports(daemon_env);
    if !peer {
        ports.extend(proxy_ports(
            impure_env
                .iter()
                .filter(|(k, _)| impure_env_vars.contains(*k)),
        ));
        ports.sort_unstable();
        ports.dedup();
    }
    ports
}

/// Steps 1–2 (blocking).
fn prepare(
    inner: &Inner,
    job: &BuildJob,
    settings: &JobSettings,
    cores: u32,
    events: &EventSink,
) -> Result<Prepared, RunFailure> {
    let c = &inner.config;
    let sd = &c.store_dir;
    let store = inner.host.store();
    let drv: &BasicDerivation = &job.drv;
    let options: &DerivationOptions<StorePath> = &job.options;
    let drv_type = drv.drv_type().map_err(|e| misc(e.to_string()))?;
    let pdrv = sd.display(&job.drv_path);

    // `external-builders` (`makeExternalDerivationBuilder`): chosen before
    // `makeDerivationBuilder`'s sandbox checks, which it bypasses.
    let external = ekabuild_config::find_external_builder(
        &c.external_builders,
        &bytes_to_string(&drv.platform),
    )
    .cloned();
    if external.is_some() {
        if !c.external_builders_xp {
            return Err(misc(crate::external::XP_DISABLED));
        }
        // Not upstream's: builds for peers and leases always run in the
        // namespace sandbox (`docs/m6-design.md` §8.4).
        if settings.peer_job {
            return Err(misc(format!(
                "derivation {} would be built by an external builder, but builds requested \
                 by peers and leases always run in the sandbox",
                magenta(format!("'{pdrv}'"))
            )));
        }
    }

    // Sandboxing (`makeDerivationBuilder`, BE §3.1).
    let no_chroot = options.no_chroot;
    if settings.peer_job && no_chroot {
        return Err(misc(format!(
            "derivation {} has '__noChroot' set, but builds requested by peers and leases \
             always run in the sandbox",
            magenta(format!("'{pdrv}'"))
        )));
    }
    let mode = if settings.peer_job {
        SandboxMode::Enabled
    } else {
        settings.sandbox
    };
    let mut use_chroot = match mode {
        _ if external.is_some() => false,
        SandboxMode::Enabled => {
            if no_chroot {
                return Err(misc(format!(
                    "derivation {} has '__noChroot' set, but that's not allowed when 'sandbox' is 'true'",
                    magenta(format!("'{pdrv}'"))
                )));
            }
            true
        }
        SandboxMode::Relaxed => drv_type.is_sandboxed() && !no_chroot,
        SandboxMode::Disabled => false,
    };
    let relocated = Path::new(sd.as_str()) != c.real_store_dir;
    if relocated && external.is_none() {
        use_chroot = true;
    }
    let mut sandbox_status = if use_chroot {
        SandboxStatus::Namespaces
    } else {
        SandboxStatus::Disabled
    };
    if use_chroot && !c.sandbox_support.available {
        if !settings.sandbox_fallback {
            return Err(misc(
                "this system does not support the kernel namespaces that are required for \
                 sandboxing; use '--no-sandbox' to disable sandboxing",
            ));
        }
        if relocated {
            return Err(misc(
                "this system does not support the kernel namespaces that are required for \
                 sandboxing, which is required for building in a diverted store",
            ));
        }
        // Decision 27: loud, per build (upstream warns once per process).
        let why = c.sandbox_support.problems.join("; ");
        tracing::warn!("building '{pdrv}' without a sandbox (sandbox-fallback): {why}");
        send_msg(
            events,
            LVL_WARN,
            &format!(
                "{}auto-disabling sandboxing because the prerequisite namespaces are not \
                 available and 'sandbox-fallback' is enabled; use '--no-sandbox' or specify \
                 'sandbox = false' setting to silence this warning ({why})",
                "\x1b[35;1mwarning:\x1b[0m "
            ),
        );
        use_chroot = false;
        sandbox_status = SandboxStatus::Fallback;
    }
    // `fod-network` (Decision 27): a fixed-output or impure build's network.
    let pasta = if use_chroot && !drv_type.is_sandboxed() {
        fod_pasta(c, settings, &options.impure_env_vars, &pdrv, events)?
    } else {
        None
    };
    if !use_chroot && !drv_type.is_sandboxed() && settings.fod_network == FodNetwork::PastaRequired
    {
        return Err(misc(format!(
            "refusing to build {} without the namespace sandbox: fixed-output and impure \
             derivations from peers need their own network namespace ('fod-network = pasta')",
            magenta(format!("'{pdrv}'"))
        )));
    }
    if !use_chroot && external.is_none() && options.use_uid_range(drv_type) {
        return Err(misc(
            "feature 'uid-range' is only supported in sandboxed builds",
        ));
    }

    let uid = if use_chroot {
        inner.uids.acquire(options.use_uid_range(drv_type))
    } else {
        inner.uids.acquire_unsandboxed()
    }
    .map_err(misc)?;

    // Initial outputs; delete present-but-invalid ones.
    let mut known: BTreeMap<String, Option<KnownOutput>> = BTreeMap::new();
    let mut initial: BTreeMap<String, InitialOutput> = BTreeMap::new();
    for (name, p) in &job.outputs {
        let Some(p) = p else {
            known.insert(name.clone(), None);
            initial.insert(name.clone(), InitialOutput { known: None });
            continue;
        };
        let valid = is_valid(store, p).map_err(misc)?;
        let real = c.real_store_dir.join(p.base_name());
        let present = std::fs::symlink_metadata(&real).is_ok();
        // `checkPathValidity` with `checkHash` in repair mode: a valid
        // output whose contents no longer hash to its narHash is corrupt
        // (rebuilt at a scratch path, then swapped in; never deleted).
        let corrupt_valid = valid
            && job.mode == SchedMode::Repair
            && !contents_good(store, &real, p).map_err(misc)?;
        let mut status = if corrupt_valid {
            PathStatus::Corrupt
        } else if valid {
            PathStatus::Valid
        } else if present {
            PathStatus::Corrupt
        } else {
            PathStatus::Absent
        };
        if status == PathStatus::Corrupt && !valid {
            tracing::debug!("removing invalid path '{}'", sd.display(p));
            store
                .remove_invalid_path(&c.real_store_dir, p)
                .map_err(|e| misc(e.to_string()))?;
            status = PathStatus::Absent;
        }
        known.insert(
            name.clone(),
            Some(KnownOutput {
                path: p.clone(),
                status,
            }),
        );
        initial.insert(
            name.clone(),
            InitialOutput {
                known: Some((p.clone(), valid && !corrupt_valid)),
            },
        );
    }

    let mut locks = LockFiles(Vec::new());
    for p in job.outputs.values().flatten() {
        let lock = c.real_store_dir.join(format!("{}.lock", p.base_name()));
        if std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .open(&lock)
            .is_ok()
        {
            locks.0.push(lock);
        }
    }

    // The input closure.
    let input_paths = closure(store, &drv.inputs, sd).map_err(misc)?;
    if let Some(roots) = &settings.roots {
        let mut v: Vec<StorePath> = input_paths.iter().cloned().collect();
        v.push(job.drv_path.clone());
        v.extend(job.outputs.values().flatten().cloned());
        roots(&v);
    }

    let build_root = settings
        .build_dir
        .clone()
        .unwrap_or_else(|| c.default_build_dir.clone());
    let build_dir =
        BuildDir::create(&build_root, uid.userns.is_some()).map_err(|e| misc(e.to_string()))?;
    let layout = if use_chroot {
        let l = BuildDirLayout::sandboxed(
            build_dir.top().to_owned(),
            settings
                .sandbox_build_dir
                .clone()
                .unwrap_or_else(|| PathBuf::from(ekabuild_sandbox::DEFAULT_SANDBOX_BUILD_DIR)),
        );
        l.check(sd).map_err(env_failure)?;
        build_dir
            .create_dir(&l.tmp_dir)
            .map_err(|e| misc(e.to_string()))?;
        l
    } else if external.is_some() {
        // `setBuildTmpDir`: `<top>/build`, mode 0700.
        let l = BuildDirLayout::external(build_dir.top().to_owned());
        build_dir
            .create_dir(&l.tmp_dir)
            .map_err(|e| misc(e.to_string()))?;
        l
    } else {
        BuildDirLayout::unsandboxed(build_dir.top().to_owned())
    };

    let scratch = ScratchOutputs::new(
        sd,
        &job.drv_path,
        &drv.name,
        &known,
        layout.needs_hash_rewrite(),
        job.mode == SchedMode::Repair,
    )
    .map_err(|e| misc(e.to_string()))?;
    // Ensure redirected scratch paths are ours to use.
    for s in scratch.redirected.values() {
        if !is_valid(store, s).map_err(misc)? {
            store
                .remove_invalid_path(&c.real_store_dir, s)
                .map_err(|e| misc(e.to_string()))?;
        }
    }

    // Recursive Nix (`startBuilder`, `unix-derivation-builder.cc:342-353`).
    let recursive_mode =
        RecursiveMode::from_features(&options.get_required_system_features(drv_type));
    if external.is_some()
        && options
            .get_required_system_features(drv_type)
            .contains(crate::recursive::FEATURE_RECURSIVE_NIX)
    {
        return Err(misc(crate::external::RECURSIVE_NIX_UNSUPPORTED));
    }

    let env_store = HostEnvStore {
        store,
        store_dir: sd,
        real: &c.real_store_dir,
        xp: c.xp,
    };
    let desugared =
        DesugaredEnv::create(&env_store, drv, options, &input_paths).map_err(env_failure)?;
    let host_env = |k: &str| std::env::var(k).ok();
    let params = EnvParams {
        store_dir: sd,
        layout: &layout,
        drv_type,
        // The pool's grant: an explicit client `cores` (already at most
        // the daemon's) is its `want`, so it is at most the build's share
        // of free CPU tokens and never oversubscribes `build-cpus`
        // (Decision 40 (c)); a lone build gets the client's value, as
        // upstream's `NIX_BUILD_CORES` (`build-cores.sh`).
        build_cores: u64::from(if settings.cores != 0 {
            settings.cores.min(cores).max(1)
        } else {
            cores.max(1)
        }),
        impure_env_vars: &options.impure_env_vars,
        impure_env: &settings.impure_env,
        configurable_impure_env: c.configurable_impure_env,
        host_env: &host_env,
        recursive_nix: recursive_mode.is_some(),
    };
    let benv = BuilderEnv::new(
        &drv.builder,
        &drv.args,
        &desugared,
        &scratch.input_rewrites,
        &params,
    )
    .map_err(env_failure)?;
    for (name, contents) in &benv.extra_files {
        build_dir
            .write_file(&layout.tmp_dir, name, contents)
            .map_err(|e| misc(e.to_string()))?;
    }

    if layout.needs_hash_rewrite() && Path::new(crate::env::HOME_DIR).exists() {
        return Err(misc(format!(
            "home directory {} exists; please remove it to assure purity of builds without sandboxing",
            magenta(path_fmt(crate::env::HOME_DIR))
        )));
    }

    let control = use_chroot.then(|| Arc::new(HelperControl::default()));

    // `startDaemon` (`unix-derivation-builder.cc:666-692`).
    let recursive = match recursive_mode {
        None => None,
        Some(mode) => {
            if mode == RecursiveMode::Submitted && !drv_type.is_ca() {
                return Err(misc(
                    "The builder-rpc-v0 feature may only be used with content-addressing derivations",
                ));
            }
            match mode {
                RecursiveMode::Submitted => {
                    c.xp.require(
                        ekabuild_core::derivation::ExperimentalFeature::DynamicDerivations,
                        None,
                    )
                    .map_err(|e| misc(e.to_string()))?
                }
                RecursiveMode::Recursive if !c.recursive_nix => {
                    return Err(misc(
                        "experimental Nix feature 'recursive-nix' is disabled; \
                         add '--extra-experimental-features recursive-nix' to enable it",
                    ));
                }
                RecursiveMode::Recursive => {}
            }
            if inner.recursive.get().is_none() {
                return Err(misc("recursive Nix is not available in this daemon"));
            }
            let listener = build_dir
                .fd_path(&layout.tmp_dir)
                .and_then(|d| bind_socket(&d))
                .map_err(|e| {
                    misc(format!(
                        "creating the recursive Nix socket in '{}': {e}",
                        layout.tmp_dir.display()
                    ))
                })?;
            let mut ctx = RestrictionContext::new(
                sd.clone(),
                job.drv_path.clone(),
                mode,
                input_paths.clone(),
            );
            if let Some(control) = &control {
                // `addDependency`: bind the path into the running sandbox.
                let control = Arc::clone(control);
                let real = c.real_store_dir.clone();
                let sd = sd.clone();
                ctx = ctx.with_add_dependency(Box::new(move |p: &StorePath| {
                    control.request(
                        &ekabuild_sandbox::ControlRequest::AddPath {
                            source: real.join(p.base_name()),
                            target: PathBuf::from(sd.display(p)),
                        },
                        std::time::Duration::from_secs(60),
                    )
                }));
            }
            Some((Arc::new(ctx), listener))
        }
    };

    // The program.
    let (builder, args) = if drv.is_builtin() {
        let name = bytes_to_string(&drv.builder["builtin:".len()..]);
        let ctx = builtin_context(drv, &settings.builtins)?;
        build_dir
            .write_file(&layout.tmp_dir, BUILTIN_CONTEXT_FILE, ctx.as_bytes())
            .map_err(|e| misc(e.to_string()))?;
        (
            c.builtins.clone(),
            vec![
                name.into(),
                "--context".into(),
                layout
                    .in_sandbox(Path::new(BUILTIN_CONTEXT_FILE))
                    .into_os_string(),
            ],
        )
    } else {
        // Derivation strings are bytes: passed on unchanged (concern 34).
        use std::os::unix::ffi::OsStrExt;
        (
            // `execve` resolves a relative builder against the working
            // directory, the build dir.
            layout
                .tmp_dir_in_sandbox
                .join(std::ffi::OsStr::from_bytes(&benv.program)),
            benv.argv
                .iter()
                .skip(1)
                .map(|a| std::ffi::OsStr::from_bytes(a).to_owned())
                .collect(),
        )
    };
    let mut env = BTreeMap::new();
    for kv in &benv.envp {
        use std::os::unix::ffi::OsStrExt;
        if let Some(i) = memchr::memchr(b'=', kv) {
            env.entry(std::ffi::OsStr::from_bytes(&kv[..i]).to_owned())
                .or_insert_with(|| std::ffi::OsStr::from_bytes(&kv[i + 1..]).to_owned());
        }
    }
    let system = bytes_to_string(&drv.platform);
    let mut cwd = layout.tmp_dir_in_sandbox.clone();
    // `ExternalDerivationBuilder::startChild`: the description in
    // `<topTmpDir>/build.json`, then `execv(program, [program, args…,
    // build.json])` in `tmpDir` with the daemon's environment.
    let (builder, args) = match &external {
        None => (builder, args),
        Some(ext) => {
            let json = crate::external::build_json(&crate::external::BuildDescription {
                drv,
                env: &benv.env,
                input_rewrites: &scratch.input_rewrites,
                top_tmp_dir: &layout.top_tmp_dir,
                tmp_dir: &layout.tmp_dir,
                tmp_dir_in_sandbox: &layout.tmp_dir_in_sandbox,
                store_dir: sd,
                real_store_dir: &c.real_store_dir,
                input_paths: &input_paths,
                outputs: &scratch.scratch,
            });
            build_dir
                .write_file(
                    &layout.top_tmp_dir,
                    crate::external::BUILD_JSON,
                    json.as_bytes(),
                )
                .map_err(|e| misc(e.to_string()))?;
            env = std::env::vars_os().collect();
            cwd = layout.tmp_dir.clone();
            let mut a: Vec<std::ffi::OsString> = ext.args.iter().map(Into::into).collect();
            a.push(layout.top_tmp_dir.join(crate::external::BUILD_JSON).into());
            (PathBuf::from(&ext.program), a)
        }
    };

    // Lines upstream's child writes before `"\2"` with `-vvv` (the parent
    // logs them as `sandbox setup: …` at debug level).
    let mut child_setup: Vec<String> = Vec::new();
    // The chroot (`ChrootDerivationBuilder::prepareSandbox`).
    let mut chroot = None;
    let mut chroot_root = None;
    let mut output_locations = BTreeMap::new();
    let isolation = if use_chroot {
        let parent = c
            .real_store_dir
            .join(format!("{}.chroot", job.drv_path.base_name()));
        // A chroot left by an earlier build of this derivation whose helper
        // was killed may still hold files of its (any) build slot.
        if std::fs::symlink_metadata(&parent).is_ok()
            && let Err(e) = Reclaim::remove_with(
                inner.uids.reclaim_any().as_ref(),
                &parent,
                ekabuild_sandbox::chroot::remove_chroot,
            )
        {
            tracing::warn!("removing the old chroot {}: {e}", parent.display());
        }
        // `setupChroot` (`nix:src/libstore/unix/build/chroot.cc:24`).
        send_msg(
            events,
            LVL_CHATTY,
            &format!(
                "setting up chroot environment in {}",
                path_fmt(parent.display())
            ),
        );
        let root =
            ekabuild_sandbox::chroot::prepare_chroot(&ekabuild_sandbox::chroot::ChrootParams {
                chroot_parent: &parent,
                store_dir: Path::new(sd.as_str()),
                sandboxed: drv_type.is_sandboxed(),
                sandbox_build_dir: &layout.tmp_dir_in_sandbox,
            })
            .map_err(|e| {
                misc(format!(
                    "setting up chroot environment in '{}': {e}",
                    parent.display()
                ))
            })?;
        if uid.count != 1 {
            ekabuild_sandbox::chroot::adapt_for_uid_range(&root, &layout.tmp_dir_in_sandbox)
                .map_err(|e| {
                    misc(format!(
                        "setting up chroot environment in '{}': {e}",
                        parent.display()
                    ))
                })?;
        }
        chroot = Some(parent);
        chroot_root = Some(root.clone());
        let hook_paths = if settings.pre_build_hook.is_empty() {
            PathsInChroot::new()
        } else {
            // `getPathsInSandbox` (`unix-derivation-builder.cc:440`).
            send_msg(
                events,
                LVL_CHATTY,
                &format!("executing pre-build hook '{}'", settings.pre_build_hook),
            );
            run_pre_build_hook(&settings.pre_build_hook, &pdrv, &root).map_err(misc)?
        };
        let closure_of = |p: &StorePath| {
            let mut set = BTreeSet::from([p.clone()]);
            if let Ok(cl) = closure(store, &BTreeSet::from([p.clone()]), sd) {
                set.extend(cl);
            }
            set
        };
        let outputs: BTreeSet<StorePath> = job.outputs.values().flatten().cloned().collect();
        let mut paths = paths_in_chroot(&ChrootInputs {
            store_dir: sd,
            real_store_dir: &c.real_store_dir,
            drv_shown: &pdrv,
            sandbox_paths: &settings.sandbox_paths,
            closure: &closure_of,
            tmp_dir_in_sandbox: &layout.tmp_dir_in_sandbox,
            tmp_dir: &layout.tmp_dir,
            impure_host_deps: &options.impure_host_deps,
            allowed_impure_host_prefixes: &settings.allowed_impure_host_deps,
            pre_build_hook_paths: &hook_paths,
            inputs: &input_paths,
            outputs: &outputs,
        })
        .map_err(misc)?;
        if drv.is_builtin() {
            // Upstream runs builtins in its own process; ours is a binary
            // that must be reachable in the chroot.
            for p in builtins_host_paths(c) {
                paths
                    .entry(p.clone())
                    .or_insert(crate::sandbox::ChrootPath {
                        source: p,
                        optional: false,
                    });
            }
        }
        for (name, p) in &scratch.scratch {
            let shown = sd.display(p);
            output_locations.insert(name.clone(), root.join(shown.trim_start_matches('/')));
        }
        // What upstream's child logs while it bind-mounts (`doBind`,
        // `nix:src/libstore/linux/build/linux-derivation-builder.cc:295`,
        // every entry but `/proc`), seen by the parent as setup lines.
        for (target, cp) in &paths {
            if cp.source != Path::new("/proc") {
                child_setup.push(format!(
                    "bind mounting {} to {}",
                    path_fmt(cp.source.display()),
                    path_fmt(
                        root.join(target.strip_prefix("/").unwrap_or(target))
                            .display()
                    )
                ));
            }
        }
        let mut ns = ekabuild_sandbox::NamespaceSpec::new(
            root,
            PathBuf::from(sd.as_str()),
            drv_type.is_sandboxed(),
        );
        ns.paths = paths
            .into_iter()
            .map(|(target, cp)| ekabuild_sandbox::SandboxPath {
                target,
                source: cp.source,
                optional: cp.optional,
            })
            .collect();
        if let Some(size) = &settings.sandbox_dev_shm_size {
            ns.dev_shm_size.clone_from(size);
        }
        ns.kvm = c.system_features.contains("kvm");
        // As upstream, a build with a cgroup sees it as its root.
        ns.cgroup_namespace = c.cgroups.is_some();
        // Concern 290: the helper reaches the build directory by identity.
        ns.build_dir = Some(Box::new(build_dir.identity()));
        ns.ca_file = Some(
            settings
                .builtins
                .ssl_cert_file
                .clone()
                .unwrap_or_else(|| PathBuf::from("/etc/ssl/certs/ca-certificates.crt")),
        );
        ns.pasta = pasta;
        Isolation::Namespaces(ns)
    } else {
        Isolation::None
    };

    // M7a: the build's slot in the anchor namespace, and what to hand it.
    let (userns_fd_passed, id_map) = match (&uid.userns, &chroot, &chroot_root) {
        (Some(_), Some(parent), Some(root)) => {
            let mut give = vec![layout.tmp_dir.clone()];
            // Upstream `chownToBuilder`s the files it writes for the builder.
            give.extend(benv.extra_files.keys().map(|n| layout.tmp_dir.join(n)));
            if drv.is_builtin() {
                give.push(layout.tmp_dir.join(BUILTIN_CONTEXT_FILE));
            }
            if recursive.is_some() {
                give.push(layout.tmp_dir.join(crate::recursive::SOCKET_NAME));
            }
            let store_rel = sd.as_str().trim_start_matches('/');
            let mut give_group = vec![root.join(store_rel)];
            if uid.count == 1 {
                give_group.push(root.clone());
            } else {
                // `uid-range` (`chroot.cc`): the root is the build's root's,
                // and `/etc` is given to the builder.
                give.extend([root.clone(), root.join("etc")]);
            }
            (
                // The fd goes with the spec over the helper's stdin.
                true,
                Some(IdMap {
                    uid: uid.id.uid,
                    gid: uid.id.gid,
                    count: uid.count,
                    give,
                    give_group,
                    hand_back: vec![parent.clone(), build_dir.top().to_owned()],
                }),
            )
        }
        _ => (false, None),
    };

    // `setupLandlock` (`linux-derivation-builder.cc:230-271`), in every
    // mode, as the helper applies the scope; not for an external builder,
    // whose child only does `commonChildInit`.
    if external.is_none() {
        child_setup.push(match landlock_abi() {
            None => "landlock is not available".to_owned(),
            Some(v) if v < 6 => {
                format!("landlock version {v} does not support LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET")
            }
            Some(_) => "applied landlock sandboxing".to_owned(),
        });
    }
    // `startBuilder` (`nix:src/libstore/unix/build/unix-derivation-builder.cc:356-359`).
    let mut builder_msgs = vec![
        (
            LVL_CHATTY,
            format!("executing builder '{}'", bytes_to_string(&drv.builder)),
        ),
        (
            LVL_CHATTY,
            format!(
                "using builder args '{}'",
                drv.args
                    .iter()
                    .map(|a| bytes_to_string(a))
                    .collect::<Vec<_>>()
                    .join(" ")
            ),
        ),
    ];
    for (k, v) in &drv.env {
        builder_msgs.push((
            LVL_VOMIT,
            format!(
                "setting builder env variable '{}'='{}'",
                bytes_to_string(k),
                bytes_to_string(v)
            ),
        ));
    }

    let hardening = if external.is_some() {
        // Upstream's external child execs right after `setUser`.
        Hardening {
            no_new_privs: false,
            filter_syscalls: false,
            landlock: false,
            landlock_filesystem: false,
            personality: Personality::default(),
        }
    } else {
        Hardening {
            no_new_privs: !settings.allow_new_privileges,
            filter_syscalls: settings.filter_syscalls
                && ekabuild_sandbox::seccomp::Arch::native().is_some(),
            // Concern 52: the abstract-socket scope as upstream; the
            // filesystem rules only on request (concern 237).
            landlock: true,
            landlock_filesystem: settings.landlock_filesystem,
            personality: Personality::for_system_on_this_host(&system),
        }
    };
    let spec = SandboxSpec {
        version: SPEC_VERSION,
        builder,
        args,
        env,
        cwd,
        isolation,
        hardening,
        timeout_secs: None,
        lifeline: true,
        control: control.is_some(),
        userns_fd: None,
        userns_fd_passed,
        id_map,
    };

    // A speculative second run (M7e) writes its own log, which becomes
    // the build's only if it wins (concern 232 (a)).
    let log = LogFile::create_for(&c.log, &job.drv_path, job.speculative.as_ref())
        .map_err(|e| misc(e.to_string()))?;
    Ok(Prepared {
        locks,
        build_dir,
        layout,
        scratch,
        initial,
        input_paths,
        spec,
        log,
        drv_type,
        uid,
        recursive,
        sandbox_status,
        chroot,
        output_locations,
        control,
        builder_msgs,
        child_setup,
        external: external.is_some(),
    })
}

/// [`ekabuild_sys::sandbox::landlock_abi`], once per process.
fn landlock_abi() -> Option<u32> {
    static ABI: OnceLock<Option<u32>> = OnceLock::new();
    *ABI.get_or_init(ekabuild_sys::sandbox::landlock_abi)
}

/// [`LocalConfig::builtins_host_paths`], or computed from the binary.
fn builtins_host_paths(c: &LocalConfig) -> Vec<PathBuf> {
    if !c.builtins_host_paths.is_empty() {
        return c.builtins_host_paths.clone();
    }
    static CACHE: OnceLock<parking_lot::Mutex<BTreeMap<PathBuf, Vec<PathBuf>>>> = OnceLock::new();
    let cache = CACHE.get_or_init(Default::default);
    cache
        .lock()
        .entry(c.builtins.clone())
        .or_insert_with(|| {
            let files = crate::elfdeps::runtime_files(&c.builtins);
            let mut v: Vec<PathBuf> =
                crate::elfdeps::bind_roots(&files, &[Path::new("/nix/store")])
                    .into_iter()
                    .collect();
            // The program at the path it is exec'd by, unless a bound
            // directory holds it already.
            if !v.iter().any(|r| c.builtins.starts_with(r)) {
                v.push(c.builtins.clone());
            }
            v
        })
        .clone()
}

fn env_failure(e: EnvError) -> RunFailure {
    match e {
        EnvError::InputRejected(m) => RunFailure::Other(BuildFailure {
            status: BuildFailureStatus::InputRejected,
            msg: m,
            is_non_deterministic: false,
        }),
        other => misc(other.to_string()),
    }
}

/// The builtin's `Context` JSON (see `ekabuild-builtins`).
fn builtin_context(drv: &BasicDerivation, s: &BuiltinSettings) -> Result<String, RunFailure> {
    use ekabuild_core::content_address::ContentAddressMethod;
    use ekabuild_core::hash::HashFormat;
    let mut fixed = serde_json::Value::Null;
    let mut impure = false;
    if let Some(out) = drv.outputs.get("out") {
        match out {
            DerivationOutput::CaFixed { ca } => {
                fixed = serde_json::json!({
                    "flat": matches!(ca.method, ContentAddressMethod::Flat | ContentAddressMethod::Text),
                    "algo": ca.hash.algo().to_string(),
                    "base16": ca.hash.to_string_as(HashFormat::Base16, false),
                });
            }
            DerivationOutput::Impure { .. } => impure = true,
            _ => {}
        }
    }
    let read = |p: &Option<PathBuf>| p.as_ref().and_then(|p| std::fs::read_to_string(p).ok());
    // Only for an `s3://` `url` in the environment, as upstream.
    let aws = drv
        .env
        .get(b"url".as_slice())
        .and_then(|u| u.to_str())
        .filter(|u| u.starts_with("s3://"))
        .and_then(|u| (s.aws_credentials.as_ref()?.0)(u))
        .map(|(id, secret, token)| {
            serde_json::json!({
                "access_key_id": id,
                "secret_access_key": secret,
                "session_token": token,
            })
        });
    Ok(serde_json::json!({
        "version": 1,
        "fixed_output": fixed,
        "impure": impure,
        "hashed_mirrors": s.hashed_mirrors,
        "netrc": read(&s.netrc_file),
        "ca_file": read(&s.ssl_cert_file),
        "user_agent_suffix": s.user_agent_suffix,
        "connect_timeout_secs": s.connect_timeout_secs,
        "stalled_download_timeout_secs": s.stalled_download_timeout_secs,
        "download_attempts": s.download_attempts,
        "download_speed": s.download_speed,
        "aws_credentials": aws,
    })
    .to_string())
}

/// What the PTY reader sends.
enum Chunk {
    /// The builder is about to be exec'd (`"\2\n"`).
    Started,
    /// Builder output.
    Data(Vec<u8>),
    /// `"\1"` + message: setup failed.
    SetupError(String),
    /// Another line before `"\2"` (`processSandboxSetupMessages`).
    Setup(String),
}

/// Reads the helper's stderr (the PTY master): the setup protocol, then
/// the log, which is also written to the log file. Ends at EOF/`EIO`.
/// The setup phase ends at the `markers`th `"\2"` line: 1, the helper's,
/// or 2 for an external builder, whose program prints its own after the
/// helper's ([`crate::external`]).
fn read_log(
    mut master: std::fs::File,
    mut log: LogFile,
    tx: mpsc::UnboundedSender<Chunk>,
    markers: usize,
) {
    let mut buf = vec![0u8; 16 * 1024];
    let mut started = false;
    let mut markers_left = markers;
    let mut pending: Vec<u8> = Vec::new();
    loop {
        let n = match master.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            // EIO: every slave fd is closed.
            Err(_) => break,
        };
        let mut data = buf[..n].to_vec();
        if !started {
            pending.extend_from_slice(&data);
            data = Vec::new();
            while let Some(i) = memchr::memchr(b'\n', &pending) {
                let line: Vec<u8> = pending.drain(..=i).collect();
                let line = &line[..line.len() - 1];
                if line.first() == Some(&2) {
                    markers_left = markers_left.saturating_sub(1);
                    if markers_left > 0 {
                        continue;
                    }
                    started = true;
                    let _ = tx.send(Chunk::Started);
                    data = std::mem::take(&mut pending);
                    break;
                } else if line.first() == Some(&1) {
                    let _ = tx.send(Chunk::SetupError(bytes_to_string(&line[1..])));
                } else {
                    tracing::debug!("sandbox setup: {}", bytes_to_string(line));
                    let _ = tx.send(Chunk::Setup(bytes_to_string(line)));
                }
            }
            if !started {
                continue;
            }
        }
        if data.is_empty() {
            continue;
        }
        if let Err(e) = log.write(&data) {
            tracing::warn!("writing build log '{}': {e}", log.path().display());
        }
        if tx.send(Chunk::Data(data)).is_err() {
            // Nobody listens any more (the build was cancelled); keep
            // draining so the builder does not block.
        }
    }
    if !started && !pending.is_empty() {
        tracing::debug!("sandbox setup: {}", bytes_to_string(&pending));
    }
    if let Err(e) = log.finish() {
        tracing::warn!("finishing a build log: {e}");
    }
}

/// A PTY in raw mode: `(master, slave)`.
fn open_pty() -> std::io::Result<(std::fs::File, std::os::fd::OwnedFd)> {
    use rustix::fs::{Mode, OFlags};
    use rustix::pty::{OpenptFlags, grantpt, openpt, ptsname, unlockpt};
    let master = openpt(OpenptFlags::RDWR | OpenptFlags::NOCTTY | OpenptFlags::CLOEXEC)?;
    grantpt(&master)?;
    unlockpt(&master)?;
    let name = ptsname(&master, Vec::new())?;
    let slave = rustix::fs::open(
        name.as_c_str(),
        OFlags::RDWR | OFlags::NOCTTY | OFlags::CLOEXEC,
        Mode::empty(),
    )?;
    // Raw mode: no `\n` → `\r\n` translation (upstream `cfmakeraw`).
    let mut t = rustix::termios::tcgetattr(&slave)?;
    t.make_raw();
    rustix::termios::tcsetattr(&slave, rustix::termios::OptionalActions::Now, &t)?;
    Ok((std::fs::File::from(master), slave))
}

/// Destroys a build's cgroup (killing what is left in it); its stats, or
/// `None` with a warning. Blocking.
fn destroy_cgroup(cg: crate::cgroup::BuildCgroup) -> Option<crate::cgroup::CgroupStats> {
    let dir = cg.dir().to_owned();
    match cg.destroy() {
        Ok(s) => Some(s),
        Err(e) => {
            tracing::warn!("removing cgroup {}: {e}", dir.display());
            None
        }
    }
}

/// The running helper. Dropping it (a cancelled build) closes the lifeline,
/// so the helper kills the whole tree; a background task then reaps it and
/// deletes the build directory.
struct Running {
    child: Option<tokio::process::Child>,
    /// Writes the helper's stdin (the spec, then control requests); the
    /// lifeline closes when every sender is gone.
    lifeline: Option<mpsc::UnboundedSender<Vec<u8>>>,
    control: Option<Arc<HelperControl>>,
    build_dir: Option<BuildDir>,
    chroot: Option<PathBuf>,
    /// Destroyed once the helper is gone.
    cgroup: Option<crate::cgroup::BuildCgroup>,
    /// The build's uid slot: free only once the helper (which hands the
    /// build's files back) is gone.
    lease: Option<UidLease>,
}

impl Running {
    /// Close the lifeline (the helper then kills the tree if it still runs).
    fn close_lifeline(&mut self) {
        self.lifeline = None;
        if let Some(c) = &self.control {
            c.close();
        }
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        self.close_lifeline();
        let child = self.child.take();
        let dir = self.build_dir.take();
        let chroot = self.chroot.take();
        let cgroup = self.cgroup.take();
        let lease = self.lease.take();
        if child.is_none() && dir.is_none() && chroot.is_none() && cgroup.is_none() {
            return;
        }
        if let Ok(h) = tokio::runtime::Handle::try_current() {
            h.spawn(async move {
                if let Some(mut c) = child {
                    let _ = c.wait().await;
                }
                let _ = tokio::task::spawn_blocking(move || {
                    if let Some(cg) = cgroup {
                        destroy_cgroup(cg);
                    }
                    let reclaim = lease.as_ref().and_then(|l| l.reclaim.as_ref());
                    if let Some(d) = dir {
                        let _ = d.cleanup_with(reclaim);
                    }
                    if let Some(c) = chroot {
                        let _ = Reclaim::remove_with(
                            reclaim,
                            &c,
                            ekabuild_sandbox::chroot::remove_chroot,
                        );
                    }
                    drop(lease);
                })
                .await;
            });
        }
    }
}

#[allow(clippy::too_many_lines)]
async fn run(inner: Arc<Inner>, job: BuildJob, grant: Grant, events: EventSink) -> RunOutcome {
    let start = now();
    let settings: Arc<JobSettings> = job
        .context
        .as_ref()
        .and_then(|c| c.get::<Arc<JobSettings>>().cloned())
        .unwrap_or_else(|| Arc::new(JobSettings::upstream()));
    let cores = grant.cores();
    let job = Arc::new(job);
    let active_id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
    inner.active.lock().insert(
        active_id,
        ActiveBuild {
            drv_path: job.drv_path.clone(),
            start_time: start,
            pid: None,
            sandbox: None,
            cgroup: None,
        },
    );
    let _active = ActiveGuard {
        inner: Arc::clone(&inner),
        id: active_id,
    };

    let prep = {
        let (inner, job, settings, events) = (
            Arc::clone(&inner),
            Arc::clone(&job),
            Arc::clone(&settings),
            events.clone(),
        );
        tokio::task::spawn_blocking(move || prepare(&inner, &job, &settings, cores, &events)).await
    };
    let prep = match prep {
        Ok(Ok(p)) => p,
        Ok(Err(f)) => return RunOutcome::Failed(f, timings(start)),
        Err(e) => return RunOutcome::Failed(misc(format!("internal error: {e}")), timings(start)),
    };
    let Prepared {
        locks: _locks,
        build_dir,
        layout,
        scratch,
        initial,
        input_paths,
        spec,
        log,
        drv_type,
        uid,
        recursive,
        sandbox_status,
        chroot,
        output_locations,
        control,
        builder_msgs,
        child_setup,
        external,
    } = prep;
    if let Some(a) = inner.active.lock().get_mut(&active_id) {
        a.sandbox = Some(sandbox_status);
    }

    // The build's daemon runs from before the builder starts until it
    // exits; dropping the handle (a cancelled build) kills it.
    let mut recursive_handle: Option<RecursiveHandle> = None;
    let recursive_ctx = match recursive {
        None => None,
        Some((ctx, listener)) => {
            let Some(d) = inner.recursive.get() else {
                return RunOutcome::Failed(
                    misc("recursive Nix is not available in this daemon"),
                    timings(start),
                );
            };
            match d.start(listener, Arc::clone(&ctx)) {
                Ok(h) => recursive_handle = Some(h),
                Err(e) => {
                    return RunOutcome::Failed(
                        misc(format!("starting the recursive Nix daemon: {e}")),
                        timings(start),
                    );
                }
            }
            Some(ctx)
        }
    };

    // Spawn the helper.
    let (master, slave) = match open_pty() {
        Ok(p) => p,
        Err(e) => {
            return RunOutcome::Failed(
                misc(format!("opening a pseudoterminal: {e}")),
                timings(start),
            );
        }
    };
    // The build's cgroup, which the helper joins before it reads the spec.
    let cgroup = match &inner.config.cgroups {
        None => None,
        Some(root) => match root.create(job.drv_path.hash_part()) {
            Ok(cg) => Some(cg),
            Err(e) => {
                return RunOutcome::Failed(
                    misc(format!(
                        "creating a cgroup in {}: {e}",
                        root.dir().display()
                    )),
                    timings(start),
                );
            }
        },
    };
    if let Some(cg) = &cgroup {
        // `nix:src/libstore/linux/build/linux-derivation-builder.cc:534`.
        send_msg(
            &events,
            LVL_DEBUG,
            &format!("using cgroup {}", path_fmt(cg.dir().display())),
        );
    }
    for (level, m) in &builder_msgs {
        send_msg(&events, *level, m);
    }
    for m in &child_setup {
        send_msg(&events, LVL_DEBUG, &format!("sandbox setup: {m}"));
    }
    let mut cmd = tokio::process::Command::new(&inner.config.helper);
    // M7a: the anchor namespace goes with the spec over a socket
    // (`SCM_RIGHTS`) rather than as an inherited fd, whose `pre_exec` hook
    // would make this a `fork` of the daemon instead of a `posix_spawn`
    // (≈ 8 ms against 0.2 ms per build here, concern 200).
    let mut passed = None;
    match (&uid.userns, spec.userns_fd_passed) {
        (Some(fd), true) => match std::os::unix::net::UnixStream::pair() {
            Ok((ours, theirs)) => {
                cmd.stdin(Stdio::from(std::os::fd::OwnedFd::from(theirs)));
                // The slot's lock goes along (concern 239): the helper keeps
                // it until it exits, so another daemon of this user cannot
                // take the slot while anything of the build may still run.
                let mut fds = vec![Arc::clone(fd)];
                fds.extend(uid.slot_lock.iter().cloned());
                passed = Some((ours, fds));
            }
            Err(e) => {
                return RunOutcome::Failed(
                    misc(format!("creating the sandbox helper's socket: {e}")),
                    timings(start),
                );
            }
        },
        _ => {
            cmd.stdin(Stdio::piped());
        }
    }
    cmd.stdout(Stdio::piped())
        .stderr(Stdio::from(slave))
        .env_clear()
        .kill_on_drop(false);
    let spawned = cmd.spawn();
    // Drop the parent's copy of the slave: EIO on the master then means
    // that the build (and every process it left) is gone.
    drop(cmd);
    let mut child = match spawned {
        Ok(c) => c,
        Err(e) => {
            if let Some(cg) = cgroup {
                let _ = tokio::task::spawn_blocking(move || destroy_cgroup(cg)).await;
            }
            return RunOutcome::Failed(
                misc(format!(
                    "executing the sandbox helper '{}': {e}",
                    inner.config.helper.display()
                )),
                timings(start),
            );
        }
    };
    if let Some(a) = inner.active.lock().get_mut(&active_id) {
        a.pid = child.id();
        a.cgroup = cgroup.as_ref().map(|c| c.dir().to_owned());
    }
    if let Some(cg) = &cgroup {
        let placed = match child.id() {
            Some(pid) => cg.add_pid(pid),
            None => Err(std::io::Error::other("the helper already exited")),
        };
        if let Err(e) = placed {
            let msg = format!("moving the build into {}: {e}", cg.dir().display());
            // No spec: the helper exits when its stdin closes.
            drop(child.stdin.take());
            drop(passed.take());
            let _ = child.wait().await;
            if let Some(cg) = cgroup {
                let _ = tokio::task::spawn_blocking(move || destroy_cgroup(cg)).await;
            }
            return RunOutcome::Failed(misc(msg), timings(start));
        }
    }
    let stdin = child.stdin.take();
    let mut stdout = child.stdout.take();
    // The stdin writer: the spec first, then control requests. Ends (and
    // closes the lifeline) when every sender is dropped.
    let (lifeline_tx, mut lifeline_rx) = mpsc::unbounded_channel::<Vec<u8>>();
    let _ = lifeline_tx.send(spec.to_line());
    if let Some(mut stdin) = stdin {
        tokio::spawn(async move {
            while let Some(line) = lifeline_rx.recv().await {
                if stdin.write_all(&line).await.is_err() {
                    break;
                }
            }
        });
    } else if let Some((sock, fd)) = passed {
        tokio::spawn(async move {
            let Ok(mut sock) = sock
                .set_nonblocking(true)
                .and_then(|()| tokio::net::UnixStream::from_std(sock))
            else {
                return;
            };
            let mut fds = Some(fd);
            while let Some(line) = lifeline_rx.recv().await {
                let mut rest = &line[..];
                if let Some(fds) = fds.take() {
                    match send_with_fds(&sock, rest, &fds).await {
                        Ok(n) => rest = &rest[n..],
                        Err(_) => break,
                    }
                }
                if sock.write_all(rest).await.is_err() {
                    break;
                }
            }
        });
    }
    if let Some(c) = &control {
        c.attach(lifeline_tx.clone());
    }
    let mut running = Running {
        child: Some(child),
        lifeline: Some(lifeline_tx),
        control: control.clone(),
        build_dir: Some(build_dir),
        chroot,
        cgroup,
        lease: None,
    };
    let canon_uid_range = inner.uids.uid_range(&uid);
    // Kept past `running` (whose drop no longer cleans up once the
    // directories are taken): reclaims the build's files for deletion or
    // `keep-failed` when the helper did not hand them back.
    let reclaim = uid.reclaim.clone();
    running.lease = Some(uid);
    let (tx, mut rx) = mpsc::unbounded_channel();
    let reader = std::thread::Builder::new()
        .name("build-log".into())
        .spawn(move || read_log(master, log, tx, if external { 2 } else { 1 }));
    if let Err(e) = reader {
        return RunOutcome::Failed(misc(format!("spawning a thread: {e}")), timings(start));
    }

    let mut setup_error: Option<String> = None;
    let mut started = false;
    let mut setup_msgs: Vec<String> = Vec::new();
    let mut report_bytes = Vec::new();
    let mut builder_pid: Option<u32> = None;
    // The helper's stdout: control replies, then the report.
    let read_report = async {
        if let Some(s) = stdout.as_mut() {
            let mut r = tokio::io::BufReader::new(s);
            let mut line = Vec::new();
            loop {
                line.clear();
                match r.read_until(b'\n', &mut line).await {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {}
                }
                match ekabuild_sandbox::HelperLine::parse(line.trim_ascii_end()) {
                    Ok(ekabuild_sandbox::HelperLine::Reply(reply)) => {
                        if let Some(c) = &control {
                            c.reply(reply);
                        }
                    }
                    Ok(ekabuild_sandbox::HelperLine::Started(s)) => {
                        builder_pid = Some(s.started.builder_pid);
                    }
                    _ => report_bytes.clone_from(&line),
                }
            }
        }
        // The helper is gone. Without its report it died before killing
        // the tree (concern 34): kill the builder's process group and
        // session, which an unsandboxed builder's children would outlive
        // the helper in, holding the log open.
        if let Some(pid) = builder_pid
            && Report::parse(&report_bytes).is_err()
        {
            let n = tokio::task::spawn_blocking(move || ekabuild_sandbox::kill_build_session(pid))
                .await
                .unwrap_or(0);
            tracing::warn!(
                "the sandbox helper of '{}' died without cleaning up; killed {n} of its processes",
                job.drv_path
            );
        }
    };
    let pump = async {
        while let Some(c) = rx.recv().await {
            match c {
                Chunk::Started => {
                    started = true;
                    events.send(BuildEvent::Started {
                        machine: String::new(),
                    });
                }
                Chunk::Data(d) => events.log(d),
                Chunk::SetupError(m) => setup_error = Some(m),
                Chunk::Setup(m) => {
                    send_msg(&events, LVL_DEBUG, &format!("sandbox setup: {m}"));
                    if external {
                        setup_msgs.push(m);
                    }
                }
            }
        }
    };
    tokio::join!(read_report, pump);
    let exit = match running.child.as_mut() {
        Some(c) => c.wait().await.ok(),
        None => None,
    };
    running.child = None;
    running.close_lifeline();
    // `unprepareBuild` (`unix-derivation-builder.cc:141`).
    send_msg(
        &events,
        LVL_DEBUG,
        &format!(
            "builder process for '{}' finished",
            inner.config.store_dir.display(&job.drv_path)
        ),
    );
    // Kill whatever the helper left in the cgroup and take its CPU times.
    let cg_stats = match running.cgroup.take() {
        None => None,
        Some(cg) => tokio::task::spawn_blocking(move || destroy_cgroup(cg))
            .await
            .ok()
            .flatten(),
    };
    if let (Some(f), Some(cg)) = (&settings.cpu_usage, cg_stats) {
        f(cg.cpu_user_usec.unwrap_or(0) + cg.cpu_system_usec.unwrap_or(0));
    }
    // For the build history's peak memory (Decision 42 (e)).
    if let Some(peak) = cg_stats.and_then(|c| c.memory_peak) {
        events.send(BuildEvent::MemoryPeak(peak));
    }
    // `stopDaemon`: the builder is gone, so are its connections.
    if let Some(h) = recursive_handle.take() {
        h.stop().await;
    }
    // The builder is gone. The slot stays held through registration
    // (Decision 38); see step 5 in the module docs.

    let report = Report::parse(&report_bytes).ok();
    let status = match (&report, exit) {
        (Some(r), _) => r.status.map(|s| match s {
            ekabuild_sandbox::BuilderStatus::Exited { code } => ProcStatus::Exited(code),
            ekabuild_sandbox::BuilderStatus::Signaled { signal, .. } => {
                ProcStatus::Signaled(signal)
            }
        }),
        (None, Some(e)) => Some(ProcStatus::from(e)),
        (None, None) => None,
    };
    let setup_error = setup_error.or_else(|| report.as_ref().and_then(|r| r.setup_error.clone()));
    // M7a: files the helper could not hand back are not the daemon's.
    let hand_back_error = report.as_ref().and_then(|r| r.hand_back_error.clone());

    let build_dir = running.build_dir.take();
    let chroot = running.chroot.take();
    let c = &inner.config;
    let is_builtin = job.drv.is_builtin();

    let failed = |dir: Option<BuildDir>, f: RunFailure| {
        let keep = settings.keep_failed && !is_builtin;
        let tmp = layout.tmp_dir.clone();
        let events = events.clone();
        let store_paths: Vec<StorePath> = scratch.scratch.values().cloned().collect();
        let real = c.real_store_dir.clone();
        let host = Arc::clone(&inner.host);
        let chroot = chroot.clone();
        let reclaim = reclaim.clone();
        async move {
            let _ = tokio::task::spawn_blocking(move || {
                let reclaim = reclaim.as_ref();
                // Partial outputs inside the chroot go with it.
                if let Some(c) = chroot {
                    let _ =
                        Reclaim::remove_with(reclaim, &c, ekabuild_sandbox::chroot::remove_chroot);
                }
                if let Some(d) = dir {
                    if keep {
                        let kept = d.keep_with(&tmp, reclaim);
                        send_msg(
                            &events,
                            LVL_ERROR,
                            &format!(
                                "note: keeping build directory {}",
                                magenta(path_fmt(kept.display()))
                            ),
                        );
                    } else {
                        let _ = d.cleanup_with(reclaim);
                    }
                }
                // Partial outputs of a failed build are not kept.
                for p in store_paths {
                    if matches!(is_valid(host.store(), &p), Ok(false)) {
                        let _ = host.store().remove_invalid_path(&real, &p);
                    }
                }
            })
            .await;
            RunOutcome::Failed(f, timings_cpu(start, cg_stats))
        }
    };

    if let Some(m) = setup_error {
        return failed(
            build_dir,
            misc(format!("{m}\nwhile setting up the build environment")),
        )
        .await;
    }
    // An external builder that never printed `"\2\n"`: upstream's
    // `processSandboxSetupMessages` reads to EOF. Its `execv` failing is
    // the child's own error (sent as `"\1"` upstream).
    if external && !started {
        let m = match report.as_ref().and_then(|r| r.exec_error.clone()) {
            Some(e) => e,
            None => format!(
                "unexpected EOF reading a line\nwhile waiting for the build environment for \
                 '{}' to initialize ({}, previous messages: {})",
                c.store_dir.display(&job.drv_path),
                status.map_or_else(|| "no status".to_owned(), status_to_string),
                setup_msgs.join("|")
            ),
        };
        return failed(build_dir, misc(m)).await;
    }
    if let Some(e) = hand_back_error {
        return failed(
            build_dir,
            misc(format!(
                "handing the files of '{}' back from its build uid: {e}",
                c.store_dir.display(&job.drv_path)
            )),
        )
        .await;
    }
    let Some(status) = status else {
        return failed(
            build_dir,
            misc(format!(
                "the sandbox helper for '{}' ended without a status",
                c.store_dir.display(&job.drv_path)
            )),
        )
        .await;
    };
    if !status.success() {
        let st = if drv_type.is_sandboxed() {
            BuildFailureStatus::PermanentFailure
        } else {
            BuildFailureStatus::TransientFailure
        };
        return failed(
            build_dir,
            RunFailure::Builder {
                status: st,
                builder_status: status_to_string(status),
                extra_msg_after: String::new(),
            },
        )
        .await;
    }

    // Register the outputs.
    let reg = {
        let inner = Arc::clone(&inner);
        let job = Arc::clone(&job);
        let settings = Arc::clone(&settings);
        let events = events.clone();
        let tmp = layout.top_tmp_dir.clone();
        let scratch_outputs = scratch.scratch.clone();
        let initial = initial.clone();
        let recursive_ctx = recursive_ctx.clone();
        tokio::task::spawn_blocking(move || {
            let c = &inner.config;
            let signer: &dyn Signer = match &settings.signer {
                Some(s) => s.as_ref(),
                None => inner.host.signer(),
            };
            let added_paths = recursive_ctx
                .as_ref()
                .map(|r| r.added_paths())
                .unwrap_or_default();
            // `builder-rpc-v0`: the outputs are what the builder submitted
            // (`checkSubmittedOutputs`; `--check` is not supported, as
            // upstream).
            if let Some(ctx) = recursive_ctx
                .as_ref()
                .filter(|r| r.mode == RecursiveMode::Submitted)
            {
                let r = check_submitted_outputs(
                    inner.host.store(),
                    &c.store_dir,
                    &c.real_store_dir,
                    &job.drv_path,
                    &job.drv,
                    &job.options,
                    &ctx.submitted(),
                    signer,
                );
                if let (Ok(r), Some(roots)) = (&r, &settings.roots) {
                    let v: Vec<StorePath> = r.values().map(|r| r.value.out_path.clone()).collect();
                    roots(&v);
                }
                return r.map(|built_outputs| crate::register::Registered {
                    infos: BTreeMap::new(),
                    built_outputs,
                });
            }
            let mode = match job.mode {
                SchedMode::Normal => RegMode::Normal,
                SchedMode::Repair => RegMode::Repair,
                SchedMode::Check => RegMode::Check,
            };
            let log_error = |m: &str| send_msg(&events, LVL_ERROR, m);
            let req = RegisterRequest {
                store: inner.host.store(),
                store_dir: &c.store_dir,
                real_store_dir: &c.real_store_dir,
                drv_path: &job.drv_path,
                drv: &job.drv,
                options: &job.options,
                mode,
                scratch_outputs: &scratch_outputs,
                initial_outputs: &initial,
                input_paths: &input_paths,
                added_paths: &added_paths,
                output_locations: &output_locations,
                canon: CanonOptions {
                    uid_range: canon_uid_range,
                    ignored_acls: c.ignored_acls.clone(),
                },
                register_realisations: c.xp.ca_derivations && !drv_type.is_impure(),
                keep_failed: settings.keep_failed,
                diff_hook: settings.diff_hook.as_deref(),
                tmp_dir: &tmp,
                signer,
                log_error: &log_error,
                try_lock_path: &|p| {
                    job.path_locks
                        .try_lock(p)
                        .map(|g| -> Box<dyn Send> { Box::new(g) })
                },
                lock_path: &|p| Box::new(job.path_locks.lock_blocking(p)),
            };
            let r = register_outputs(&req);
            // Upstream `registerOutputs`: `optimisePath` on each output
            // that was not valid yet, with `auto-optimise-store`
            // (`nix:src/libstore/build/derivation-builder-impl.cc`).
            if let (Ok(r), true) = (&r, settings.auto_optimise_store && mode != RegMode::Check) {
                for info in r.infos.values() {
                    let real = c.real_store_dir.join(info.path.base_name());
                    let mut log = ekabuild_store::optimise::StderrLog;
                    let mut o = ekabuild_store::optimise::Optimiser::new(
                        &c.real_store_dir,
                        false,
                        &mut log,
                    );
                    if let Err(e) = o.optimise_path(&real) {
                        log_error(&format!("optimising '{}': {e}", real.display()));
                    }
                }
            }
            if let (Ok(r), Some(roots)) = (&r, &settings.roots) {
                let v: Vec<StorePath> = r
                    .built_outputs
                    .values()
                    .map(|r| r.value.out_path.clone())
                    .collect();
                roots(&v);
            }
            r
        })
        .await
    };
    let registered = match reg {
        Ok(Ok(r)) => r,
        Ok(Err(e)) => {
            let f = match e {
                RegisterError::Build(b) => RunFailure::Other(BuildFailure {
                    status: b.status,
                    msg: b.msg,
                    is_non_deterministic: b.is_non_deterministic,
                }),
                other => misc(other.to_string()),
            };
            // `--check` failures keep the build dir with `keep-failed`, as
            // upstream (`cleanupBuild(false)` on any registration error).
            return failed(build_dir, f).await;
        }
        Err(e) => return failed(build_dir, misc(format!("internal error: {e}"))).await,
    };
    // `cleanupBuild(true)`: the build dir and unused redirected outputs.
    {
        let host = Arc::clone(&inner.host);
        let real = c.real_store_dir.clone();
        let redirected: Vec<StorePath> = scratch.redirected.values().cloned().collect();
        let chroot = chroot.clone();
        let reclaim = reclaim.clone();
        let _ = tokio::task::spawn_blocking(move || {
            let reclaim = reclaim.as_ref();
            if let Some(d) = build_dir {
                let _ = d.cleanup_with(reclaim);
            }
            if let Some(c) = chroot {
                let _ = Reclaim::remove_with(reclaim, &c, ekabuild_sandbox::chroot::remove_chroot);
            }
            for p in redirected {
                if matches!(is_valid(host.store(), &p), Ok(false)) {
                    let _ = host.store().remove_invalid_path(&real, &p);
                }
            }
        })
        .await;
    }

    let built: BuiltOutputs = registered
        .built_outputs
        .iter()
        .map(|(n, r)| (n.clone(), r.value.clone()))
        .collect();

    if job.mode != SchedMode::Check
        && let Some(prov) = settings.provenance.clone()
    {
        let host = Arc::clone(&inner.host);
        let drv_path = job.drv_path.clone();
        let system = bytes_to_string(&job.drv.platform);
        let outs: Vec<(String, StorePath)> = built
            .iter()
            .map(|(n, r)| (n.clone(), r.out_path.clone()))
            .collect();
        let _ = tokio::task::spawn_blocking(move || {
            record_build_provenance(host.store(), &drv_path, &system, &outs, &prov);
        })
        .await;
    }

    // Registered: free the slot before the post-build hook (Decision 38;
    // upstream holds it through the hook too).
    grant.release();

    // The post-build hook, also in check mode (with the existing outputs).
    if !settings.post_build_hook.is_empty() {
        let out_paths: Vec<String> = if job.mode == SchedMode::Check {
            initial
                .values()
                .filter_map(|i| i.known.as_ref())
                .filter(|(_, valid)| *valid)
                .map(|(p, _)| c.store_dir.display(p))
                .collect()
        } else {
            built
                .values()
                .map(|r: &UnkeyedRealisation| c.store_dir.display(&r.out_path))
                .collect()
        };
        if let Err(f) = post_build_hook(
            &settings,
            c.store_dir.display(&job.drv_path),
            out_paths,
            c.hook_env.clone(),
            events.clone(),
        )
        .await
        {
            return RunOutcome::Failed(f, timings_cpu(start, cg_stats));
        }
    }

    RunOutcome::Registered(built, timings_cpu(start, cg_stats))
}

/// Records a `build` provenance record for each newly built output
/// (`ekabuild_core::provenance::build`), whose `next` is the provenance
/// the derivation was added with. Metadata only: a failure is logged,
/// never fails the build (Determinate's lesson from issue #773).
fn record_build_provenance(
    store: &Store,
    drv_path: &StorePath,
    system: &str,
    outputs: &[(String, StorePath)],
    prov: &BuildProvenance,
) {
    let next = store.path_provenance(drv_path).unwrap_or_else(|e| {
        tracing::warn!("reading the provenance of '{drv_path}': {e}");
        None
    });
    let entries: Vec<(StorePath, String)> = outputs
        .iter()
        .map(|(name, out)| {
            let rec = ekabuild_core::provenance::build(
                drv_path,
                name,
                prov.build_host.as_deref(),
                system,
                &prov.tags,
                next.as_deref(),
            );
            (out.clone(), rec)
        })
        .collect();
    if let Err(e) = store.record_provenance(&entries) {
        tracing::warn!("recording the provenance of the outputs of '{drv_path}': {e}");
    }
}

/// Run `settings`' post-build hook (not empty) for `drv_shown` with
/// `out_paths` (printed), streaming its output as an `actPostBuildHook`
/// activity to `events`. A failing hook fails the build (upstream throws
/// from `runPostBuildHook`, `derivation-building-goal.cc:160-166`; the
/// outputs stay valid). Shared by local builds and, through
/// [`Executor::post_build_hook`], remote ones.
async fn post_build_hook(
    settings: &JobSettings,
    drv_shown: String,
    out_paths: Vec<String>,
    hook_env: Vec<(String, String)>,
    events: EventSink,
) -> Result<(), RunFailure> {
    let hook = settings.post_build_hook.clone();
    let nix_config = settings.nix_config.clone();
    let r = tokio::task::spawn_blocking(move || {
        let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
        events.send(BuildEvent::Json(
            serde_json::json!({
                "action": "start",
                "id": id,
                "level": LVL_TALKATIVE,
                "type": ACT_POST_BUILD_HOOK,
                "text": crate::hooks::post_build_hook_text(&hook),
                "fields": [drv_shown.clone()],
                "parent": 0,
            })
            .to_string(),
        ));
        let h = PostBuildHook {
            hook: &hook,
            drv_path: &drv_shown,
            out_paths,
            nix_config: &nix_config,
            extra_env: &hook_env,
        };
        let r = run_post_build_hook(&h, &mut |line| {
            events.send(BuildEvent::Json(
                serde_json::json!({
                    "action": "result",
                    "id": id,
                    "type": RES_POST_BUILD_LOG_LINE,
                    "fields": [line],
                })
                .to_string(),
            ));
        });
        events.send(BuildEvent::Json(
            serde_json::json!({"action": "stop", "id": id}).to_string(),
        ));
        r
    })
    .await;
    match r {
        Ok(Ok(())) => Ok(()),
        Ok(Err(m)) => Err(misc(m)),
        Err(e) => Err(misc(format!("internal error: {e}"))),
    }
}

/// The bytes of a [`ByteString`] as a lossy string (for messages).
pub fn lossy(b: &ByteString) -> String {
    bytes_to_string(b)
}

/// Send the first bytes of `data` with `fds` attached (`SCM_RIGHTS`):
/// the sandbox helper's anchor namespace (M7a,
/// [`SandboxSpec::userns_fd_passed`]), then the build slot's lock, if any
/// (concern 239). Returns how many bytes went.
async fn send_with_fds(
    sock: &tokio::net::UnixStream,
    data: &[u8],
    fds: &[Arc<std::os::fd::OwnedFd>],
) -> std::io::Result<usize> {
    use std::os::fd::AsFd;
    loop {
        sock.writable().await?;
        let sent = sock.try_io(tokio::io::Interest::WRITABLE, || {
            let fds: Vec<_> = fds.iter().take(2).map(|f| f.as_fd()).collect();
            let mut space =
                [std::mem::MaybeUninit::<u8>::uninit(); rustix::cmsg_space!(ScmRights(2))];
            let mut control = rustix::net::SendAncillaryBuffer::new(&mut space);
            if !control.push(rustix::net::SendAncillaryMessage::ScmRights(&fds)) {
                return Err(std::io::Error::other("no room for the fd"));
            }
            rustix::net::sendmsg(
                sock,
                &[std::io::IoSlice::new(data)],
                &mut control,
                rustix::net::SendFlags::NOSIGNAL,
            )
            .map_err(std::io::Error::from)
        });
        match sent {
            Ok(n) => return Ok(n),
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
            Err(e) => return Err(e),
        }
    }
}

#[cfg(test)]
mod proxy_tests {
    use super::*;

    #[test]
    fn proxy_forwards_daemon_env_and_impure_env() {
        let daemon = [
            ("http_proxy", "http://127.0.0.1:3128"),
            ("HTTPS_PROXY", "http://proxy.example:8080"),
            ("PATH", "/bin"),
        ];
        let vars = BTreeSet::from(["https_proxy".to_owned(), "all_proxy".to_owned()]);
        let impure = BTreeMap::from([
            ("https_proxy".to_owned(), "http://localhost:8443".to_owned()),
            // Not in the build's `impureEnvVars`: not passed, not forwarded.
            ("ftp_proxy".to_owned(), "http://127.0.0.1:2121".to_owned()),
        ]);
        assert_eq!(proxy_forwards(daemon, &vars, &impure, false), [3128, 8443]);
        // Peers' and leases' builds: the lender's own environment only.
        assert_eq!(proxy_forwards(daemon, &vars, &impure, true), [3128]);
        let none: [(&str, &str); 0] = [];
        assert!(proxy_forwards(none, &vars, &BTreeMap::new(), false).is_empty());
    }
}

#[cfg(test)]
mod builtin_context_tests {
    use super::*;

    fn drv(url: &str) -> BasicDerivation {
        BasicDerivation {
            name: "f".into(),
            outputs: BTreeMap::new(),
            inputs: Default::default(),
            platform: "x86_64-linux".to_owned().into(),
            builder: "builtin:fetchurl".to_owned().into(),
            args: Vec::new(),
            env: [("url".to_owned().into(), url.to_owned().into())].into(),
            structured_attrs: None,
        }
    }

    /// AWS credentials are resolved for an `s3://` `url` only.
    #[test]
    fn aws_credentials_for_s3_urls() {
        let s = BuiltinSettings {
            aws_credentials: Some(AwsResolver(Arc::new(|u: &str| {
                assert!(u.starts_with("s3://b/k"));
                Some(("AK".into(), "SK".into(), None))
            }))),
            ..BuiltinSettings::default()
        };
        let ctx = |url: &str| -> serde_json::Value {
            let line = builtin_context(&drv(url), &s).unwrap_or_else(|_| panic!("context"));
            serde_json::from_str(&line).unwrap_or_default()
        };
        assert_eq!(
            ctx("s3://b/k?region=x")["aws_credentials"],
            serde_json::json!({"access_key_id": "AK", "secret_access_key": "SK", "session_token": null})
        );
        assert!(ctx("https://b/k")["aws_credentials"].is_null());
    }
}
