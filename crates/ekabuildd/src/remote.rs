//! Remote builders in the daemon (M5 WP6, `docs/m5-design.md` §2, §4.2, §5,
//! §7, D3): the executor set built from `builders`, request-scoped machine
//! sets for trusted clients, the home side of staging, the import sink,
//! and the machine status.
//!
//! - **The daemon's machines** come from its `builders` (a reloading
//!   [`MachinesCache`](ekabuild_config::MachinesCache)). They are synced
//!   into the scheduler's [`ExecutorSet`] when the parsed set changes (on a
//!   request, every [`STATUS_EVERY`], and after `SIGHUP`): new machines are
//!   added, removed ones retired (their running jobs finish and their
//!   connections drain), unchanged ones kept with their connections and
//!   what placement learnt about them.
//! - **A trusted client's own `builders`** replace the daemon's machines
//!   for its requests (D3, upstream semantics): [`Remotes::Only`].
//!   Machines are pooled by their whole `builders` line, so the daemon's
//!   and every client's identical machine share connections and slots.
//! - **Imports** go through one daemon-wide [`ImportGate`]
//!   (`remote_import.rs`). Every `BuiltRemote` is recorded as a claim
//!   ([`ImportGate::claim`]) for `verified` agreement.
//! - **Intermediates between peers** (`docs/m6-design.md` §4.2): the
//!   daemon is the executors' [`Granter`]: before an intermediate held by
//!   one machine is staged to another, it applies the import gate to the
//!   holder's path info, countersigns it with `remote-upload-secret-key-file`,
//!   and signs the grant for a direct fetch with its node key.
//! - **Leases** (`docs/m6-design.md` §3, [`crate::lease`]): a borrowed
//!   lease is executor `lease:<id>` ([`RemoteBuilders::add_dynamic`]), an
//!   iroh worker-protocol machine among the daemon's own, behind a gate
//!   that stops placement on a draining or ending lease, until it is
//!   retired ([`RemoteBuilders::remove_dynamic`]).
//! - **Dial-in builders** (`docs/m8-dialin-design.md`, [`crate::dialin`]):
//!   a builder that joined is executor `dialin:<node>`, added the same way
//!   over the connection it dialled, until it leaves, is lost or kicked.
//! - **Status**: `<ekabuild state>/remote/machines.json`, rewritten when it
//!   changes, is what `ekabuild machines` prints; `QueryActiveBuilds` lists
//!   remote builds with their `machine`.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::ffi::OsString;
use std::io::{BufWriter, Write};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;

use bytes::Bytes;
use ekabuild_build::local::JobSettings;
use ekabuild_build::log::LogFileSettings;
use ekabuild_config::LoadedMachines;
use ekabuild_config::RemoteBuildSettings;
use ekabuild_config::machines::{BuilderPolicy, Machine, MachineKind, MachineTrust};
use ekabuild_core::{DrvOutput, StoreDir, StorePath, UnkeyedValidPathInfo};
use ekabuild_peer::iroh::{IrohConnector, PeerTarget};
use ekabuild_peer::remote::{
    Endpoint, EndpointOptions, Granter, MachineConfig, NarStream, PathSource, Protocol, Relays,
    RemoteJobOptions, RemoteMachine, RemoteSettings, SshOptions, Transport,
};
use ekabuild_sched::executor::{
    BuildEvent, EventSink, Executor, ExecutorId, FetchError, ImportSink, JobShape, Rejection,
    RemoteExecutor, RunOutcome, TrustClass,
};
use ekabuild_sched::place::{KeepIntermediates, MachineSpec, PlaceConfig};
use ekabuild_sched::{BuildJob, ExecutorSet, Grant, JobContext, Remotes, TokenPool};
use futures::future::BoxFuture;
use futures::stream::BoxStream;

use crate::remote_import::{DaemonImportSink, ImportGate, MachineImport};
use crate::state::{Daemon, lock};

/// How often the daemon's machines are re-checked and the status file
/// refreshed.
pub(crate) const STATUS_EVERY: Duration = Duration::from_secs(2);

/// The status file, under the ekabuild state dir.
pub(crate) const STATUS_FILE: &str = "remote/machines.json";

/// A remote build running now (`QueryActiveBuilds`).
#[derive(Debug, Clone)]
pub(crate) struct ActiveRemote {
    pub(crate) drv_path: StorePath,
    pub(crate) machine: String,
    pub(crate) start_time: i64,
    /// The builder's grant the build was placed with (late binding).
    pub(crate) reservation: Option<ekabuild_sched::place::reserve::Token>,
}

type Active = Arc<Mutex<BTreeMap<u64, ActiveRemote>>>;

/// One machine of the set.
struct Entry {
    idx: usize,
    machine: RemoteMachine,
    /// The `builders` line it came from.
    line: Machine,
    trust: MachineTrust,
    /// Among the daemon's machines now.
    daemon: bool,
    /// A borrowed lease's or a dial-in builder's executor: among the
    /// daemon's machines until it is removed, whatever `builders` says.
    dynamic: Option<DynamicKind>,
    /// More status for the machine (a dial-in member's state).
    extra: Option<StatusFn>,
}

/// Extra fields of a machine's status.
pub(crate) type StatusFn = Arc<dyn Fn() -> serde_json::Value + Send + Sync>;

/// What added a machine outside `builders`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DynamicKind {
    /// A borrowed lease (`docs/m6-design.md` §3).
    Lease,
    /// A dial-in builder (`docs/m8-dialin-design.md`).
    Dialin,
}

impl DynamicKind {
    /// The executor id's prefix and the status's `source`.
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Lease => "lease",
            Self::Dialin => "dialin",
        }
    }

    /// The executor id of `id`.
    pub(crate) fn key(self, id: &str) -> String {
        format!("{}:{id}", self.as_str())
    }
}

/// A machine added at run time over iroh ([`RemoteBuilders::add_dynamic`]):
/// a borrowed lease or a dial-in builder.
pub(crate) struct DynamicMachine {
    pub(crate) kind: DynamicKind,
    /// The lease id or the builder's node id; the executor is
    /// `<kind>:<id>`.
    pub(crate) id: String,
    pub(crate) target: PeerTarget,
    pub(crate) connector: IrohConnector,
    pub(crate) systems: BTreeSet<String>,
    pub(crate) features: BTreeSet<String>,
    pub(crate) mandatory_features: BTreeSet<String>,
    pub(crate) jobs: u32,
    pub(crate) speed: f32,
    pub(crate) trust: MachineTrust,
    /// Pinned `builder-keys` (`--trust trusted`).
    pub(crate) keys: Vec<String>,
    /// Override of `remote-transfer-connections`.
    pub(crate) transfer_connections: Option<usize>,
    /// Whether a job may be placed on the machine now (a lease's or a
    /// builder's drain).
    pub(crate) gate: Arc<dyn Fn(&JobShape) -> bool + Send + Sync>,
    /// Whether the machine takes part in direct peer-to-peer fetches
    /// (`false` for a dial-in builder, which does not listen).
    pub(crate) direct_fetch: bool,
    /// More status fields.
    pub(crate) extra: Option<StatusFn>,
}

/// A lease executor: the machine's, refusing jobs its gate refuses.
struct LeaseGate {
    inner: Arc<dyn Executor>,
    gate: Arc<dyn Fn(&JobShape) -> bool + Send + Sync>,
}

impl Executor for LeaseGate {
    fn id(&self) -> ExecutorId {
        self.inner.id()
    }

    fn class(&self) -> TrustClass {
        self.inner.class()
    }

    fn eligible(&self, job: &JobShape) -> Result<(), Rejection> {
        if !(self.gate)(job) {
            return Err(Rejection::default());
        }
        self.inner.eligible(job)
    }

    fn pool(&self) -> &TokenPool {
        self.inner.pool()
    }

    fn remote(&self) -> Option<&dyn RemoteExecutor> {
        self.inner.remote()
    }

    fn spec(&self) -> Option<&MachineSpec> {
        self.inner.spec()
    }

    fn run(
        &self,
        job: BuildJob,
        grant: Grant,
        events: EventSink,
    ) -> BoxFuture<'static, RunOutcome> {
        self.inner.run(job, grant, events)
    }
}

#[derive(Default)]
struct State {
    /// By the whole machine (its `Debug` form: every column).
    by_key: HashMap<String, Entry>,
    /// The generation of the daemon's machines last synced.
    synced: Option<u64>,
    /// Why the daemon's `builders` is unusable, if it is.
    error: Option<String>,
}

/// The daemon's remote machines and the request-scoped ones.
pub(crate) struct RemoteBuilders {
    daemon: Weak<Daemon>,
    set: Arc<ExecutorSet>,
    gate: Arc<ImportGate>,
    relays: Relays,
    home: Arc<dyn PathSource>,
    endpoint: EndpointOptions,
    settings: RemoteSettings,
    store_dir: StoreDir,
    policy: BuilderPolicy,
    state: Mutex<State>,
    active: Active,
    next_run: Arc<AtomicU64>,
    local_platforms: Arc<BTreeSet<String>>,
    log: Option<LogFileSettings>,
}

impl std::fmt::Debug for RemoteBuilders {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RemoteBuilders")
            .field("set", &self.set)
            .finish_non_exhaustive()
    }
}

/// `true`/`false` setting from the daemon's `other` settings.
fn other_bool(d: &Daemon, name: &str) -> bool {
    d.settings
        .other
        .get(name)
        .is_some_and(|v| v.trim() == "true")
}

/// The ekabuildd binary remote local-store machines run: this one.
fn self_exe() -> PathBuf {
    std::env::current_exe().unwrap_or_else(|_| PathBuf::from("ekabuildd"))
}

/// The design's remote command-line options (§2.2): no offloading from
/// the remote (a proxying remote daemon would otherwise loop, OR §1.3), and
/// substitution only with `builders-use-substitutes`.
pub(crate) fn remote_options(use_substitutes: bool) -> Vec<(String, String)> {
    vec![
        ("builders".to_owned(), String::new()),
        ("substitute".to_owned(), use_substitutes.to_string()),
    ]
}

/// Placement's configuration from `keep-intermediates` and the
/// `remote-*` settings (`docs/m5-design.md` §7).
pub(crate) fn place_config(r: &RemoteBuildSettings) -> PlaceConfig {
    let secs = Duration::from_secs;
    PlaceConfig {
        inventory_ttl: secs(r.inventory_ttl),
        max_delay: secs(r.max_delay),
        quarantine: secs(r.quarantine),
        keep_intermediates: match r.keep_intermediates {
            ekabuild_config::KeepIntermediates::None => KeepIntermediates::None,
            ekabuild_config::KeepIntermediates::Small => {
                KeepIntermediates::Small(r.keep_intermediates_max_size)
            }
            ekabuild_config::KeepIntermediates::All => KeepIntermediates::All,
        },
        trusted_only: r.trusted_only.clone(),
        transient_retries: r.transient_retries,
        chunk_affinity: r.chunk_affinity,
        defer_substitution: r.defer_substitution,
        query_missing_threshold: r.query_missing_threshold,
        estimates: if r.placement_estimates {
            ekabuild_sched::place::Estimates::History
        } else {
            ekabuild_sched::place::Estimates::Off
        },
        hedge: ekabuild_sched::place::HedgeConfig {
            mode: match r.speculative {
                ekabuild_config::Speculative::Off => ekabuild_sched::place::Speculative::Off,
                ekabuild_config::Speculative::Stragglers => {
                    ekabuild_sched::place::Speculative::Stragglers
                }
                ekabuild_config::Speculative::CriticalPath => {
                    ekabuild_sched::place::Speculative::CriticalPath
                }
            },
            max_share: f64::from(r.speculative_max_share) / 1000.0,
            critical_slowdown: f64::from(r.speculative_critical_slowdown) / 1000.0,
            reconnect_cost: secs(r.reconnect_cost),
            ..ekabuild_sched::place::HedgeConfig::default()
        },
        ..PlaceConfig::default()
    }
}

/// `thisSystem` and `extra-platforms`.
fn local_platforms(s: &ekabuild_config::DaemonSettings) -> BTreeSet<String> {
    let mut p = crate::build_ops::this_system(s);
    if let Some(e) = s.other.get("extra-platforms") {
        p.extend(e.split_whitespace().map(str::to_owned));
    }
    p
}

/// The connection settings of every machine.
pub(crate) fn remote_settings(r: &RemoteBuildSettings, use_substitutes: bool) -> RemoteSettings {
    let secs = Duration::from_secs;
    RemoteSettings {
        use_substitutes,
        idle_timeout: secs(r.idle_timeout),
        transfer_connections: usize::try_from(r.transfer_connections).unwrap_or(usize::MAX),
        pin_rotate: secs(r.pin_rotate),
        inventory_ttl: secs(r.inventory_ttl),
        // One bucket for every machine: home's uplink.
        upload_bucket: ekabuild_peer::bandwidth::SharedBucket::new(r.upload_bandwidth),
        ..RemoteSettings::default()
    }
}

impl RemoteBuilders {
    /// The executor set over `local`, with the import sink; call within a
    /// Tokio runtime.
    pub(crate) fn new(daemon: &Arc<Daemon>, local: Arc<dyn Executor>) -> Arc<Self> {
        let gate = Arc::new(ImportGate::for_daemon(daemon));
        let sink: Arc<dyn ImportSink> = Arc::new(Sink {
            daemon: Arc::downgrade(daemon),
            gate: Arc::clone(&gate),
        });
        let set = Arc::new(
            ExecutorSet::new(local)
                .with_config(PlaceConfig {
                    // Late binding with reservations (M7d, concern 225).
                    late_binding: daemon.settings.peer.reservations,
                    ..place_config(&daemon.settings.remote)
                })
                .with_import_sink(sink),
        );
        let use_substitutes = other_bool(daemon, "builders-use-substitutes");
        let state_dir = daemon.store.state_dir().to_path_buf();
        let mut ssh = SshOptions {
            state_dir: state_dir.join("ssh"),
            ..SshOptions::default()
        };
        if let Some(o) = std::env::var_os("NIX_SSHOPTS") {
            ssh.extra_args = SshOptions::split_nix_sshopts(&o.to_string_lossy());
        }
        let endpoint = EndpointOptions {
            ssh,
            ekabuildd: self_exe(),
            daemon_socket: daemon.paths.daemon_socket.clone(),
            remote_options: remote_options(use_substitutes),
            env: Vec::<(OsString, OsString)>::new(),
            // `ekabuild://` machines (M6 WP1).
            iroh: Some(daemon.mesh.connector()),
        };
        let mut settings = remote_settings(&daemon.settings.remote, use_substitutes);
        // Reserve a slot on ekabuildd builders first (M7d WP13).
        settings.reservations = daemon.settings.peer.reservations;
        settings.reserve_ttl = Duration::from_secs(daemon.settings.peer.reserve_ttl.max(1));
        let relays = Relays::default();
        relays.set_granter(Arc::new(DaemonGranter::new(daemon, Arc::clone(&gate))));
        let me = Arc::new(Self {
            daemon: Arc::downgrade(daemon),
            set,
            gate,
            relays,
            home: Arc::new(Home(Arc::downgrade(daemon))),
            endpoint,
            settings,
            store_dir: daemon.store_dir().clone(),
            policy: daemon.settings.builder_policy(),
            state: Mutex::new(State::default()),
            active: Arc::default(),
            next_run: Arc::default(),
            local_platforms: Arc::new(local_platforms(&daemon.settings)),
            log: daemon.settings.keep_build_log.then(|| LogFileSettings {
                log_dir: daemon.paths.log_dir.clone(),
                keep_log: true,
                compress: daemon.settings.compress_build_log,
            }),
        });
        if let Ok(h) = tokio::runtime::Handle::try_current() {
            h.spawn(status_loop(
                Arc::downgrade(&me),
                state_dir.join(STATUS_FILE),
            ));
        }
        me
    }

    pub(crate) fn set(&self) -> &Arc<ExecutorSet> {
        &self.set
    }

    /// Sync the daemon's machines with `loaded` if they changed. Returns
    /// why the daemon's `builders` is unusable, if it is.
    pub(crate) fn sync_daemon(&self, loaded: &LoadedMachines) -> Option<String> {
        let mut st = lock(&self.state);
        if st.synced == Some(loaded.generation) {
            return st.error.clone();
        }
        st.synced = Some(loaded.generation);
        let machines: &[Machine] = match loaded.machines.as_ref() {
            Ok(m) => m,
            Err(e) => {
                let msg = e.to_string();
                eprintln!("warning: the daemon's 'builders' is invalid: {msg}");
                st.error = Some(msg);
                &[]
            }
        };
        if loaded.machines.is_ok() {
            st.error = None;
        }
        let mut keep: BTreeSet<String> = BTreeSet::new();
        let mut idx = BTreeSet::new();
        for m in machines {
            match self.entry(&mut st, m) {
                Ok((key, i)) => {
                    keep.insert(key);
                    idx.insert(i);
                }
                Err(w) => eprintln!("warning: {w}"),
            }
        }
        // Machines that left the daemon's set: retired unless a client's
        // set still names them (those are retired when they are replaced).
        let mut gone = Vec::new();
        for (k, e) in st.by_key.iter_mut() {
            if e.dynamic.is_some() {
                idx.insert(e.idx);
                continue;
            }
            let now_daemon = keep.contains(k);
            if e.daemon && !now_daemon {
                gone.push(k.clone());
            }
            e.daemon = now_daemon;
        }
        for k in gone {
            if let Some(e) = st.by_key.remove(&k) {
                self.retire(&e);
            }
        }
        self.set.set_default_remotes(idx);
        st.error.clone()
    }

    /// The executors of a trusted client's own `builders` (D3), and
    /// warnings for machines that cannot be used.
    pub(crate) fn client_set(&self, machines: &[Machine]) -> (BTreeSet<usize>, Vec<String>) {
        let mut st = lock(&self.state);
        let mut idx = BTreeSet::new();
        let mut warnings = Vec::new();
        for m in machines {
            match self.entry(&mut st, m) {
                Ok((_, i)) => {
                    idx.insert(i);
                }
                Err(w) => warnings.push(w),
            }
        }
        (idx, warnings)
    }

    /// The executor of machine `m`, created if new.
    fn entry(&self, st: &mut State, m: &Machine) -> Result<(String, usize), String> {
        let key = format!("{m:?}");
        if let Some(e) = st.by_key.get(&key) {
            return Ok((key, e.idx));
        }
        if m.kind().is_none() {
            return Err(m.unsupported_warning());
        }
        let config = MachineConfig::from_machine(
            m,
            &self.policy,
            &self.endpoint,
            self.store_dir.clone(),
            self.settings.clone(),
        )
        .map_err(|e| format!("machine '{}': {e}", m.store_uri.render(false)))?;
        let (import, warnings) = MachineImport::for_machine(&self.policy, m);
        for w in warnings {
            eprintln!("warning: {w}");
        }
        let trust = import.trust;
        let id = config.id.clone();
        let uri = config.uri.clone();
        let speed = config.spec.speed_factor;
        let (exec, machine) =
            ekabuild_peer::remote::executor(config, Arc::clone(&self.home), self.relays.clone());
        self.gate.set_machine(id, import);
        self.relays.insert_machine(&machine);
        let tracked: Arc<dyn Executor> = Arc::new(Tracked {
            inner: exec,
            uri,
            gate: Arc::clone(&self.gate),
            active: Arc::clone(&self.active),
            next: Arc::clone(&self.next_run),
            local_platforms: Arc::clone(&self.local_platforms),
            log: self.log.clone(),
        });
        let idx = self.set.add_remote(tracked, speed);
        st.by_key.insert(
            key.clone(),
            Entry {
                idx,
                machine,
                line: m.clone(),
                trust,
                daemon: false,
                dynamic: None,
                extra: None,
            },
        );
        Ok((key, idx))
    }

    /// Add a borrowed lease's executor `lease:<id>` (`docs/m6-design.md`
    /// §3.1) or a dial-in builder's `dialin:<node>`
    /// (`docs/m8-dialin-design.md` §2) to the daemon's machines. An
    /// existing one is kept, unless `replace`, which retires it first.
    pub(crate) fn add_dynamic(&self, l: DynamicMachine, replace: bool) -> Result<usize, String> {
        let key = l.kind.key(&l.id);
        let mut st = lock(&self.state);
        if let Some(e) = st.by_key.get(&key) {
            if !replace {
                return Ok(e.idx);
            }
            if let Some(e) = st.by_key.remove(&key) {
                self.retire(&e);
                self.relays.remove(e.machine.id());
            }
        }
        let class = crate::remote_import::class_of(l.trust);
        let mut settings = self.settings.clone();
        if let Some(n) = l.transfer_connections {
            settings.transfer_connections = n;
        }
        settings.direct_fetch = l.direct_fetch;
        let config = MachineConfig {
            id: ExecutorId(key.clone()),
            uri: key.clone(),
            spec: MachineSpec {
                systems: l.systems.clone(),
                supported_features: l.features.clone(),
                mandatory_features: l.mandatory_features.clone(),
                max_jobs: l.jobs.max(1),
                speed_factor: f64::from(l.speed),
                class,
            },
            endpoint: Endpoint {
                transport: Transport::Iroh {
                    target: l.target.clone(),
                    connector: l.connector,
                },
                command: Vec::new(),
                env: Vec::new(),
                protocol: Protocol::Worker,
            },
            store_dir: self.store_dir.clone(),
            settings,
        };
        // For the status only.
        let line = Machine::new(
            &format!("ekabuild://{}", l.target.node),
            l.systems,
            None,
            l.jobs.max(1),
            l.speed,
            l.features,
            l.mandatory_features,
            String::new(),
        )
        .map_err(|e| e.to_string())?;
        let (import, warnings) = MachineImport::new(key.clone(), l.trust).with_keys(&l.keys);
        for w in warnings {
            eprintln!("warning: {w}");
        }
        let (exec, machine) =
            ekabuild_peer::remote::executor(config, Arc::clone(&self.home), self.relays.clone());
        self.gate.set_machine(ExecutorId(key.clone()), import);
        self.relays.insert_machine(&machine);
        let gated: Arc<dyn Executor> = Arc::new(LeaseGate {
            inner: exec,
            gate: l.gate,
        });
        let tracked: Arc<dyn Executor> = Arc::new(Tracked {
            inner: gated,
            uri: key.clone(),
            gate: Arc::clone(&self.gate),
            active: Arc::clone(&self.active),
            next: Arc::clone(&self.next_run),
            local_platforms: Arc::clone(&self.local_platforms),
            log: self.log.clone(),
        });
        let idx = self.set.add_remote(tracked, f64::from(l.speed));
        st.by_key.insert(
            key,
            Entry {
                idx,
                machine,
                line,
                trust: l.trust,
                daemon: false,
                dynamic: Some(l.kind),
                extra: l.extra,
            },
        );
        let defaults: BTreeSet<usize> = st
            .by_key
            .values()
            .filter(|e| e.daemon || e.dynamic.is_some())
            .map(|e| e.idx)
            .collect();
        self.set.set_default_remotes(defaults);
        Ok(idx)
    }

    /// Retire a lease's or a dial-in builder's executor (it ended or
    /// left): its running jobs finish or are lost, nothing new is placed.
    pub(crate) fn remove_dynamic(&self, kind: DynamicKind, id: &str) {
        let key = kind.key(id);
        let mut st = lock(&self.state);
        if let Some(e) = st.by_key.remove(&key) {
            self.retire(&e);
            self.relays.remove(e.machine.id());
        }
        let defaults: BTreeSet<usize> = st
            .by_key
            .values()
            .filter(|e| e.daemon || e.dynamic.is_some())
            .map(|e| e.idx)
            .collect();
        self.set.set_default_remotes(defaults);
    }

    /// The builds running on a run-time machine now (its slots in use),
    /// `None` if it is not there.
    pub(crate) fn dynamic_running(&self, kind: DynamicKind, id: &str) -> Option<u64> {
        let idx = lock(&self.state).by_key.get(&kind.key(id))?.idx;
        let exec = self.set.get(idx)?;
        Some(exec.pool().in_use().0 as u64)
    }

    /// The executor of a machine added at run time.
    pub(crate) fn dynamic_executor(&self, kind: DynamicKind, id: &str) -> Option<ExecutorId> {
        let idx = lock(&self.state).by_key.get(&kind.key(id))?.idx;
        Some(self.set.get(idx)?.id())
    }

    fn retire(&self, e: &Entry) {
        self.set.retire(e.idx);
        e.machine.drain_idle();
        tracing::info!("machine '{}' removed", e.machine.uri());
    }

    /// Remote builds running now.
    pub(crate) fn active_builds(&self) -> Vec<ActiveRemote> {
        lock(&self.active).values().cloned().collect()
    }

    /// The per-machine status (`docs/m5-design.md` §7).
    pub(crate) fn status(&self) -> serde_json::Value {
        let st = lock(&self.state);
        let now = tokio::time::Instant::now();
        let secs = |t: Option<tokio::time::Instant>| -> serde_json::Value {
            match t {
                Some(t) if t > now => serde_json::json!((t - now).as_secs_f64().ceil()),
                _ => serde_json::Value::Null,
            }
        };
        let running: Vec<ActiveRemote> = self.active_builds();
        let mut entries: Vec<&Entry> = st.by_key.values().collect();
        entries.sort_by_key(|e| e.idx);
        let machines: Vec<serde_json::Value> = entries
            .into_iter()
            .map(|e| {
                let exec = self.set.get(e.idx);
                let pool = exec.as_ref().map(|x| x.pool());
                let (slots, _) = pool.map_or((0, 0), TokenPool::limits);
                let (used, _) = pool.map_or((0, 0), TokenPool::in_use);
                let waiting = pool.map_or(0, TokenPool::waiting);
                let health = self.set.health(e.idx);
                let remote = exec
                    .as_ref()
                    .and_then(|x| x.remote().map(|r| (r.inventory().len(), r.stats())));
                let c = e.machine.counters();
                let m = &e.line;
                let join = |s: &BTreeSet<String>| s.iter().cloned().collect::<Vec<_>>();
                serde_json::json!({
                    "id": e.machine.id().0,
                    "uri": e.machine.uri(),
                    "protocol": match m.kind() {
                        Some(MachineKind::Serve) => "serve",
                        _ => "worker",
                    },
                    "source": match e.dynamic {
                        Some(k) => k.as_str(),
                        None if e.daemon => "daemon",
                        None => "client",
                    },
                    "dialin": e.extra.as_ref().map(|f| f()),
                    "systems": join(&m.system_types),
                    "maxJobs": m.max_jobs,
                    "speedFactor": m.speed_factor,
                    "supportedFeatures": join(&m.supported_features),
                    "mandatoryFeatures": join(&m.mandatory_features),
                    "trust": e.trust.as_str(),
                    "slots": {"total": slots, "used": used, "waiting": waiting},
                    "health": health.map(|h| serde_json::json!({
                        "consecutiveFailures": h.consecutive_failures,
                        "disabledFor": secs(h.disabled_until),
                        "quarantinedFor": secs(h.quarantined_until),
                        "pSuccess": h.p_success.get(),
                        "speed": h.speed.get(),
                    })),
                    "inventory": remote.as_ref().map(|(n, _)| *n),
                    // Pushed by the builder (`InventoryWatch`), and the
                    // entries it delivered.
                    "inventoryWatch": {
                        "live": e.machine.inventory_watch().0,
                        "entries": e.machine.inventory_watch().1,
                    },
                    "stats": remote.as_ref().map(|(_, s)| serde_json::json!({
                        "cFixed": s.c_fixed,
                        "cPath": s.c_path,
                        "bwIn": s.bw_in,
                        "bwOut": s.bw_out,
                    })),
                    "transfer": {
                        "stagedPaths": c.staged_paths,
                        "stagedBytes": c.staged_bytes,
                        "fetchedPaths": c.fetched_paths,
                        "fetchedBytes": c.fetched_bytes,
                        "connections": c.connections,
                        // Of the paths above, those moved as CAS deltas
                        // (ekabuildd remotes, §2.4).
                        "casStagedPaths": c.cas_staged_paths,
                        "casFetchedPaths": c.cas_fetched_paths,
                        // Intermediates (`docs/m6-design.md` §4): relayed
                        // through home (on its links), or fetched by this
                        // machine directly from their holder (not).
                        "relayedPaths": c.relayed_paths,
                        "relayedBytes": c.relayed_bytes,
                        "peerPaths": c.peer_paths,
                        "peerBytes": c.peer_bytes,
                        "peerFallbacks": c.peer_fallbacks,
                    },
                    // The machine's last `Ping` (placement's `W`,
                    // concern 169 (b)).
                    "load": e.machine.last_load().map(|(age, l)| serde_json::json!({
                        "ageSecs": age.as_secs(),
                        "slotsFree": l.slots_free,
                        "slotsTotal": l.slots_total,
                        "running": l.running,
                        "queued": l.queued,
                        "psiCpu": l.psi_cpu,
                        "psiMem": l.psi_mem,
                        "psiIo": l.psi_io,
                        "freeStore": l.free_store,
                        "freeBuild": l.free_build,
                    })),
                    "pairBandwidth": e
                        .machine
                        .pair_bandwidths()
                        .into_iter()
                        .map(|(k, bw)| (k.0, serde_json::json!(bw)))
                        .collect::<serde_json::Map<_, _>>(),
                    // E1: the bytes each build's inputs took, by link.
                    "builds": e
                        .machine
                        .build_transfers()
                        .iter()
                        .map(|(d, b)| serde_json::json!({
                            "derivation": self.store_dir.display(d),
                            "homeBytes": b.home,
                            "relayedBytes": b.relayed,
                            "peerBytes": b.peer,
                        }))
                        .collect::<Vec<_>>(),
                    "running": running
                        .iter()
                        .filter(|a| a.machine == e.machine.uri())
                        .map(|a| serde_json::json!({
                            "derivation": self.store_dir.display(&a.drv_path),
                            "startTime": a.start_time,
                        }))
                        .collect::<Vec<_>>(),
                })
            })
            .collect();
        let local = self.set.local().pool();
        let (slots, cpus) = local.limits();
        let (used, used_cpus) = local.in_use();
        let i = self.gate.counts();
        serde_json::json!({
            "version": 1,
            "error": st.error,
            "local": {
                "slots": {"total": slots, "used": used, "waiting": local.waiting()},
                "cpus": {"total": cpus, "used": used_cpus},
            },
            "machines": machines,
            // E1 (`docs/m6-design.md` §1.2): intermediate bytes on home's
            // links, and direct fetches that fell back to a relay.
            "homeLink": {
                "relayedBytes": st
                    .by_key
                    .values()
                    .map(|e| e.machine.counters().relayed_bytes)
                    .sum::<u64>(),
                "relayFallbacks": self.relays.relay_fallbacks(),
            },
            "imports": {
                "bySignature": i.by_signature,
                "byContentAddress": i.by_ca,
                "byAgreement": i.by_agreement,
                "unsigned": i.unsigned,
                "unchecked": i.unchecked(),
                "rejected": i.rejected,
            },
        })
    }
}

/// Re-check the daemon's machines and rewrite the status file when it
/// changes, until the daemon goes.
async fn status_loop(me: Weak<RemoteBuilders>, file: PathBuf) {
    let mut last = String::new();
    loop {
        tokio::time::sleep(STATUS_EVERY).await;
        let Some(r) = me.upgrade() else {
            return;
        };
        if let Some(d) = r.daemon.upgrade() {
            let loaded = d.builds().daemon_machines(&d);
            r.sync_daemon(&loaded);
        }
        let s = r.status().to_string();
        if s != last {
            if let Err(e) = write_status(&file, &s) {
                tracing::debug!("writing '{}': {e}", file.display());
            }
            last = s;
        }
    }
}

fn write_status(file: &std::path::Path, s: &str) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    if let Some(dir) = file.parent() {
        std::fs::create_dir_all(dir)?;
    }
    let tmp = file.with_extension(format!("tmp{}", std::process::id()));
    std::fs::write(&tmp, format!("{s}\n"))?;
    // Machine URIs and counters only: readable by `ekabuild machines` as
    // any user.
    std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o644))?;
    std::fs::rename(&tmp, file)
}

// ---------------------------------------------------------------------
// The executor wrapper: active builds and verified claims

struct Tracked {
    inner: Arc<dyn Executor>,
    uri: String,
    gate: Arc<ImportGate>,
    active: Active,
    next: Arc<AtomicU64>,
    /// `thisSystem` and `extra-platforms`: the keep-failed hint.
    local_platforms: Arc<BTreeSet<String>>,
    /// Where remote builds' logs are kept (as local builds').
    log: Option<LogFileSettings>,
}

/// Removes an active build on drop (a finished or killed run).
struct ActiveGuard {
    active: Active,
    key: u64,
}

impl Drop for ActiveGuard {
    fn drop(&mut self) {
        lock(&self.active).remove(&self.key);
    }
}

fn unix_now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
}

impl Executor for Tracked {
    fn id(&self) -> ExecutorId {
        self.inner.id()
    }

    fn class(&self) -> TrustClass {
        self.inner.class()
    }

    fn eligible(&self, job: &JobShape) -> Result<(), Rejection> {
        self.inner.eligible(job)
    }

    fn pool(&self) -> &TokenPool {
        self.inner.pool()
    }

    fn remote(&self) -> Option<&dyn RemoteExecutor> {
        self.inner.remote()
    }

    fn spec(&self) -> Option<&MachineSpec> {
        self.inner.spec()
    }

    fn run(
        &self,
        mut job: BuildJob,
        grant: Grant,
        events: EventSink,
    ) -> BoxFuture<'static, RunOutcome> {
        // The remote executor sees only what it needs of the client's
        // settings.
        let keep_failed = job
            .context
            .as_ref()
            .and_then(|c| c.get::<Arc<JobSettings>>())
            .is_some_and(|s| s.keep_failed);
        job.context = Some(JobContext::new(RemoteJobOptions { keep_failed }));
        let hint = keep_failed.then(|| {
            keep_failed_warning(
                self.local_platforms
                    .contains(&*String::from_utf8_lossy(&job.drv.platform)),
            )
        });
        // The build log is kept at home, wherever the build runs
        // (`nix log`), as for local builds.
        // A speculative second run (M7e) writes its own, which becomes the
        // build's only if it wins (concern 232 (a)).
        let (relay, log_done) = log_relay(
            self.log.clone(),
            &job.drv_path,
            job.speculative.clone(),
            events,
        );
        let events = relay.clone();
        let warn_to = relay;
        let key = self.next.fetch_add(1, Ordering::Relaxed);
        lock(&self.active).insert(
            key,
            ActiveRemote {
                drv_path: job.drv_path.clone(),
                machine: self.uri.clone(),
                start_time: unix_now(),
                reservation: job.reservation,
            },
        );
        let guard = ActiveGuard {
            active: Arc::clone(&self.active),
            key,
        };
        let drv_path = job.drv_path.clone();
        let fut = self.inner.run(job, grant, events);
        let (gate, id, class) = (Arc::clone(&self.gate), self.inner.id(), self.inner.class());
        Box::pin(async move {
            let _guard = guard;
            let out = fut.await;
            if let RunOutcome::BuiltRemote(outs, _) = &out {
                claim(&gate, &id, class, &drv_path, outs);
            }
            if let (RunOutcome::Failed(..), Some(h)) = (&out, hint) {
                warn_to.log(format!("warning: {h}\n"));
            }
            drop(warn_to);
            // The log is complete before the result is (bounded: a
            // lingering clone of the sink must not hold the build).
            let _ = tokio::time::timeout(Duration::from_secs(5), log_done).await;
            out
        })
    }
}

/// A sink that forwards to `events` and writes the build output to the
/// derivation's log file (`setPhase` as upstream's `@nix` lines). The
/// future completes when the log is written: every clone of the sink is
/// gone.
fn log_relay(
    log: Option<LogFileSettings>,
    drv_path: &StorePath,
    speculative: Option<ekabuild_sched::SpeculativeLog>,
    events: EventSink,
) -> (EventSink, BoxFuture<'static, ()>) {
    let (relay, mut rx) = EventSink::channel();
    let (tx, file_rx) = std::sync::mpsc::channel::<Vec<u8>>();
    let writer = log.map(|ls| {
        let drv_path = drv_path.clone();
        tokio::task::spawn_blocking(move || {
            let created =
                ekabuild_build::log::LogFile::create_for(&ls, &drv_path, speculative.as_ref());
            let mut f = match created {
                Ok(f) => f,
                Err(e) => {
                    tracing::warn!("{e}");
                    return;
                }
            };
            for d in file_rx {
                if let Err(e) = f.write(&d) {
                    tracing::warn!("writing '{}': {e}", f.path().display());
                    return;
                }
            }
            if let Err(e) = f.finish() {
                tracing::warn!("{e}");
            }
        })
    });
    let forward = tokio::spawn(async move {
        while let Some(ev) = rx.recv().await {
            match &ev {
                BuildEvent::Log(b) => {
                    let _ = tx.send(b.to_vec());
                }
                BuildEvent::Phase(p) => {
                    let line = serde_json::json!({"action": "setPhase", "phase": p});
                    let _ = tx.send(format!("@nix {line}\n").into_bytes());
                }
                _ => {}
            }
            events.send(ev);
        }
        drop(tx);
    });
    let done = Box::pin(async move {
        let _ = forward.await;
        if let Some(w) = writer {
            let _ = w.await;
        }
    });
    (relay, done)
}

/// Upstream's hint after a failed remote build with `--keep-failed`
/// (`nix:src/nix/build-remote/build-remote.cc`; `build-remote.sh` greps
/// it).
fn keep_failed_warning(local_platform: bool) -> String {
    format!(
        "The failed build directory was kept on the remote builder due to `--keep-failed`.{}",
        if local_platform {
            " You can re-run the command with `--builders ''` to disable remote building for this invocation."
        } else {
            ""
        }
    )
}

/// Record what a machine says it built, for `verified` agreement
/// (`docs/m5-design.md` §5.1; concern 144 (d)).
fn claim(
    gate: &ImportGate,
    id: &ExecutorId,
    class: TrustClass,
    drv_path: &StorePath,
    outs: &ekabuild_sched::RemoteOutputs,
) {
    for (name, o) in outs {
        gate.claim(id, class, &o.path, &o.info);
        if let Some(r) = &o.realisation {
            let out = DrvOutput {
                drv_path: drv_path.clone(),
                output_name: name.clone(),
            };
            gate.claim_trace(id, class, &out, &r.out_path);
        }
    }
}

// ---------------------------------------------------------------------
// Home: the import sink and the staging source

/// The daemon's import path, with a temp-root session per import (the
/// scheduler roots what it goes on to use).
struct Sink {
    daemon: Weak<Daemon>,
    gate: Arc<ImportGate>,
}

impl ImportSink for Sink {
    fn import(
        &self,
        from: &ExecutorId,
        class: TrustClass,
        path: &StorePath,
        info: &UnkeyedValidPathInfo,
        nar: BoxStream<'static, std::io::Result<Bytes>>,
    ) -> BoxFuture<'static, Result<(), FetchError>> {
        let Some(daemon) = self.daemon.upgrade() else {
            return Box::pin(async {
                Err(FetchError::Lost(ekabuild_sched::Lost::new(
                    ekabuild_sched::LostAt::AfterBuild,
                    "the daemon is shutting down",
                )))
            });
        };
        let roots = Arc::new(daemon.temp_roots.session("remote-import"));
        DaemonImportSink::new(daemon, roots, Arc::clone(&self.gate))
            .import(from, class, path, info, nar)
    }

    /// The trust check alone, for a speculative race's winner (M7e).
    fn vet(
        &self,
        from: &ExecutorId,
        class: TrustClass,
        path: &StorePath,
        info: &UnkeyedValidPathInfo,
    ) -> Result<(), String> {
        self.gate.vet(from, class, path, info)
    }

    /// Copy-back by CAS delta from ekabuildd builders (WP7).
    fn cas(&self) -> Option<Arc<dyn ekabuild_sched::executor::CasImport>> {
        Some(Arc::new(crate::cas_ops::CasImporter {
            daemon: self.daemon.clone(),
            gate: Arc::clone(&self.gate),
        }))
    }
}

/// Home's side of intermediates moving between machines
/// (`docs/m6-design.md` §4.2): the import gate on the holder's path info,
/// the countersignature with `remote-upload-secret-key-file`, and grants
/// signed with the node key.
struct DaemonGranter {
    daemon: Weak<Daemon>,
    gate: Arc<ImportGate>,
    store_dir: StoreDir,
    upload_key: Option<ekabuild_subst::SecretKey>,
}

impl DaemonGranter {
    fn new(daemon: &Arc<Daemon>, gate: Arc<ImportGate>) -> Self {
        let f = &daemon.settings.remote.upload_secret_key_file;
        let upload_key = (!f.is_empty())
            .then(|| match std::fs::read_to_string(f) {
                Ok(t) => ekabuild_subst::SecretKey::parse(t.trim())
                    .map_err(|e| eprintln!("warning: remote-upload-secret-key-file '{f}': {e}"))
                    .ok(),
                Err(e) => {
                    eprintln!("warning: reading remote-upload-secret-key-file '{f}': {e}");
                    None
                }
            })
            .flatten();
        Self {
            daemon: Arc::downgrade(daemon),
            gate,
            store_dir: daemon.store_dir().clone(),
            upload_key,
        }
    }
}

impl Granter for DaemonGranter {
    fn countersign(
        &self,
        source: &ExecutorId,
        class: TrustClass,
        infos: Vec<ekabuild_core::ValidPathInfo>,
    ) -> Result<Vec<ekabuild_core::ValidPathInfo>, String> {
        infos
            .into_iter()
            .map(|mut info| {
                self.gate.check(source, class, &info)?;
                if let Some(k) = &self.upload_key {
                    let fp = crate::keys::fingerprint(&self.store_dir, &info);
                    info.info
                        .sigs
                        .insert(ekabuild_subst::signing::sign_detached(k, fp.as_bytes()));
                }
                Ok(info)
            })
            .collect()
    }

    fn sign_uploads(
        &self,
        infos: Vec<ekabuild_core::ValidPathInfo>,
    ) -> Vec<ekabuild_core::ValidPathInfo> {
        let Some(k) = &self.upload_key else {
            return infos;
        };
        infos
            .into_iter()
            .map(|mut info| {
                let fp = crate::keys::fingerprint(&self.store_dir, &info);
                info.info
                    .sigs
                    .insert(ekabuild_subst::signing::sign_detached(k, fp.as_bytes()));
                info
            })
            .collect()
    }

    fn grant(
        &self,
        subject: ekabuild_peer::iroh::EndpointId,
        source: ekabuild_peer::iroh::EndpointId,
        paths: Vec<StorePath>,
    ) -> Result<ekabuild_wire::peer::SignedGrant, String> {
        let d = self
            .daemon
            .upgrade()
            .ok_or_else(|| "the daemon is shutting down".to_owned())?;
        let key = d.mesh.node_key()?;
        Ok(ekabuild_peer::remote::grant::sign_grant(
            &key,
            subject,
            source,
            paths,
            ekabuild_peer::remote::grant::GRANT_TTL,
        ))
    }

    fn add_signatures(
        &self,
        manifest: &[u8],
        sigs: &BTreeSet<ekabuild_core::Signature>,
    ) -> Result<Vec<u8>, String> {
        let mut m =
            ekacas::PathManifest::decode(manifest).map_err(|e| format!("bad manifest: {e}"))?;
        for s in sigs {
            m.sigs.insert(ekacas::keys::Signature {
                key_name: s.key_name.clone(),
                sig: s.sig.clone(),
            });
        }
        m.encode().map_err(|e| e.to_string())
    }
}

/// Home's store as a staging source: path infos from the DB, NARs from
/// the store dir (as `NarFromPath`).
pub(crate) struct Home(pub(crate) Weak<Daemon>);

impl Home {
    fn daemon(&self) -> Result<Arc<Daemon>, String> {
        self.0
            .upgrade()
            .ok_or_else(|| "the daemon is shutting down".to_owned())
    }
}

impl PathSource for Home {
    fn name(&self) -> String {
        "the local store".to_owned()
    }

    /// Staging to ekabuildd builders by CAS delta (WP7).
    fn cas(&self) -> Option<Arc<dyn ekabuild_peer::remote::CasSource>> {
        Some(Arc::new(crate::cas_ops::HomeCas(self.0.clone())))
    }

    fn path_infos(
        &self,
        paths: Vec<StorePath>,
    ) -> BoxFuture<'static, Result<BTreeMap<StorePath, UnkeyedValidPathInfo>, String>> {
        let d = self.daemon();
        Box::pin(async move {
            let d = d?;
            tokio::task::spawn_blocking(move || {
                let mut out = BTreeMap::new();
                for p in paths {
                    if let Some(r) = d.valid_record(&p).map_err(|e| e.msg)? {
                        out.insert(p, r.info.info);
                    }
                }
                Ok(out)
            })
            .await
            .map_err(|e| format!("internal error: {e}"))?
        })
    }

    fn nar(&self, path: StorePath) -> BoxFuture<'static, Result<NarStream, String>> {
        let d = self.daemon();
        Box::pin(async move {
            let d = d?;
            if !d.is_valid(&path).map_err(|e| e.msg)? {
                return Err(format!("path '{}' is not valid", d.print(&path)));
            }
            let (tx, rx) = tokio::sync::mpsc::channel::<std::io::Result<Bytes>>(4);
            tokio::task::spawn_blocking(move || {
                let real = d.store_dir_path.join(path.base_name());
                let w = BufWriter::with_capacity(256 * 1024, ChanWriter(tx.clone()));
                let r = ekabuild_nar::dump_path(&real, w)
                    .map_err(|e| std::io::Error::other(e.to_string()))
                    .and_then(|mut w| w.flush());
                if let Err(e) = r {
                    let _ = tx.blocking_send(Err(e));
                }
            });
            let stream = futures::stream::unfold(rx, |mut rx| async move {
                rx.recv().await.map(|item| (item, rx))
            });
            Ok(Box::pin(stream) as NarStream)
        })
    }
}

/// A `Write` that sends chunks to an async receiver.
struct ChanWriter(tokio::sync::mpsc::Sender<std::io::Result<Bytes>>);

impl Write for ChanWriter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0
            .blocking_send(Ok(Bytes::copy_from_slice(buf)))
            .map_err(|_| std::io::Error::from(std::io::ErrorKind::BrokenPipe))?;
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// [`Remotes`] for a request: the daemon's machines, or a trusted
/// client's own.
pub(crate) fn scope(own: Option<BTreeSet<usize>>) -> Remotes {
    match own {
        None => Remotes::Daemon,
        Some(s) => Remotes::Only(Arc::new(s)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn settings_reach_placement_and_connections() {
        let mut d = ekabuild_config::DaemonSettings::default();
        let p = place_config(&d.remote);
        assert_eq!(p.keep_intermediates, KeepIntermediates::None);
        assert_eq!(p.inventory_ttl, Duration::from_secs(600));
        assert_eq!(p.transient_retries, 2);
        assert_eq!(p.estimates, ekabuild_sched::place::Estimates::Off);
        let mut h = d.clone();
        h.set("placement-estimates", "history").unwrap();
        assert_eq!(
            place_config(&h.remote).estimates,
            ekabuild_sched::place::Estimates::History
        );
        assert!(h.set("placement-estimates", "exact").is_err());
        // M7e: `speculative` is off by default.
        assert_eq!(p.hedge.mode, ekabuild_sched::place::Speculative::Off);
        // Concern 231: `critical-path`'s factor defaults to today's 1.5.
        assert_eq!(
            p.hedge.critical_slowdown,
            ekabuild_sched::place::HedgeConfig::default().critical_slowdown
        );
        assert!((p.hedge.critical_slowdown - 1.5).abs() < 1e-9);
        h.set("speculative", "critical-path").unwrap();
        h.set("speculative-max-share", "0.2").unwrap();
        h.set("remote-reconnect-cost", "30s").unwrap();
        h.set("speculative-critical-slowdown", "1.0").unwrap();
        let hp = place_config(&h.remote).hedge;
        assert!((hp.critical_slowdown - 1.0).abs() < 1e-9);
        for bad in ["0", "-1", "nan", "101", "x"] {
            assert!(
                h.set("speculative-critical-slowdown", bad).is_err(),
                "{bad}"
            );
        }
        assert_eq!(hp.mode, ekabuild_sched::place::Speculative::CriticalPath);
        assert!((hp.max_share - 0.2).abs() < 1e-9);
        assert_eq!(hp.reconnect_cost, Duration::from_secs(30));
        assert!(h.set("speculative", "always").is_err());
        assert!(h.set("speculative-max-share", "2").is_err());
        for (k, v) in [
            ("keep-intermediates", "small"),
            ("keep-intermediates-max-size", "1M"),
            ("remote-inventory-ttl", "1m"),
            ("remote-max-delay", "2m"),
            ("remote-quarantine", "3m"),
            ("remote-trusted-only", "secret-*"),
            ("remote-transient-retries", "5"),
            ("remote-transfer-connections", "3"),
            ("remote-pin-rotate", "4m"),
            ("remote-idle-timeout", "5m"),
        ] {
            d.set(k, v).unwrap();
        }
        let p = place_config(&d.remote);
        assert_eq!(p.keep_intermediates, KeepIntermediates::Small(1 << 20));
        assert!(p.keep_intermediates.keeps(1 << 20) && !p.keep_intermediates.keeps((1 << 20) + 1));
        assert_eq!(
            (p.inventory_ttl, p.max_delay, p.quarantine),
            (
                Duration::from_secs(60),
                Duration::from_secs(120),
                Duration::from_secs(180)
            )
        );
        assert!(p.is_trusted_only("secret-key") && !p.is_trusted_only("hello"));
        assert_eq!(p.transient_retries, 5);
        let r = remote_settings(&d.remote, true);
        assert!(r.use_substitutes);
        assert_eq!(r.transfer_connections, 3);
        assert_eq!(r.pin_rotate, Duration::from_secs(240));
        assert_eq!(r.idle_timeout, Duration::from_secs(300));
        assert_eq!(r.inventory_ttl, Duration::from_secs(60));
    }
}
