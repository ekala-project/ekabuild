//! Remote executors (`docs/m5-design.md` §2.2–2.5, §4, §6): build machines
//! from the `builders` setting, driven with existing protocol operations.
//!
//! | Module | Content |
//! |---|---|
//! | [`ssh`] | transport: ssh with `ControlMaster`, known hosts and keys; fake ssh for `localhost`; `unix://`; local-store children |
//! | `pool` | connections (worker or serve client over a transport) and per-machine pools |
//! | [`WorkerExecutor`] | `ssh-ng://`, `unix://`, local stores: `BuildDerivation` (or, untrusted, `BuildPathsWithResults`) |
//! | [`ServeExecutor`] | `ssh://`: `nix-store --serve --write` |
//! | `stage` | inputs over NARs (`AddMultipleToStore`, `ImportPaths`/`AddToStoreNar`), deduplicated per machine |
//! | `fetch` | copy-back over NARs through the scheduler's [`ImportSink`] |
//! | `pin` | temp roots on the remote while inputs and outputs are held there (§4.3) |
//! | `cas` | ekabuildd builders (`ekabuild-cas-1`): staging and copy-back by CAS delta, the inventory journal (§2.4) |
//! | `peer` | ekabuildd peers (`ekabuild-peer-1`, `docs/m6-design.md` §2.3): `PeerHello` per connection, the pushed `InventoryWatch`, `Ping` |
//! | [`grant`] | grants and countersigned path infos (`docs/m6-design.md` §4.2): the daemon's [`Granter`] |
//! | [`store`] | remote stores read as substituters (`ssh-ng://`, `ssh://`, `daemon`, local stores; concern 248) |
//! | `direct` | staging an intermediate directly from the peer holding it (`PeerFetch`, §4.1), with relay fallback |
//!
//! Home's store is reached through a [`PathSource`] (the daemon implements
//! it over its store, WP6), and so are other machines when placement
//! relays a path from them ([`Relays`]): every remote machine is itself a
//! [`PathSource`] ([`RemoteMachine::source`]).
//!
//! # Failure mapping (§6)
//!
//! | Where | Outcome |
//! |---|---|
//! | spawning, ssh, the handshake (30 s) | [`LostAt::Connect`] |
//! | probing or uploading inputs; an input still missing after one re-stage | [`LostAt::Staging`] |
//! | the connection while building | [`LostAt::Running`] (Determinate's status 16 too) |
//! | the outputs' path infos after the build | [`LostAt::AfterBuild`] |
//! | a remote `BuildResult` failure | [`RunOutcome::Failed`], upstream's `build of '…' on '…' failed: …`; Determinate's 15 is `OutputRejected` |

mod cas;
mod direct;
mod fetch;
pub mod grant;
mod peer;
mod pin;
mod pool;
mod reserve;
mod serve;
pub mod ssh;
mod stage;
pub mod store;
mod worker;

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::io;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Weak};
use std::time::Duration;

use bytes::Bytes;
use ekabuild_config::machines::{BuilderPolicy, Machine, MachineTrust};
use ekabuild_core::build_result::{BuildOutcome, BuildSuccess};
use ekabuild_core::{
    BuildFailure, BuildFailureStatus, BuildTimings, StoreDir, StorePath, UnkeyedValidPathInfo,
};
use ekabuild_sched::BuildJob;
use ekabuild_sched::executor::{
    EventSink, Executor, ExecutorId, Lost, LostAt, RemoteOutput, RemoteOutputs, RunFailure,
    RunOutcome, TrustClass,
};
use ekabuild_sched::place::{Ewma, ExecStats, MachineSpec, PathInventory, StagingPlan};
use ekabuild_sched::pool::{Grant, TokenPool};
use ekabuild_wire::worker::TrustedFlag;
use futures::future::BoxFuture;
use futures::stream::BoxStream;
use parking_lot::{Mutex, RwLock};
use tokio::time::Instant;

pub use self::cas::{CasSource, PACK_KEYS, sync_offered};
pub use self::grant::Granter;
pub use self::stage::StageBytes;

/// Builds whose staging bytes [`RemoteMachine::build_transfers`] keeps.
const BUILDS_KEPT: usize = 256;
pub use self::serve::{RemoteJobOptions, ServeExecutor};
pub use self::ssh::{Endpoint, EndpointOptions, Protocol, SshAuthority, SshOptions, Transport};
pub use self::store::{StoreClient, StoreClientError, StoreClientSettings};
pub use self::worker::WorkerExecutor;
pub use ekabuild_sched::executor::ImportSink;

use self::pin::Pins;
use self::pool::{Client, Connector, Pool, RemoteConn};

/// A NAR as a stream of chunks.
pub type NarStream = BoxStream<'static, io::Result<Bytes>>;

/// Where staging reads paths from: home's store (the daemon, WP6) or
/// another machine (a relay, §4.1).
pub trait PathSource: Send + Sync {
    /// For messages.
    fn name(&self) -> String;

    /// The infos of the valid paths among `paths`.
    fn path_infos(
        &self,
        paths: Vec<StorePath>,
    ) -> BoxFuture<'static, Result<BTreeMap<StorePath, UnkeyedValidPathInfo>, String>>;

    /// The NAR of a valid path.
    fn nar(&self, path: StorePath) -> BoxFuture<'static, Result<NarStream, String>>;

    /// The same store as a CAS source, for staging to ekabuildd builders
    /// by CAS delta (§2.4); `None` (the default): NARs only.
    fn cas(&self) -> Option<Arc<dyn CasSource>> {
        None
    }
}

/// The machines placement may stage from, by executor id: relayed through
/// home ([`StageSource::Relay`](ekabuild_sched::place::StageSource)), or
/// fetched directly by the target when both are iroh peers
/// ([`StageSource::Peer`](ekabuild_sched::place::StageSource),
/// `docs/m6-design.md` §4.1), under a grant from the daemon's [`Granter`].
/// Shared by every remote executor of a daemon; WP6 keeps it in sync with
/// the executor set.
#[derive(Clone, Default)]
pub struct Relays(Arc<RelaysInner>);

#[derive(Default)]
struct RelaysInner {
    holders: RwLock<HashMap<ExecutorId, Holder>>,
    granter: RwLock<Option<Arc<dyn Granter>>>,
    /// Direct fetches that fell back to a relay (`remote/relay-fallbacks`).
    fallbacks: AtomicU64,
}

/// A machine paths can be staged from.
#[derive(Clone)]
pub(crate) struct Holder {
    pub(crate) source: Arc<dyn PathSource>,
    pub(crate) class: TrustClass,
    /// Where an iroh peer is dialled, for direct fetches.
    pub(crate) peer: Option<crate::iroh::PeerTarget>,
}

impl std::fmt::Debug for Relays {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_list()
            .entries(self.0.holders.read().keys())
            .finish()
    }
}

impl Relays {
    /// A relay source (class `trusted`, not a peer).
    pub fn insert(&self, id: ExecutorId, source: Arc<dyn PathSource>) {
        self.0.holders.write().insert(
            id,
            Holder {
                source,
                class: TrustClass::Trusted,
                peer: None,
            },
        );
    }

    /// A machine: its relay source, its class, and for an `ekabuild://`
    /// machine its address for direct fetches.
    pub fn insert_machine(&self, m: &RemoteMachine) {
        self.0.holders.write().insert(
            m.id().clone(),
            Holder {
                source: m.source(),
                class: m.0.class(),
                peer: m.peer_target(),
            },
        );
    }

    pub fn remove(&self, id: &ExecutorId) {
        self.0.holders.write().remove(id);
    }

    pub fn get(&self, id: &ExecutorId) -> Option<Arc<dyn PathSource>> {
        self.0.holders.read().get(id).map(|h| Arc::clone(&h.source))
    }

    pub(crate) fn holder(&self, id: &ExecutorId) -> Option<Holder> {
        self.0.holders.read().get(id).cloned()
    }

    /// Home's grants and countersignatures (the daemon's import gate);
    /// without one, direct fetches are not used.
    pub fn set_granter(&self, g: Arc<dyn Granter>) {
        *self.0.granter.write() = Some(g);
    }

    pub(crate) fn granter(&self) -> Option<Arc<dyn Granter>> {
        self.0.granter.read().clone()
    }

    /// Direct fetches that fell back to relaying through home (E1 wants
    /// 0).
    pub fn relay_fallbacks(&self) -> u64 {
        self.0.fallbacks.load(Ordering::Relaxed)
    }

    pub(crate) fn count_fallback(&self) {
        self.0.fallbacks.fetch_add(1, Ordering::Relaxed);
    }
}

/// Timeouts and pool sizes (`docs/m5-design.md` §2.2, §4.3, §6).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemoteSettings {
    /// Spawning the transport and the protocol handshake.
    pub connect_timeout: Duration,
    /// One metadata operation (probe, path infos, temp roots).
    pub op_timeout: Duration,
    /// `remote-idle-timeout`: idle connections are closed after this.
    pub idle_timeout: Duration,
    /// `remote-transfer-connections`.
    pub transfer_connections: usize,
    /// `remote-pin-rotate`.
    pub pin_rotate: Duration,
    /// `builders-use-substitutes`: let the remote substitute
    /// [`StageSource::SelfSubstitute`](ekabuild_sched::place::StageSource)
    /// paths.
    pub use_substitutes: bool,
    /// `remote-inventory-ttl`: how often an ekabuildd builder's inventory
    /// journal is followed (`InventorySince`, §3.1).
    pub inventory_ttl: Duration,
    /// `peer-reservations = on` (`docs/m7-design.md` §5.2, M7d): reserve
    /// a slot on builders that offer `ekabuild-reserve-1` and bind the
    /// build to the grant ([`reserve`]).
    pub reservations: bool,
    /// `peer-reserve-ttl`: the ttl asked for.
    pub reserve_ttl: Duration,
    /// `remote-upload-bandwidth` (`docs/m5-design.md` §3.4): one token
    /// bucket, shared by every machine, for all bytes home sends on its
    /// connections to them (staging, requests); unlimited without one.
    pub upload_bucket: crate::bandwidth::SharedBucket,
    /// Whether an `ekabuild://` machine takes part in direct peer-to-peer
    /// fetches (`docs/m6-design.md` §4.2): `false` for a dial-in builder,
    /// which does not listen (`docs/m8-dialin-design.md` §2).
    pub direct_fetch: bool,
}

impl Default for RemoteSettings {
    fn default() -> Self {
        Self {
            connect_timeout: Duration::from_secs(30),
            op_timeout: Duration::from_secs(300),
            idle_timeout: Duration::from_secs(300),
            transfer_connections: 2,
            pin_rotate: Duration::from_secs(30 * 60),
            use_substitutes: false,
            inventory_ttl: Duration::from_secs(600),
            reservations: false,
            reserve_ttl: Duration::from_secs(10),
            upload_bucket: crate::bandwidth::SharedBucket::default(),
            direct_fetch: true,
        }
    }
}

/// Everything about one machine.
#[derive(Debug, Clone)]
pub struct MachineConfig {
    pub id: ExecutorId,
    /// The store URI as messages show it (upstream's `storeUri`).
    pub uri: String,
    pub spec: MachineSpec,
    pub endpoint: Endpoint,
    /// The remote store's directory (the same as home's, for building).
    pub store_dir: StoreDir,
    pub settings: RemoteSettings,
}

impl MachineConfig {
    /// The configuration of a `builders` machine, with its trust class
    /// from `builder-trust`.
    pub fn from_machine(
        m: &Machine,
        policy: &BuilderPolicy,
        opts: &EndpointOptions,
        store_dir: StoreDir,
        settings: RemoteSettings,
    ) -> Result<Self, String> {
        let endpoint = Endpoint::for_machine(m, opts)?;
        let class = match policy.trust_for(m) {
            MachineTrust::Trusted | MachineTrust::TrustedUnsigned => TrustClass::Trusted,
            MachineTrust::Verified => TrustClass::Verified,
            MachineTrust::Untrusted => TrustClass::Untrusted,
        };
        let uri = m.store_uri.render(false);
        Ok(Self {
            id: ExecutorId(m.store_uri.render(true)),
            uri,
            spec: MachineSpec {
                systems: m.system_types.clone(),
                supported_features: m.supported_features.clone(),
                mandatory_features: m.mandatory_features.clone(),
                max_jobs: m.max_jobs,
                speed_factor: f64::from(m.speed_factor),
                class,
            },
            endpoint,
            store_dir,
            settings,
        })
    }
}

/// The executor for `config`: a [`WorkerExecutor`] or a [`ServeExecutor`].
/// Call within a Tokio runtime.
pub fn executor(
    config: MachineConfig,
    home: Arc<dyn PathSource>,
    relays: Relays,
) -> (Arc<dyn Executor>, RemoteMachine) {
    let m = RemoteMachine::new(config, home, relays);
    // Iroh peers push their inventory from the start (§4.3).
    peer::ensure_watch(&m.0);
    let e: Arc<dyn Executor> = match m.0.endpoint.protocol {
        Protocol::Worker => Arc::new(WorkerExecutor::from_machine(m.clone())),
        Protocol::Serve => Arc::new(ServeExecutor::from_machine(m.clone())),
    };
    (e, m)
}

/// Bytes and paths moved, and connections opened.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TransferCounters {
    pub staged_paths: u64,
    /// Bytes sent: NARs, or for CAS staging the keys, packs and manifests.
    pub staged_bytes: u64,
    pub fetched_paths: u64,
    /// Bytes received: NARs, or for CAS copy-back the manifests and packs.
    pub fetched_bytes: u64,
    pub connections: u64,
    /// Of `staged_paths`, those staged by CAS delta (§2.4).
    pub cas_staged_paths: u64,
    /// Of `fetched_paths`, those copied back by CAS delta.
    pub cas_fetched_paths: u64,
    /// Byte deltas (`CasDeltas`, `docs/m6-design.md` §7) applied instead
    /// of fetching a file's chunks.
    pub cas_deltas_applied: u64,
    /// Of `staged_paths`/`staged_bytes`, those relayed from another
    /// machine through home (`docs/m5-design.md` §4.1): intermediates on
    /// home's link.
    pub relayed_paths: u64,
    pub relayed_bytes: u64,
    /// Paths this machine fetched directly from another peer
    /// (`docs/m6-design.md` §4.2), and the bytes it reported: not on
    /// home's link, and not in `staged_bytes`.
    pub peer_paths: u64,
    pub peer_bytes: u64,
    /// Direct fetches to this machine that fell back to a relay.
    pub peer_fallbacks: u64,
}

#[derive(Debug, Default)]
struct Counters {
    staged_paths: AtomicU64,
    staged_bytes: AtomicU64,
    fetched_paths: AtomicU64,
    fetched_bytes: AtomicU64,
    connections: AtomicU64,
    cas_staged_paths: AtomicU64,
    cas_fetched_paths: AtomicU64,
    cas_deltas_applied: AtomicU64,
    relayed_paths: AtomicU64,
    relayed_bytes: AtomicU64,
    peer_paths: AtomicU64,
    peer_bytes: AtomicU64,
    peer_fallbacks: AtomicU64,
}

/// The cost model's transfer calibration (§3.2).
#[derive(Debug)]
struct Calibration {
    c_fixed: Ewma,
    c_path: Ewma,
    bw_in: Ewma,
    bw_out: Ewma,
    /// `ρ(e)`: the share of NAR bytes CAS staging did not send.
    dedup: Ewma,
}

impl Calibration {
    fn new(protocol: Protocol) -> Self {
        let d = ExecStats::default();
        let c_path = match protocol {
            Protocol::Worker => 0.005,
            Protocol::Serve => d.c_path,
        };
        Self {
            c_fixed: Ewma::new(d.c_fixed, 0.2),
            c_path: Ewma::new(c_path, 0.2),
            bw_in: Ewma::new(d.bw_in, 0.2),
            bw_out: Ewma::new(d.bw_out, 0.2),
            dedup: Ewma::new(d.dedup, 0.2),
        }
    }

    /// A transfer of `paths` paths and `bytes` bytes took `secs`.
    fn transfer(&mut self, inbound: bool, paths: u64, bytes: u64, secs: f64) {
        let fixed = self.c_fixed.get();
        let bw = if inbound {
            &mut self.bw_in
        } else {
            &mut self.bw_out
        };
        // Large transfers measure bandwidth, small ones the per-path cost.
        if bytes >= 4 << 20 {
            let t = (secs - fixed).max(1e-3);
            bw.update(bytes as f64 / t);
        } else if paths > 0 {
            let per = (secs - fixed - bytes as f64 / bw.get()).max(0.0) / paths as f64;
            self.c_path.update(per);
        }
    }
}

/// Shared state of one machine.
struct Core {
    id: ExecutorId,
    uri: String,
    spec: MachineSpec,
    endpoint: Endpoint,
    store_dir: StoreDir,
    settings: RemoteSettings,
    slots: TokenPool,
    inventory: PathInventory,
    control: Pool<Lost>,
    /// Late binding's reservation exchanges (`reserve.rs`): each queued
    /// reservation long-polls its status, so they get connections of
    /// their own rather than queue behind each other (and placement's
    /// probes) on the one control connection (concern 242).
    reserve: Pool<Lost>,
    jobs: Pool<Lost>,
    transfer: Pool<Lost>,
    pins: Arc<Pins>,
    home: Arc<dyn PathSource>,
    relays: Relays,
    calib: Mutex<Calibration>,
    counters: Counters,
    /// Paths being uploaded by a staging, for deduplication.
    inflight: stage::Inflight,
    /// The builder's inventory journal, for ekabuildd builders (§3.1).
    inv_sync: cas::InventorySync,
    /// The peer protocol: hello, inventory watch (M6).
    peer: peer::PeerState,
    /// `bw(e'→e)`: throughput of direct fetches from each source peer to
    /// this machine (`docs/m6-design.md` §4.1), from `PeerFetch` reports.
    pair_bw: Mutex<HashMap<ExecutorId, Ewma>>,
    /// The staging bytes of the last builds here, by link.
    builds: Mutex<std::collections::VecDeque<(StorePath, StageBytes)>>,
    /// Whether the remote trusts us, from the last worker handshake
    /// (`None`: not known yet; `Some(None)`: not reported, before 1.35).
    remote_trust: Mutex<Option<Option<TrustedFlag>>>,
    /// The last `Ping` answer, for placement's `W` (concern 169 (b)), and
    /// when one was last asked for.
    load: Mutex<Option<(Instant, ekabuild_sched::executor::RemoteLoad)>>,
    load_asked: Mutex<Option<Instant>>,
}

/// How long a `Ping` answer counts for placement.
const LOAD_FRESH: Duration = Duration::from_secs(10);
/// At most one `Ping` per machine this often.
const LOAD_EVERY: Duration = Duration::from_secs(2);
/// How long placement waits for a `Ping`.
const LOAD_TIMEOUT: Duration = Duration::from_secs(2);

/// A `Ping` answer as placement reads it.
fn remote_load(l: &ekabuild_wire::peer::PeerLoad) -> ekabuild_sched::executor::RemoteLoad {
    let frac = |hundredths: u64| (hundredths as f64 / 10_000.0).clamp(0.0, 1.0);
    ekabuild_sched::executor::RemoteLoad {
        slots_free: l.slots_free,
        slots_total: l.slots_total,
        running: l.running,
        queued: l.queued,
        psi_cpu: frac(l.psi_cpu),
        psi_mem: frac(l.psi_mem),
        psi_io: frac(l.psi_io),
        free_store: l.free_store,
        free_build: l.free_build,
    }
}

/// A handle on a remote machine: what WP6 and the tests need besides the
/// [`Executor`] traits.
#[derive(Clone)]
pub struct RemoteMachine(Arc<Core>);

impl std::fmt::Debug for RemoteMachine {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RemoteMachine")
            .field("id", &self.0.id)
            .field("endpoint", &self.0.endpoint)
            .finish_non_exhaustive()
    }
}

impl RemoteMachine {
    fn new(config: MachineConfig, home: Arc<dyn PathSource>, relays: Relays) -> Self {
        let MachineConfig {
            id,
            uri,
            spec,
            endpoint,
            store_dir,
            settings,
        } = config;
        let core = Arc::new_cyclic(|weak: &Weak<Core>| {
            let connector = |weak: Weak<Core>| -> Connector<Lost> {
                Arc::new(move || {
                    let w = weak.clone();
                    Box::pin(async move {
                        match w.upgrade() {
                            Some(c) => c.connect().await,
                            None => Err(Lost::new(LostAt::Connect, "the machine was removed")),
                        }
                    })
                })
            };
            let idle = settings.idle_timeout;
            let slots = spec.max_jobs.max(1);
            let (control, reserve, jobs, transfer, pins) = (
                Pool::new(1, idle, connector(weak.clone())),
                // A job reserves on two machines, so up to every slot of
                // the set's two best machines' worth.
                Pool::new(2 * slots as usize, idle, connector(weak.clone())),
                Pool::new(slots as usize, idle, connector(weak.clone())),
                Pool::new(settings.transfer_connections, idle, connector(weak.clone())),
                Pins::new(
                    connector(weak.clone()),
                    settings.pin_rotate,
                    settings.op_timeout,
                ),
            );
            Core {
                slots: TokenPool::new(slots, slots),
                inventory: PathInventory::new(),
                control,
                reserve,
                jobs,
                transfer,
                pins,
                remote_trust: Mutex::new(None),
                load: Mutex::new(None),
                load_asked: Mutex::new(None),
                calib: Mutex::new(Calibration::new(endpoint.protocol)),
                counters: Counters::default(),
                inflight: stage::Inflight::default(),
                inv_sync: cas::InventorySync::default(),
                peer: peer::PeerState::default(),
                pair_bw: Mutex::new(HashMap::new()),
                builds: Mutex::new(std::collections::VecDeque::new()),
                id,
                uri,
                spec,
                endpoint,
                store_dir,
                settings,
                home,
                relays,
            }
        });
        Self(core)
    }

    pub fn id(&self) -> &ExecutorId {
        &self.0.id
    }

    pub fn uri(&self) -> &str {
        &self.0.uri
    }

    /// This machine as a relay source (`NarFromPath` on a transfer
    /// connection).
    pub fn source(&self) -> Arc<dyn PathSource> {
        Arc::new(fetch::MachineSource(Arc::clone(&self.0)))
    }

    pub fn counters(&self) -> TransferCounters {
        let c = &self.0.counters;
        TransferCounters {
            staged_paths: c.staged_paths.load(Ordering::Relaxed),
            staged_bytes: c.staged_bytes.load(Ordering::Relaxed),
            fetched_paths: c.fetched_paths.load(Ordering::Relaxed),
            fetched_bytes: c.fetched_bytes.load(Ordering::Relaxed),
            connections: c.connections.load(Ordering::Relaxed),
            cas_staged_paths: c.cas_staged_paths.load(Ordering::Relaxed),
            cas_fetched_paths: c.cas_fetched_paths.load(Ordering::Relaxed),
            cas_deltas_applied: c.cas_deltas_applied.load(Ordering::Relaxed),
            relayed_paths: c.relayed_paths.load(Ordering::Relaxed),
            relayed_bytes: c.relayed_bytes.load(Ordering::Relaxed),
            peer_paths: c.peer_paths.load(Ordering::Relaxed),
            peer_bytes: c.peer_bytes.load(Ordering::Relaxed),
            peer_fallbacks: c.peer_fallbacks.load(Ordering::Relaxed),
        }
    }

    /// Where an `ekabuild://` machine is dialled (direct fetches from it,
    /// `docs/m6-design.md` §4.2).
    pub fn peer_target(&self) -> Option<crate::iroh::PeerTarget> {
        match &self.0.endpoint.transport {
            Transport::Iroh { target, .. } if self.0.settings.direct_fetch => Some(target.clone()),
            _ => None,
        }
    }

    /// The staging bytes of the last builds on this machine (at most
    /// 256), by link: `docs/m6-design.md` E1's home-link bytes per build.
    pub fn build_transfers(&self) -> Vec<(StorePath, StageBytes)> {
        self.0.builds.lock().iter().cloned().collect()
    }

    /// The measured throughput of direct fetches from each source to this
    /// machine, bytes per second (`bw(e'→e)`).
    pub fn pair_bandwidths(&self) -> Vec<(ExecutorId, f64)> {
        self.0
            .pair_bw
            .lock()
            .iter()
            .filter(|(_, e)| e.samples() > 0)
            .map(|(k, e)| (k.clone(), e.get()))
            .collect()
    }

    /// Follow the builder's inventory journal now (`InventorySince`;
    /// otherwise done by probes every `remote-inventory-ttl`). Returns the
    /// number of valid paths it reports, or `None` if the machine is not an
    /// ekabuildd that trusts us.
    pub async fn sync_inventory(&self) -> Result<Option<usize>, Lost> {
        let mut conn = self.0.control.get().await?;
        peer::ensure_watch(&self.0);
        match cas::sync(&self.0, &mut conn, true).await {
            Ok(()) => {
                conn.release();
                Ok(self.0.inv_sync.position().map(|_| self.0.inv_sync.len()))
            }
            Err(e) => Err(self.0.lost(LostAt::Connect, Some(&conn), "querying", e)),
        }
    }

    /// The last `(epoch, seq)` of the builder's inventory journal.
    pub fn inventory_position(&self) -> Option<(u64, u64)> {
        self.0.inv_sync.position()
    }

    /// The paths the builder's journal says it holds, as last applied.
    pub fn inventory_len(&self) -> usize {
        self.0.inv_sync.len()
    }

    /// Whether an `InventoryWatch` pushes the builder's inventory now
    /// (`docs/m6-design.md` §4.3), and how many entries it delivered.
    pub fn inventory_watch(&self) -> (bool, u64) {
        (self.0.peer.watching(), self.0.peer.events())
    }

    /// The remote's last `PeerHello` answer (ekabuildd peers).
    pub fn peer_info(&self) -> Option<ekabuild_wire::peer::NodeInfo> {
        self.0.peer.info().map(|i| (*i).clone())
    }

    /// `QueryMissing` of `paths` on the remote (what it would substitute);
    /// `None` if it cannot say (serve protocol).
    pub async fn query_missing(
        &self,
        paths: Vec<StorePath>,
    ) -> Result<Option<ekabuild_sched::executor::RemoteMissing>, Lost> {
        Arc::clone(&self.0).query_missing(paths).await
    }

    /// The load placement uses for this machine (its last fresh `Ping`).
    pub fn load(&self) -> Option<ekabuild_sched::executor::RemoteLoad> {
        self.0.load()
    }

    /// The last `Ping` answer and its age, fresh or not (the status).
    pub fn last_load(&self) -> Option<(Duration, ekabuild_sched::executor::RemoteLoad)> {
        self.0.load.lock().map(|(at, l)| (at.elapsed(), l))
    }

    /// `Ping` (`ekabuild-peer-1`): the remote's load; `None` if it does
    /// not have the feature.
    pub async fn ping(&self) -> Result<Option<ekabuild_wire::peer::PeerLoad>, Lost> {
        let mut conn = self.0.control.get().await?;
        let r = match &mut conn.client {
            Client::Worker(c) if c.has_peer() => Some(c.ping().await),
            _ => None,
        };
        match r {
            None => {
                conn.release();
                Ok(None)
            }
            Some(Ok(l)) => {
                conn.release();
                *self.0.load.lock() = Some((Instant::now(), remote_load(&l)));
                Ok(Some(l))
            }
            Some(Err(e)) => Err(self.0.lost(LostAt::Connect, Some(&conn), "pinging", e)),
        }
    }

    /// Close idle connections (a removed machine drains; tests). Pins
    /// stay.
    pub fn drain_idle(&self) {
        self.0.control.drain_idle();
        self.0.jobs.drain_idle();
        self.0.transfer.drain_idle();
    }

    /// Idle connections in the pools.
    pub fn idle_connections(&self) -> usize {
        self.0.control.idle() + self.0.jobs.idle() + self.0.transfer.idle()
    }

    /// The paths pinned on the remote now.
    pub async fn pinned(&self) -> BTreeSet<StorePath> {
        self.0.pins.pinned().await
    }

    /// Rotate the pin connection now (normally every `remote-pin-rotate`):
    /// paths without demand since the previous rotation are unpinned.
    pub async fn rotate_pins(&self) -> Result<(), Lost> {
        self.0.pins.rotate().await
    }

    /// The pid of the pin connection's local child (tests).
    pub async fn pin_child_pid(&self) -> Option<u32> {
        self.0.pins.child_pid().await
    }
}

impl Core {
    /// Open and handshake one connection (§6: 30 s, `Lost(Connect)`).
    async fn connect(&self) -> Result<RemoteConn, Lost> {
        let attempt = async {
            let link = self.endpoint.open().await.map_err(|e| e.to_string())?;
            let ssh::Link { r, w, mut guard } = link;
            // `remote-upload-bandwidth`: home's uplink to its machines.
            let w: ssh::BoxWrite = match &self.settings.upload_bucket.0 {
                Some(b) => Box::new(crate::bandwidth::Throttled::new(w, Some(Arc::clone(b)))),
                None => w,
            };
            let client = match self.endpoint.protocol {
                Protocol::Worker => {
                    // Offer ekabuild's CAS operations (§2.4); stock
                    // daemons ignore the feature.
                    let mut cfg =
                        ekabuild_wire::client::WorkerClientConfig::new(self.store_dir.clone());
                    cfg.version = cfg.version.with_features([
                        ekabuild_wire::version::FEATURE_EKABUILD_CAS,
                        ekabuild_wire::version::FEATURE_EKABUILD_CAS_STREAM,
                        ekabuild_wire::version::FEATURE_EKABUILD_CAS_STREAM_ACK,
                        ekabuild_wire::version::FEATURE_EKABUILD_CAS_DELTA,
                        ekabuild_wire::version::FEATURE_EKABUILD_PEER,
                    ]);
                    if cas::sync_offered() {
                        cfg.version = cfg
                            .version
                            .with_features([ekabuild_wire::version::FEATURE_EKABUILD_CAS_SYNC]);
                    }
                    if self.settings.reservations {
                        cfg.version = cfg
                            .version
                            .with_features([ekabuild_wire::version::FEATURE_EKABUILD_RESERVE]);
                    }
                    ekabuild_wire::client::WorkerClient::handshake(r, w, cfg)
                        .await
                        .map(Client::Worker)
                }
                Protocol::Serve => {
                    let cfg = ekabuild_wire::client::ServeClientConfig::new(self.store_dir.clone());
                    ekabuild_wire::client::ServeClient::handshake(r, w, cfg)
                        .await
                        .map(Client::Serve)
                }
            };
            match client {
                Ok(c) => {
                    if let Client::Worker(w) = &c {
                        *self.remote_trust.lock() = Some(w.remote_trusts_us());
                    }
                    let mut conn = RemoteConn::new(c, guard);
                    peer::hello(self, &mut conn).await?;
                    Ok(conn)
                }
                Err(e) => {
                    // The child's own message (ssh, a missing program).
                    guard.settle().await;
                    Err(with_stderr(e.to_string(), &guard.stderr.text()))
                }
            }
        };
        match tokio::time::timeout(self.settings.connect_timeout, attempt).await {
            Ok(Ok(c)) => {
                self.counters.connections.fetch_add(1, Ordering::Relaxed);
                Ok(c)
            }
            Ok(Err(m)) => Err(Lost::new(
                LostAt::Connect,
                format!("cannot build on '{}': {m}", self.uri),
            )),
            Err(_) => Err(Lost::new(
                LostAt::Connect,
                format!(
                    "cannot build on '{}': no handshake within {} s",
                    self.uri,
                    self.settings.connect_timeout.as_secs()
                ),
            )),
        }
    }

    /// A connection error as a [`Lost`] at `at`, with the remote's stderr.
    fn lost(
        &self,
        at: LostAt,
        conn: Option<&RemoteConn>,
        what: &str,
        e: impl std::fmt::Display,
    ) -> Lost {
        let tail = conn.map(RemoteConn::stderr).unwrap_or_default();
        Lost::new(
            at,
            with_stderr(format!("{what} '{}': {e}", self.uri), &tail),
        )
    }

    fn class(&self) -> TrustClass {
        self.spec.class
    }

    /// Note what staging `drv` moved, by link (E1's per-build home-link
    /// bytes).
    fn record_build(&self, drv: &StorePath, moved: StageBytes) {
        if moved != StageBytes::default() {
            tracing::info!(
                target: "ekabuild::transfer",
                "inputs of '{}' on '{}': {} bytes from home, {} relayed through home, {} peer to peer",
                self.store_dir.display(drv),
                self.uri,
                moved.home,
                moved.relayed,
                moved.peer
            );
        }
        let mut b = self.builds.lock();
        if b.len() >= BUILDS_KEPT {
            b.pop_front();
        }
        b.push_back((drv.clone(), moved));
    }

    /// The node id of an `ekabuild://` machine that can fetch directly
    /// from other peers: home has a granter to authorise it.
    fn peer_node(&self) -> Option<String> {
        match &self.endpoint.transport {
            Transport::Iroh { target, .. }
                if self.settings.direct_fetch && self.relays.granter().is_some() =>
            {
                Some(target.node.to_string())
            }
            _ => None,
        }
    }

    fn stats(&self) -> ExecStats {
        let c = self.calib.lock();
        ExecStats {
            c_fixed: c.c_fixed.get(),
            c_path: c.c_path.get(),
            bw_in: c.bw_in.get(),
            bw_out: c.bw_out.get(),
            dedup: c.dedup.get(),
            ..ExecStats::default()
        }
    }

    /// `QueryValidPaths(substitute = false)` on the control connection.
    async fn probe(self: Arc<Self>, paths: Vec<StorePath>) -> Result<BTreeSet<StorePath>, Lost> {
        if paths.is_empty() {
            return Ok(BTreeSet::new());
        }
        let mut conn = self.control.get().await?;
        peer::ensure_watch(&self);
        if let Err(e) = cas::sync(&self, &mut conn, false).await {
            return Err(self.lost(LostAt::Connect, Some(&conn), "querying", e));
        }
        let set: BTreeSet<StorePath> = paths.iter().cloned().collect();
        let t0 = Instant::now();
        let r = tokio::time::timeout(self.settings.op_timeout, conn.query_valid(&set, false)).await;
        match r {
            Ok(Ok(valid)) => {
                conn.release();
                self.calib.lock().c_fixed.update(t0.elapsed().as_secs_f64());
                self.inventory.record_probe(&paths, &valid, Instant::now());
                Ok(valid)
            }
            Ok(Err(e)) => Err(self.lost(LostAt::Connect, Some(&conn), "querying", e)),
            Err(_) => Err(self.lost(LostAt::Connect, Some(&conn), "querying", "timed out")),
        }
    }

    /// The last `Ping` answer, if fresh.
    fn load(&self) -> Option<ekabuild_sched::executor::RemoteLoad> {
        self.load
            .lock()
            .filter(|(at, _)| at.elapsed() <= LOAD_FRESH)
            .map(|(_, l)| l)
    }

    /// `Ping` an ekabuildd peer (an `ekabuild://` machine, or one that
    /// answered `PeerHello`) unless one was asked for in the last
    /// [`LOAD_EVERY`]; failures leave the last answer to go stale.
    async fn refresh_load(self: Arc<Self>) {
        let iroh = matches!(self.endpoint.transport, Transport::Iroh { .. });
        if !iroh && self.peer.info().is_none() {
            return;
        }
        {
            let mut asked = self.load_asked.lock();
            if asked.is_some_and(|t| t.elapsed() < LOAD_EVERY) {
                return;
            }
            *asked = Some(Instant::now());
        }
        let m = RemoteMachine(Arc::clone(&self));
        // `ping` keeps the answer.
        let _ = tokio::time::timeout(LOAD_TIMEOUT, m.ping()).await;
    }

    /// `QueryMissing` on the control connection
    /// (`remote-query-missing-threshold`, `docs/m5-design.md` §3.1):
    /// what the remote would substitute of `paths`. `None` over the serve
    /// protocol (it has no `QueryMissing`) and from daemons older than 1.19.
    async fn query_missing(
        self: Arc<Self>,
        paths: Vec<StorePath>,
    ) -> Result<Option<ekabuild_sched::executor::RemoteMissing>, Lost> {
        if paths.is_empty() {
            return Ok(None);
        }
        let mut conn = self.control.get().await?;
        let r = match &mut conn.client {
            Client::Worker(c) if c.version().at_least(1, 19) => {
                let want: Vec<ekabuild_core::DerivedPath> = paths
                    .iter()
                    .cloned()
                    .map(ekabuild_core::DerivedPath::Opaque)
                    .collect();
                Some(tokio::time::timeout(self.settings.op_timeout, c.query_missing(&want)).await)
            }
            _ => None,
        };
        match r {
            None => {
                conn.release();
                Ok(None)
            }
            Some(Ok(Ok(m))) => {
                conn.release();
                Ok(Some(ekabuild_sched::executor::RemoteMissing {
                    will_substitute: m.will_substitute,
                    download_size: m.download_size,
                    nar_size: m.nar_size,
                }))
            }
            Some(Ok(Err(e))) => Err(self.lost(LostAt::Connect, Some(&conn), "querying", e)),
            Some(Err(_)) => Err(self.lost(LostAt::Connect, Some(&conn), "querying", "timed out")),
        }
    }

    /// Run one build (§2.3/§2.5): pin, stage, build, then the outputs'
    /// path infos.
    async fn run_job(
        self: Arc<Self>,
        job: BuildJob,
        grant: Grant,
        events: EventSink,
    ) -> RunOutcome {
        let started = now_secs();
        let plan = job.staging.clone().unwrap_or_default();
        let mut closure: BTreeSet<StorePath> = plan.closure.iter().cloned().collect();
        closure.extend(plan.missing.iter().map(|m| m.path.clone()));
        closure.extend(job.drv.inputs.iter().cloned());
        let plan = StagingPlan {
            closure: closure.iter().cloned().collect(),
            missing: plan.missing,
        };
        let pin = match self.pins.hold(&plan.closure).await {
            Ok(g) => g,
            Err(l) => return RunOutcome::Lost(l),
        };
        let mut moved = match stage::stage(&self, &plan, &events).await {
            Ok(m) => m,
            Err(e) => return staging_failed(e, started),
        };
        if self.endpoint.protocol == Protocol::Worker
            && let Err(l) = worker::prepare(&self, &job, &events).await
        {
            return RunOutcome::Lost(l);
        }
        let mut grant = Some(grant);
        let mut restaged = false;
        let result = loop {
            let mut conn = match self.jobs.get().await {
                Ok(c) => c,
                Err(l) => return RunOutcome::Lost(l),
            };
            let r = match self.endpoint.protocol {
                Protocol::Worker => worker::build(&self, &mut conn, &job, &events).await,
                Protocol::Serve => serve::build(&self, &mut conn, &job, &events).await,
            };
            let res = match r {
                Ok(res) => {
                    conn.release();
                    res
                }
                Err(Built::Lost(l)) => return RunOutcome::Lost(l),
                Err(Built::Failed(f)) => {
                    conn.release();
                    return RunOutcome::Failed(f, timings(started, None));
                }
            };
            if matches!(res.outcome, BuildOutcome::Failure(_)) && !restaged && !closure.is_empty() {
                // An input that vanished on the remote (a GC race without
                // pins, `ssh://`): re-stage once (§6).
                let want: Vec<StorePath> = closure.iter().cloned().collect();
                match Arc::clone(&self).probe(want.clone()).await {
                    Ok(valid) if valid.len() < want.len() => {
                        restaged = true;
                        tracing::warn!(
                            "inputs of '{}' vanished on '{}'; copying them again",
                            self.store_dir.display(&job.drv_path),
                            self.uri
                        );
                        match stage::stage(&self, &plan, &events).await {
                            Ok(m) => {
                                moved.home += m.home;
                                moved.relayed += m.relayed;
                                moved.peer += m.peer;
                            }
                            Err(e) => return staging_failed(e, started),
                        }
                        continue;
                    }
                    Ok(_) => {}
                    Err(l) => return RunOutcome::Lost(l),
                }
            } else if matches!(res.outcome, BuildOutcome::Failure(_)) && restaged {
                let want: Vec<StorePath> = closure.iter().cloned().collect();
                if let Ok(valid) = Arc::clone(&self).probe(want.clone()).await
                    && valid.len() < want.len()
                {
                    return RunOutcome::Lost(Lost::new(
                        LostAt::Staging,
                        format!("inputs keep vanishing on '{}'", self.uri),
                    ));
                }
            }
            break res;
        };
        // The builder has exited (and the remote has registered the
        // outputs). The scheduler keeps the slot until this run's outcome
        // is in (Decision 38): a latched grant only parks it here.
        drop(grant.take());
        self.record_build(&job.drv_path, moved);
        let t = timings(started, Some(&result.timings));
        let success = match result.outcome {
            BuildOutcome::Failure(f) => {
                return RunOutcome::Failed(
                    RunFailure::Other(BuildFailure {
                        status: f.status,
                        msg: format!(
                            "build of '{}' on '{}' failed: {}",
                            self.store_dir.display(&job.drv_path),
                            self.uri,
                            f.msg
                        ),
                        is_non_deterministic: f.is_non_deterministic,
                    }),
                    t,
                );
            }
            BuildOutcome::Success(s) => s,
        };
        match self.outputs(&job, &success).await {
            Ok(outs) => {
                self.pins
                    .pin(&outs.values().map(|o| o.path.clone()).collect::<Vec<_>>());
                drop(pin);
                RunOutcome::BuiltRemote(outs, t)
            }
            Err(l) => RunOutcome::Lost(l),
        }
    }

    /// The outputs of a successful build, with the remote's path infos.
    async fn outputs(&self, job: &BuildJob, s: &BuildSuccess) -> Result<RemoteOutputs, Lost> {
        let mut paths = BTreeMap::new();
        let names: BTreeSet<&String> = if job.outputs.is_empty() {
            s.built_outputs.keys().collect()
        } else {
            job.outputs.keys().collect()
        };
        for name in names {
            let known = job.outputs.get(name).cloned().flatten();
            let entry = match (known, s.built_outputs.get(name)) {
                (Some(p), _) => (p, None),
                (None, Some(r)) => (r.out_path.clone(), Some(r.clone())),
                (None, None) => {
                    return Err(Lost::new(
                        LostAt::AfterBuild,
                        format!(
                            "'{}' built on '{}' did not report output '{name}'",
                            self.store_dir.display(&job.drv_path),
                            self.uri
                        ),
                    ));
                }
            };
            paths.insert(name.clone(), entry);
        }
        let want: BTreeSet<StorePath> = paths.values().map(|(p, _)| p.clone()).collect();
        let mut conn = self.control.get().await.map_err(|mut l| {
            l.at = LostAt::AfterBuild;
            l
        })?;
        let infos = match tokio::time::timeout(self.settings.op_timeout, conn.query_infos(&want))
            .await
        {
            Ok(Ok(i)) => {
                conn.release();
                i
            }
            Ok(Err(e)) => {
                return Err(self.lost(LostAt::AfterBuild, Some(&conn), "querying outputs on", e));
            }
            Err(_) => {
                return Err(self.lost(
                    LostAt::AfterBuild,
                    Some(&conn),
                    "querying outputs on",
                    "timed out",
                ));
            }
        };
        let mut outs = RemoteOutputs::new();
        for (name, (path, realisation)) in paths {
            let Some(info) = infos.get(&path).cloned() else {
                return Err(Lost::new(
                    LostAt::AfterBuild,
                    format!(
                        "output '{}' is not valid on '{}' after the build",
                        self.store_dir.display(&path),
                        self.uri
                    ),
                ));
            };
            outs.insert(
                name,
                RemoteOutput {
                    path,
                    info,
                    realisation,
                },
            );
        }
        self.inventory.mark_present(
            outs.values().map(|o| &o.path),
            ekabuild_sched::place::ObservedSource::Built,
            Instant::now(),
        );
        Ok(outs)
    }
}

/// The outcome of a failed staging: lost (re-placed), or a rejected
/// intermediate (`docs/m6-design.md` §4.2), which fails the build.
fn staging_failed(e: stage::StageError, started: i64) -> RunOutcome {
    match e {
        stage::StageError::Lost(l) => RunOutcome::Lost(l),
        stage::StageError::Rejected(m) => {
            RunOutcome::Failed(misc_failure(m), timings(started, None))
        }
    }
}

/// Why a protocol-specific build did not produce a `BuildResult`.
enum Built {
    Lost(Lost),
    Failed(RunFailure),
}

/// A failure the remote reported for the build operation itself.
fn misc_failure(msg: String) -> RunFailure {
    RunFailure::Other(BuildFailure {
        status: BuildFailureStatus::MiscFailure,
        msg,
        is_non_deterministic: false,
    })
}

fn with_stderr(msg: String, tail: &str) -> String {
    if tail.is_empty() {
        msg
    } else {
        format!("{msg}: {tail}")
    }
}

fn now_secs() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
        .unwrap_or(0)
}

/// The remote's timings, or the local wall clock.
fn timings(started: i64, remote: Option<&BuildTimings>) -> BuildTimings {
    match remote {
        Some(t) if t.start_time != 0 => t.clone(),
        Some(t) => BuildTimings {
            start_time: started,
            stop_time: now_secs(),
            ..t.clone()
        },
        None => BuildTimings {
            times_built: 0,
            start_time: started,
            stop_time: now_secs(),
            cpu_user: None,
            cpu_system: None,
        },
    }
}

/// `paths` ordered references first (`topoSortPaths`), by `refs`.
/// References outside `paths` are ignored.
fn topo_sort(paths: &[StorePath], refs: impl Fn(&StorePath) -> Vec<StorePath>) -> Vec<StorePath> {
    let set: BTreeSet<&StorePath> = paths.iter().collect();
    let mut done: BTreeSet<StorePath> = BTreeSet::new();
    let mut out = Vec::with_capacity(paths.len());
    for p in paths {
        // Iterative DFS (closures can be deep).
        let mut stack: Vec<(StorePath, bool)> = vec![(p.clone(), false)];
        while let Some((q, expanded)) = stack.pop() {
            if done.contains(&q) {
                continue;
            }
            if expanded {
                done.insert(q.clone());
                out.push(q);
                continue;
            }
            stack.push((q.clone(), true));
            for r in refs(&q) {
                if r != q && set.contains(&r) && !done.contains(&r) {
                    stack.push((r, false));
                }
            }
        }
    }
    out
}

/// The scheduler's [`BuildMode`](ekabuild_sched::BuildMode) on the wire.
fn wire_mode(m: ekabuild_sched::BuildMode) -> ekabuild_wire::worker::BuildMode {
    use ekabuild_wire::worker::BuildMode as W;
    match m {
        ekabuild_sched::BuildMode::Normal => W::Normal,
        ekabuild_sched::BuildMode::Repair => W::Repair,
        ekabuild_sched::BuildMode::Check => W::Check,
    }
}

/// A core `BasicDerivation` as the wire's (`derivation::write` of
/// `BuildDerivation`): outputs as raw fields, structured attributes as
/// `__json`. Non-UTF-8 bytes in the environment are replaced (the wire
/// type holds strings).
fn wire_derivation(
    store_dir: &StoreDir,
    drv: &ekabuild_core::derivation::BasicDerivation,
) -> Result<ekabuild_wire::daemon::BasicDerivation, String> {
    let mut outputs = BTreeMap::new();
    for (name, o) in &drv.outputs {
        let raw = o
            .to_raw(store_dir, &drv.name, name)
            .map_err(|e| e.to_string())?;
        outputs.insert(
            name.clone(),
            ekabuild_wire::daemon::DerivationOutputRaw {
                path: raw.path,
                hash_algo: raw.hash_algo,
                hash: raw.hash,
            },
        );
    }
    let mut env: BTreeMap<String, String> = drv
        .env
        .iter()
        .map(|(k, v)| (k.to_str_lossy().into_owned(), v.to_str_lossy().into_owned()))
        .collect();
    if let Some(sa) = &drv.structured_attrs {
        env.insert("__json".to_owned(), sa.unparse());
    }
    Ok(ekabuild_wire::daemon::BasicDerivation {
        outputs,
        input_srcs: drv.inputs.clone(),
        platform: drv.platform.to_str_lossy().into_owned(),
        builder: drv.builder.to_str_lossy().into_owned(),
        args: drv
            .args
            .iter()
            .map(|a| a.to_str_lossy().into_owned())
            .collect(),
        env,
    })
}

/// Shared [`Executor`]/[`RemoteExecutor`] plumbing of both executors.
macro_rules! remote_executor_impl {
    ($ty:ty) => {
        impl ekabuild_sched::executor::Executor for $ty {
            fn id(&self) -> ekabuild_sched::executor::ExecutorId {
                self.machine.0.id.clone()
            }

            fn class(&self) -> ekabuild_sched::executor::TrustClass {
                self.machine.0.class()
            }

            fn eligible(
                &self,
                job: &ekabuild_sched::executor::JobShape,
            ) -> Result<(), ekabuild_sched::executor::Rejection> {
                // Peers and leases build only in their sandbox (the
                // lender refuses `__noChroot`, `docs/m6-design.md` §8.4).
                if job.no_chroot
                    && matches!(
                        self.machine.0.endpoint.transport,
                        crate::remote::ssh::Transport::Iroh { .. }
                    )
                {
                    return Err(ekabuild_sched::executor::Rejection::default());
                }
                self.machine.0.spec.eligible(job)
            }

            fn pool(&self) -> &ekabuild_sched::pool::TokenPool {
                &self.machine.0.slots
            }

            fn remote(&self) -> Option<&dyn ekabuild_sched::executor::RemoteExecutor> {
                Some(self)
            }

            fn spec(&self) -> Option<&ekabuild_sched::place::MachineSpec> {
                Some(&self.machine.0.spec)
            }

            fn run(
                &self,
                job: ekabuild_sched::BuildJob,
                grant: ekabuild_sched::pool::Grant,
                events: ekabuild_sched::executor::EventSink,
            ) -> futures::future::BoxFuture<'static, ekabuild_sched::executor::RunOutcome> {
                Box::pin(std::sync::Arc::clone(&self.machine.0).run_job(job, grant, events))
            }
        }

        impl ekabuild_sched::executor::RemoteExecutor for $ty {
            fn inventory(&self) -> &ekabuild_sched::place::PathInventory {
                &self.machine.0.inventory
            }

            fn probe(
                &self,
                paths: Vec<ekabuild_core::StorePath>,
            ) -> futures::future::BoxFuture<
                'static,
                Result<
                    std::collections::BTreeSet<ekabuild_core::StorePath>,
                    ekabuild_sched::executor::Lost,
                >,
            > {
                Box::pin(std::sync::Arc::clone(&self.machine.0).probe(paths))
            }

            fn stage(
                &self,
                plan: ekabuild_sched::place::StagingPlan,
                events: ekabuild_sched::executor::EventSink,
            ) -> futures::future::BoxFuture<'static, Result<(), ekabuild_sched::executor::Lost>>
            {
                let core = std::sync::Arc::clone(&self.machine.0);
                Box::pin(async move {
                    super::stage::stage(&core, &plan, &events)
                        .await
                        .map(drop)
                        .map_err(super::stage::StageError::into_lost)
                })
            }

            fn fetch(
                &self,
                paths: Vec<ekabuild_core::StorePath>,
                sink: std::sync::Arc<dyn ekabuild_sched::executor::ImportSink>,
            ) -> futures::future::BoxFuture<'static, Result<(), ekabuild_sched::executor::FetchError>>
            {
                let core = std::sync::Arc::clone(&self.machine.0);
                Box::pin(async move { super::fetch::fetch(&core, paths, sink).await })
            }

            fn pin(&self, paths: &[ekabuild_core::StorePath]) {
                self.machine.0.pins.pin(paths);
            }

            fn stats(&self) -> ekabuild_sched::place::ExecStats {
                self.machine.0.stats()
            }

            fn peer_node(&self) -> Option<String> {
                self.machine.0.peer_node()
            }

            fn substitutes(&self) -> bool {
                self.machine.0.settings.use_substitutes
            }

            fn load(&self) -> Option<ekabuild_sched::executor::RemoteLoad> {
                self.machine.0.load()
            }

            fn refresh_load(&self) -> futures::future::BoxFuture<'static, ()> {
                Box::pin(std::sync::Arc::clone(&self.machine.0).refresh_load())
            }

            fn query_missing(
                &self,
                paths: Vec<ekabuild_core::StorePath>,
            ) -> futures::future::BoxFuture<
                'static,
                Result<
                    Option<ekabuild_sched::executor::RemoteMissing>,
                    ekabuild_sched::executor::Lost,
                >,
            > {
                Box::pin(std::sync::Arc::clone(&self.machine.0).query_missing(paths))
            }

            fn bw_from(&self, source: &ekabuild_sched::executor::ExecutorId) -> Option<f64> {
                self.machine
                    .0
                    .pair_bw
                    .lock()
                    .get(source)
                    .filter(|e| e.samples() > 0)
                    .map(|e| e.get())
            }

            fn chunk_samples(&self) -> Option<&ekabuild_sched::place::ChunkSamples> {
                self.machine.0.peer.chunk_samples()
            }

            fn reserves(&self) -> bool {
                super::reserve::late_binding_capable(&self.machine.0)
            }

            fn reserve(
                &self,
                shape: &ekabuild_sched::executor::JobShape,
            ) -> futures::future::BoxFuture<
                'static,
                Result<
                    Option<ekabuild_sched::executor::ReservationToken>,
                    ekabuild_sched::executor::Lost,
                >,
            > {
                if !super::reserve::late_binding_capable(&self.machine.0) {
                    return Box::pin(async { Ok(None) });
                }
                Box::pin(super::reserve::reserve_until_granted(
                    std::sync::Arc::clone(&self.machine.0),
                    shape.clone(),
                ))
            }

            fn cancel_reservation(&self, token: ekabuild_sched::executor::ReservationToken) {
                super::reserve::cancel(&self.machine.0, token);
            }
        }
    };
}
pub(crate) use remote_executor_impl;

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    fn p(n: u8) -> StorePath {
        StorePath::from_parts(&[n; 20], "x").unwrap()
    }

    #[test]
    fn topo_sort_puts_references_first() {
        let (a, b, c, d) = (p(1), p(2), p(3), p(4));
        let refs = |q: &StorePath| -> Vec<StorePath> {
            if *q == a {
                vec![b.clone(), c.clone(), a.clone()]
            } else if *q == b {
                vec![c.clone(), d.clone()]
            } else {
                vec![]
            }
        };
        let out = topo_sort(&[a.clone(), b.clone(), c.clone()], refs);
        assert_eq!(out, [c.clone(), b.clone(), a.clone()]);
    }

    #[test]
    fn wire_mode_maps() {
        assert_eq!(
            wire_mode(ekabuild_sched::BuildMode::Check),
            ekabuild_wire::worker::BuildMode::Check
        );
    }

    #[allow(dead_code)]
    fn assert_traits() {
        fn send_sync<T: Send + Sync>() {}
        send_sync::<RemoteMachine>();
        send_sync::<WorkerExecutor>();
        send_sync::<ServeExecutor>();
        let _ = ekabuild_sched::executor::FetchError::Rejected(String::new());
    }
}
