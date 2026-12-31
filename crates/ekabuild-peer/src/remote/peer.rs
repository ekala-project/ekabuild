//! ekabuildd peers as executors (`docs/m6-design.md` §2.3, §4.3, M6
//! WP4): the M5 worker executor over an `ekabuild://` machine's iroh
//! streams, plus the `ekabuild-peer-1` operations.
//!
//! - **`PeerHello`** on every new connection that negotiated the feature:
//!   the remote's node information and the roles this session holds
//!   there, kept on the connection ([`RemoteConn::hello`]) so the CAS
//!   route is used when the roles allow it, though a peer session is
//!   never trusted (§8.2).
//! - **`InventoryWatch`** for `ekabuild://` machines whose hello granted
//!   `serve`: from the machine's creation, one task per machine keeps a
//!   dedicated stream open and
//!   applies each pushed delta to the machine's inventory as it arrives
//!   ([`super::cas::apply`]); polling (`InventorySince` on probes) stops
//!   while it runs. After a lost stream it reconnects with back-off and
//!   resumes from the last `(epoch, seq)` it applied, so it gets a delta,
//!   not a snapshot. ssh ekabuildd remotes keep polling (§4.3).
//! - **`Ping`**: [`super::RemoteMachine::ping`].

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Weak};
use std::time::Duration;

use ekabuild_sched::place::{ChunkSample, ChunkSamples};
use ekabuild_wire::cas::InventoryDelta;
use ekabuild_wire::peer::{
    NodeInfo, SAMPLE_DIVISOR, SampleDelta, WATCH_HEARTBEAT, WatchEntry, WatchRequest,
};
use parking_lot::Mutex;
use tokio::time::Instant;

use super::Core;
use super::cas::READ;
use super::pool::{Client, RemoteConn};
use super::ssh::Transport;

/// Back-off bounds between watch reconnections.
const BACKOFF_MIN: Duration = Duration::from_secs(1);
const BACKOFF_MAX: Duration = Duration::from_secs(30);

/// What a machine knows of the peer protocol.
#[derive(Debug, Default)]
pub(crate) struct PeerState {
    /// The last `PeerHello` answer.
    info: Mutex<Option<Arc<NodeInfo>>>,
    /// The watch task was started.
    started: AtomicBool,
    /// A watch stream is open and has delivered its first answer.
    watching: AtomicBool,
    /// Entries the watch applied (deltas and heartbeats).
    events: AtomicU64,
    /// The watch asks for chunk samples (the peer samples as we do).
    sampling: AtomicBool,
    /// The peer's chunk sample (M6c, `docs/m6-design.md` §5).
    samples: ChunkSamples,
}

impl PeerState {
    pub(crate) fn info(&self) -> Option<Arc<NodeInfo>> {
        self.info.lock().clone()
    }

    pub(crate) fn watching(&self) -> bool {
        self.watching.load(Ordering::SeqCst)
    }

    pub(crate) fn events(&self) -> u64 {
        self.events.load(Ordering::SeqCst)
    }

    /// The peer's chunk sample once the watch asks for one.
    pub(crate) fn chunk_samples(&self) -> Option<&ChunkSamples> {
        self.sampling
            .load(Ordering::SeqCst)
            .then_some(&self.samples)
    }
}

/// What this side says about itself (informational, §2.4).
fn our_info(core: &Core) -> NodeInfo {
    NodeInfo {
        version: format!("ekabuild-peer {}", env!("CARGO_PKG_VERSION")),
        store_dir: core.store_dir.as_str().to_owned(),
        sample_divisor: ekabuild_wire::peer::SAMPLE_DIVISOR,
        ..NodeInfo::default()
    }
}

/// `PeerHello` on a new connection, if the remote has the feature.
pub(crate) async fn hello(core: &Core, conn: &mut RemoteConn) -> Result<(), String> {
    let Client::Worker(c) = &mut conn.client else {
        return Ok(());
    };
    if !c.has_peer() {
        return Ok(());
    }
    let info = match c.peer_hello(&our_info(core)).await {
        Ok(i) => Arc::new(i),
        // An ekabuildd that does not take us as a peer (an untrusted
        // socket or ssh session, e.g. behind an ekapkgs lease's
        // `--force-untrusted`) refuses the operation, recoverably: the
        // connection is a plain worker-protocol one.
        Err(ekabuild_wire::client::ClientError::Remote(e)) => {
            tracing::debug!("'{}' refused peer hello: {}", core.uri, e.msg);
            return Ok(());
        }
        Err(e) => return Err(format!("peer hello: {e}")),
    };
    tracing::debug!(
        "'{}' is {} ({}), roles here: {}",
        core.uri,
        info.version,
        info.systems.join(" "),
        info.roles.join(",")
    );
    conn.hello = Some(Arc::clone(&info));
    *core.peer.info.lock() = Some(info);
    Ok(())
}

/// Start the machine's inventory watch if it is an iroh peer and none
/// was started yet (called when the machine is created, and again on
/// probes in case there was no runtime then). The task stops for good if
/// the peer lacks `ekabuild-peer-1` or does not grant us `serve`.
pub(crate) fn ensure_watch(core: &Arc<Core>) {
    if !matches!(core.endpoint.transport, Transport::Iroh { .. }) {
        return;
    }
    if core.peer.started.swap(true, Ordering::SeqCst) {
        return;
    }
    let Ok(rt) = tokio::runtime::Handle::try_current() else {
        core.peer.started.store(false, Ordering::SeqCst);
        return;
    };
    rt.spawn(run_watch(Arc::downgrade(core)));
}

/// The watch task: until the machine is dropped.
async fn run_watch(weak: Weak<Core>) {
    let mut backoff = BACKOFF_MIN;
    loop {
        let conn = {
            let Some(core) = weak.upgrade() else {
                return;
            };
            core.connect().await
        };
        let r = match conn {
            Ok(conn)
                if !(conn.may(READ)
                    || conn.hello.as_ref().is_some_and(|h| {
                        h.roles
                            .iter()
                            .any(|r| r == ekabuild_wire::peer::ROLE_LEASE_INVENTORY)
                    }))
                    || conn.hello.is_none() =>
            {
                if let Some(core) = weak.upgrade() {
                    tracing::debug!(
                        "'{}' does not serve us its inventory (no 'serve' role or no \
                         ekabuild-peer-1); placement probes it",
                        core.uri
                    );
                }
                return;
            }
            Ok(mut conn) => {
                let r = watch_on(&weak, &mut conn).await;
                if let Some(core) = weak.upgrade() {
                    core.peer.watching.store(false, Ordering::SeqCst);
                }
                r
            }
            Err(l) => Err(l.reason),
        };
        let Some(core) = weak.upgrade() else {
            return;
        };
        match r {
            Ok(true) => backoff = BACKOFF_MIN,
            Ok(false) => {}
            Err(e) => tracing::debug!("inventory watch of '{}': {e}", core.uri),
        }
        drop(core);
        tokio::time::sleep(backoff).await;
        backoff = (backoff * 2).min(BACKOFF_MAX);
    }
}

/// Follow one watch stream on `conn` until it breaks. `Ok(true)`: it
/// delivered entries before ending.
async fn watch_on(weak: &Weak<Core>, conn: &mut RemoteConn) -> Result<bool, String> {
    let (epoch, seq, ttl) = {
        let core = weak.upgrade().ok_or("the machine was removed")?;
        let (e, s) = core.inv_sync.position().unwrap_or((0, 0));
        (e, s, core.settings.inventory_ttl)
    };
    // Chunk samples (M6c) when the peer samples with our `k`.
    let samples = conn
        .hello
        .as_ref()
        .is_some_and(|h| h.sample_divisor == SAMPLE_DIVISOR);
    let Client::Worker(c) = &mut conn.client else {
        return Err("not a worker-protocol connection".into());
    };
    // Each added path's root (`ekabuild-cas-sync-1`): the bases staging
    // may build manifests on.
    let roots = c.has_cas_sync();
    let req = WatchRequest {
        epoch,
        seq,
        samples,
        roots,
    };
    let mut stream = c.inventory_watch(&req).await.map_err(|e| e.to_string())?;
    let mut got = false;
    let mut refreshed = Instant::now();
    loop {
        let next = tokio::time::timeout(
            WATCH_HEARTBEAT * 3,
            stream.next_watch_entry_with(samples, roots),
        )
        .await;
        let WatchEntry {
            inventory: d,
            samples: smp,
            ..
        } = match next {
            Err(_) => return Err("the watch went silent".into()),
            Ok(Err(e)) => return Err(e.to_string()),
            Ok(Ok(None)) => return Ok(got),
            Ok(Ok(Some(d))) => d,
        };
        let Some(core) = weak.upgrade() else {
            return Ok(got);
        };
        // Re-mark the whole set well within the TTL, so that pushed
        // entries never age out while the stream is live.
        let refresh = !got || refreshed.elapsed() >= ttl / 4;
        if refresh {
            refreshed = Instant::now();
        }
        super::cas::apply(&core, &d, refresh, "watch");
        if let Some(smp) = smp {
            apply_samples(&core, &d, smp);
        }
        got = true;
        core.peer.watching.store(true, Ordering::SeqCst);
        core.peer.events.fetch_add(1, Ordering::SeqCst);
    }
}

/// Apply the chunk samples of a watch entry to the machine's sample.
fn apply_samples(core: &Core, d: &InventoryDelta, s: SampleDelta) {
    if s.is_empty() && d.removed.is_empty() {
        return;
    }
    core.peer.sampling.store(true, Ordering::SeqCst);
    let full = s.full;
    let n = s.added.len();
    core.peer.samples.apply(
        full,
        s.added.into_iter().map(|a| ChunkSample {
            key: a.digest,
            stored_len: a.stored_len,
        }),
        s.removed,
        s.paths,
        d.removed.iter().cloned(),
    );
    if full {
        tracing::debug!("chunk sample of '{}': {n} sampled chunks", core.uri);
    }
}
