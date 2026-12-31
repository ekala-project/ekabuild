//! ekabuildd's peers over iroh (`docs/m6-design.md` §2, M6 WP1); not to be
//! confused with [`crate::peer`], the `SO_PEERCRED` of socket clients.
//!
//! - **Outbound:** every daemon has an [`IrohConnector`] for its
//!   `ekabuild://` machines. Until the listening endpoint is up (or when
//!   `peer-listen` is empty) it binds a dial-only endpoint on first use.
//! - **Inbound** (`peer-listen` set, socket mode): an endpoint on those
//!   addresses accepts connections from the node ids in `peer-allow` only,
//!   refused at the handshake otherwise (§8.1), and serves each stream as
//!   one worker-protocol session, exactly as a socket connection.
//! - **Identity:** the node key at `<state>/ekabuild/peer/node.key` (0600),
//!   created on first use; `ekabuildd --peer-id` prints the node id and
//!   `ekabuildd --rotate-peer-key` replaces the key (the daemon uses the
//!   new one from its next start).
//!
//! - **Grants** (§4.2, [`crate::peer_fetch`]): when some `peer-allow`
//!   node has `orchestrate`, nodes without an entry are admitted too, to
//!   present that orchestrator's grants: their sessions hold no role, and
//!   their connection is closed after [`GRANT_DEADLINE`] unless one of
//!   them presented a valid grant. The node key also signs the grants this
//!   daemon issues as an orchestrator.
//!
//! - **Leases** (§3, [`crate::lease`]): while a lent lease is open,
//!   unknown nodes are admitted to redeem it (`LeaseRedeem`), closed after
//!   [`GRANT_DEADLINE`] unless they did; the node that redeemed it is then
//!   admitted, and its sessions hold role `build` within the lease.
//!
//! - **Dial-in builders** (`docs/m8-dialin-design.md`, [`crate::dialin`]):
//!   with `dialin = true`, unknown nodes are admitted to join with a
//!   token, closed after [`GRANT_DEADLINE`] unless they did. On a builder,
//!   the orchestrator it joined holds `build` and `serve` on the
//!   connection the builder dialled.
//!
//! Peer sessions are **never trusted users** (§8.2): each stream is served
//! with a [`crate::peer_auth::PeerSession`] (the node id, its `peer-allow`
//! roles), which authorises every operation by role and charges the
//! node's quotas; a node over `peer-max-streams` concurrent sessions (over
//! all its connections) has the extra stream reset.

use std::collections::HashMap;
use std::sync::{Arc, Weak};
use std::time::Duration;

use ekabuild_config::{NixPaths, PeerRole, PeerSettings};
use ekabuild_peer::iroh::{
    AllowList, CLOSE_REFUSED, Endpoint, EndpointConfig, EndpointId, IrohConnector, PeerStream,
    SecretKey, StreamHandler, accept_loop, bind, load_or_create_node_key, node_key_path,
    rotate_node_key,
};

use iroh::endpoint::VarInt;

use crate::peer_auth::{PeerRegistry, PeerSession};
use crate::state::Daemon;

type BoxError = Box<dyn std::error::Error + Send + Sync>;

/// How long a node without a `peer-allow` entry may stay connected
/// without presenting a valid grant.
pub(crate) const GRANT_DEADLINE: Duration = Duration::from_secs(30);

/// The daemon's iroh side.
#[derive(Debug)]
pub(crate) struct Mesh {
    connector: IrohConnector,
    settings: PeerSettings,
    key_path: std::path::PathBuf,
    endpoint: std::sync::Mutex<Option<Endpoint>>,
    /// Per-node session state and quotas (WP2).
    peers: Arc<PeerRegistry>,
    /// The node key, once read.
    node_key: std::sync::OnceLock<SecretKey>,
    /// Grant nonces seen, with their subject and expiry (§8.1: a nonce is
    /// never honoured for another grant).
    pub(crate) nonces: parking_lot::Mutex<HashMap<[u8; 16], SeenGrant>>,
    /// Leases lent and borrowed (M6b).
    pub(crate) leases: crate::lease::LeaseBook,
    /// `peer-bandwidth`: each node's token buckets (§8.3).
    bandwidth: ekabuild_peer::bandwidth::PeerBuckets,
    /// `remote-orchestrator-max-slots` without reservations: each
    /// orchestrator node's build slots here (Decision 6).
    orchestrators: parking_lot::Mutex<HashMap<String, Arc<tokio::sync::Semaphore>>>,
    /// Dial-in builders: the orchestrator's members and tokens, the
    /// builder's membership.
    pub(crate) dialin: crate::dialin::DialinBook,
}

/// A grant whose nonce was seen: its encoding and expiry.
pub(crate) type SeenGrant = (Vec<u8>, u64);

impl Mesh {
    /// The connector only; nothing is read or bound until needed.
    pub(crate) fn new(paths: &NixPaths, settings: &PeerSettings) -> Self {
        let key_path = node_key_path(&paths.ekabuild_state_dir);
        let cfg = endpoint_config(&key_path, settings, false);
        Self {
            connector: IrohConnector::lazy(cfg),
            settings: settings.clone(),
            key_path,
            endpoint: std::sync::Mutex::new(None),
            peers: Arc::new(PeerRegistry::new(settings)),
            node_key: std::sync::OnceLock::new(),
            nonces: parking_lot::Mutex::new(HashMap::new()),
            leases: crate::lease::LeaseBook::default(),
            bandwidth: ekabuild_peer::bandwidth::PeerBuckets::new(settings.bandwidth),
            orchestrators: parking_lot::Mutex::new(HashMap::new()),
            dialin: crate::dialin::DialinBook::default(),
        }
    }

    /// One of `peer`'s `remote-orchestrator-max-slots` (Decision 6): a
    /// remote orchestrator runs at most that many build requests here at
    /// once (an ekabuildd orchestrator sends one derivation per request);
    /// the rest wait in arrival order. `None` without a cap, and with
    /// `peer-reservations = on`, where the grant table applies the cap
    /// (`crate::reserve`).
    pub(crate) async fn orchestrator_slot(
        &self,
        daemon: &Daemon,
        peer: &PeerSession,
    ) -> Option<tokio::sync::OwnedSemaphorePermit> {
        let cap = daemon.settings.remote.orchestrator_max_slots;
        if cap == 0 || crate::reserve::enabled(daemon) {
            return None;
        }
        let sem = {
            let mut m = self.orchestrators.lock();
            Arc::clone(
                m.entry(peer.peer.node.clone())
                    .or_insert_with(|| Arc::new(tokio::sync::Semaphore::new(cap as usize))),
            )
        };
        if sem.available_permits() == 0 {
            tracing::debug!(
                "peer {} has {cap} builds running here (remote-orchestrator-max-slots); waiting",
                peer.peer.short()
            );
        }
        sem.acquire_owned().await.ok()
    }

    /// The listening endpoint, once it is up.
    pub(crate) fn endpoint(&self) -> Option<Endpoint> {
        crate::state::lock(&self.endpoint).clone()
    }

    /// Whether `node` has a `peer-allow` entry.
    pub(crate) fn has_allow_entry(&self, node: &str) -> bool {
        self.settings.roles(node).is_some()
    }

    /// The roles `node` holds here: its `peer-allow` entry, or `build` and
    /// `serve` for the orchestrator this builder joined.
    fn roles(&self, node: &str) -> Option<std::collections::BTreeSet<PeerRole>> {
        let mut r = self.settings.roles(node);
        if self.dialin.is_orchestrator(node) {
            r.get_or_insert_with(Default::default)
                .extend([PeerRole::Build, PeerRole::Serve]);
        }
        r
    }

    /// The node key (created if there is none): this daemon's identity,
    /// and what signs its grants.
    pub(crate) fn node_key(&self) -> Result<SecretKey, String> {
        if let Some(k) = self.node_key.get() {
            return Ok(k.clone());
        }
        let k = load_or_create_node_key(&self.key_path)
            .map_err(|e| format!("node key '{}': {e}", self.key_path.display()))?;
        Ok(self.node_key.get_or_init(|| k).clone())
    }

    /// Whether `node` (lowercase hex) has `orchestrate` here.
    pub(crate) fn orchestrates(&self, node: &str) -> bool {
        self.settings
            .roles(node)
            .is_some_and(|r| r.contains(&PeerRole::Orchestrate))
    }

    /// Whether some node's grants are honoured here.
    fn honours_grants(&self) -> bool {
        self.settings
            .allow
            .iter()
            .any(|(_, r)| r.contains(&PeerRole::Orchestrate))
    }

    /// A session for `node` (lowercase hex), with its `peer-allow`
    /// roles; `None` if it has `peer-max-streams` sessions open already.
    /// A node without one that holds a live lease here gets `build`
    /// within the lease (M6b).
    pub(crate) fn open_session(&self, node: &str) -> Option<Arc<PeerSession>> {
        let roles = self.roles(node);
        if roles.is_none()
            && let Some(l) = self.leases.bound(node)
        {
            let s = self.peers.open(
                node,
                [PeerRole::Build].into_iter().collect(),
                Some(l.id().to_owned()),
            )?;
            s.set_lent(l);
            return Some(s);
        }
        self.peers.open(node, roles.unwrap_or_default(), None)
    }

    /// Dials `ekabuild://` machines (the M5 pool's transport).
    pub(crate) fn connector(&self) -> IrohConnector {
        self.connector.clone()
    }

    /// Close the listening endpoint (at exit).
    pub(crate) async fn close(&self) {
        let ep = crate::state::lock(&self.endpoint).take();
        if let Some(ep) = ep {
            let _ = tokio::time::timeout(std::time::Duration::from_secs(2), ep.close()).await;
        }
    }
}

/// The endpoint configuration from `peer-*`, reading (or creating) the
/// node key when called.
fn endpoint_config(
    key_path: &std::path::Path,
    s: &PeerSettings,
    listen: bool,
) -> impl Fn() -> Result<EndpointConfig, String> + Send + Sync + 'static {
    let key_path = key_path.to_owned();
    let s = s.clone();
    move || {
        let secret_key = load_or_create_node_key(&key_path)
            .map_err(|e| format!("node key '{}': {e}", key_path.display()))?;
        Ok(EndpointConfig {
            secret_key,
            listen: if listen { s.listen.clone() } else { Vec::new() },
            relays: s.relays.clone(),
            max_streams: s.max_streams,
        })
    }
}

/// The node ids of `peer-allow` (invalid ones were refused when parsed).
fn allowed(s: &PeerSettings) -> Vec<EndpointId> {
    s.allow
        .iter()
        .filter_map(|(id, _)| match id.parse() {
            Ok(k) => Some(k),
            Err(e) => {
                eprintln!("warning: ignoring peer-allow entry '{id}': {e}");
                None
            }
        })
        .collect()
}

/// Start accepting peers if `peer-listen` is set (socket mode).
pub(crate) async fn start(daemon: &Arc<Daemon>) -> Result<(), BoxError> {
    let mesh = &daemon.mesh;
    if mesh.settings.listen.is_empty() {
        // Borrowed leases still come back (they dial out), and a dial-in
        // builder joins its orchestrator.
        crate::lease::start(daemon, None);
        crate::dialin::start(daemon);
        return Ok(());
    }
    let cfg = endpoint_config(&mesh.key_path, &mesh.settings, true)()?;
    let allow = AllowList::new(allowed(&mesh.settings));
    allow.admit_for_grants(mesh.honours_grants());
    allow.limit_handshakes(mesh.settings.handshake_rate, mesh.settings.handshake_burst);
    // Dial-in builders present a token (`docs/m8-dialin-design.md` §3).
    allow.admit_for_join(daemon.settings.dialin.enable);
    let ep = bind(&cfg, Some(allow.clone())).await?;
    let bound: Vec<String> = ep.bound_sockets().iter().map(ToString::to_string).collect();
    eprintln!(
        "ekabuildd: peer node {} listening on {} ({} allowed peer(s))",
        ep.id(),
        bound.join(", "),
        mesh.settings.allow.len()
    );
    mesh.connector.set_endpoint(ep.clone()).await;
    *crate::state::lock(&mesh.endpoint) = Some(ep.clone());
    crate::lease::start(daemon, Some(allow.clone()));
    tokio::spawn(accept_loop(ep, allow, handler(daemon)));
    crate::dialin::start(daemon);
    Ok(())
}

/// What serves each peer stream: one worker-protocol session.
pub(crate) fn handler(daemon: &Arc<Daemon>) -> StreamHandler {
    let weak = Arc::downgrade(daemon);
    Arc::new(move |s: PeerStream| Box::pin(session(weak.clone(), s)))
}

/// One peer stream: a worker-protocol session of a [`PeerSession`]
/// (§8.2).
async fn session(daemon: Weak<Daemon>, s: PeerStream) {
    let Some(daemon) = daemon.upgrade() else {
        return;
    };
    let PeerStream {
        node,
        recv,
        mut send,
        conn,
    } = s;
    let Some(peer) = daemon.mesh.open_session(&node.to_string()) else {
        tracing::warn!(
            "peer {} has {} sessions open already (peer-max-streams); refusing another",
            node.fmt_short(),
            daemon.mesh.settings.max_streams
        );
        let _ = send.reset(VarInt::from_u32(CLOSE_REFUSED));
        return;
    };
    tracing::debug!("session from peer {node}");
    peer.set_conn(conn.clone());
    if let Some(l) = peer.lent() {
        // Closed when the lease ends (M6b).
        l.track(conn.clone());
    } else if daemon.mesh.roles(&node.to_string()).is_none() {
        // Admitted only to present a grant (§4.2) or redeem a lease
        // (§3.1): closed unless the node did so in time.
        let state = peer.node_state();
        let c = conn.clone();
        let weak = Arc::downgrade(&daemon);
        let id = node.to_string();
        tokio::spawn(async move {
            tokio::time::sleep(GRANT_DEADLINE).await;
            let (leased, member) = weak.upgrade().map_or((false, false), |d| {
                (
                    d.mesh.leases.bound(&id).is_some(),
                    d.mesh.dialin.is_member(&id),
                )
            });
            if !state.granted() && !leased && !member {
                tracing::info!(
                    "closing the connection of peer {}: no valid grant",
                    node.fmt_short()
                );
                c.close(VarInt::from_u32(CLOSE_REFUSED), b"no grant");
            }
        });
    }
    // `peer-bandwidth` (§8.3): what this node may move through all its
    // sessions here, each way.
    let (tx, rx) = daemon
        .mesh
        .bandwidth
        .of(&node.to_string())
        .map_or((None, None), |(tx, rx)| (Some(tx), Some(rx)));
    let recv = ekabuild_peer::bandwidth::Throttled::new(recv, rx);
    let send = ekabuild_peer::bandwidth::Throttled::new(send, tx);
    if let Err(e) = crate::server::serve(recv, send, daemon, false, Some(peer)).await {
        if conn.close_reason().is_some() {
            // The peer went away (or restarted) mid-session.
            tracing::debug!("peer session from {} ended: {e}", node.fmt_short());
        } else {
            eprintln!(
                "error processing peer session from {}: {e}",
                node.fmt_short()
            );
        }
    }
}

/// `--peer-id`: print the node id (creating the key if needed);
/// `--rotate-peer-key`: replace the key.
pub(crate) fn key_action(paths: &NixPaths, rotate: bool) -> Result<(), BoxError> {
    let path = node_key_path(&paths.ekabuild_state_dir);
    if rotate {
        let (old, new) = rotate_node_key(&path)
            .map_err(|e| format!("rotating the node key '{}': {e}", path.display()))?;
        if let Some(old) = old {
            eprintln!("replaced node {old}; restart the daemon and update its peers");
        }
        println!("{new}");
    } else {
        let k = load_or_create_node_key(&path)
            .map_err(|e| format!("node key '{}': {e}", path.display()))?;
        println!("{}", k.public());
    }
    Ok(())
}
