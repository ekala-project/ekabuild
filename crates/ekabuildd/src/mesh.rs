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
//! Peer sessions are **never trusted users** (§8.2): they are served as
//! untrusted clients, whatever `trusted-users` says. WP2 adds the `Peer`
//! identity, roles and the full authorisation matrix.

use std::sync::{Arc, Weak};

use ekabuild_config::{NixPaths, PeerSettings};
use ekabuild_peer::iroh::{
    AllowList, Endpoint, EndpointConfig, EndpointId, IrohConnector, PeerStream, StreamHandler,
    accept_loop, bind, load_or_create_node_key, node_key_path, rotate_node_key,
};

use crate::state::Daemon;

type BoxError = Box<dyn std::error::Error + Send + Sync>;

/// The daemon's iroh side.
#[derive(Debug)]
pub(crate) struct Mesh {
    connector: IrohConnector,
    settings: PeerSettings,
    key_path: std::path::PathBuf,
    endpoint: std::sync::Mutex<Option<Endpoint>>,
}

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
        }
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
        return Ok(());
    }
    let cfg = endpoint_config(&mesh.key_path, &mesh.settings, true)()?;
    let allow = AllowList::new(allowed(&mesh.settings));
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
    let weak = Arc::downgrade(daemon);
    let handler: StreamHandler = Arc::new(move |s: PeerStream| Box::pin(session(weak.clone(), s)));
    tokio::spawn(accept_loop(ep, allow, handler));
    Ok(())
}

/// One peer stream: a worker-protocol session, untrusted (§8.2).
async fn session(daemon: Weak<Daemon>, s: PeerStream) {
    let Some(daemon) = daemon.upgrade() else {
        return;
    };
    let PeerStream {
        node,
        recv,
        send,
        conn,
    } = s;
    tracing::debug!("session from peer {node}");
    if let Err(e) = crate::server::serve(recv, send, daemon, false).await {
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
