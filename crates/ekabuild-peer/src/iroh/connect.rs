//! The outbound side (`docs/m6-design.md` §2.2): [`IrohConnector`] dials
//! peers and opens one bidirectional stream per M5 pooled connection
//! (`remote/pool.rs`), so a machine's control, job, transfer and pin
//! connections share one QUIC connection. Opening a stream costs no round
//! trip; the worker-protocol handshake on it costs one.
//!
//! A connector may speak another ALPN and run an initialiser on each new
//! connection before its streams are used ([`IrohConnector::for_protocol`]):
//! ekapkgs `ekalease1` leases redeem the ticket on every connection
//! (`crate::lease::ekalease1`).

use std::collections::HashMap;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use ::iroh::endpoint::{Connection, RecvStream, SendStream};
use ::iroh::{Endpoint, EndpointAddr, EndpointId, RelayUrl};
use ekabuild_config::machines::PeerAddress;
use futures::future::BoxFuture;
use parking_lot::Mutex;

use super::endpoint::{ALPN, EndpointConfig, bind};

/// Where a peer is dialled: an `ekabuild://` machine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerTarget {
    pub node: EndpointId,
    /// Direct addresses.
    pub addrs: Vec<SocketAddr>,
    /// A relay the peer is reachable through.
    pub relay: Option<RelayUrl>,
}

impl PeerTarget {
    /// From a parsed `ekabuild://` machine.
    pub fn from_address(a: &PeerAddress) -> Result<Self, String> {
        Ok(Self {
            node: a
                .node_id
                .parse()
                .map_err(|e| format!("node id '{}': {e}", a.node_id))?,
            addrs: a.addrs.clone(),
            relay: a
                .relay
                .as_deref()
                .map(|r| {
                    r.parse::<RelayUrl>()
                        .map_err(|e| format!("invalid relay URL '{r}': {e}"))
                })
                .transpose()?,
        })
    }

    /// The iroh address to dial.
    pub fn endpoint_addr(&self) -> EndpointAddr {
        let mut a = EndpointAddr::new(self.node);
        for s in &self.addrs {
            a = a.with_ip_addr(*s);
        }
        if let Some(r) = &self.relay {
            a = a.with_relay_url(r.clone());
        }
        a
    }
}

/// Makes the configuration of a dial-only endpoint (reads the node key).
type LazyConfig = Box<dyn Fn() -> Result<EndpointConfig, String> + Send + Sync>;

enum Source {
    /// Bind a dial-only endpoint on first use (peering off, or before the
    /// daemon's listening endpoint is up).
    Lazy(LazyConfig),
    Bound(Endpoint),
}

/// Runs on each new connection before its streams are used (e.g. a lease
/// redemption); an error closes the connection and fails the dial.
pub type ConnectInit = Arc<dyn Fn(Connection) -> BoxFuture<'static, io::Result<()>> + Send + Sync>;

struct Inner {
    source: tokio::sync::Mutex<Source>,
    /// The ALPN dialled ([`ALPN`] unless [`IrohConnector::for_protocol`]).
    alpn: Vec<u8>,
    init: Option<ConnectInit>,
    /// One connection per peer, each behind its own lock so that dialling
    /// one peer never waits for another.
    conns: Mutex<HashMap<EndpointId, Arc<tokio::sync::Mutex<Option<Connection>>>>>,
    connect_timeout: Duration,
    /// Never dial: only the connections given ([`IrohConnector::inbound`]).
    dial: bool,
}

/// Dials `ekabuild://` machines for the M5 connection pool. Cheap to
/// clone; clones share the endpoint and the connections.
#[derive(Clone)]
pub struct IrohConnector(Arc<Inner>);

impl std::fmt::Debug for IrohConnector {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IrohConnector")
            .field("peers", &self.0.conns.lock().len())
            .finish_non_exhaustive()
    }
}

/// Clones are equal (an [`crate::remote::EndpointOptions`] compares by
/// identity).
impl PartialEq for IrohConnector {
    fn eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }
}

impl Eq for IrohConnector {}

impl IrohConnector {
    /// A connector that binds a dial-only endpoint with `cfg` when it first
    /// dials, unless [`IrohConnector::set_endpoint`] gave it one before.
    pub fn new(cfg: EndpointConfig) -> Self {
        Self::lazy(move || Ok(cfg.clone()))
    }

    /// As [`IrohConnector::new`], with the configuration made on first use
    /// (so that a daemon that never dials never creates a node key).
    pub fn lazy(cfg: impl Fn() -> Result<EndpointConfig, String> + Send + Sync + 'static) -> Self {
        Self::with_source(Source::Lazy(Box::new(cfg)))
    }

    /// A connector dialling from `endpoint`.
    pub fn with_endpoint(endpoint: Endpoint) -> Self {
        Self::with_source(Source::Bound(endpoint))
    }

    /// A connector dialling from `endpoint` with `alpn`, running `init` on
    /// each new connection.
    pub fn for_protocol(endpoint: Endpoint, alpn: &[u8], init: Option<ConnectInit>) -> Self {
        Self(Arc::new(Inner {
            source: tokio::sync::Mutex::new(Source::Bound(endpoint)),
            alpn: alpn.to_vec(),
            init,
            conns: Mutex::new(HashMap::new()),
            connect_timeout: Duration::from_secs(20),
            dial: true,
        }))
    }

    /// A connector that only uses `conn`, a connection the peer dialled
    /// (a dial-in builder, `docs/m8-dialin-design.md` §2): its streams are
    /// opened on it, and once it closes opening fails instead of dialling
    /// a peer that does not listen.
    pub fn inbound(endpoint: Endpoint, conn: Connection) -> Self {
        let node = conn.remote_id();
        let me = Self(Arc::new(Inner {
            source: tokio::sync::Mutex::new(Source::Bound(endpoint)),
            alpn: ALPN.to_vec(),
            init: None,
            conns: Mutex::new(HashMap::new()),
            connect_timeout: Duration::from_secs(20),
            dial: false,
        }));
        me.0.conns
            .lock()
            .insert(node, Arc::new(tokio::sync::Mutex::new(Some(conn))));
        me
    }

    fn with_source(source: Source) -> Self {
        Self(Arc::new(Inner {
            source: tokio::sync::Mutex::new(source),
            alpn: ALPN.to_vec(),
            init: None,
            conns: Mutex::new(HashMap::new()),
            connect_timeout: Duration::from_secs(20),
            dial: true,
        }))
    }

    /// Dial from `endpoint` from now on (the daemon's listening endpoint,
    /// so that peers see one node at one address). Connections already
    /// open stay.
    pub async fn set_endpoint(&self, endpoint: Endpoint) {
        *self.0.source.lock().await = Source::Bound(endpoint);
    }

    /// The endpoint, bound now if needed.
    pub async fn endpoint(&self) -> io::Result<Endpoint> {
        let mut s = self.0.source.lock().await;
        match &*s {
            Source::Bound(e) => Ok(e.clone()),
            Source::Lazy(cfg) => {
                let e = bind(&cfg().map_err(io::Error::other)?, None)
                    .await
                    .map_err(io::Error::other)?;
                *s = Source::Bound(e.clone());
                Ok(e)
            }
        }
    }

    /// The connection to `target`: the open one, or a new one.
    pub async fn connection(&self, target: &PeerTarget) -> io::Result<Connection> {
        let slot = Arc::clone(self.0.conns.lock().entry(target.node).or_default());
        let mut slot = slot.lock().await;
        if let Some(c) = &*slot
            && c.close_reason().is_none()
        {
            return Ok(c.clone());
        }
        *slot = None;
        if !self.0.dial {
            return Err(io::Error::new(
                io::ErrorKind::NotConnected,
                format!(
                    "dial-in builder {} is not connected",
                    target.node.fmt_short()
                ),
            ));
        }
        let ep = self.endpoint().await?;
        let c = tokio::time::timeout(
            self.0.connect_timeout,
            ep.connect(target.endpoint_addr(), &self.0.alpn),
        )
        .await
        .map_err(|_| {
            io::Error::new(
                io::ErrorKind::TimedOut,
                format!(
                    "cannot reach peer {} within {} s",
                    target.node.fmt_short(),
                    self.0.connect_timeout.as_secs()
                ),
            )
        })?
        .map_err(|e| {
            io::Error::new(
                io::ErrorKind::ConnectionRefused,
                format!("cannot connect to peer {}: {e}", target.node.fmt_short()),
            )
        })?;
        if let Some(init) = &self.0.init
            && let Err(e) = init(c.clone()).await
        {
            c.close(0u32.into(), b"initialisation failed");
            return Err(e);
        }
        *slot = Some(c.clone());
        Ok(c)
    }

    /// Open a stream (one worker-protocol session) to `target`, on the
    /// open connection or, if that has gone, a new one. Returns the
    /// connection too, which the caller keeps alive with the stream.
    pub async fn open(
        &self,
        target: &PeerTarget,
    ) -> io::Result<(SendStream, RecvStream, Connection)> {
        let mut retried = false;
        loop {
            let c = self.connection(target).await?;
            match c.open_bi().await {
                Ok((send, recv)) => return Ok((send, recv, c)),
                // A cached connection that died since: dial once more
                // ([`Self::connection`] replaces a closed connection).
                Err(_) if !retried && self.0.dial => retried = true,
                Err(e) => {
                    return Err(io::Error::new(
                        io::ErrorKind::ConnectionAborted,
                        format!(
                            "cannot open a stream to peer {}: {e}",
                            target.node.fmt_short()
                        ),
                    ));
                }
            }
        }
    }

    /// Close every connection (tests; shutdown).
    pub fn close_all(&self) {
        for slot in self.0.conns.lock().values() {
            if let Ok(s) = slot.try_lock()
                && let Some(c) = &*s
            {
                c.close(0u32.into(), b"closing");
            }
        }
    }
}
