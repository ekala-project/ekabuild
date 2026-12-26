//! The inbound side (`docs/m6-design.md` §2.2, §8.1): connections from
//! node ids outside the [`AllowList`] are refused once the TLS handshake
//! has authenticated the node id, before any stream is read; every
//! bidirectional stream of an admitted connection goes to a
//! [`StreamHandler`] (in ekabuildd, one worker-protocol session).

use std::collections::BTreeSet;
use std::sync::Arc;

use ::iroh::Endpoint;
use ::iroh::EndpointId;
use ::iroh::endpoint::{
    AfterHandshakeOutcome, Connection, EndpointHooks, RecvStream, SendStream, Side, VarInt,
};
use futures::future::BoxFuture;
use parking_lot::RwLock;

use super::endpoint::{ALPN, CLOSE_REFUSED};

/// The node ids admitted inbound (`peer-allow`). Shared: changing it
/// affects new connections at once.
#[derive(Clone, Default)]
pub struct AllowList(Arc<RwLock<BTreeSet<EndpointId>>>);

impl std::fmt::Debug for AllowList {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_set()
            .entries(self.0.read().iter().map(|k| k.fmt_short().to_string()))
            .finish()
    }
}

impl AllowList {
    pub fn new(ids: impl IntoIterator<Item = EndpointId>) -> Self {
        Self(Arc::new(RwLock::new(ids.into_iter().collect())))
    }

    /// Replace the admitted node ids.
    pub fn set(&self, ids: impl IntoIterator<Item = EndpointId>) {
        *self.0.write() = ids.into_iter().collect();
    }

    pub fn insert(&self, id: EndpointId) {
        self.0.write().insert(id);
    }

    pub fn contains(&self, id: &EndpointId) -> bool {
        self.0.read().contains(id)
    }
}

impl EndpointHooks for AllowList {
    async fn after_handshake<'a>(&'a self, conn: &'a Connection) -> AfterHandshakeOutcome {
        // Only inbound connections are checked: outbound ones go to the
        // node id we dialled, which TLS has just authenticated.
        if conn.side() == Side::Client || self.contains(&conn.remote_id()) {
            return AfterHandshakeOutcome::Accept;
        }
        tracing::warn!(
            "refused peer connection from unknown node {}",
            conn.remote_id()
        );
        AfterHandshakeOutcome::Reject {
            error_code: VarInt::from_u32(CLOSE_REFUSED),
            reason: b"node not allowed".to_vec(),
        }
    }
}

/// One accepted stream: a session with the peer `node`.
#[derive(Debug)]
pub struct PeerStream {
    /// The peer's authenticated node id.
    pub node: EndpointId,
    pub recv: RecvStream,
    pub send: SendStream,
    /// The stream's connection (its state, e.g. whether the peer left).
    pub conn: Connection,
}

/// What runs each accepted stream.
pub type StreamHandler = Arc<dyn Fn(PeerStream) -> BoxFuture<'static, ()> + Send + Sync>;

/// Accept connections on `endpoint` until it closes, admitting only node
/// ids in `allow`, and run `handler` on every stream they open.
pub async fn accept_loop(endpoint: Endpoint, allow: AllowList, handler: StreamHandler) {
    while let Some(incoming) = endpoint.accept().await {
        let allow = allow.clone();
        let handler = Arc::clone(&handler);
        tokio::spawn(async move {
            let conn = match incoming.await {
                Ok(c) => c,
                Err(e) => {
                    tracing::debug!("peer handshake failed: {e}");
                    return;
                }
            };
            // The hook refused it already; this guards an endpoint bound
            // without it.
            let node = conn.remote_id();
            if !allow.contains(&node) || conn.alpn() != ALPN {
                conn.close(VarInt::from_u32(CLOSE_REFUSED), b"node not allowed");
                return;
            }
            tracing::info!("peer {} connected", node.fmt_short());
            serve_connection(conn, node, handler).await;
        });
    }
}

/// Hand each stream of `conn` to `handler` until the connection ends.
async fn serve_connection(conn: Connection, node: EndpointId, handler: StreamHandler) {
    loop {
        match conn.accept_bi().await {
            Ok((send, recv)) => {
                tokio::spawn(handler(PeerStream {
                    node,
                    recv,
                    send,
                    conn: conn.clone(),
                }));
            }
            Err(e) => {
                tracing::debug!("peer {} disconnected: {e}", node.fmt_short());
                return;
            }
        }
    }
}
