//! The inbound side (`docs/m6-design.md` §2.2, §8.1): connections from
//! node ids outside the [`AllowList`] are refused once the TLS handshake
//! has authenticated the node id, before any stream is read; every
//! bidirectional stream of an admitted connection goes to a
//! [`StreamHandler`] (in ekabuildd, one worker-protocol session).

use std::collections::BTreeSet;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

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
///
/// With [`AllowList::admit_for_grants`] (a daemon that honours some
/// orchestrator's grants, `docs/m6-design.md` §4.2), other nodes are
/// admitted too, but only to present a grant: their sessions hold no role
/// and the daemon closes a connection that has not presented a valid grant
/// soon (as a lease redemption, §8.1).
///
/// With [`AllowList::admit_for_redemption`] (the daemon lent a lease that
/// is not redeemed yet, §3.1), other nodes are admitted to redeem it, under
/// the same rule.
#[derive(Clone, Default)]
pub struct AllowList {
    ids: Arc<RwLock<BTreeSet<EndpointId>>>,
    grants: Arc<AtomicBool>,
    redeem: Arc<AtomicBool>,
}

impl std::fmt::Debug for AllowList {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_set()
            .entries(self.ids.read().iter().map(|k| k.fmt_short().to_string()))
            .finish()
    }
}

impl AllowList {
    pub fn new(ids: impl IntoIterator<Item = EndpointId>) -> Self {
        Self {
            ids: Arc::new(RwLock::new(ids.into_iter().collect())),
            grants: Arc::default(),
            redeem: Arc::default(),
        }
    }

    /// Replace the admitted node ids.
    pub fn set(&self, ids: impl IntoIterator<Item = EndpointId>) {
        *self.ids.write() = ids.into_iter().collect();
    }

    pub fn insert(&self, id: EndpointId) {
        self.ids.write().insert(id);
    }

    pub fn remove(&self, id: &EndpointId) {
        self.ids.write().remove(id);
    }

    /// Whether `id` is in the list.
    pub fn contains(&self, id: &EndpointId) -> bool {
        self.ids.read().contains(id)
    }

    /// Admit unknown nodes to present a grant (see the type's docs).
    pub fn admit_for_grants(&self, on: bool) {
        self.grants.store(on, Ordering::SeqCst);
    }

    /// Admit unknown nodes to redeem a lease (see the type's docs).
    pub fn admit_for_redemption(&self, on: bool) {
        self.redeem.store(on, Ordering::SeqCst);
    }

    /// Whether a connection from `id` is accepted: it is listed, or
    /// unknown nodes may present grants or redeem a lease.
    pub fn admits(&self, id: &EndpointId) -> bool {
        self.contains(id)
            || self.grants.load(Ordering::SeqCst)
            || self.redeem.load(Ordering::SeqCst)
    }
}

impl EndpointHooks for AllowList {
    async fn after_handshake<'a>(&'a self, conn: &'a Connection) -> AfterHandshakeOutcome {
        // Only inbound connections are checked: outbound ones go to the
        // node id we dialled, which TLS has just authenticated.
        if conn.side() == Side::Client || self.admits(&conn.remote_id()) {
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
            if !allow.admits(&node) || conn.alpn() != ALPN {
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
