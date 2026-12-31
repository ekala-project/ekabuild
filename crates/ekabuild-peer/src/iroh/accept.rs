//! The inbound side (`docs/m6-design.md` §2.2, §8.1): connections from
//! node ids outside the [`AllowList`] are refused once the TLS handshake
//! has authenticated the node id, before any stream is read; every
//! bidirectional stream of an admitted connection goes to a
//! [`StreamHandler`] (in ekabuildd, one worker-protocol session).
//! Before any of that, handshakes are rate-limited per source
//! ([`HandshakeLimiter`], §8.3).

use std::collections::{BTreeSet, HashMap};
use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Instant;

use ::iroh::Endpoint;
use ::iroh::EndpointId;
use ::iroh::endpoint::{
    AfterHandshakeOutcome, Connection, EndpointHooks, IncomingAddr, RecvStream, SendStream, Side,
    VarInt,
};
use futures::future::BoxFuture;
use parking_lot::{Mutex, RwLock};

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
///
/// With [`AllowList::admit_for_join`] (the daemon accepts dial-in
/// builders, `docs/m8-dialin-design.md` §3), other nodes are admitted to
/// present a join token, under the same rule.
///
/// It also carries the per-source [`HandshakeLimiter`] the accept loop
/// applies (unlimited unless [`AllowList::limit_handshakes`] is called).
#[derive(Clone, Default)]
pub struct AllowList {
    ids: Arc<RwLock<BTreeSet<EndpointId>>>,
    grants: Arc<AtomicBool>,
    redeem: Arc<AtomicBool>,
    join: Arc<AtomicBool>,
    handshakes: Arc<HandshakeLimiter>,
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
            join: Arc::default(),
            handshakes: Arc::default(),
        }
    }

    /// Rate-limit inbound handshakes per source: `per_minute` refill
    /// (`0`: unlimited) and `burst` (`peer-handshake-rate`,
    /// `peer-handshake-burst`; [`HandshakeLimiter`]).
    pub fn limit_handshakes(&self, per_minute: u64, burst: u32) {
        self.handshakes.set(per_minute, burst);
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

    /// Admit unknown nodes to join as dial-in builders (see the type's
    /// docs).
    pub fn admit_for_join(&self, on: bool) {
        self.join.store(on, Ordering::SeqCst);
    }

    /// Whether a connection from `id` is accepted: it is listed, or
    /// unknown nodes may present grants, redeem a lease or join.
    pub fn admits(&self, id: &EndpointId) -> bool {
        self.contains(id)
            || self.grants.load(Ordering::SeqCst)
            || self.redeem.load(Ordering::SeqCst)
            || self.join.load(Ordering::SeqCst)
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
        // Before any crypto: a source over its rate is refused at once
        // (a QUIC `CONNECTION_REFUSED`), whoever it claims to be.
        let source = HandshakeSource::of(&incoming.remote_addr());
        match allow.handshakes.admit(&source, Instant::now()) {
            Admit::Yes => {}
            Admit::First => {
                tracing::warn!("peer handshakes from {source} over the rate limit; refusing");
                incoming.refuse();
                continue;
            }
            Admit::No => {
                tracing::debug!("refused peer handshake from {source} (rate limit)");
                incoming.refuse();
                continue;
            }
        }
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

/// Who a handshake is counted against (`docs/m6-design.md` §8.3:
/// "handshakes rate-limited per source IP").
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum HandshakeSource {
    /// A direct connection: the source IPv4 address, or the IPv6 /64
    /// (one host usually holds a whole /64; IPv4-mapped addresses count
    /// as IPv4).
    Ip(IpAddr),
    /// A relayed connection: iroh exposes no source IP for those, only
    /// the relay and the node id the relay authenticated, so it is keyed
    /// by node id. Fresh node ids cost nothing, so on this path the
    /// relay's own limits are the bound that matters.
    Node(EndpointId),
    /// A custom or future transport (unused by ekabuildd): one shared
    /// bucket.
    Other,
}

impl HandshakeSource {
    pub fn of(addr: &IncomingAddr) -> Self {
        match addr {
            IncomingAddr::Ip(a) => Self::ip(a.ip()),
            IncomingAddr::Relay { endpoint_id, .. } => Self::Node(*endpoint_id),
            _ => Self::Other,
        }
    }

    fn ip(ip: IpAddr) -> Self {
        match ip.to_canonical() {
            IpAddr::V6(v6) => {
                let mut o = v6.octets();
                o[8..].fill(0);
                Self::Ip(IpAddr::from(o))
            }
            v4 => Self::Ip(v4),
        }
    }
}

impl std::fmt::Display for HandshakeSource {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Ip(IpAddr::V6(a)) => write!(f, "{a}/64"),
            Self::Ip(a) => write!(f, "{a}"),
            Self::Node(n) => write!(f, "relayed node {}", n.fmt_short()),
            Self::Other => f.write_str("a custom transport"),
        }
    }
}

/// The verdict on one handshake.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Admit {
    Yes,
    /// Refused, the first since this source's last admitted handshake
    /// (worth a warning).
    First,
    /// Refused again.
    No,
}

/// Sources tracked before full buckets are dropped.
const SOURCES_PRUNE: usize = 4096;
/// Sources tracked at most; past it (after pruning) the table restarts
/// empty, failing open rather than refusing everyone new.
const SOURCES_MAX: usize = 65536;

/// A token bucket per [`HandshakeSource`]: `burst` handshakes at once,
/// refilled at `per_minute`. `per_minute = 0` admits everything.
#[derive(Debug, Default)]
pub struct HandshakeLimiter {
    limit: RwLock<(u64, u32)>,
    buckets: Mutex<HashMap<HandshakeSource, Bucket>>,
}

#[derive(Debug)]
struct Bucket {
    tokens: f64,
    at: Instant,
    refused: bool,
}

impl HandshakeLimiter {
    pub fn new(per_minute: u64, burst: u32) -> Self {
        let l = Self::default();
        l.set(per_minute, burst);
        l
    }

    /// Change the limit (applies to new handshakes; buckets are kept).
    pub fn set(&self, per_minute: u64, burst: u32) {
        *self.limit.write() = (per_minute, burst.max(1));
    }

    /// Whether a handshake from `source` at `now` is admitted.
    pub fn admit(&self, source: &HandshakeSource, now: Instant) -> Admit {
        let (per_minute, burst) = *self.limit.read();
        if per_minute == 0 {
            return Admit::Yes;
        }
        let rate = per_minute as f64 / 60.0;
        let burst = f64::from(burst);
        let refill = |b: &Bucket| {
            (b.tokens + now.saturating_duration_since(b.at).as_secs_f64() * rate).min(burst)
        };
        let mut buckets = self.buckets.lock();
        if buckets.len() >= SOURCES_PRUNE && !buckets.contains_key(source) {
            buckets.retain(|_, b| refill(b) < burst);
            if buckets.len() >= SOURCES_MAX {
                buckets.clear();
            }
        }
        let b = buckets.entry(source.clone()).or_insert(Bucket {
            tokens: burst,
            at: now,
            refused: false,
        });
        b.tokens = refill(b);
        b.at = now;
        if b.tokens >= 1.0 {
            b.tokens -= 1.0;
            b.refused = false;
            Admit::Yes
        } else if std::mem::replace(&mut b.refused, true) {
            Admit::No
        } else {
            Admit::First
        }
    }
}

/// Hand each stream of `conn` to `handler` until the connection ends.
/// Also used on an outbound connection whose peer opens streams back (a
/// dial-in builder serving its orchestrator, `docs/m8-dialin-design.md`
/// §2).
pub async fn serve_connection(conn: Connection, node: EndpointId, handler: StreamHandler) {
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

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
    use std::time::Duration;

    use super::*;

    fn ip(s: &str) -> HandshakeSource {
        HandshakeSource::of(&IncomingAddr::Ip(SocketAddr::new(s.parse().unwrap(), 7461)))
    }

    #[test]
    fn sources() {
        assert_eq!(
            ip("192.0.2.7"),
            HandshakeSource::Ip(Ipv4Addr::new(192, 0, 2, 7).into())
        );
        // IPv4-mapped counts as IPv4; IPv6 by /64.
        assert_eq!(ip("::ffff:192.0.2.7"), ip("192.0.2.7"));
        assert_eq!(ip("2001:db8:1:2:aaaa::1"), ip("2001:db8:1:2:bbbb::2"));
        assert_ne!(ip("2001:db8:1:2::1"), ip("2001:db8:1:3::1"));
        assert_eq!(
            ip("2001:db8:1:2::1"),
            HandshakeSource::Ip("2001:db8:1:2::".parse::<Ipv6Addr>().unwrap().into())
        );
        assert_eq!(ip("2001:db8:1:2::1").to_string(), "2001:db8:1:2::/64");
        let node = ::iroh::SecretKey::from_bytes(&[7; 32]).public();
        let relayed = IncomingAddr::Relay {
            url: "http://relay.invalid".parse().unwrap(),
            endpoint_id: node,
        };
        assert_eq!(HandshakeSource::of(&relayed), HandshakeSource::Node(node));
    }

    #[test]
    fn token_bucket_per_source() {
        let l = HandshakeLimiter::new(60, 3);
        let t0 = Instant::now();
        let (a, b) = (ip("192.0.2.1"), ip("192.0.2.2"));
        for _ in 0..3 {
            assert_eq!(l.admit(&a, t0), Admit::Yes);
        }
        assert_eq!(l.admit(&a, t0), Admit::First);
        assert_eq!(l.admit(&a, t0), Admit::No);
        // Another source has its own bucket.
        assert_eq!(l.admit(&b, t0), Admit::Yes);
        // One per second refills.
        assert_eq!(l.admit(&a, t0 + Duration::from_millis(500)), Admit::No);
        assert_eq!(l.admit(&a, t0 + Duration::from_millis(1500)), Admit::Yes);
        assert_eq!(l.admit(&a, t0 + Duration::from_millis(1600)), Admit::First);
        // Never more than the burst after a long pause.
        let later = t0 + Duration::from_secs(3600);
        for _ in 0..3 {
            assert_eq!(l.admit(&a, later), Admit::Yes);
        }
        assert_eq!(l.admit(&a, later), Admit::First);
        // 0 is unlimited.
        l.set(0, 1);
        for _ in 0..100 {
            assert_eq!(l.admit(&a, later), Admit::Yes);
        }
    }

    #[test]
    fn idle_sources_are_pruned() {
        let l = HandshakeLimiter::new(60, 2);
        let t0 = Instant::now();
        for i in 0..SOURCES_PRUNE {
            let s = HandshakeSource::Ip(IpAddr::from(Ipv4Addr::from(i as u32)));
            assert_eq!(l.admit(&s, t0), Admit::Yes);
        }
        assert_eq!(l.buckets.lock().len(), SOURCES_PRUNE);
        // Two seconds later every bucket is full again and is dropped.
        let s = ip("198.51.100.1");
        assert_eq!(l.admit(&s, t0 + Duration::from_secs(2)), Admit::Yes);
        assert_eq!(l.buckets.lock().len(), 1);
    }
}
