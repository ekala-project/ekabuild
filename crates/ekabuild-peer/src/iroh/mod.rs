//! ekabuildd peers over iroh (`docs/m6-design.md` §2, M6 WP1): QUIC with
//! ed25519 node keys as identities, carrying the **same** worker protocol
//! and `ekabuild-cas-1` operations as M5's ssh transport. Each
//! bidirectional stream is one worker-protocol session.
//!
//! | Module | Content |
//! |---|---|
//! | `endpoint` | the node key (`<state>/peer/node.key`, 0600, rotatable) and binding an endpoint: ALPN, relays, keepalive, stream limits |
//! | `accept` | the inbound side: refuse node ids not in `peer-allow` at the handshake, then hand each stream to a session handler |
//! | `connect` | the outbound side: [`IrohConnector`], one cached connection per peer and a stream per pooled M5 connection |
//!
//! Peer sessions are never trusted users on the receiving daemon (§8.2);
//! the daemon decides that (`ekabuildd/src/mesh.rs`).

mod accept;
mod connect;
mod endpoint;

pub use self::accept::{
    Admit, AllowList, HandshakeLimiter, HandshakeSource, PeerStream, StreamHandler, accept_loop,
    serve_connection,
};
pub use self::connect::{ConnectInit, IrohConnector, PeerTarget};
pub use self::endpoint::{
    ALPN, CLOSE_REFUSED, EndpointConfig, IDLE_TIMEOUT, KEEP_ALIVE, bind, load_node_key,
    load_or_create_node_key, node_key_path, rotate_node_key,
};

/// iroh's own types that appear in this module's API.
pub use ::iroh::{Endpoint, EndpointAddr, EndpointId, RelayUrl, SecretKey};
