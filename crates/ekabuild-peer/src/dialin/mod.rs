//! Dial-in builders (`docs/m8-dialin-design.md`): builders that dial a
//! central orchestrator and hold the connection, so that the orchestrator
//! builds on them as on an `ekabuild://` machine (Decision 42 (k)).
//!
//! | Module | Content |
//! |---|---|
//! | [`token`] | `ekadialin1` join tokens: the orchestrator's address and a multi-use secret, signed with its node key |
//! | [`wire`] | the bodies of `DialinJoin` and `DialinAdmin` |
//!
//! [`call`] runs one `ekabuild-peer-1` operation on a fresh stream of a
//! connection the builder holds. The daemon sides (the orchestrator's
//! members and tokens, the builder's join loop) are
//! `ekabuildd/src/dialin.rs`.

pub mod token;
pub mod wire;

use std::time::Duration;

use ekabuild_core::StoreDir;
use ekabuild_wire::client::{ClientError, WorkerClient, WorkerClientConfig};
use ekabuild_wire::version::FEATURE_EKABUILD_PEER;
use ekabuild_wire::worker::Op;
use iroh::endpoint::Connection;

pub use self::token::{JoinToken, TokenId};
pub use self::wire::{AdminRequest, JoinReply, JoinRequest, JoinStatus};

/// Longest answer.
const MAX_REPLY: u64 = 1 << 20;

/// How long a call may take.
pub const CALL_TIMEOUT: Duration = Duration::from_secs(30);

/// One `ekabuild-peer-1` call on a new stream of `conn`.
pub async fn call(conn: &Connection, op: Op, body: &[u8]) -> Result<Vec<u8>, String> {
    let fut = async {
        let (send, recv) = conn
            .open_bi()
            .await
            .map_err(|e| format!("cannot open a stream to the orchestrator: {e}"))?;
        let mut cfg = WorkerClientConfig::new(StoreDir::default());
        cfg.version = cfg.version.with_features([FEATURE_EKABUILD_PEER]);
        let mut c = WorkerClient::handshake(recv, send, cfg)
            .await
            .map_err(|e| e.to_string())?;
        if !c.has_peer() {
            return Err("the orchestrator is not an ekabuildd peer".to_owned());
        }
        c.private_call(op, body, MAX_REPLY)
            .await
            .map_err(|e| match e {
                ClientError::Remote(e) => e.msg,
                e => e.to_string(),
            })
    };
    tokio::time::timeout(CALL_TIMEOUT, fut)
        .await
        .map_err(|_| format!("the orchestrator did not answer {} in time", op.name()))?
}

/// `DialinJoin` with `req` on `conn`.
pub async fn join(conn: &Connection, req: &JoinRequest) -> Result<JoinReply, String> {
    let body = serde_json::to_vec(req).map_err(|e| e.to_string())?;
    let b = call(conn, Op::DialinJoin, &body).await?;
    serde_json::from_slice(&b).map_err(|e| format!("invalid DialinJoin answer: {e}"))
}
