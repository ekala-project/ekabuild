//! The borrower side of a lease (`docs/m6-design.md` §3.1, §3.5).
//!
//! - **`ekalease2`**: [`redeem`] dials the lender (ALPN
//!   `ekabuild/peer/1`), opens one session and sends `LeaseRedeem`. The
//!   lender then admits this node with the lease's roles, so later
//!   sessions need nothing more; [`lease_status`] polls the lease.
//! - **`ekalease1`**: [`ekalease1_connector`] dials with ALPN
//!   `ekapkgs/lease/1` and redeems on every new connection, as ekapkgs's
//!   lender requires; the streams are then plain worker-protocol sessions.

use std::io;
use std::sync::Arc;
use std::time::Duration;

use ekabuild_core::StoreDir;
use ekabuild_wire::client::{WorkerClient, WorkerClientConfig};
use ekabuild_wire::version::FEATURE_EKABUILD_PEER;
use ekabuild_wire::worker::Op;
use iroh::Endpoint;
use iroh::endpoint::Connection;

use super::ekalease1;
use super::wire::{RedeemReply, RedeemRequest, StatusReply, StatusRequest};
use crate::iroh::{ConnectInit, IrohConnector, PeerTarget};

/// Longest lease answer.
const MAX_REPLY: u64 = 1 << 20;

/// How long a lease call may take.
const CALL_TIMEOUT: Duration = Duration::from_secs(30);

/// One `ekabuild-peer-1` call on a fresh session to `target`.
async fn call(
    connector: &IrohConnector,
    target: &PeerTarget,
    op: Op,
    body: &[u8],
) -> Result<Vec<u8>, String> {
    let fut = async {
        let (send, recv, _conn) = connector.open(target).await.map_err(|e| e.to_string())?;
        let mut cfg = WorkerClientConfig::new(StoreDir::default());
        cfg.version = cfg.version.with_features([FEATURE_EKABUILD_PEER]);
        let mut c = WorkerClient::handshake(recv, send, cfg)
            .await
            .map_err(|e| e.to_string())?;
        if !c.has_peer() {
            return Err("the lender is not an ekabuildd peer".to_owned());
        }
        c.private_call(op, body, MAX_REPLY)
            .await
            .map_err(|e| match e {
                ekabuild_wire::client::ClientError::Remote(e) => e.msg,
                e => e.to_string(),
            })
    };
    tokio::time::timeout(CALL_TIMEOUT, fut)
        .await
        .map_err(|_| format!("the lender did not answer {} in time", op.name()))?
}

/// `LeaseRedeem` at `target`: the lender's answer (refusals included).
pub async fn redeem(
    connector: &IrohConnector,
    target: &PeerTarget,
    req: &RedeemRequest,
) -> Result<RedeemReply, String> {
    let body = serde_json::to_vec(req).map_err(|e| e.to_string())?;
    let b = call(connector, target, Op::LeaseRedeem, &body).await?;
    serde_json::from_slice(&b).map_err(|e| format!("invalid LeaseRedeem answer: {e}"))
}

/// `LeaseStatus` at `target`, for the lease this node holds there.
pub async fn lease_status(
    connector: &IrohConnector,
    target: &PeerTarget,
) -> Result<StatusReply, String> {
    let b = call(connector, target, Op::LeaseStatus, &[]).await?;
    serde_json::from_slice(&b).map_err(|e| format!("invalid LeaseStatus answer: {e}"))
}

/// `LeaseStatus` at `target` as a long poll ([`StatusRequest`]): answered
/// when the lease's state or ending differs from `known`, or after `wait`
/// (at most 25 s, within the call timeout). An older lender answers at
/// once.
pub async fn lease_status_wait(
    connector: &IrohConnector,
    target: &PeerTarget,
    known: &StatusReply,
    wait: Duration,
) -> Result<StatusReply, String> {
    let req = StatusRequest {
        wait_ms: u64::try_from(wait.min(Duration::from_secs(25)).as_millis()).unwrap_or(0),
        state: Some(known.state),
        ending: known.ending,
        ..StatusRequest::default()
    };
    let body = serde_json::to_vec(&req).map_err(|e| e.to_string())?;
    let b = call(connector, target, Op::LeaseStatus, &body).await?;
    serde_json::from_slice(&b).map_err(|e| format!("invalid LeaseStatus answer: {e}"))
}

/// A connector for an `ekalease1` lender at `endpoint`'s side: ALPN
/// `ekapkgs/lease/1`, redeeming `secret` on each new connection.
pub fn ekalease1_connector(
    endpoint: Endpoint,
    secret: [u8; ekalease1::SECRET_LEN],
) -> IrohConnector {
    let init: ConnectInit = Arc::new(move |conn: Connection| {
        Box::pin(async move {
            ekalease1::redeem(&conn, &secret)
                .await
                .map(|_| ())
                .map_err(|e| io::Error::new(io::ErrorKind::PermissionDenied, e))
        })
    });
    IrohConnector::for_protocol(endpoint, ekalease1::ALPN, Some(init))
}
