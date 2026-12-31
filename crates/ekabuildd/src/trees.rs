//! The experimental `ekabuild-trees` feature (`docs/m7-design.md` §7 item
//! 5, M7f WP17): `TreesMissing`, `TreesPush` and `TreesAdd`
//! ([`ekabuild_wire::trees`]). Offered only when `experimental-features`
//! contains `ekabuild-trees`, and to trusted clients only (Decision 42
//! (f)); the adds themselves are
//! [`crate::add::add_tree`].

use std::sync::Arc;

use ekabuild_wire::cas::{self as wcas, Reader};
use ekabuild_wire::daemon::{OpError, Payload};
use ekabuild_wire::trees::{self as wtrees, TreeAddResult};
use ekabuild_wire::worker::Op;

use crate::add::{Roots, TreeAdded};
use crate::cas_ops::{Caller, StoreSink};
use crate::state::{Daemon, op_err};

/// The experimental feature's name in `experimental-features`.
pub(crate) const XP_TREES: &str = "ekabuild-trees";

/// Whether the daemon offers `ekabuild-trees-1`.
pub(crate) fn enabled(daemon: &Daemon) -> bool {
    crate::build_ops::xp_names(&daemon.settings).contains(XP_TREES)
}

/// Whether a session is offered `ekabuild-trees-1`: the feature is
/// enabled and the client is trusted (Decision 42 (f), concerns 212, 216).
pub(crate) fn offered(daemon: &Daemon, trusted: bool) -> bool {
    trusted && enabled(daemon)
}

/// Whether `op` is one of the feature's operations.
pub(crate) fn is_trees_op(op: Op) -> bool {
    matches!(op, Op::TreesMissing | Op::TreesPush | Op::TreesAdd)
}

fn store_key(k: &ekabuild_store::objects::ObjectKey) -> wcas::ObjectKey {
    wtrees::key(k.kind, &k.digest)
}

/// Serves one of the feature's operations, for any socket client (the
/// session negotiated the feature). Peers are refused: they have their own
/// transfer operations.
pub(crate) async fn serve_op(
    daemon: &Arc<Daemon>,
    roots: &Roots,
    caller: Caller<'_>,
    op: Op,
    payload: &mut Payload<'_>,
) -> Result<Vec<u8>, OpError> {
    if caller.peer.is_some() {
        return Err(OpError::new(format!(
            "peers may not use the ekabuild operation {}",
            op.name()
        )));
    }
    // The wire layer already refuses untrusted sessions
    // (`TrustRequirement::TrustedRecoverable`); kept here so no other
    // dispatch path can reach the store for one (Decision 42 (f)).
    if !caller.trusted {
        return Err(OpError::new(format!(
            "you are not privileged to use the ekabuild operation {}",
            op.name()
        )));
    }
    if op == Op::TreesPush {
        let _t = crate::peer_ops::TransferGuard::new();
        let mut sink = StoreSink::new(Arc::clone(daemon));
        let sum = wcas::receive_push(payload, &mut sink, wcas::CommitWindow::default())
            .await
            .map_err(OpError::new)?;
        tracing::debug!(
            "TreesPush: {} records ({} new, {} rejected)",
            sum.received,
            sum.stored,
            sum.rejected
        );
        return Ok(sum.encode());
    }
    let body = payload
        .read_to_end_bounded(wcas::MAX_REQUEST)
        .await
        .map_err(op_err)?;
    let d = Arc::clone(daemon);
    match op {
        Op::TreesMissing => {
            let mut r = Reader::new(&body);
            let keys = r.keys().map_err(op_err)?;
            r.end().map_err(op_err)?;
            if keys.len() > wtrees::MAX_MISSING_KEYS {
                return Err(OpError::new("too many keys in one TreesMissing"));
            }
            let missing = tokio::task::spawn_blocking(move || crate::cas_ops::missing(&d, &keys))
                .await
                .map_err(|e| OpError::new(format!("internal error: {e}")))?
                .map_err(OpError::new)?;
            let mut w = wcas::Writer::new();
            w.keys(&missing);
            Ok(w.finish())
        }
        Op::TreesAdd => {
            let reqs = wtrees::decode_add(&body).map_err(op_err)?;
            let roots = Arc::clone(roots);
            let optimise = crate::optimise::auto_optimise(caller.settings);
            let results = tokio::task::spawn_blocking(move || {
                reqs.iter()
                    .map(|req| {
                        let started = std::time::Instant::now();
                        let r = match crate::add::add_tree(&d, &roots, req, optimise) {
                            Ok(TreeAdded::Valid(info)) => {
                                let mut nar_hash = [0u8; 32];
                                nar_hash.copy_from_slice(info.info.nar_hash.digest());
                                TreeAddResult::Valid {
                                    path: info.path,
                                    nar_hash,
                                    nar_size: info.info.nar_size,
                                }
                            }
                            Ok(TreeAdded::Missing(keys)) => {
                                TreeAddResult::Missing(keys.iter().map(store_key).collect())
                            }
                            Err(e) => TreeAddResult::Failed(e.msg),
                        };
                        tracing::debug!(
                            "TreesAdd '{}': {} in {:.1} ms",
                            req.name,
                            match &r {
                                TreeAddResult::Valid { .. } => "valid".to_owned(),
                                TreeAddResult::Missing(k) => format!("{} missing", k.len()),
                                TreeAddResult::Failed(e) => format!("failed: {e}"),
                            },
                            started.elapsed().as_secs_f64() * 1000.0
                        );
                        r
                    })
                    .collect::<Vec<_>>()
            })
            .await
            .map_err(|e| OpError::new(format!("internal error: {e}")))?;
            Ok(wtrees::encode_added(&results))
        }
        other => Err(OpError::unsupported(other)),
    }
}

#[cfg(test)]
#[path = "trees_tests.rs"]
pub(crate) mod tests;
