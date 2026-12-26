//! Staging intermediates directly from the peer that holds them
//! (`docs/m6-design.md` §4.1, §4.2, M6 WP5), home's side.
//!
//! For a run of paths placement sourced as
//! [`StageSource::Peer`](ekabuild_sched::place::StageSource) (both machines
//! are `ekabuild://` peers), home has already applied its import rule and
//! countersigned the paths' infos ([`super::grant::Granter::countersign`],
//! in [`super::stage`]). Here it signs a grant for this machine (the
//! subject) to read them from the holder (the source), and sends this
//! machine `PeerFetch` with the grant, the holder's address and the
//! countersigned fingerprints. The machine dials the holder, presents the
//! grant, fetches and verifies the objects (resumably), and adopts the
//! paths under its own import rule; only the report crosses home's link.
//!
//! **Fallback** (§4.2): paths the machine could not get directly (the
//! holder unreachable from it, the grant refused, a machine without the
//! operation or without the `orchestrate` role for us) are relayed through
//! home as in M5, counted per machine and in
//! [`Relays::relay_fallbacks`](super::Relays::relay_fallbacks). A path the
//! machine **rejected** (not what home vouched for, or refused by its own
//! import rule) is not relayed: the staging fails with the reason.

use std::collections::{BTreeSet, HashMap};
use std::sync::Arc;
use std::sync::atomic::Ordering;

use ekabuild_core::{Signature, StorePath, UnkeyedValidPathInfo};
use ekabuild_sched::executor::{ExecutorId, LostAt};
use ekabuild_sched::place::Ewma;
use ekabuild_wire::peer::{FetchItem, FetchSource, FetchStatus, PeerFetchRequest};

use super::grant::GRANT_TTL;
use super::pool::{Client, RemoteConn};
use super::stage::StageError;
use super::{Core, Holder};

/// The role home needs on the machine for it to honour `PeerFetch`.
const ORCHESTRATE: &str = "orchestrate";

/// Smallest transfer that updates `bw(e'→e)` (smaller ones measure
/// latency).
const BW_MIN_BYTES: u64 = 1 << 20;

/// What a direct fetch did.
pub(crate) struct Direct {
    /// Paths valid on the machine now.
    pub(crate) done: Vec<StorePath>,
    /// Paths to relay through home instead, in order.
    pub(crate) fallback: Vec<StorePath>,
    /// Bytes the machine received from the holder (not over home's link).
    pub(crate) bytes: u64,
}

impl Direct {
    fn all_fallback(run: &[StorePath]) -> Self {
        Self {
            done: Vec::new(),
            fallback: run.to_vec(),
            bytes: 0,
        }
    }
}

/// Have the machine of `conn` fetch `run` (references first, all invalid
/// there) directly from `from`. `infos` are the countersigned infos,
/// `added` the signatures home added to each.
pub(crate) async fn fetch(
    core: &Arc<Core>,
    conn: &mut RemoteConn,
    from: &ExecutorId,
    holder: &Holder,
    run: &[StorePath],
    infos: &HashMap<StorePath, UnkeyedValidPathInfo>,
    added: &HashMap<StorePath, BTreeSet<Signature>>,
) -> Result<Direct, StageError> {
    let fallback = |why: &str| {
        tracing::info!(
            "relaying {} paths from '{}' to '{}' through home: {why}",
            run.len(),
            from.0,
            core.uri
        );
        core.counters.peer_fallbacks.fetch_add(1, Ordering::Relaxed);
        core.relays.count_fallback();
        Ok(Direct::all_fallback(run))
    };
    let (Some(source), Some(granter)) = (&holder.peer, core.relays.granter()) else {
        return fallback("not both peers");
    };
    let super::ssh::Transport::Iroh { target, .. } = &core.endpoint.transport else {
        return fallback("not an iroh peer");
    };
    if !conn.may(ORCHESTRATE) {
        return fallback("this daemon has no 'orchestrate' role there");
    }
    let Client::Worker(c) = &mut conn.client else {
        return fallback("not a worker-protocol connection");
    };
    if !c.has_peer() {
        return fallback("the machine lacks ekabuild-peer-1");
    }
    let grant = match granter.grant(target.node, source.node, run.to_vec()) {
        Ok(g) => g,
        Err(e) => return fallback(&format!("no grant: {e}")),
    };
    let items: Vec<FetchItem> = run
        .iter()
        .filter_map(|p| {
            let i = infos.get(p)?;
            Some(FetchItem {
                path: p.clone(),
                nar_hash: i.nar_hash.clone(),
                nar_size: i.nar_size,
                references: i.references.clone(),
                sigs: added.get(p).cloned().unwrap_or_default(),
            })
        })
        .collect();
    let req = PeerFetchRequest {
        grant,
        source: FetchSource {
            node: *source.node.as_bytes(),
            addrs: source.addrs.iter().map(ToString::to_string).collect(),
            relay: source.relay.as_ref().map(ToString::to_string),
        },
        items,
    };
    let nar: u64 = run
        .iter()
        .filter_map(|p| infos.get(p))
        .map(|i| i.nar_size)
        .sum();
    tracing::debug!(
        "'{}' fetches {} paths ({nar} NAR bytes) directly from '{}' (grant valid {} s)",
        core.uri,
        run.len(),
        from.0,
        GRANT_TTL.as_secs()
    );
    let report = match c.peer_fetch(&req).await {
        Ok(r) => r,
        Err(e) if e.is_recoverable() && !c.is_broken() => {
            return fallback(&format!("PeerFetch refused: {e}"));
        }
        Err(e) => {
            return Err(StageError::Lost(core.lost(
                LostAt::Staging,
                Some(conn),
                "fetching inputs directly on",
                e,
            )));
        }
    };
    let secs = (report.micros as f64 / 1e6).max(1e-3);
    if report.bytes >= BW_MIN_BYTES && report.micros > 0 {
        let prior = core.calib.lock().bw_in.get();
        core.pair_bw
            .lock()
            .entry(from.clone())
            .or_insert_with(|| Ewma::new(prior, 0.2))
            .update(report.bytes as f64 / secs);
    }
    let status: HashMap<&StorePath, &FetchStatus> =
        report.results.iter().map(|(p, s)| (p, s)).collect();
    let mut out = Direct {
        done: Vec::new(),
        fallback: Vec::new(),
        bytes: report.bytes,
    };
    let mut unreachable: Option<&str> = None;
    for p in run {
        match status.get(p) {
            Some(FetchStatus::Done) => out.done.push(p.clone()),
            Some(FetchStatus::Rejected(why)) => {
                return Err(StageError::Rejected(format!(
                    "'{}' refused '{}' fetched from '{}': {why}",
                    core.uri,
                    core.store_dir.display(p),
                    from.0
                )));
            }
            Some(FetchStatus::Unreachable(why)) => {
                unreachable.get_or_insert(why);
                out.fallback.push(p.clone());
            }
            None => {
                unreachable.get_or_insert("no result for the path");
                out.fallback.push(p.clone());
            }
        }
    }
    let n = out.done.len() as u64;
    core.counters.peer_paths.fetch_add(n, Ordering::Relaxed);
    core.counters
        .peer_bytes
        .fetch_add(report.bytes, Ordering::Relaxed);
    tracing::info!(
        "'{}' fetched {n} paths directly from '{}': {} bytes in {:.2} s ({} resumes), none over \
         home's link",
        core.uri,
        from.0,
        report.bytes,
        secs,
        report.resumes
    );
    if let Some(why) = unreachable {
        tracing::info!(
            "relaying {} paths from '{}' to '{}' through home: {why}",
            out.fallback.len(),
            from.0,
            core.uri
        );
        core.counters.peer_fallbacks.fetch_add(1, Ordering::Relaxed);
        core.relays.count_fallback();
    }
    Ok(out)
}
