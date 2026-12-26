//! Direct peer-to-peer fetches under grants (`docs/m6-design.md` §4.2,
//! §8.1, M6 WP5): both peer-side halves.
//!
//! **Subject** (`PeerFetch`, [`fetch`], from a node with `orchestrate`
//! here): dial the source peer named in the request, present the grant
//! (`PeerGrant`), read the manifests, check each against the fingerprint
//! the orchestrator vouched for (path, narHash, narSize, references), add
//! the orchestrator's countersignatures, fetch the missing objects
//! resumably (`CasFetchStream`, re-dialling and re-presenting the grant
//! after a lost connection, §6.2), then adopt the paths in order, under
//! this daemon's own rule for peers (a content address or a signature by
//! `trusted-public-keys`, §8.2): the tree is re-rendered and its narHash
//! checked before anything is valid. The answer is a per-path
//! [`FetchStatus`] with the bytes and time, which the orchestrator uses
//! for `bw(e'→e)`.
//!
//! **Source** (`PeerGrant`, [`present_grant`]): the grant must be signed
//! by a node with `orchestrate` here, name this node as its source and the
//! presenting node as its subject, be within its expiry (5 min skew), and
//! carry a nonce never seen with another grant. The session may then read
//! the granted paths' manifests and the objects they name, and nothing
//! else ([`check_scope`]). Re-presenting the same grant (a subject
//! resuming after a lost connection) is allowed.

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::sync::{Arc, Weak};
use std::time::Duration;

use ekabuild_core::StorePath;
use ekabuild_peer::iroh::{EndpointId, IrohConnector, PeerTarget};
use ekabuild_peer::remote::grant::verify_grant;
use ekabuild_wire::cas::{self as wcas, ObjectKey, Reader};
use ekabuild_wire::client::cas::{
    CasLink, DeltaSink, PackSink, ResumeOptions, fetch_deltas, fetch_resumable,
};
use ekabuild_wire::client::{WorkerClient, WorkerClientConfig};
use ekabuild_wire::daemon::OpError;
use ekabuild_wire::peer::{FetchStatus, PeerFetchReport, PeerFetchRequest, SignedGrant};
use ekabuild_wire::worker::Op;
use ekacas::PathManifest;
use futures::future::BoxFuture;
use iroh::endpoint::{Connection, RecvStream, SendStream};
use tokio::time::Instant;

use crate::add::Roots;
use crate::cas_ops::Caller;
use crate::peer_auth::{GrantScope, PeerSession};
use crate::state::{Daemon, op_err};

/// Attempts to re-dial the source after a lost connection.
const REDIAL_ATTEMPTS: u32 = 4;

fn hex(k: &[u8; 32]) -> String {
    data_encoding::HEXLOWER.encode(k)
}

fn short(k: &[u8; 32]) -> String {
    hex(k)[..10].to_owned()
}

fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

// ---------------------------------------------------------------------
// Source side

/// `PeerGrant`: verify `body`'s grant for `peer` and open its scope on
/// the session.
pub(crate) async fn present_grant(
    daemon: &Arc<Daemon>,
    peer: Option<&Arc<PeerSession>>,
    body: &[u8],
) -> Result<Vec<u8>, OpError> {
    let Some(peer) = peer else {
        return Err(OpError::new("PeerGrant is for peer sessions"));
    };
    let g = SignedGrant::decode(body).map_err(op_err)?;
    let refuse = |why: String| {
        tracing::info!("refused a grant from peer {}: {why}", peer.peer.short());
        OpError::new(format!("grant refused: {why}"))
    };
    verify_grant(&g, None).map_err(refuse)?;
    let gr = &g.grant;
    if !daemon.mesh.orchestrates(&hex(&gr.issuer)) {
        return Err(refuse(format!(
            "grants by node {} are not honoured here (it has no 'orchestrate' role)",
            short(&gr.issuer)
        )));
    }
    if hex(&gr.subject) != peer.peer.node {
        return Err(refuse(format!(
            "it was issued to node {}, not {}",
            short(&gr.subject),
            peer.peer.short()
        )));
    }
    let me = daemon.mesh.node_key().map_err(OpError::new)?.public();
    if gr.source != *me.as_bytes() {
        return Err(refuse(format!(
            "it is for reading from node {}, not this one",
            short(&gr.source)
        )));
    }
    {
        let now = unix_now();
        let mut seen = daemon.mesh.nonces.lock();
        seen.retain(|_, (_, exp)| *exp + ekabuild_wire::peer::GRANT_SKEW.as_secs() >= now);
        let enc = gr.encode();
        match seen.get(&gr.nonce) {
            Some((other, _)) if *other != enc => {
                return Err(refuse("its nonce was used by another grant".into()));
            }
            Some(_) => {}
            None => {
                seen.insert(gr.nonce, (enc, gr.expiry));
            }
        }
    }
    let d = Arc::clone(daemon);
    let paths = gr.paths.clone();
    let scope = tokio::task::spawn_blocking(move || -> Result<GrantScope, String> {
        let mut valid = Vec::new();
        for p in paths {
            if d.is_valid(&p).map_err(|e| e.msg)? {
                valid.push(p);
            }
        }
        let ms = crate::cas_ops::manifests(&d, &valid);
        Ok(GrantScope {
            paths: valid.into_iter().collect(),
            keys: ms.iter().flat_map(|m| m.keys.iter().copied()).collect(),
            expiry: 0,
        })
    })
    .await
    .map_err(|e| OpError::new(format!("internal error: {e}")))?
    .map_err(OpError::new)?;
    tracing::debug!(
        "peer {} may read {} paths ({} objects) under a grant by {}",
        peer.peer.short(),
        scope.paths.len(),
        scope.keys.len(),
        short(&gr.issuer)
    );
    peer.set_grant(GrantScope {
        expiry: gr.expiry,
        ..scope
    });
    Ok(Vec::new())
}

/// Whether `body` of `op` stays within `scope` (a session that reads under
/// a grant, not by its roles).
pub(crate) fn check_scope(
    peer: &PeerSession,
    scope: &GrantScope,
    op: Op,
    body: &[u8],
) -> Result<(), OpError> {
    let outside = |what: &str| {
        OpError::new(format!(
            "peer {} may not use {}: {what} is outside its grant",
            peer.peer.short(),
            op.name()
        ))
    };
    let mut r = Reader::new(body);
    match op {
        Op::CasManifests => {
            let paths = r.paths().map_err(op_err)?;
            if paths.iter().any(|p| !scope.paths.contains(p)) {
                return Err(outside("a path"));
            }
        }
        Op::CasFetch | Op::CasFetchStream => {
            let keys = r.keys().map_err(op_err)?;
            if keys.iter().any(|k| !scope.keys.contains(k)) {
                return Err(outside("an object"));
            }
        }
        Op::CasDeltas => {
            let wants = wcas::decode_delta_wants(body).map_err(op_err)?;
            if !crate::peer_delta::targets_in(&wants, &scope.keys) {
                return Err(outside("a delta target"));
            }
        }
        _ => return Err(outside("the operation")),
    }
    Ok(())
}

// ---------------------------------------------------------------------
// Subject side

/// A session to the source, re-opened (and the grant presented again)
/// after it was lost.
struct SourceLink {
    connector: IrohConnector,
    target: PeerTarget,
    grant: SignedGrant,
    client: Option<WorkerClient<RecvStream, SendStream>>,
    _conn: Option<Connection>,
}

impl SourceLink {
    /// Dial, handshake, present the grant.
    async fn open(&mut self) -> Result<(), String> {
        self.client = None;
        let (send, recv, conn) = self
            .connector
            .open(&self.target)
            .await
            .map_err(|e| e.to_string())?;
        let mut cfg = WorkerClientConfig::new(ekabuild_core::StoreDir::default());
        cfg.version = cfg.version.with_features([
            ekabuild_wire::version::FEATURE_EKABUILD_CAS,
            ekabuild_wire::version::FEATURE_EKABUILD_CAS_STREAM,
            ekabuild_wire::version::FEATURE_EKABUILD_CAS_DELTA,
            ekabuild_wire::version::FEATURE_EKABUILD_PEER,
        ]);
        let mut c = tokio::time::timeout(
            Duration::from_secs(30),
            WorkerClient::handshake(recv, send, cfg),
        )
        .await
        .map_err(|_| "no handshake within 30 s".to_owned())?
        .map_err(|e| e.to_string())?;
        if !c.has_cas() || !c.has_peer() {
            return Err("the source does not offer CAS transfers".into());
        }
        c.peer_grant(&self.grant).await.map_err(|e| e.to_string())?;
        self.client = Some(c);
        self._conn = Some(conn);
        Ok(())
    }
}

impl CasLink for SourceLink {
    type R = RecvStream;
    type W = SendStream;

    fn client(&mut self) -> Option<&mut WorkerClient<RecvStream, SendStream>> {
        self.client.as_mut()
    }

    fn reconnect(&mut self) -> BoxFuture<'_, Result<(), String>> {
        Box::pin(async move {
            let mut last = String::new();
            for a in 0..REDIAL_ATTEMPTS {
                if a > 0 {
                    tokio::time::sleep(Duration::from_secs(1 << a)).await;
                }
                match self.open().await {
                    Ok(()) => return Ok(()),
                    Err(e) => last = e,
                }
            }
            Err(format!("the source is gone: {last}"))
        })
    }
}

/// This store as the sink of a fetch.
struct LocalPacks(Weak<Daemon>);

impl PackSink for LocalPacks {
    fn missing(&self, keys: Vec<ObjectKey>) -> BoxFuture<'static, Result<Vec<ObjectKey>, String>> {
        let d = self.0.clone();
        Box::pin(async move {
            crate::cas_ops::with_daemon(&d, move |d| crate::cas_ops::missing(d, &keys)).await
        })
    }

    fn commit_pack(&self, pack: Vec<u8>) -> BoxFuture<'static, Result<(), String>> {
        let d = self.0.clone();
        Box::pin(async move {
            crate::cas_ops::with_daemon(&d, move |d| {
                crate::cas_ops::ingest_pack(d, &pack).map(drop)
            })
            .await
        })
    }
}

/// `PeerFetch`.
pub(crate) async fn fetch(
    daemon: &Arc<Daemon>,
    roots: &Roots,
    caller: Caller<'_>,
    body: &[u8],
) -> Result<Vec<u8>, OpError> {
    let req = PeerFetchRequest::decode(body).map_err(op_err)?;
    let gr = &req.grant.grant;
    if let Some(p) = caller.peer
        && hex(&gr.issuer) != p.peer.node
    {
        return Err(OpError::new(format!(
            "PeerFetch: the grant was issued by node {}, not by the caller",
            short(&gr.issuer)
        )));
    }
    let me = daemon.mesh.node_key().map_err(OpError::new)?.public();
    if gr.subject != *me.as_bytes() {
        return Err(OpError::new(format!(
            "PeerFetch: the grant is for node {}, not this one",
            short(&gr.subject)
        )));
    }
    let t0 = Instant::now();
    let mut report = PeerFetchReport::default();
    let mut status: BTreeMap<StorePath, FetchStatus> = BTreeMap::new();
    let order: Vec<StorePath> = req.items.iter().map(|i| i.path.clone()).collect();
    let finish = |mut report: PeerFetchReport, status: BTreeMap<StorePath, FetchStatus>| {
        report.results = order
            .iter()
            .map(|p| {
                let s = status
                    .get(p)
                    .cloned()
                    .unwrap_or_else(|| FetchStatus::Unreachable("not attempted".into()));
                (p.clone(), s)
            })
            .collect();
        report.micros = u64::try_from(t0.elapsed().as_micros()).unwrap_or(u64::MAX);
        Ok(report.encode())
    };

    // Already here: nothing to fetch.
    let todo: Vec<&ekabuild_wire::peer::FetchItem> = {
        let mut v = Vec::new();
        for i in &req.items {
            if daemon.is_valid(&i.path).map_err(|e| OpError::new(e.msg))? {
                status.insert(i.path.clone(), FetchStatus::Done);
            } else {
                v.push(i);
            }
        }
        v
    };
    if todo.is_empty() {
        return finish(report, status);
    }
    let give_up = |status: &mut BTreeMap<StorePath, FetchStatus>, why: &str| {
        for i in &todo {
            status
                .entry(i.path.clone())
                .or_insert_with(|| FetchStatus::Unreachable(why.to_owned()));
        }
    };

    // The source, under the grant.
    let target = match source_target(&req) {
        Ok(t) => t,
        Err(e) => {
            give_up(&mut status, &e);
            return finish(report, status);
        }
    };
    let mut link = SourceLink {
        connector: daemon.mesh.connector(),
        target,
        grant: req.grant.clone(),
        client: None,
        _conn: None,
    };
    if let Err(e) = link.open().await {
        tracing::info!(
            "cannot fetch from peer {} directly: {e}",
            short(&req.source.node)
        );
        give_up(&mut status, &format!("cannot reach the source: {e}"));
        return finish(report, status);
    }

    // Manifests, checked against what the orchestrator vouched for.
    let paths: Vec<StorePath> = todo.iter().map(|i| i.path.clone()).collect();
    let ms = match link.client.as_mut() {
        Some(c) => c.cas_manifests(&paths).await,
        None => unreachable!("opened above"),
    };
    let ms = match ms {
        Ok(m) => m,
        Err(e) => {
            give_up(&mut status, &format!("the source's manifests: {e}"));
            return finish(report, status);
        }
    };
    report.bytes += ms.iter().map(|m| m.manifest.len() as u64).sum::<u64>();
    let by_path: BTreeMap<&StorePath, &wcas::PathManifestBody> =
        ms.iter().map(|m| (&m.path, m)).collect();
    let mut bodies: Vec<(StorePath, Vec<u8>)> = Vec::new();
    let mut keys: BTreeSet<ObjectKey> = BTreeSet::new();
    for i in &todo {
        let Some(m) = by_path.get(&i.path) else {
            status.insert(
                i.path.clone(),
                FetchStatus::Unreachable("the source has no manifest for it".into()),
            );
            continue;
        };
        match countersigned(daemon, i, &m.manifest) {
            Ok(b) => {
                keys.extend(m.keys.iter().copied());
                bodies.push((i.path.clone(), b));
            }
            Err(why) => {
                status.insert(i.path.clone(), FetchStatus::Rejected(why));
            }
        }
    }

    // Deltas from older versions this store holds (§7, M6c), then the
    // objects still missing, resumably.
    let keys: Vec<ObjectKey> = keys.into_iter().collect();
    let sink: Arc<dyn PackSink> = Arc::new(LocalPacks(Arc::downgrade(daemon)));
    if let Some(c) = link.client.as_mut()
        && c.has_cas_delta()
        && let Ok(missing) = sink.missing(keys.clone()).await
    {
        let ds: Arc<dyn DeltaSink> = Arc::new(crate::peer_delta::Asker(Arc::downgrade(daemon)));
        let r = fetch_deltas(c, &ds, bodies.clone(), missing).await;
        report.bytes += r.bytes + r.request_bytes;
        if r.asked > 0 {
            tracing::debug!(
                "peer fetch from {}: {} deltas asked, {} applied, {} failed ({} bytes)",
                short(&req.source.node),
                r.asked,
                r.applied,
                r.failed,
                r.bytes
            );
        }
    }
    match fetch_resumable(&mut link, &keys, &sink, &ResumeOptions::default()).await {
        Ok(t) => {
            report.bytes += t.bytes + t.key_bytes;
            report.resumes = u64::from(t.resumes);
        }
        Err(e) => {
            give_up(&mut status, &format!("fetching from the source: {e}"));
            return finish(report, status);
        }
    }
    drop(link);

    // Adoption, references first, under this daemon's rule for peers.
    let pk = crate::keys::PublicKeys::from_settings(caller.settings);
    let d = Arc::clone(daemon);
    let roots = Arc::clone(roots);
    let adopted = tokio::task::spawn_blocking(move || {
        let refs: Vec<&[u8]> = bodies.iter().map(|(_, b)| b.as_slice()).collect();
        crate::cas_ops::adopt_pushed(&d, &roots, Some(&pk), &refs)
    })
    .await
    .map_err(|e| OpError::new(format!("internal error: {e}")))?
    .map_err(OpError::new)?;
    let mut done = 0;
    for (p, e) in adopted {
        let st = match e {
            None => {
                done += 1;
                FetchStatus::Done
            }
            Some(e) => FetchStatus::Rejected(e),
        };
        status.insert(p, st);
    }
    tracing::info!(
        "fetched {done} paths directly from peer {}: {} bytes in {:.2} s ({} resumes)",
        short(&req.source.node),
        report.bytes,
        t0.elapsed().as_secs_f64(),
        report.resumes
    );
    finish(report, status)
}

/// Where to dial the source.
fn source_target(req: &PeerFetchRequest) -> Result<PeerTarget, String> {
    Ok(PeerTarget {
        node: EndpointId::from_bytes(&req.source.node)
            .map_err(|e| format!("bad source node id: {e}"))?,
        addrs: req
            .source
            .addrs
            .iter()
            .map(|a| a.parse().map_err(|_| format!("bad source address '{a}'")))
            .collect::<Result<_, _>>()?,
        relay: req
            .source
            .relay
            .as_deref()
            .map(|r| r.parse().map_err(|e| format!("bad relay URL '{r}': {e}")))
            .transpose()?,
    })
}

/// The source's `manifest` of `item`, if it states exactly the fingerprint
/// the orchestrator vouched for, with the orchestrator's signatures added.
fn countersigned(
    d: &Daemon,
    item: &ekabuild_wire::peer::FetchItem,
    manifest: &[u8],
) -> Result<Vec<u8>, String> {
    let shown = d.print(&item.path);
    let mut m = PathManifest::decode(manifest).map_err(|e| format!("bad manifest: {e}"))?;
    let info = ekabuild_subst::cas::trust::statement_info(d.store_dir(), &m)
        .map_err(|e| format!("bad manifest: {e}"))?;
    let same = info.path == item.path
        && info.info.nar_hash == item.nar_hash
        && info.info.nar_size == item.nar_size
        && info.info.references == item.references;
    if !same {
        return Err(format!(
            "the source's '{shown}' is not what the orchestrator vouched for (narHash {}, {} bytes)",
            info.info
                .nar_hash
                .to_string_as(ekabuild_core::HashFormat::Sri, true),
            info.info.nar_size
        ));
    }
    let known: HashSet<(String, Vec<u8>)> = m
        .sigs
        .iter()
        .map(|s| (s.key_name.clone(), s.sig.clone()))
        .collect();
    for s in &item.sigs {
        if !known.contains(&(s.key_name.clone(), s.sig.clone())) {
            m.sigs.insert(ekacas::keys::Signature {
                key_name: s.key_name.clone(),
                sig: s.sig.clone(),
            });
        }
    }
    m.encode()
        .map_err(|e| format!("re-encoding the manifest: {e}"))
}
