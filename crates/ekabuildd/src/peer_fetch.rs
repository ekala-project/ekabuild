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
    CasLink, DeltaSink, PackSink, ResumeOptions, TransferError, fetch_deltas, fetch_resumable,
};
use ekabuild_wire::client::sync::{
    AdoptFail, ResolvedTree, SyncOptions, SyncOutcome, SyncSink, sync_paths,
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
        // Single-round-trip sync: the wanted paths; what is sent is their
        // trees' objects and deltas to their files.
        Op::CasSync => {
            let req = wcas::SyncRequest::decode(body).map_err(op_err)?;
            if req.want.iter().any(|p| !scope.paths.contains(p)) {
                return Err(outside("a path"));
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
    /// The phases of the last [`Self::open`] (§8 step 1 of the sync
    /// proposal): dial (or a stream on a cached connection), handshake,
    /// grant.
    phases: [Duration; 3],
}

impl SourceLink {
    fn new(daemon: &Daemon, target: PeerTarget, grant: SignedGrant) -> Self {
        Self {
            connector: daemon.mesh.connector(),
            target,
            grant,
            client: None,
            _conn: None,
            phases: [Duration::ZERO; 3],
        }
    }

    /// Dial, handshake, present the grant.
    async fn open(&mut self) -> Result<(), String> {
        self.client = None;
        let t = Instant::now();
        let (send, recv, conn) = self
            .connector
            .open(&self.target)
            .await
            .map_err(|e| e.to_string())?;
        self.phases[0] = t.elapsed();
        let t = Instant::now();
        let mut cfg = WorkerClientConfig::new(ekabuild_core::StoreDir::default());
        cfg.version = cfg.version.with_features([
            ekabuild_wire::version::FEATURE_EKABUILD_CAS,
            ekabuild_wire::version::FEATURE_EKABUILD_CAS_STREAM,
            ekabuild_wire::version::FEATURE_EKABUILD_CAS_STREAM_ACK,
            ekabuild_wire::version::FEATURE_EKABUILD_CAS_DELTA,
            ekabuild_wire::version::FEATURE_EKABUILD_PEER,
        ]);
        if sync_offered() {
            cfg.version = cfg
                .version
                .with_features([ekabuild_wire::version::FEATURE_EKABUILD_CAS_SYNC]);
        }
        let mut c = tokio::time::timeout(
            Duration::from_secs(30),
            WorkerClient::handshake(recv, send, cfg),
        )
        .await
        .map_err(|_| "no handshake within 30 s".to_owned())?
        .map_err(|e| e.to_string())?;
        self.phases[1] = t.elapsed();
        if !c.has_cas() || !c.has_peer() {
            return Err("the source does not offer CAS transfers".into());
        }
        let t = Instant::now();
        c.peer_grant(&self.grant).await.map_err(|e| e.to_string())?;
        self.phases[2] = t.elapsed();
        self.client = Some(c);
        self._conn = Some(conn);
        Ok(())
    }

    fn syncs(&self) -> bool {
        self.client.as_ref().is_some_and(|c| c.has_cas_sync())
    }
}

pub(crate) use ekabuild_peer::remote::sync_offered;

fn millis(d: Duration) -> String {
    format!("{:.1} ms", d.as_secs_f64() * 1000.0)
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

/// This store as the receiving side of a `CasSync` (`PeerFetch`): the
/// manifest of each path is checked against what the orchestrator
/// vouched for and countersigned before it is adopted under this daemon's
/// rule for peers, as in the complete sequence.
struct LocalSync {
    d: std::sync::Weak<Daemon>,
    roots: Roots,
    keys: crate::keys::PublicKeys,
    items: Arc<BTreeMap<StorePath, ekabuild_wire::peer::FetchItem>>,
}

impl PackSink for LocalSync {
    fn missing(&self, keys: Vec<ObjectKey>) -> BoxFuture<'static, Result<Vec<ObjectKey>, String>> {
        LocalPacks(self.d.clone()).missing(keys)
    }

    fn commit_pack(&self, pack: Vec<u8>) -> BoxFuture<'static, Result<(), String>> {
        LocalPacks(self.d.clone()).commit_pack(pack)
    }
}

impl SyncSink for LocalSync {
    fn hints(
        &self,
        want: Vec<StorePath>,
    ) -> BoxFuture<'static, Result<ekabuild_wire::cas::Hints, String>> {
        let d = self.d.clone();
        Box::pin(async move {
            crate::cas_ops::with_daemon(&d, move |d| crate::cas_sync::hints(d, &want)).await
        })
    }

    fn resolve(
        &self,
        path: StorePath,
        manifest: Vec<u8>,
    ) -> BoxFuture<'static, Result<ResolvedTree, String>> {
        let d = self.d.clone();
        Box::pin(async move {
            crate::cas_ops::with_daemon(&d, move |d| crate::cas_sync::resolve(d, &path, &manifest))
                .await
        })
    }

    fn apply_delta(
        &self,
        want: wcas::DeltaWant,
        record: Vec<u8>,
    ) -> BoxFuture<'static, Result<(), String>> {
        crate::peer_delta::Asker::apply_to(&self.d, want, record)
    }

    fn adopt(
        &self,
        path: StorePath,
        manifest: Vec<u8>,
    ) -> BoxFuture<'static, Result<(), AdoptFail>> {
        let d = self.d.clone();
        let (roots, keys, items) = (
            Arc::clone(&self.roots),
            self.keys.clone(),
            Arc::clone(&self.items),
        );
        Box::pin(async move {
            let r = crate::cas_ops::with_daemon(&d, move |d| {
                let Some(item) = items.get(&path) else {
                    return Ok(Err(format!("'{}' was not asked for", d.print(&path))));
                };
                let b = match countersigned(d, item, &manifest) {
                    Ok(b) => b,
                    Err(why) => return Ok(Err(why)),
                };
                Ok(
                    match crate::cas_ops::adopt_pushed(d, &roots, Some(&keys), &[&b]) {
                        Ok(mut v) => match v.pop() {
                            Some((_, None)) => Ok(()),
                            Some((_, Some(e))) => Err(e),
                            None => Err("nothing adopted".into()),
                        },
                        Err(e) => Err(e),
                    },
                )
            })
            .await;
            match r {
                Ok(Ok(())) => Ok(()),
                Ok(Err(e)) => Err(AdoptFail::Refused(e)),
                Err(e) => Err(AdoptFail::Abort(e)),
            }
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
    let mut link = SourceLink::new(daemon, target.clone(), req.grant.clone());
    // With `ekabuild-cas-sync-1`, a second session for repairs is opened
    // and handshaked alongside the first, before it is known to be needed
    // (§3.3 step 2).
    let mut repair = SourceLink::new(daemon, target, req.grant.clone());
    let t_open = Instant::now();
    let (opened, repair_open) = if sync_offered() {
        let (a, b) = tokio::join!(link.open(), repair.open());
        (a, b.is_ok())
    } else {
        (link.open().await, false)
    };
    if let Err(e) = opened {
        tracing::info!(
            "cannot fetch from peer {} directly: {e}",
            short(&req.source.node)
        );
        give_up(&mut status, &format!("cannot reach the source: {e}"));
        return finish(report, status);
    }
    let open_time = t_open.elapsed();
    let paths: Vec<StorePath> = todo.iter().map(|i| i.path.clone()).collect();
    if link.syncs() {
        let sink: Arc<dyn SyncSink> = Arc::new(LocalSync {
            d: Arc::downgrade(daemon),
            roots: Arc::clone(roots),
            keys: crate::keys::PublicKeys::from_settings(caller.settings),
            items: Arc::new(
                todo.iter()
                    .map(|i| (i.path.clone(), (*i).clone()))
                    .collect(),
            ),
        });
        let rep_link = (repair_open && repair.syncs()).then_some(&mut repair);
        let res = sync_paths(&mut link, rep_link, &paths, &sink, &SyncOptions::default()).await;
        match res {
            Ok(r) => {
                report.bytes += r.bytes + r.request_bytes;
                report.resumes = u64::from(r.resumes);
                for (p, o) in &r.outcomes {
                    let st = match o {
                        SyncOutcome::Adopted => FetchStatus::Done,
                        SyncOutcome::Unavailable => {
                            FetchStatus::Unreachable("the source has no manifest for it".into())
                        }
                        SyncOutcome::Refused(e) => FetchStatus::Rejected(e.clone()),
                        SyncOutcome::Failed(e) => {
                            FetchStatus::Unreachable(format!("fetching from the source: {e}"))
                        }
                    };
                    status.insert(p.clone(), st);
                }
                tracing::info!(
                    "fetched {} paths directly from peer {} by sync: {} bytes in {:.2} s \
                     ({} resumes; dial {}, handshake {}, grant {}, both sessions {}; first entry {}, \
                     stream {}, repairs {} ({} paths), adoption {}; {} based, {} deltas)",
                    r.adopted(),
                    short(&req.source.node),
                    report.bytes,
                    t0.elapsed().as_secs_f64(),
                    report.resumes,
                    millis(link.phases[0]),
                    millis(link.phases[1]),
                    millis(link.phases[2]),
                    millis(open_time),
                    r.first_entry.map_or_else(|| "-".to_owned(), millis),
                    millis(r.stream),
                    millis(r.repair),
                    r.repaired_paths,
                    millis(r.adopt),
                    r.based,
                    r.deltas_applied
                );
                return finish(report, status);
            }
            Err(TransferError::Remote(e)) => {
                tracing::info!(
                    "peer {} refused CasSync ({e}); using the complete sequence",
                    short(&req.source.node)
                );
            }
            Err(e) => {
                give_up(&mut status, &format!("fetching from the source: {e}"));
                return finish(report, status);
            }
        }
    }
    drop(repair);
    // A sync that broke the session (or gave up on it) leaves it unusable.
    if link.client.as_ref().is_none_or(|c| c.is_broken())
        && let Err(e) = link.reconnect().await
    {
        give_up(&mut status, &format!("cannot reach the source: {e}"));
        return finish(report, status);
    }
    let t_neg = Instant::now();

    // Manifests, checked against what the orchestrator vouched for.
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
    let t_manifests = t_neg.elapsed();
    let t_deltas = Instant::now();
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
    let t_deltas = t_deltas.elapsed();
    let t_data = Instant::now();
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
    let phases = link.phases;
    drop(link);
    let t_data = t_data.elapsed();
    let t_adopt = Instant::now();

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
        "fetched {done} paths directly from peer {}: {} bytes in {:.2} s ({} resumes; \
         dial {}, handshake {}, grant {}; manifests {}, deltas {}, data {}, adoption {})",
        short(&req.source.node),
        report.bytes,
        t0.elapsed().as_secs_f64(),
        report.resumes,
        millis(phases[0]),
        millis(phases[1]),
        millis(phases[2]),
        millis(t_manifests),
        millis(t_deltas),
        millis(t_data),
        millis(t_adopt.elapsed())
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
