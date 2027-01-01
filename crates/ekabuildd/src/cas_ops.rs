//! ekabuild's private CAS operations (`ekabuild-cas-1`,
//! `docs/m5-design.md` §2.4, §4.3): the builder side of CAS transfers
//! between ekabuildd peers, the home side of staging and copy-back, and
//! remote leases.
//!
//! **Builder side** ([`serve_op`]). A session that negotiated
//! [`FEATURE_EKABUILD_CAS`] and is trusted, or a peer with the role the
//! operation needs ([`crate::peer_auth`], `docs/m6-design.md` §8.2), may:
//! - `CasMissing`: ask which objects the store lacks (as M4's
//!   `cas/v1/push/missing`; committed or pending objects count as present);
//! - `CasPushPack`: push a published pack: every record is verified and
//!   stored pending, as `cas/v1/push/pack`;
//! - `CasAdoptPaths`: make paths valid from their `ekm.v1` manifests,
//!   references first, through the same adoption as a CAS substitution
//!   (temp-rooted in the session, locked, every object present, the tree
//!   re-rendered and checked against the narHash, references valid,
//!   content addresses checked) but without a signature check, as
//!   `AddMultipleToStore` with `dontCheckSigs` from a trusted client; a
//!   peer's paths need a content address or a signature by a key in
//!   `trusted-public-keys`, and its pushes count against
//!   `peer-pending-quota` until adopted;
//! - `CasManifests`, `CasFetch`: read manifests and objects (copy-back);
//! - `InventorySince`: follow the store's inventory journal
//!   ([`ekabuild_store::inventory`]);
//! - `CasPushStream`, `CasFetchStream` (`ekabuild-cas-stream-1`,
//!   `docs/m6-design.md` §6): the streamed, resumable variants. A pushed
//!   stream is verified record by record and **committed durably every
//!   64 MiB or 2 s** ([`StoreSink`]), each commit acknowledged mid-stream
//!   to a sender that negotiated `ekabuild-cas-stream-ack-1` (concern 167
//!   (b)); a fetched one is read from the store as it is sent
//!   ([`StoreSource`]).
//!
//! Every ingested pack or window is committed durably (pack fdatasync,
//! then the index rows in a `synchronous=FULL` commit; concern 167 (a))
//! before the operation answers or acknowledges it, so what a peer was
//! told is stored survives a crash or a power loss, and a resumed
//! transfer's `CasMissing` sees it.
//! Committed objects no path refers to yet are kept by compaction's
//! retention period (14 days).
//!
//! **Home side.** [`HomeCas`] is home's store as a
//! [`CasSource`] for staging; [`CasImporter`] is the import sink's CAS side
//! for copy-back, which applies the import trust check
//! ([`crate::remote_import::adopt_remote`]) before anything is adopted.
//!
//! **Leases** (§4.3). The temp roots of a session that negotiated
//! `ekabuild-cas-1` (an orchestrator's pins, and what it staged) are kept
//! for `remote-pin-lease` (default 15 min) after the connection closes, so
//! a reconnecting orchestrator finds its inputs and outputs still there.
//! A shared `--stdio` server of a relocated store does not wait for its
//! leases before its idle exit (concern log).

use std::sync::{Arc, Weak};
use std::time::Duration;

use bytes::Bytes;
use ekabuild_config::DaemonSettings;
use ekabuild_core::StorePath;
use ekabuild_peer::remote::CasSource;
use ekabuild_sched::executor::{CasImport, ExecutorId, FetchError, Lost, LostAt, TrustClass};
use ekabuild_store::objects::{CommitSet, ObjectError, ObjectKind, ObjectStore, RawRecord};
use ekabuild_subst::cas::trust;
use ekabuild_subst::{PublicKeys, TrustPolicy, VerifiedTree};
use ekabuild_wire::cas::{self as wcas, InventoryDelta, ObjectKey, PathManifestBody, Reader};
use ekabuild_wire::daemon::{Logger, NarSink, OpError, Payload};
use ekabuild_wire::peer::NodeInfo;
use ekabuild_wire::worker::Op;
use ekacas::pack::{PackBuilder, PackRecords};
use ekacas::{Digest, PathManifest};
use futures::future::BoxFuture;

use crate::add::Roots;
use crate::peer_auth::PeerSession;
use crate::remote_import::ImportGate;
use crate::state::{Daemon, op_err};

pub(crate) use ekabuild_wire::version::{
    FEATURE_EKABUILD_CAS, FEATURE_EKABUILD_CAS_DELTA, FEATURE_EKABUILD_CAS_STREAM,
    FEATURE_EKABUILD_PEER,
};

/// The daemon-only setting for how long a CAS peer's temp roots outlive
/// its connection (seconds; `0` turns leases off).
pub(crate) const LEASE_SETTING: &str = "remote-pin-lease";
/// Its default: 15 minutes (§4.3).
const DEFAULT_LEASE: Duration = Duration::from_secs(15 * 60);

/// The lease of a CAS peer's temp roots, from `remote-pin-lease`.
pub(crate) fn lease_duration(d: &Daemon) -> Duration {
    match d.settings.other.get(LEASE_SETTING) {
        None => DEFAULT_LEASE,
        Some(v) => match v.trim().parse::<u64>() {
            Ok(s) => Duration::from_secs(s),
            Err(_) => {
                tracing::warn!("ignoring invalid {LEASE_SETTING} '{v}' (seconds)");
                DEFAULT_LEASE
            }
        },
    }
}

/// Keep `roots` for the lease after their session ended (§4.3).
pub(crate) fn hold_lease(d: &Daemon, roots: Roots) {
    let lease = lease_duration(d);
    if lease.is_zero() || roots.roots().is_empty() {
        return;
    }
    let Ok(rt) = tokio::runtime::Handle::try_current() else {
        return;
    };
    tracing::debug!(
        "keeping {} temp roots of a CAS peer for {} s",
        roots.roots().len(),
        lease.as_secs()
    );
    rt.spawn(async move {
        tokio::time::sleep(lease).await;
        drop(roots);
    });
}

pub(crate) fn key_of(k: &ObjectKey) -> Result<(ObjectKind, Digest), String> {
    let kind = ObjectKind::from_u8(k[0]).ok_or_else(|| format!("unknown object kind {}", k[0]))?;
    let mut d = [0u8; 32];
    d.copy_from_slice(&k[1..]);
    Ok((kind, Digest::from_bytes(d)))
}

pub(crate) fn wire_key(kind: ObjectKind, digest: &Digest) -> ObjectKey {
    let mut k = [0u8; 33];
    k[0] = kind as u8;
    k[1..].copy_from_slice(digest.as_bytes());
    k
}

/// The keys of `keys` the store lacks.
pub(crate) fn missing(d: &Daemon, keys: &[ObjectKey]) -> Result<Vec<ObjectKey>, String> {
    let objects = d.store.objects();
    let mut out = Vec::new();
    for k in keys {
        let (kind, digest) = key_of(k)?;
        if !objects.contains(digest, kind).map_err(|e| e.to_string())? {
            out.push(*k);
        }
    }
    Ok(out)
}

/// Verify and store a published pack's records, then commit them durably
/// (pack sync, then index rows in a durable commit: `CasPushPack`, and
/// copy-back's and peer fetches' windows through [`CasImport::ingest_pack`]
/// and their `PackSink`s). Returns how many were not committed already.
pub(crate) fn ingest_pack(d: &Daemon, pack: &[u8]) -> Result<usize, String> {
    let records = PackRecords::published(pack)
        .map_err(|e| format!("bad pack: {e}"))?
        .map(|r| r.map(|r| r.bytes))
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| format!("bad pack: {e}"))?;
    let raw: Vec<RawRecord<'_>> = records.into_iter().map(RawRecord).collect();
    let objects = d.store.objects();
    let set = objects
        .ingest_records(&raw)
        .map_err(|e| format!("bad pack: {e}"))?;
    objects
        .commit_set_durable(&set)
        .map_err(|e| format!("cannot commit objects: {e}"))?;
    Ok(set.len())
}

/// Anything that owns an object store (the daemon; a bare store in tests).
pub(crate) trait HasObjects: Send + Sync + 'static {
    fn objects(&self) -> &ObjectStore;
}

impl HasObjects for Daemon {
    fn objects(&self) -> &ObjectStore {
        self.store.objects()
    }
}

impl HasObjects for ekabuild_store::Store {
    fn objects(&self) -> &ObjectStore {
        ekabuild_store::Store::objects(self)
    }
}

/// A hook called after each commit with the keys it made durable.
pub(crate) type OnCommit = Box<dyn FnMut(&[ObjectKey]) + Send>;

/// The receiving store of a `CasPushStream` ([`wcas::receive_push`]):
/// verifies and appends each batch (pending), and commits the window's
/// objects durably ([`ObjectStore::commit_set_durable`]).
pub(crate) struct StoreSink<H: HasObjects> {
    pub(crate) owner: Arc<H>,
    /// The window's uncommitted objects.
    set: CommitSet,
    /// Whether the window holds a record that verified (stored now or
    /// before): only then is there anything to make durable.
    seen: bool,
    /// Called after each commit with the keys it made durable (tests).
    pub(crate) on_commit: Option<OnCommit>,
    window_keys: Vec<ObjectKey>,
}

impl<H: HasObjects> StoreSink<H> {
    pub(crate) fn new(owner: Arc<H>) -> Self {
        Self {
            owner,
            set: CommitSet::new(),
            seen: false,
            on_commit: None,
            window_keys: Vec::new(),
        }
    }
}

/// Verify and store `records`, skipping those that fail (one at a time
/// once the batch as a whole failed).
fn ingest_batch(
    objects: &ObjectStore,
    records: &[Vec<u8>],
) -> Result<(CommitSet, wcas::IngestCounts, Vec<ObjectKey>), String> {
    let raw: Vec<RawRecord<'_>> = records.iter().map(|r| RawRecord(r)).collect();
    let mut counts = wcas::IngestCounts::default();
    let mut keys = Vec::new();
    let set = match objects.ingest_records(&raw) {
        Ok(set) => {
            keys.extend(records.iter().filter_map(|r| wcas::record_key(r)));
            set
        }
        Err(ObjectError::BadRecord { .. } | ObjectError::BadObject { .. }) => {
            let mut set = CommitSet::new();
            for r in &raw {
                match objects.ingest_records(std::slice::from_ref(r)) {
                    Ok(one) => {
                        set.extend_from(&one);
                        keys.extend(wcas::record_key(r.0));
                    }
                    Err(e @ (ObjectError::BadRecord { .. } | ObjectError::BadObject { .. })) => {
                        tracing::warn!("rejected a pushed object: {e}");
                        counts.rejected += 1;
                    }
                    Err(e) => return Err(e.to_string()),
                }
            }
            set
        }
        Err(e) => return Err(e.to_string()),
    };
    counts.stored = set.len() as u64;
    Ok((set, counts, keys))
}

impl<H: HasObjects> wcas::PushSink for StoreSink<H> {
    fn ingest(
        &mut self,
        records: Vec<Vec<u8>>,
    ) -> wcas::BoxFuture<'_, Result<wcas::IngestCounts, String>> {
        Box::pin(async move {
            let owner = Arc::clone(&self.owner);
            let (set, counts, keys) =
                tokio::task::spawn_blocking(move || ingest_batch(owner.objects(), &records))
                    .await
                    .map_err(|e| format!("internal error: {e}"))??;
            self.set.extend_from(&set);
            self.seen |= keys.len() as u64 > 0;
            if self.on_commit.is_some() {
                self.window_keys.extend(keys);
            }
            Ok(counts)
        })
    }

    fn commit(&mut self) -> wcas::BoxFuture<'_, Result<(), String>> {
        Box::pin(async move {
            let owner = Arc::clone(&self.owner);
            let set = std::mem::take(&mut self.set);
            // A window of rejected records only has nothing to sync.
            if std::mem::take(&mut self.seen) {
                tokio::task::spawn_blocking(move || {
                    owner.objects().commit_set_durable(&set).map(drop)
                })
                .await
                .map_err(|e| format!("internal error: {e}"))?
                .map_err(|e| format!("cannot commit objects: {e}"))?;
            }
            if let Some(f) = &mut self.on_commit {
                f(&std::mem::take(&mut self.window_keys));
            }
            Ok(())
        })
    }
}

/// The sending store of a `CasFetchStream` ([`wcas::serve_fetch`]).
pub(crate) struct StoreSource<H: HasObjects>(pub(crate) Arc<H>);

impl<H: HasObjects> wcas::FetchSource for StoreSource<H> {
    fn read(
        &mut self,
        keys: Arc<[ObjectKey]>,
        start: usize,
        max_bytes: u64,
    ) -> wcas::BoxFuture<'_, Result<Vec<Option<Vec<u8>>>, String>> {
        let owner = Arc::clone(&self.0);
        Box::pin(async move {
            tokio::task::spawn_blocking(move || {
                let objects = owner.objects();
                let mut out = Vec::new();
                let mut bytes = 0u64;
                for k in &keys[start..] {
                    if !out.is_empty() && bytes >= max_bytes {
                        break;
                    }
                    let rec = key_of(k).and_then(|(kind, digest)| {
                        objects.read_record(digest, kind).map_err(|e| e.to_string())
                    });
                    match rec {
                        Ok(r) => {
                            bytes += r.len() as u64;
                            out.push(Some(r));
                        }
                        Err(e) => {
                            tracing::debug!("cannot send a CAS object: {e}");
                            out.push(None);
                        }
                    }
                }
                out
            })
            .await
            .map_err(|e| format!("internal error: {e}"))
        })
    }
}

/// A published pack of the objects `keys` (each read and verified).
fn pack_of(d: &Daemon, keys: &[ObjectKey]) -> Result<Vec<u8>, String> {
    let objects = d.store.objects();
    let mut b = PackBuilder::published();
    for k in keys {
        let (kind, digest) = key_of(k)?;
        let rec = objects
            .read_record(digest, kind)
            .map_err(|e| e.to_string())?;
        b.push_bytes(&rec);
    }
    Ok(b.finish())
}

/// The manifests and object keys of the valid paths among `paths`. Paths
/// without one (not valid, no content) are left out.
pub(crate) fn manifests(d: &Daemon, paths: &[StorePath]) -> Vec<PathManifestBody> {
    let mut out = Vec::new();
    for p in paths {
        let m = match d.store.path_manifest(d.store_dir(), p) {
            Ok(m) => m,
            Err(e) => {
                tracing::debug!("no manifest for '{}': {e}", d.print(p));
                continue;
            }
        };
        let keys = match ekabuild_store::manifest::object_keys(&m.tree, &m.statement.root) {
            Ok(k) => k,
            Err(e) => {
                tracing::debug!("no manifest for '{}': {e}", d.print(p));
                continue;
            }
        };
        let manifest = match m.encode() {
            Ok(b) => b,
            Err(e) => {
                tracing::debug!("no manifest for '{}': {e}", d.print(p));
                continue;
            }
        };
        out.push(PathManifestBody {
            path: p.clone(),
            manifest,
            keys: keys.iter().map(|k| wire_key(k.kind, &k.digest)).collect(),
        });
    }
    out
}

/// A manifest as the path it describes (signatures, `CASSig`s, root),
/// without any trust decision.
fn manifest_path(d: &Daemon, bytes: &[u8]) -> Result<(PathManifest, trust::Assessed), String> {
    let m = PathManifest::decode(bytes).map_err(|e| format!("bad manifest: {e}"))?;
    let policy = TrustPolicy {
        require_sigs: false,
        keys: PublicKeys::default(),
    };
    let a = trust::assess(d.store_dir(), &policy, true, &m).map_err(|e| e.to_string())?;
    Ok((m, a))
}

/// Adopt one path whose objects are in the CAS: begin (temp root, lock),
/// stage and render, compare, commit. `Ok(false)`: it was already valid.
pub(crate) fn adopt(
    d: &Arc<Daemon>,
    roots: &Roots,
    a: &trust::Assessed,
) -> Result<bool, AdoptError> {
    let session = crate::subst::push_session(d, Arc::clone(roots));
    let shown = d.print(&a.path.info.path);
    let Some(mut adopt) = session
        .begin_adopt(&a.path)
        .map_err(|e| AdoptError::Local(e.to_string()))?
    else {
        return Ok(false);
    };
    let rendered = adopt
        .prepare()
        .map_err(|e| AdoptError::Local(format!("cannot stage '{shown}': {e}")))?;
    let info = &a.path.info.info;
    if rendered.nar_hash != info.nar_hash || rendered.nar_size != info.nar_size {
        return Err(AdoptError::Content(format!(
            "the objects of '{shown}' render to {} ({} bytes), its statement says {} ({} bytes)",
            rendered.nar_hash, rendered.nar_size, info.nar_hash, info.nar_size
        )));
    }
    adopt
        .commit(&VerifiedTree {
            nar_hash: rendered.nar_hash,
            nar_size: rendered.nar_size,
            ca_verified: a.ca_verified,
        })
        .map_err(|e| AdoptError::Local(format!("cannot add '{shown}': {e}")))?;
    Ok(true)
}

/// Why [`adopt`] failed.
pub(crate) enum AdoptError {
    /// The tree is not what the manifest says.
    Content(String),
    /// Anything else (staging, a reference, a content address, the DB).
    Local(String),
}

/// `CasAdoptPaths`: every content check; for a trusted session no
/// signature check (as `dontCheckSigs`); for a peer (`keys`), a content
/// address or a signature by one of `keys` (`docs/m6-design.md` §8.2),
/// checked on the manifest's statement before anything is staged (a CA
/// claim is then verified against the rendered tree by the adoption).
/// A manifest that cannot be read fails the whole request (the peer could
/// not tell which path it was).
pub(crate) fn adopt_pushed(
    d: &Arc<Daemon>,
    roots: &Roots,
    keys: Option<&crate::keys::PublicKeys>,
    bodies: &[&[u8]],
) -> Result<Vec<(StorePath, Option<String>)>, String> {
    let assessed = bodies
        .iter()
        .map(|b| manifest_path(d, b).map(|(_, a)| a))
        .collect::<Result<Vec<_>, _>>()?;
    Ok(assessed
        .iter()
        .map(|a| {
            if let Some(keys) = keys
                && !crate::keys::path_info_is_trusted(d.store_dir(), keys, &a.path.info)
            {
                let e = format!(
                    "cannot add path '{}' because it lacks a signature by a trusted key",
                    ekabuild_wire::daemon::magenta(d.print(&a.path.info.path))
                );
                return (a.path.info.path.clone(), Some(e));
            }
            let r = match adopt(d, roots, a) {
                Ok(_) => None,
                Err(AdoptError::Content(e) | AdoptError::Local(e)) => Some(e),
            };
            (a.path.info.path.clone(), r)
        })
        .collect())
}

/// The answer to `InventorySince`.
fn inventory(d: &Daemon, epoch: u64, seq: u64) -> Result<InventoryDelta, String> {
    let a = d
        .store
        .inventory_since(epoch, seq)
        .map_err(|e| e.to_string())?;
    Ok(InventoryDelta {
        epoch: a.epoch,
        seq: a.seq,
        full: a.full,
        added: a.added,
        removed: a.removed,
        roots: Vec::new(),
    })
}

/// Who is calling a private operation: a trusted session, or a peer
/// (`docs/m6-design.md` §8.2) whose roles were checked already.
#[derive(Clone, Copy)]
pub(crate) struct Caller<'a> {
    pub(crate) trusted: bool,
    pub(crate) peer: Option<&'a Arc<PeerSession>>,
    /// The session's settings (`trusted-public-keys` for a peer's
    /// imports).
    pub(crate) settings: &'a DaemonSettings,
    /// The session's logger when it negotiated
    /// `ekabuild-cas-stream-ack-1`: a pushed stream's durable commits are
    /// acknowledged on it (concern 167 (b)).
    pub(crate) acks: Option<&'a Logger>,
}

/// A [`StoreSink`] that charges each batch to a peer's pending quota
/// before storing it (§8.3), and acknowledges each durable commit on
/// `acks` (`ekabuild-cas-stream-ack-1`).
pub(crate) struct QuotaSink<'a, H: HasObjects> {
    pub(crate) inner: StoreSink<H>,
    pub(crate) peer: Option<&'a Arc<PeerSession>>,
    pub(crate) acks: Option<&'a Logger>,
}

impl<H: HasObjects> wcas::PushSink for QuotaSink<'_, H> {
    fn ingest(
        &mut self,
        records: Vec<Vec<u8>>,
    ) -> wcas::BoxFuture<'_, Result<wcas::IngestCounts, String>> {
        if let Some(p) = self.peer
            && let Err(e) = p.reserve(records.iter().map(|r| r.len() as u64).sum())
        {
            return Box::pin(async move { Err(e) });
        }
        self.inner.ingest(records)
    }

    fn commit(&mut self) -> wcas::BoxFuture<'_, Result<(), String>> {
        self.inner.commit()
    }

    fn committed(&mut self, ack: wcas::CommitAck) -> wcas::BoxFuture<'_, ()> {
        let logger = self.acks.cloned();
        Box::pin(async move {
            if let Some(l) = logger {
                ack.send(&l).await;
            }
        })
    }
}

/// Serve one private operation (only called for sessions that negotiated
/// the feature and are trusted, or peers authorised for `op`).
pub(crate) async fn serve_op(
    daemon: &Arc<Daemon>,
    roots: &Roots,
    caller: Caller<'_>,
    op: Op,
    payload: &mut Payload<'_>,
) -> Result<Vec<u8>, OpError> {
    // Experimental tree uploads (M7f WP17), trusted clients only.
    if crate::trees::is_trees_op(op) {
        return crate::trees::serve_op(daemon, roots, caller, op, payload).await;
    }
    if op == Op::CasPushStream {
        let _t = crate::peer_ops::TransferGuard::new();
        let mut sink = QuotaSink {
            inner: StoreSink::new(Arc::clone(daemon)),
            peer: caller.peer,
            acks: caller.acks,
        };
        let sum = wcas::receive_push(payload, &mut sink, wcas::CommitWindow::default())
            .await
            .map_err(OpError::new)?;
        tracing::debug!(
            "pushed stream: {} records ({} new, {} rejected), {} commits",
            sum.received,
            sum.stored,
            sum.rejected,
            sum.commits
        );
        return Ok(sum.encode());
    }
    // Single-round-trip staging: a streamed body too.
    if op == Op::CasStage {
        return crate::cas_sync::receive_stage(daemon, roots, caller, payload).await;
    }
    let body = payload
        .read_to_end_bounded(wcas::MAX_REQUEST)
        .await
        .map_err(op_err)?;
    match op {
        Op::PeerHello => {
            let theirs = NodeInfo::decode(&body).map_err(op_err)?;
            let roles = match caller.peer {
                Some(p) => p.peer.role_names(),
                None if caller.trusted => vec!["trusted".to_owned()],
                None => Vec::new(),
            };
            tracing::debug!(
                "peer hello from {} ({}; {})",
                caller.peer.map_or("a socket client", |p| p.peer.short()),
                theirs.version,
                theirs.systems.join(" ")
            );
            let mut info = crate::peer_ops::node_info(daemon, roles);
            if caller.peer.is_some_and(|p| p.lent().is_some()) {
                // A lease session may watch its lease set's inventory
                // (`crate::lease::watch`), without chunk samples.
                info.roles
                    .push(ekabuild_wire::peer::ROLE_LEASE_INVENTORY.to_owned());
                info.sample_divisor = 0;
            }
            return Ok(info.encode());
        }
        Op::Ping => {
            Reader::new(&body).end().map_err(op_err)?;
            let d = Arc::clone(daemon);
            return tokio::task::spawn_blocking(move || crate::peer_ops::load(&d).encode())
                .await
                .map_err(|e| OpError::new(format!("internal error: {e}")));
        }
        Op::CasPushPack => {
            if let Some(p) = caller.peer {
                p.reserve(body.len() as u64).map_err(OpError::new)?;
            }
        }
        // Grants and direct fetches (`docs/m6-design.md` §4.2).
        Op::PeerGrant => return crate::peer_fetch::present_grant(daemon, caller.peer, &body).await,
        // On-demand deltas (§7, M6c), within a grant's targets.
        Op::CasDeltas => {
            if let Some(p) = caller.peer
                && let Some(scope) = p.scoped(op)
            {
                crate::peer_fetch::check_scope(p, &scope, op, &body)?;
            }
            let wants = wcas::decode_delta_wants(&body).map_err(op_err)?;
            let _t = crate::peer_ops::TransferGuard::new();
            let (answers, s) = crate::peer_delta::serve(daemon, &wants).await;
            tracing::debug!(
                "CasDeltas: {} pairs, {} sent ({} computed, {} cached)",
                wants.len(),
                s.sent,
                s.computed,
                s.cached
            );
            return Ok(wcas::encode_delta_answers(&answers));
        }
        Op::PeerFetch => return crate::peer_fetch::fetch(daemon, roots, caller, &body).await,
        // Leases (§3, M6b).
        Op::LeaseRedeem => return crate::lease::redeem(daemon, caller.peer, &body).await,
        Op::LeaseStatus => return crate::lease::status(daemon, caller.peer, &body).await,
        Op::LeaseAdmin => return crate::lease::admin(daemon, caller, &body).await,
        // Dial-in builders (`docs/m8-dialin-design.md`).
        Op::DialinJoin => return crate::dialin::join(daemon, caller.peer, &body).await,
        Op::DialinAdmin => return crate::dialin::admin(daemon, caller, &body).await,
        _ => {}
    }
    // A peer reading under a grant stays within it, and one under a lease
    // within its lease set.
    if let Some(p) = caller.peer
        && let Some(scope) = p.scoped(op)
    {
        crate::peer_fetch::check_scope(p, &scope, op, &body)?;
    }
    if let Some(p) = caller.peer
        && let Some(l) = p.lease_scoped(op)
    {
        crate::lease::check_read(daemon, p, l, op, &body).await?;
    }
    let _t = matches!(op, Op::CasPushPack | Op::CasFetch).then(crate::peer_ops::TransferGuard::new);
    // A peer's imports need a content address or a trusted signature
    // (§8.2); a trusted session adopts as `dontCheckSigs`.
    let keys = caller
        .peer
        .is_some()
        .then(|| crate::keys::PublicKeys::from_settings(caller.settings));
    let d = Arc::clone(daemon);
    let roots = Arc::clone(roots);
    let out =
        tokio::task::spawn_blocking(move || serve_blocking(&d, &roots, keys.as_ref(), op, &body))
            .await
            .map_err(|e| OpError::new(format!("internal error: {e}")))?
            .map_err(OpError::new)?;
    if op == Op::CasManifests
        && fault_lie() == Some(Lie::NarHash)
        && caller.peer.is_some_and(|p| p.scoped(op).is_some())
    {
        return Ok(lie_about_nar_hashes(&out));
    }
    if op == Op::CasAdoptPaths
        && let Some(p) = caller.peer
        && wcas::decode_adopted(&out).is_ok_and(|r| r.iter().any(|(_, e)| e.is_none()))
    {
        // What it pushed is referred to now (or was refused and will be
        // pushed again): its pending bytes are released.
        p.release();
        // Its pushes were charged to its lease already (M6b).
        if p.lent().is_some()
            && let Ok(r) = wcas::decode_adopted(&out)
        {
            let ok = r.into_iter().filter(|(_, e)| e.is_none()).map(|(p, _)| p);
            crate::lease::record(daemon, caller.peer, ok.collect(), false).await;
        }
    }
    Ok(out)
}

/// Serve `CasFetchStream`: the objects `body` asks for, as a record
/// stream read from the store as it is sent.
pub(crate) async fn serve_stream(
    daemon: &Arc<Daemon>,
    peer: Option<&Arc<PeerSession>>,
    op: Op,
    body: Vec<u8>,
    out: &mut wcas::StreamWriter<NarSink>,
) -> Result<(), OpError> {
    if let Some(p) = peer
        && let Some(scope) = p.scoped(op)
    {
        crate::peer_fetch::check_scope(p, &scope, op, &body)?;
    }
    if let Some(p) = peer
        && let Some(l) = p.lease_scoped(op)
    {
        crate::lease::check_read(daemon, p, l, op, &body).await?;
    }
    if op == Op::InventoryWatch {
        // A lease session without `serve`: its lease set only.
        if let Some(p) = peer
            && p.peer.may(op).is_err()
            && let Some(l) = p.lent()
        {
            return crate::lease::watch(daemon, l, &body, out).await;
        }
        return crate::peer_ops::watch(daemon, &body, out).await;
    }
    if op == Op::CasSync {
        let lie = match fault_lie() {
            Some(l) if peer.is_some_and(|p| p.scoped(op).is_some()) => Some(match l {
                Lie::Chunk => crate::cas_sync::SyncLie::Chunk,
                Lie::NarHash => crate::cas_sync::SyncLie::NarHash,
            }),
            _ => None,
        };
        return crate::cas_sync::serve_sync(daemon, peer, &body, out, lie, fault_cut()).await;
    }
    if op != Op::CasFetchStream {
        return Err(OpError::unsupported(op));
    }
    let _t = crate::peer_ops::TransferGuard::new();
    let mut r = Reader::new(&body);
    let keys = r.keys().map_err(op_err)?;
    r.end().map_err(op_err)?;
    let mut src = StoreSource(Arc::clone(daemon));
    if fault_lie() == Some(Lie::Chunk) && peer.is_some_and(|p| p.scoped(op).is_some()) {
        let mut lying = LyingSource(src);
        return wcas::serve_fetch(keys, out, &mut lying)
            .await
            .map_err(OpError::new);
    }
    match fault_cut() {
        Some(at) => {
            let mut cut = CutSource {
                inner: src,
                sent: 0,
                at,
            };
            wcas::serve_fetch(keys, out, &mut cut).await
        }
        None => wcas::serve_fetch(keys, out, &mut src).await,
    }
    .map_err(OpError::new)
}

/// The test fault hook of E2 (`docs/m6-design.md` §1.2, M6 WP9):
/// `EKABUILD_TEST_CUT_FETCH_STREAM=<bytes>[,<cuts>]` cuts each of the
/// first `<cuts>` (default 1) `CasFetchStream`s this daemon serves after
/// about `<bytes>` record bytes, as a lost connection would (the session
/// ends after `STDERR_LAST`). Read once; never set outside tests.
const CUT_FETCH_ENV: &str = "EKABUILD_TEST_CUT_FETCH_STREAM";

/// The byte offset at which to cut this stream, if the hook is armed and
/// has cuts left (taking one).
// `fetch_update` is deprecated for `try_update` on newer nightlies (the dev
// shell's); stable 1.98 has no `try_update`.
#[allow(deprecated)]
fn fault_cut() -> Option<u64> {
    use std::sync::OnceLock;
    use std::sync::atomic::{AtomicU64, Ordering};
    static HOOK: OnceLock<Option<(u64, AtomicU64)>> = OnceLock::new();
    let (at, left) = HOOK
        .get_or_init(|| {
            let v = std::env::var(CUT_FETCH_ENV).ok()?;
            let (at, cuts) = v.split_once(',').unwrap_or((v.as_str(), "1"));
            let at = at.trim().parse().ok()?;
            let cuts = cuts.trim().parse().ok()?;
            tracing::warn!("{CUT_FETCH_ENV}: cutting {cuts} object streams after {at} bytes");
            Some((at, AtomicU64::new(cuts)))
        })
        .as_ref()?;
    left.fetch_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_sub(1))
        .ok()
        .map(|_| *at)
}

/// A [`StoreSource`] that fails once `at` bytes were read ([`fault_cut`]).
struct CutSource<H: HasObjects> {
    inner: StoreSource<H>,
    sent: u64,
    at: u64,
}

impl<H: HasObjects> wcas::FetchSource for CutSource<H> {
    fn read(
        &mut self,
        keys: Arc<[ObjectKey]>,
        start: usize,
        max_bytes: u64,
    ) -> wcas::BoxFuture<'_, Result<Vec<Option<Vec<u8>>>, String>> {
        Box::pin(async move {
            if self.sent >= self.at {
                tracing::warn!(
                    "{CUT_FETCH_ENV}: cutting an object stream after {} bytes",
                    self.sent
                );
                return Err("test fault: object stream cut".into());
            }
            let want = max_bytes.min(self.at - self.sent).max(1);
            let recs = self.inner.read(keys, start, want).await?;
            self.sent += recs.iter().flatten().map(|r| r.len() as u64).sum::<u64>();
            Ok(recs)
        })
    }
}

/// The lying-peer test hook (`docs/m6-design.md` §8.1, M6 WP9; concern
/// 188): `EKABUILD_TEST_LIE_TO_GRANTEES=chunk` corrupts one byte of every
/// object record this daemon streams to a peer reading under a grant;
/// `=nar-hash` flips a bit of the narHash in every manifest it sends such
/// a peer (the signatures and the tree stay as they are). Only grantees
/// are lied to, so home's own reads (relays, copy-back) stay honest. Read
/// once; never set outside tests.
const LIE_ENV: &str = "EKABUILD_TEST_LIE_TO_GRANTEES";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Lie {
    Chunk,
    NarHash,
}

fn fault_lie() -> Option<Lie> {
    use std::sync::OnceLock;
    static HOOK: OnceLock<Option<Lie>> = OnceLock::new();
    *HOOK.get_or_init(|| {
        let lie = match std::env::var(LIE_ENV).ok()?.trim() {
            "chunk" => Lie::Chunk,
            "nar-hash" => Lie::NarHash,
            other => {
                tracing::warn!("{LIE_ENV}: unknown lie '{other}' (chunk, nar-hash); ignored");
                return None;
            }
        };
        tracing::warn!("{LIE_ENV}: lying to grantees ({lie:?})");
        Some(lie)
    })
}

/// A [`StoreSource`] whose records each have their last byte flipped
/// ([`fault_lie`]).
struct LyingSource<H: HasObjects>(StoreSource<H>);

impl<H: HasObjects> wcas::FetchSource for LyingSource<H> {
    fn read(
        &mut self,
        keys: Arc<[ObjectKey]>,
        start: usize,
        max_bytes: u64,
    ) -> wcas::BoxFuture<'_, Result<Vec<Option<Vec<u8>>>, String>> {
        Box::pin(async move {
            let mut recs = self.0.read(keys, start, max_bytes).await?;
            for r in recs.iter_mut().flatten() {
                if let Some(b) = r.last_mut() {
                    *b ^= 0x01;
                }
            }
            tracing::warn!("{LIE_ENV}: sending {} corrupted records", recs.len());
            Ok(recs)
        })
    }
}

/// `CasManifests`' answer with every manifest's narHash altered
/// ([`fault_lie`]).
fn lie_about_nar_hashes(answer: &[u8]) -> Vec<u8> {
    let Ok(mut ms) = wcas::decode_manifests(answer) else {
        return answer.to_vec();
    };
    for m in &mut ms {
        if let Ok(mut pm) = PathManifest::decode(&m.manifest) {
            pm.statement.nar_hash[0] ^= 0x01;
            if let Ok(b) = pm.encode() {
                tracing::warn!("{LIE_ENV}: lying about the narHash of '{}'", m.path);
                m.manifest = b;
            }
        }
    }
    wcas::encode_manifests(&ms)
}

/// `keys`: a peer's call; imports need a content address or a signature
/// by one of these keys.
fn serve_blocking(
    d: &Arc<Daemon>,
    roots: &Roots,
    keys: Option<&crate::keys::PublicKeys>,
    op: Op,
    body: &[u8],
) -> Result<Vec<u8>, String> {
    let bad = |e: ekabuild_wire::error::WireError| e.to_string();
    match op {
        Op::CasMissing => {
            let mut r = Reader::new(body);
            let keys = r.keys().map_err(bad)?;
            r.end().map_err(bad)?;
            let mut w = wcas::Writer::new();
            w.keys(&missing(d, &keys)?);
            Ok(w.finish())
        }
        Op::CasPushPack => {
            let n = ingest_pack(d, body)?;
            let mut w = wcas::Writer::new();
            w.u64(n as u64);
            Ok(w.finish())
        }
        Op::CasAdoptPaths => {
            let bodies = wcas::decode_adopt(body).map_err(bad)?;
            Ok(wcas::encode_adopted(&adopt_pushed(
                d, roots, keys, &bodies,
            )?))
        }
        Op::CasManifests => {
            let mut r = Reader::new(body);
            let paths = r.paths().map_err(bad)?;
            r.end().map_err(bad)?;
            Ok(wcas::encode_manifests(&manifests(d, &paths)))
        }
        Op::CasFetch => {
            let mut r = Reader::new(body);
            let keys = r.keys().map_err(bad)?;
            r.end().map_err(bad)?;
            pack_of(d, &keys)
        }
        Op::InventorySince => {
            let (epoch, seq, roots) = wcas::decode_inventory_since(body).map_err(bad)?;
            let mut inv = inventory(d, epoch, seq)?;
            if roots {
                inv.roots = crate::cas_sync::roots_of(d, &inv.added);
            }
            Ok(inv.encode_with(roots))
        }
        other => Err(format!(
            "operation {} is not an ekabuild CAS operation",
            other.name()
        )),
    }
}

// ---------------------------------------------------------------------
// Home side

/// Runs `f` on a blocking thread with the daemon, if it is still there.
pub(crate) async fn with_daemon<T: Send + 'static>(
    d: &Weak<Daemon>,
    f: impl FnOnce(&Arc<Daemon>) -> Result<T, String> + Send + 'static,
) -> Result<T, String> {
    let d = d
        .upgrade()
        .ok_or_else(|| "the daemon is shutting down".to_owned())?;
    tokio::task::spawn_blocking(move || f(&d))
        .await
        .map_err(|e| format!("internal error: {e}"))?
}

/// Home's store as a CAS source for staging (§2.4).
pub(crate) struct HomeCas(pub(crate) Weak<Daemon>);

impl CasSource for HomeCas {
    fn manifests(
        &self,
        paths: Vec<StorePath>,
    ) -> BoxFuture<'static, Result<Vec<PathManifestBody>, String>> {
        let d = self.0.clone();
        Box::pin(async move { with_daemon(&d, move |d| Ok(manifests(d, &paths))).await })
    }

    fn pack(&self, keys: Vec<ObjectKey>) -> BoxFuture<'static, Result<Bytes, String>> {
        let d = self.0.clone();
        Box::pin(async move { with_daemon(&d, move |d| pack_of(d, &keys).map(Bytes::from)).await })
    }

    fn stage_body(
        &self,
        paths: Vec<StorePath>,
        hints: Vec<(StorePath, [u8; 32])>,
        deltas: bool,
        sigs: std::collections::HashMap<
            StorePath,
            std::collections::BTreeSet<ekabuild_core::Signature>,
        >,
    ) -> Option<Box<dyn wcas::BodySource + Send>> {
        let d = self.0.upgrade()?;
        if !crate::cas_sync::every_path_based(&d, &paths, &hints) {
            return None;
        }
        Some(Box::new(
            crate::cas_sync::StageBody::new(&d, paths, hints, deltas).with_sigs(sigs),
        ))
    }

    fn root_ids(
        &self,
        paths: Vec<StorePath>,
    ) -> BoxFuture<'static, Result<Vec<Option<[u8; 32]>>, String>> {
        let d = self.0.clone();
        Box::pin(async move {
            with_daemon(&d, move |d| {
                Ok(paths
                    .iter()
                    .map(|p| crate::cas_sync::root_of(d, p))
                    .collect())
            })
            .await
        })
    }
}

/// The import sink's CAS side (copy-back by CAS delta, §2.4, §5.2): the
/// trust gate first, then the adoption.
pub(crate) struct CasImporter {
    pub(crate) daemon: Weak<Daemon>,
    pub(crate) gate: Arc<ImportGate>,
}

impl CasImport for CasImporter {
    fn missing(&self, keys: Vec<ObjectKey>) -> BoxFuture<'static, Result<Vec<ObjectKey>, String>> {
        let d = self.daemon.clone();
        Box::pin(async move { with_daemon(&d, move |d| missing(d, &keys)).await })
    }

    fn ingest_pack(&self, pack: Bytes) -> BoxFuture<'static, Result<(), String>> {
        let d = self.daemon.clone();
        Box::pin(async move { with_daemon(&d, move |d| ingest_pack(d, &pack).map(drop)).await })
    }

    fn delta_wants(
        &self,
        manifests: Vec<(StorePath, Bytes)>,
        missing: Vec<ObjectKey>,
    ) -> BoxFuture<'static, Result<Vec<ekabuild_sched::executor::DeltaPair>, String>> {
        let f = crate::peer_delta::Asker::wants_of(
            &self.daemon,
            manifests
                .into_iter()
                .map(|(p, m)| (p, m.to_vec()))
                .collect(),
            missing,
        );
        Box::pin(async move {
            Ok(f.await?
                .into_iter()
                .map(|w| (w.base, w.target, w.budget))
                .collect())
        })
    }

    fn apply_delta(
        &self,
        (base, target, budget): ekabuild_sched::executor::DeltaPair,
        record: Vec<u8>,
    ) -> BoxFuture<'static, Result<(), String>> {
        crate::peer_delta::Asker::apply_to(
            &self.daemon,
            wcas::DeltaWant {
                base,
                target,
                budget,
            },
            record,
        )
    }

    fn syncs(&self) -> bool {
        true
    }

    fn sync_hints(
        &self,
        want: Vec<StorePath>,
    ) -> BoxFuture<'static, Result<ekabuild_wire::cas::Hints, String>> {
        let d = self.daemon.clone();
        Box::pin(async move { with_daemon(&d, move |d| crate::cas_sync::hints(d, &want)).await })
    }

    fn sync_resolve(
        &self,
        path: StorePath,
        manifest: Bytes,
    ) -> BoxFuture<'static, Result<ekabuild_sched::executor::ResolvedManifest, String>> {
        let d = self.daemon.clone();
        Box::pin(async move {
            with_daemon(&d, move |d| {
                crate::cas_sync::resolve(d, &path, &manifest)
                    .map(|t| (Bytes::from(t.manifest), t.keys))
            })
            .await
        })
    }

    fn adopt(
        &self,
        from: &ExecutorId,
        class: TrustClass,
        path: &StorePath,
        manifest: Bytes,
    ) -> BoxFuture<'static, Result<(), FetchError>> {
        let d = self.daemon.clone();
        let gate = Arc::clone(&self.gate);
        let from = from.clone();
        let path = path.clone();
        Box::pin(async move {
            let lost = |m: String| FetchError::Lost(Lost::new(LostAt::AfterBuild, m));
            let d = d
                .upgrade()
                .ok_or_else(|| lost("the daemon is shutting down".into()))?;
            tokio::task::spawn_blocking(move || {
                let (_, a) = manifest_path(&d, &manifest)
                    .map_err(|e| lost(format!("copying '{}' back: {e}", d.print(&path))))?;
                if a.path.info.path != path {
                    return Err(FetchError::Rejected(format!(
                        "'{}' sent the manifest of '{}' for '{}'",
                        from.0,
                        d.print(&a.path.info.path),
                        d.print(&path)
                    )));
                }
                let roots: Roots = Arc::new(d.temp_roots.session("remote-import"));
                crate::remote_import::adopt_remote(&d, &roots, &gate, &from, class, &a)
            })
            .await
            .map_err(|e| lost(format!("internal error: {e}")))?
        })
    }
}

#[cfg(test)]
#[path = "cas_ops_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "cas_stream_tests.rs"]
mod stream_tests;
