//! CAS transfer with ekabuildd builders (`docs/m5-design.md` §2.4, §3.1,
//! §4.1, §4.2): when both sides negotiated `ekabuild-cas-1`
//! ([`ekabuild_wire::cas`]), paths move as CAS deltas instead of NARs.
//!
//! - **Staging** (home or a relay → the builder): the source's manifests
//!   of the missing paths, `CasMissing` for the union of their objects,
//!   the missing objects as a record stream (`CasPushStream`) or, with a
//!   builder without `ekabuild-cas-stream-1`, in packs of [`PACK_KEYS`]
//!   objects (`CasPushPack`), then `CasAdoptPaths`, references first. The
//!   builder re-renders each tree and checks its narHash before the path
//!   becomes valid there.
//! - **Copy-back** (the builder → home): `CasManifests`, a diff against
//!   home's CAS ([`CasImport::missing`]), `CasFetchStream` (or `CasFetch`)
//!   with every record verified as it arrives and committed every window
//!   ([`CasImport::ingest_pack`]), then [`CasImport::adopt`] per path,
//!   references first: the import trust check (signatures, content
//!   addresses, `verified` agreement; Decision 33) comes before anything
//!   becomes valid at home.
//! - **Deltas** (`docs/m6-design.md` §7, M6c): before copy-back fetches
//!   objects, a builder with `ekabuild-cas-delta-1` is asked
//!   (`CasDeltas`) for byte deltas of the new files against older
//!   versions home holds ([`CasImport::delta_wants`]); home verifies and
//!   applies each ([`CasImport::apply_delta`]), and fetches the chunks of
//!   whatever did not come, or did not verify, as before.
//! - **Resumption** (`docs/m6-design.md` §6.2): both object transfers
//!   survive a lost connection: the connection is re-opened, `CasMissing`
//!   (or home's diff) asked again, and only what is still missing sent
//!   ([`ekabuild_wire::client::cas::push_resumable`],
//!   [`fetch_resumable`](ekabuild_wire::client::cas::fetch_resumable)).
//!   At most one uncommitted window (64 MiB) is sent twice per cut.
//! - **Inventory** ([`sync`]): `InventorySince` on the control connection
//!   when a probe finds the last sync older than `remote-inventory-ttl`:
//!   a delta of the builder's valid paths (or a full list after a new
//!   epoch), fed into the machine's [`PathInventory`](ekabuild_sched::place::PathInventory)
//!   as `Delta` observations, so placement sees what the builder holds
//!   without probing path by path. For iroh peers an `InventoryWatch`
//!   pushes the same answers as they happen ([`super::peer`]) and polling
//!   stops while it runs.
//! - **Peers** (`docs/m6-design.md` §8.2): a peer session is not trusted,
//!   so CAS operations are used on it when its `PeerHello` granted the
//!   role they need ([`STAGE`]: `build`; [`READ`]: `serve`).
//!
//! Anything the CAS route cannot move (a source without a CAS, a path
//! without a manifest, a remote without the feature, an untrusted session,
//! a path the builder refused to adopt) falls back to NARs; the CAS route
//! never weakens a check.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::sync::Arc;
use std::sync::atomic::Ordering;

use bytes::Bytes;
use ekabuild_core::StorePath;
use ekabuild_sched::executor::{CasImport, FetchError, Lost, LostAt};
use ekabuild_sched::executor::{ExecutorId, TrustClass};
use ekabuild_sched::place::ObservedSource;
use ekabuild_wire::cas::DeltaWant;
use ekabuild_wire::cas::{BodySource, InventoryDelta, ObjectKey, PathManifestBody, StageResult};
use ekabuild_wire::client::cas::{
    CasLink, DeltaSink, PackSink, PackSource, ResumeOptions, TransferError, fetch_deltas,
    fetch_resumable, push_resumable,
};
use ekabuild_wire::client::sync::{
    AdoptFail, ResolvedTree, SyncOptions, SyncOutcome, SyncSink, sync_paths,
};
use ekabuild_wire::client::{ClientResult, WorkerClient};
use futures::future::BoxFuture;
use parking_lot::Mutex;
use tokio::time::Instant;

use super::Core;
use super::pool::{Client, RemoteConn};
use super::ssh::{BoxRead, BoxWrite};

/// Objects per pushed or fetched pack (non-streaming builders): at most
/// 64 MiB of chunks (`CHUNK_MAX` is 64 KiB), usually about 16 MiB.
pub use ekabuild_wire::client::cas::PACK_KEYS;

/// A store whose paths can be read as CAS manifests and objects: home's
/// (the daemon's) or another ekabuildd builder's (a relay).
pub trait CasSource: Send + Sync {
    /// The manifests and object keys of the valid paths among `paths`
    /// (paths without one are left out). An error means "use NARs".
    fn manifests(
        &self,
        paths: Vec<StorePath>,
    ) -> BoxFuture<'static, Result<Vec<PathManifestBody>, String>>;

    /// A published pack holding the objects `keys`.
    fn pack(&self, keys: Vec<ObjectKey>) -> BoxFuture<'static, Result<Bytes, String>>;

    /// The `CasStage` body of `paths` (`ekabuild-cas-sync-1`): a sync
    /// stream of manifests based on `hints` (paths the builder holds, with
    /// their root ids) and the objects not in those bases, in order.
    /// `None` if this source cannot produce one (a relay): staging then
    /// runs the complete sequence.
    /// `sigs` are added to the manifests of their paths (home's
    /// countersignatures).
    fn stage_body(
        &self,
        paths: Vec<StorePath>,
        hints: Vec<(StorePath, [u8; 32])>,
        deltas: bool,
        sigs: HashMap<StorePath, BTreeSet<ekabuild_core::Signature>>,
    ) -> Option<Box<dyn BodySource + Send>> {
        let _ = (paths, hints, deltas, sigs);
        None
    }

    /// The root ids of `paths` here (`None` for a path not held).
    fn root_ids(
        &self,
        paths: Vec<StorePath>,
    ) -> BoxFuture<'static, Result<Vec<Option<[u8; 32]>>, String>> {
        let _ = paths;
        Box::pin(async { Err("no roots here".to_owned()) })
    }
}

/// Whether this daemon offers and uses `ekabuild-cas-sync-1`
/// (`research/cas/single-round-trip-sync.md`): on unless
/// `EKABUILD_TEST_NO_CAS_SYNC` is set, a test hook that makes a daemon
/// behave as one without the feature on every side (read once).
pub fn sync_offered() -> bool {
    use std::sync::OnceLock;
    static OFF: OnceLock<bool> = OnceLock::new();
    !*OFF.get_or_init(|| std::env::var_os("EKABUILD_TEST_NO_CAS_SYNC").is_some())
}

/// What a CAS operation needs from the remote session
/// (`docs/m6-design.md` §8.2): staging needs `build`, reading objects and
/// inventories `serve`. A trusted session may do both.
pub(crate) const STAGE: &str = "build";
pub(crate) const READ: &str = "serve";

/// The worker client of `conn` if CAS operations needing `role` may be
/// used on it: the feature was negotiated, and the remote trusts us or
/// granted the role to this peer session (they are refused otherwise).
pub(crate) fn client<'a>(
    conn: &'a mut RemoteConn,
    role: &str,
) -> Option<&'a mut WorkerClient<BoxRead, BoxWrite>> {
    if !conn.may(role) {
        return None;
    }
    match &mut conn.client {
        Client::Worker(c) if c.has_cas() => Some(c),
        _ => None,
    }
}

/// A machine's connection for resumable transfers: re-opened in place
/// after it was lost.
struct Link<'a> {
    core: &'a Core,
    conn: &'a mut RemoteConn,
    role: &'static str,
}

impl CasLink for Link<'_> {
    type R = BoxRead;
    type W = BoxWrite;

    fn client(&mut self) -> Option<&mut WorkerClient<BoxRead, BoxWrite>> {
        client(self.conn, self.role)
    }

    fn reconnect(&mut self) -> BoxFuture<'_, Result<(), String>> {
        Box::pin(async move {
            *self.conn = self.core.connect().await.map_err(|l| l.reason)?;
            Ok(())
        })
    }
}

/// A [`CasSource`] as the source of a push.
struct SourcePacks(Arc<dyn CasSource>);

impl PackSource for SourcePacks {
    fn pack(&self, keys: Vec<ObjectKey>) -> BoxFuture<'static, Result<Vec<u8>, String>> {
        let f = self.0.pack(keys);
        Box::pin(async move { f.await.map(Vec::from) })
    }
}

/// Home's [`CasImport`] as the sink of a fetch (each pack it ingests is
/// committed).
struct ImportPacks(Arc<dyn CasImport>);

impl PackSink for ImportPacks {
    fn missing(&self, keys: Vec<ObjectKey>) -> BoxFuture<'static, Result<Vec<ObjectKey>, String>> {
        self.0.missing(keys)
    }

    fn commit_pack(&self, pack: Vec<u8>) -> BoxFuture<'static, Result<(), String>> {
        self.0.ingest_pack(Bytes::from(pack))
    }
}

/// What the inventory sync knows about one machine's journal.
#[derive(Debug, Default)]
pub(crate) struct InventorySync {
    state: Mutex<SyncState>,
}

#[derive(Debug, Default)]
struct SyncState {
    /// `(epoch, seq)` of the last answer.
    position: Option<(u64, u64)>,
    /// The builder's valid paths as of `position`.
    paths: HashSet<StorePath>,
    /// Their root ids, when the builder sends them
    /// (`ekabuild-cas-sync-1`): the hints of `CasStage`.
    roots: HashMap<StorePath, [u8; 32]>,
    last: Option<Instant>,
    /// The remote does not have the feature (or does not trust us).
    unsupported: bool,
}

impl InventorySync {
    fn due(&self, ttl: std::time::Duration, now: Instant) -> bool {
        let st = self.state.lock();
        !st.unsupported
            && st
                .last
                .is_none_or(|t| now.saturating_duration_since(t) >= ttl)
    }

    /// The builder's valid paths as last synced (tests, status).
    pub(crate) fn len(&self) -> usize {
        self.state.lock().paths.len()
    }

    /// The last `(epoch, seq)`.
    pub(crate) fn position(&self) -> Option<(u64, u64)> {
        self.state.lock().position
    }

    /// The builder's valid paths with a known root (hints for staging).
    pub(crate) fn roots(&self) -> Vec<(StorePath, [u8; 32])> {
        let st = self.state.lock();
        st.roots
            .iter()
            .filter(|(p, _)| st.paths.contains(*p))
            .map(|(p, r)| (p.clone(), *r))
            .collect()
    }
}

/// `InventorySince` on `conn` if the last sync is older than the TTL (or
/// `force`). Feeds the machine's inventory. Errors are left to the caller's
/// next operation on `conn` (a broken connection is not released). Skipped
/// (unless forced) while an `InventoryWatch` pushes the inventory
/// ([`super::peer`]).
pub(crate) async fn sync(core: &Core, conn: &mut RemoteConn, force: bool) -> ClientResult<()> {
    let now = Instant::now();
    if !force && (core.peer.watching() || !core.inv_sync.due(core.settings.inventory_ttl, now)) {
        return Ok(());
    }
    let Some(c) = client(conn, READ) else {
        core.inv_sync.state.lock().unsupported = true;
        return Ok(());
    };
    let (epoch, seq) = core.inv_sync.position().unwrap_or((0, 0));
    let d = c.inventory_since(epoch, seq).await?;
    apply(core, &d, true, "delta");
    Ok(())
}

/// Apply an answer of the builder's journal (`InventorySince`, or an
/// `InventoryWatch` entry) to the machine's inventory. With `refresh`,
/// every path the journal says is there is marked fresh again (TTL
/// ageing); otherwise only the changes are.
pub(crate) fn apply(core: &Core, d: &InventoryDelta, refresh: bool, how: &str) {
    let now = Instant::now();
    let mut st = core.inv_sync.state.lock();
    if d.full {
        if st.position.is_some_and(|(e, _)| e != d.epoch) {
            // A new remote epoch: what was known becomes unknown (§3.1).
            core.inventory.invalidate(now);
        }
        let gone: Vec<StorePath> = st
            .paths
            .iter()
            .filter(|p| !d.added.contains(p))
            .cloned()
            .collect();
        core.inventory.mark_absent(gone.iter(), now);
        st.paths = d.added.iter().cloned().collect();
        st.roots.clear();
    } else {
        for p in &d.removed {
            st.paths.remove(p);
            st.roots.remove(p);
        }
        st.paths.extend(d.added.iter().cloned());
        core.inventory.mark_absent(d.removed.iter(), now);
    }
    for (p, r) in d.added.iter().zip(&d.roots) {
        if *r == [0; 32] {
            st.roots.remove(p);
        } else {
            st.roots.insert(p.clone(), *r);
        }
    }
    if refresh || d.full {
        // Every path the journal says is there is fresh again.
        core.inventory
            .mark_present(st.paths.iter(), ObservedSource::Delta, now);
    } else {
        core.inventory
            .mark_present(d.added.iter(), ObservedSource::Delta, now);
    }
    st.position = Some((d.epoch, d.seq));
    st.last = Some(now);
    if d.full || !d.added.is_empty() || !d.removed.is_empty() {
        tracing::debug!(
            "inventory of '{}' ({how}): {} paths ({}; epoch {:x}, seq {})",
            core.uri,
            st.paths.len(),
            if d.full { "full" } else { "delta" },
            d.epoch,
            d.seq
        );
    }
}

/// Stage `order` (references first, all invalid on the remote) from
/// `src` by CAS delta on `conn`. Returns the paths that must still go as
/// NARs (no manifest, or refused by the remote), in order, and the bytes
/// sent.
pub(crate) async fn stage(
    core: &Arc<Core>,
    conn: &mut RemoteConn,
    src: &Arc<dyn CasSource>,
    order: &[StorePath],
    nar_bytes: u64,
) -> Result<(Vec<StorePath>, u64), Lost> {
    let lost = |e: String| {
        Lost::new(
            LostAt::Staging,
            format!("copying inputs to '{}': {e}", core.uri),
        )
    };
    let manifests = match src.manifests(order.to_vec()).await {
        Ok(m) => m,
        Err(e) => {
            tracing::debug!("no CAS manifests for staging to '{}': {e}", core.uri);
            return Ok((order.to_vec(), 0));
        }
    };
    let by_path: HashMap<&StorePath, &PathManifestBody> =
        manifests.iter().map(|m| (&m.path, m)).collect();
    let keys: Vec<ObjectKey> = manifests
        .iter()
        .flat_map(|m| m.keys.iter().copied())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let Some(c) = client(conn, STAGE) else {
        return Ok((order.to_vec(), 0));
    };
    // Single-round-trip staging (`ekabuild-cas-sync-1`): no round trip
    // before the data.
    if c.has_cas_sync() {
        match stage_sync(core, conn, src, order, &by_path, nar_bytes).await {
            Ok(Some(r)) => return Ok(r),
            Ok(None) => {}
            Err(l) => return Err(l),
        }
    }
    let t0 = Instant::now();
    let packs: Arc<dyn PackSource> = Arc::new(SourcePacks(Arc::clone(src)));
    let mut link = Link {
        core,
        conn,
        role: STAGE,
    };
    let report = push_resumable(&mut link, &keys, &packs, &ResumeOptions::default())
        .await
        .map_err(|e| match e {
            TransferError::Local(e) => lost(e),
            e => lost(e.to_string()),
        })?;
    let t_push = t0.elapsed();
    let mut sent = report.bytes + report.key_bytes;
    if report.resumes > 0 {
        tracing::info!(
            "staging to '{}' resumed {} times ({} objects, {} bytes)",
            core.uri,
            report.resumes,
            report.objects,
            report.bytes
        );
    }
    let Some(c) = client(conn, STAGE) else {
        return Ok((order.to_vec(), sent));
    };
    let with: Vec<&PathManifestBody> = order
        .iter()
        .filter_map(|p| by_path.get(p).copied())
        .collect();
    let bodies: Vec<Vec<u8>> = with.iter().map(|m| m.manifest.clone()).collect();
    sent += bodies.iter().map(|b| b.len() as u64).sum::<u64>();
    let t1 = Instant::now();
    let results = if bodies.is_empty() {
        Vec::new()
    } else {
        c.cas_adopt_paths(&bodies)
            .await
            .map_err(|e| core.lost(LostAt::Staging, None, "copying inputs to", e))?
    };
    tracing::debug!(
        "staging to '{}': missing and push {:.1} ms, adoption {:.1} ms",
        core.uri,
        t_push.as_secs_f64() * 1000.0,
        t1.elapsed().as_secs_f64() * 1000.0
    );
    let ok: HashSet<&StorePath> = results
        .iter()
        .filter(|(_, e)| e.is_none())
        .map(|(p, _)| p)
        .collect();
    for (p, e) in &results {
        if let Some(e) = e {
            tracing::warn!(
                "'{}' refused '{}' by CAS ({e}); copying it as a NAR",
                core.uri,
                core.store_dir.display(p)
            );
        }
    }
    let rest: Vec<StorePath> = order.iter().filter(|p| !ok.contains(p)).cloned().collect();
    let n = (order.len() - rest.len()) as u64;
    core.counters
        .cas_staged_paths
        .fetch_add(n, Ordering::Relaxed);
    if nar_bytes > 0 && n > 0 {
        let rho = 1.0 - (sent as f64 / nar_bytes as f64).min(1.0);
        core.calib.lock().dedup.update(rho);
    }
    tracing::debug!(
        "staged {n} paths to '{}' by CAS: {sent} bytes for {nar_bytes} NAR bytes",
        core.uri
    );
    Ok((rest, sent))
}

/// A request body that counts what it produced.
struct Counted {
    inner: Box<dyn BodySource + Send>,
    bytes: u64,
}

impl BodySource for Counted {
    fn next_chunk(&mut self) -> BoxFuture<'_, std::io::Result<Option<Vec<u8>>>> {
        Box::pin(async move {
            let c = self.inner.next_chunk().await?;
            self.bytes += c.as_ref().map_or(0, |b| b.len() as u64);
            Ok(c)
        })
    }
}

/// Staging by `CasStage` (`ekabuild-cas-sync-1`): manifests based on
/// paths the builder's inventory says it holds, and the objects not in
/// those bases, in one stream; then the objects it still lacks
/// (`CasPushStream`) and the adoption of those paths, as the complete
/// sequence. `Ok(None)`: the source cannot produce the stream, or the
/// builder refused it, or the connection was lost midway (what arrived is
/// committed there; the complete sequence, which asks `CasMissing`
/// first, sends only the rest).
async fn stage_sync(
    core: &Arc<Core>,
    conn: &mut RemoteConn,
    src: &Arc<dyn CasSource>,
    order: &[StorePath],
    by_path: &HashMap<&StorePath, &PathManifestBody>,
    nar_bytes: u64,
) -> Result<Option<(Vec<StorePath>, u64)>, Lost> {
    let with: Vec<StorePath> = order
        .iter()
        .filter(|p| by_path.contains_key(p))
        .cloned()
        .collect();
    if with.is_empty() {
        return Ok(None);
    }
    let hints = core.inv_sync.roots();
    let n_hints = hints.len();
    let Some(body) = src.stage_body(with.clone(), hints, true, HashMap::new()) else {
        return Ok(None);
    };
    let Some(c) = client(conn, STAGE) else {
        return Ok(None);
    };
    let t0 = Instant::now();
    let mut body = Counted {
        inner: body,
        bytes: 0,
    };
    let res = c.cas_stage(&mut body).await;
    let t_stream = t0.elapsed();
    let mut sent = body.bytes;
    let results = match res {
        Ok(r) => r,
        Err(e) if e.is_recoverable() && !c.is_broken() => {
            tracing::debug!(
                "'{}' refused CasStage ({e}); staging with the complete sequence",
                core.uri
            );
            return Ok(None);
        }
        Err(e) => {
            tracing::info!(
                "staging to '{}' by CasStage was interrupted ({e}); resuming with the complete \
                 sequence",
                core.uri
            );
            *conn = core.connect().await?;
            return Ok(None);
        }
    };
    let t1 = Instant::now();
    let got: HashMap<&StorePath, &StageResult> = results.iter().map(|(p, r)| (p, r)).collect();
    let mut push: BTreeSet<ObjectKey> = BTreeSet::new();
    let mut again: Vec<&StorePath> = Vec::new();
    let mut ok: HashSet<StorePath> = HashSet::new();
    let mut repaired = 0u64;
    for p in &with {
        match got.get(p) {
            Some(StageResult::Adopted) => {
                ok.insert(p.clone());
            }
            Some(StageResult::Refused(e)) => {
                tracing::warn!(
                    "'{}' refused '{}' by CAS ({e}); copying it as a NAR",
                    core.uri,
                    core.store_dir.display(p)
                );
            }
            Some(StageResult::Missing(keys)) => {
                push.extend(keys.iter().copied());
                again.push(p);
            }
            Some(StageResult::NoTree) | None => {
                if let Some(m) = by_path.get(p) {
                    push.extend(m.keys.iter().copied());
                }
                again.push(p);
            }
        }
    }
    if !again.is_empty() {
        repaired = again.len() as u64;
        let packs: Arc<dyn PackSource> = Arc::new(SourcePacks(Arc::clone(src)));
        let keys: Vec<ObjectKey> = push.into_iter().collect();
        let mut link = Link {
            core,
            conn,
            role: STAGE,
        };
        let report = push_resumable(&mut link, &keys, &packs, &ResumeOptions::default())
            .await
            .map_err(|e| {
                Lost::new(
                    LostAt::Staging,
                    format!("copying inputs to '{}': {e}", core.uri),
                )
            })?;
        sent += report.bytes + report.key_bytes;
        let Some(c) = client(conn, STAGE) else {
            return Ok(None);
        };
        let bodies: Vec<Vec<u8>> = again
            .iter()
            .filter_map(|p| by_path.get(*p).map(|m| m.manifest.clone()))
            .collect();
        sent += bodies.iter().map(|b| b.len() as u64).sum::<u64>();
        let results = c
            .cas_adopt_paths(&bodies)
            .await
            .map_err(|e| core.lost(LostAt::Staging, None, "copying inputs to", e))?;
        for (p, e) in results {
            match e {
                None => {
                    ok.insert(p);
                }
                Some(e) => tracing::warn!(
                    "'{}' refused '{}' by CAS ({e}); copying it as a NAR",
                    core.uri,
                    core.store_dir.display(&p)
                ),
            }
        }
    }
    let rest: Vec<StorePath> = order.iter().filter(|p| !ok.contains(*p)).cloned().collect();
    let n = (order.len() - rest.len()) as u64;
    core.counters
        .cas_staged_paths
        .fetch_add(n, Ordering::Relaxed);
    if nar_bytes > 0 && n > 0 {
        let rho = 1.0 - (sent as f64 / nar_bytes as f64).min(1.0);
        core.calib.lock().dedup.update(rho);
    }
    tracing::debug!(
        "staged {n} paths to '{}' by CasStage: {sent} bytes for {nar_bytes} NAR bytes \
         ({n_hints} inventory hints; stream and adoption {:.1} ms, then {repaired} paths \
         completed in {:.1} ms)",
        core.uri,
        t_stream.as_secs_f64() * 1000.0,
        t1.elapsed().as_secs_f64() * 1000.0
    );
    Ok(Some((rest, sent)))
}

/// Copy `order` (references first, all valid on the remote) home by CAS
/// delta on `conn` through `sink`. Returns the paths that must still come
/// as NARs (no manifest; an adoption that failed for a local reason), and
/// the bytes received.
pub(crate) async fn fetch(
    core: &Arc<Core>,
    conn: &mut RemoteConn,
    sink: &Arc<dyn CasImport>,
    order: &[StorePath],
) -> Result<(Vec<StorePath>, u64), FetchError> {
    let lost = |what: &str, e: String| {
        FetchError::Lost(Lost::new(
            LostAt::AfterBuild,
            format!("{what} '{}': {e}", core.uri),
        ))
    };
    let Some(c) = client(conn, READ) else {
        return Ok((order.to_vec(), 0));
    };
    // Single-round-trip copy-back (`ekabuild-cas-sync-1`).
    if c.has_cas_sync() && sink.syncs() {
        match fetch_sync(core, conn, sink, order).await {
            Ok(Some(r)) => return Ok(r),
            Ok(None) => {}
            Err(e) => return Err(e),
        }
        // A sync that broke the connection (or gave up on it) leaves it
        // unusable for the complete sequence.
        if client(conn, READ).is_some_and(|c| c.is_broken()) {
            *conn = core.connect().await.map_err(FetchError::Lost)?;
        }
    }
    let Some(c) = client(conn, READ) else {
        return Ok((order.to_vec(), 0));
    };
    let t0 = Instant::now();
    let manifests = c
        .cas_manifests(order)
        .await
        .map_err(|e| lost("copying outputs from", e.to_string()))?;
    let t_manifests = t0.elapsed();
    let mut received: u64 = manifests.iter().map(|m| m.manifest.len() as u64).sum();
    let keys: Vec<ObjectKey> = manifests
        .iter()
        .flat_map(|m| m.keys.iter().copied())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    if c.has_cas_delta()
        && let Ok(missing) = sink.missing(keys.clone()).await
    {
        let ds: Arc<dyn DeltaSink> = Arc::new(ImportDeltas(Arc::clone(sink)));
        let bodies = manifests
            .iter()
            .map(|m| (m.path.clone(), m.manifest.clone()))
            .collect();
        let r = fetch_deltas(c, &ds, bodies, missing).await;
        received += r.bytes + r.request_bytes;
        if r.asked > 0 {
            core.counters
                .cas_deltas_applied
                .fetch_add(r.applied, Ordering::Relaxed);
            tracing::debug!(
                "copy-back from '{}': {} deltas asked, {} received, {} applied, {} failed ({} bytes)",
                core.uri,
                r.asked,
                r.received,
                r.applied,
                r.failed,
                r.bytes
            );
        }
    }
    let t_deltas = t0.elapsed() - t_manifests;
    let t1 = Instant::now();
    let packs: Arc<dyn PackSink> = Arc::new(ImportPacks(Arc::clone(sink)));
    let mut link = Link {
        core,
        conn,
        role: READ,
    };
    let report = fetch_resumable(&mut link, &keys, &packs, &ResumeOptions::default())
        .await
        .map_err(|e| match e {
            TransferError::Local(e) => lost("importing from", e),
            e => lost("copying outputs from", e.to_string()),
        })?;
    received += report.bytes + report.key_bytes;
    if report.resumes > 0 {
        tracing::info!(
            "copy-back from '{}' resumed {} times ({} objects, {} bytes)",
            core.uri,
            report.resumes,
            report.objects,
            report.bytes
        );
    }
    let t_data = t1.elapsed();
    let t2 = Instant::now();
    let by_path: BTreeMap<&StorePath, &PathManifestBody> =
        manifests.iter().map(|m| (&m.path, m)).collect();
    let mut rest = Vec::new();
    let mut n = 0u64;
    for p in order {
        let Some(m) = by_path.get(p) else {
            rest.push(p.clone());
            continue;
        };
        match sink
            .adopt(&core.id, core.class(), p, Bytes::from(m.manifest.clone()))
            .await
        {
            Ok(()) => n += 1,
            Err(FetchError::Lost(l)) => {
                tracing::warn!("{}; copying it as a NAR", l.reason);
                rest.push(p.clone());
            }
            Err(e) => return Err(e),
        }
    }
    core.counters
        .cas_fetched_paths
        .fetch_add(n, Ordering::Relaxed);
    tracing::debug!(
        "copy-back from '{}': {n} paths, {received} bytes (manifests {:.1} ms, deltas {:.1} ms, \
         data {:.1} ms, adoption {:.1} ms)",
        core.uri,
        t_manifests.as_secs_f64() * 1000.0,
        t_deltas.as_secs_f64() * 1000.0,
        t_data.as_secs_f64() * 1000.0,
        t2.elapsed().as_secs_f64() * 1000.0
    );
    Ok((rest, received))
}

/// Copy-back by `CasSync`: `Ok(None)` if the builder refused it before
/// sending anything (the complete sequence runs instead).
async fn fetch_sync(
    core: &Arc<Core>,
    conn: &mut RemoteConn,
    sink: &Arc<dyn CasImport>,
    order: &[StorePath],
) -> Result<Option<(Vec<StorePath>, u64)>, FetchError> {
    let lost = |what: &str, e: String| {
        FetchError::Lost(Lost::new(
            LostAt::AfterBuild,
            format!("{what} '{}': {e}", core.uri),
        ))
    };
    let t0 = Instant::now();
    let adapter = Arc::new(ImportSync {
        inner: Arc::clone(sink),
        from: core.id.clone(),
        class: core.class(),
        fatal: Arc::default(),
    });
    let ss: Arc<dyn SyncSink> = adapter.clone();
    let mut link = Link {
        core,
        conn,
        role: READ,
    };
    // No second session on these links (ssh has no stream multiplexing):
    // repairs follow the stream on the same one.
    let res = sync_paths(&mut link, None, order, &ss, &SyncOptions::default()).await;
    if let Some(e) = adapter.fatal.lock().take() {
        return Err(e);
    }
    let r = match res {
        Ok(r) => r,
        Err(TransferError::Remote(e)) => {
            tracing::debug!(
                "'{}' refused CasSync ({e}); copying back with the complete sequence",
                core.uri
            );
            return Ok(None);
        }
        Err(TransferError::Local(e)) => return Err(lost("importing from", e)),
        Err(e) => return Err(lost("copying outputs from", e.to_string())),
    };
    let mut rest = Vec::new();
    let mut n = 0u64;
    for (p, o) in &r.outcomes {
        match o {
            SyncOutcome::Adopted => n += 1,
            SyncOutcome::Unavailable => rest.push(p.clone()),
            SyncOutcome::Refused(e) => {
                tracing::warn!("{e}; copying it as a NAR");
                rest.push(p.clone());
            }
            SyncOutcome::Failed(e) => return Err(lost("copying outputs from", e.clone())),
        }
    }
    let received = r.bytes + r.request_bytes;
    core.counters
        .cas_fetched_paths
        .fetch_add(n, Ordering::Relaxed);
    core.counters
        .cas_deltas_applied
        .fetch_add(r.deltas_applied, Ordering::Relaxed);
    tracing::debug!(
        "copy-back from '{}' by sync: {n} paths, {received} bytes in {:.1} ms (first entry {}, \
         stream {:.1} ms, repairs {:.1} ms for {} paths, adoption {:.1} ms; {} based, {} deltas, \
         {} resumes)",
        core.uri,
        t0.elapsed().as_secs_f64() * 1000.0,
        r.first_entry.map_or_else(
            || "-".to_owned(),
            |d| format!("{:.1} ms", d.as_secs_f64() * 1000.0)
        ),
        r.stream.as_secs_f64() * 1000.0,
        r.repair.as_secs_f64() * 1000.0,
        r.repaired_paths,
        r.adopt.as_secs_f64() * 1000.0,
        r.based,
        r.deltas_applied,
        r.resumes
    );
    Ok(Some((rest, received)))
}

/// Home's [`CasImport`] as the sink of a sync (copy-back): adoption with
/// the import trust check. A refusal by the check (not a lost path) stops
/// the transfer and is returned as is.
struct ImportSync {
    inner: Arc<dyn CasImport>,
    from: ExecutorId,
    class: TrustClass,
    fatal: Arc<Mutex<Option<FetchError>>>,
}

impl PackSink for ImportSync {
    fn missing(&self, keys: Vec<ObjectKey>) -> BoxFuture<'static, Result<Vec<ObjectKey>, String>> {
        self.inner.missing(keys)
    }

    fn commit_pack(&self, pack: Vec<u8>) -> BoxFuture<'static, Result<(), String>> {
        self.inner.ingest_pack(Bytes::from(pack))
    }
}

impl SyncSink for ImportSync {
    fn hints(
        &self,
        want: Vec<StorePath>,
    ) -> BoxFuture<'static, Result<ekabuild_wire::cas::Hints, String>> {
        self.inner.sync_hints(want)
    }

    fn resolve(
        &self,
        path: StorePath,
        manifest: Vec<u8>,
    ) -> BoxFuture<'static, Result<ResolvedTree, String>> {
        let f = self.inner.sync_resolve(path, Bytes::from(manifest));
        Box::pin(async move {
            let (m, keys) = f.await?;
            Ok(ResolvedTree {
                manifest: m.to_vec(),
                keys,
            })
        })
    }

    fn apply_delta(
        &self,
        want: DeltaWant,
        record: Vec<u8>,
    ) -> BoxFuture<'static, Result<(), String>> {
        self.inner
            .apply_delta((want.base, want.target, want.budget), record)
    }

    fn adopt(
        &self,
        path: StorePath,
        manifest: Vec<u8>,
    ) -> BoxFuture<'static, Result<(), AdoptFail>> {
        let f = self
            .inner
            .adopt(&self.from, self.class, &path, Bytes::from(manifest));
        let fatal = Arc::clone(&self.fatal);
        Box::pin(async move {
            match f.await {
                Ok(()) => Ok(()),
                Err(FetchError::Lost(l)) => Err(AdoptFail::Refused(l.reason)),
                Err(e) => {
                    let msg = match &e {
                        FetchError::Rejected(m) => m.clone(),
                        FetchError::Lost(l) => l.reason.clone(),
                    };
                    *fatal.lock() = Some(e);
                    Err(AdoptFail::Abort(msg))
                }
            }
        })
    }
}

/// A machine as a CAS relay source (`CasManifests`/`CasFetch` on its
/// transfer connections).
pub(crate) struct MachineCas(pub(crate) Arc<Core>);

impl CasSource for MachineCas {
    fn manifests(
        &self,
        paths: Vec<StorePath>,
    ) -> BoxFuture<'static, Result<Vec<PathManifestBody>, String>> {
        let core = Arc::clone(&self.0);
        Box::pin(async move {
            let mut conn = core.transfer.get().await.map_err(|l| l.reason)?;
            let Some(c) = client(&mut conn, READ) else {
                conn.release();
                return Err(format!("'{}' has no CAS", core.uri));
            };
            match c.cas_manifests(&paths).await {
                Ok(m) => {
                    conn.release();
                    Ok(m)
                }
                Err(e) => Err(format!("'{}': {e}", core.uri)),
            }
        })
    }

    fn pack(&self, keys: Vec<ObjectKey>) -> BoxFuture<'static, Result<Bytes, String>> {
        let core = Arc::clone(&self.0);
        Box::pin(async move {
            let mut conn = core.transfer.get().await.map_err(|l| l.reason)?;
            let Some(c) = client(&mut conn, READ) else {
                conn.release();
                return Err(format!("'{}' has no CAS", core.uri));
            };
            match c.cas_fetch(&keys).await {
                Ok(p) => {
                    conn.release();
                    Ok(Bytes::from(p))
                }
                Err(e) => Err(format!("relaying from '{}': {e}", core.uri)),
            }
        })
    }
}

/// Home's import sink as the asking side of `CasDeltas` (copy-back).
struct ImportDeltas(Arc<dyn CasImport>);

impl DeltaSink for ImportDeltas {
    fn wants(
        &self,
        manifests: Vec<(StorePath, Vec<u8>)>,
        missing: Vec<ObjectKey>,
    ) -> BoxFuture<'static, Result<Vec<DeltaWant>, String>> {
        let f = self.0.delta_wants(
            manifests
                .into_iter()
                .map(|(p, m)| (p, Bytes::from(m)))
                .collect(),
            missing,
        );
        Box::pin(async move {
            Ok(f.await?
                .into_iter()
                .map(|(base, target, budget)| DeltaWant {
                    base,
                    target,
                    budget,
                })
                .collect())
        })
    }

    fn apply(&self, want: DeltaWant, record: Vec<u8>) -> BoxFuture<'static, Result<(), String>> {
        self.0
            .apply_delta((want.base, want.target, want.budget), record)
    }
}
