//! Staging inputs over NARs (`docs/m5-design.md` §4.1).
//!
//! Staging always re-queries (`QueryValidPaths(substitute = false)`): the
//! plan comes from an inventory that is never trusted for correctness.
//! Then, references first:
//! - `SelfSubstitute` paths are asked for with `substitute = true` (the
//!   remote substitutes them, `builders-use-substitutes`); the rest of
//!   them fall back to home;
//! - home and relayed paths are streamed, one `AddMultipleToStore` per run
//!   of paths from the same source (`ssh-ng`), or `ImportPaths`
//!   (`AddToStoreNar` for paths with a content address or signatures,
//!   which `ImportPaths` would drop) for `nix-store --serve`. As
//!   upstream's `copyPaths(…, NoCheckSigs)`, signatures are not checked
//!   when the remote trusts us; an untrusted remote checks them.
//!
//! With an ekabuildd remote and a source that has a CAS (home, or another
//! ekabuildd), a run goes by CAS delta instead ([`super::cas`]); whatever
//! that cannot move still goes as NARs.
//!
//! **Intermediates** (paths held only by another machine,
//! `docs/m6-design.md` §4): home first applies its import rule to the
//! holder's path infos and countersigns them ([`super::grant::Granter`]).
//! For a [`StageSource::Peer`] run the machine then fetches the paths
//! directly from the holder ([`super::direct`]); what it cannot get that
//! way, and every [`StageSource::Relay`] run, is relayed through home
//! with the countersignatures added (to the NARs' infos, and to the
//! manifests of a CAS relay). A holder that cannot even say what the paths
//! are is reported in [`Lost::holders_lost`], so the scheduler drops it
//! and rebuilds what no holder is left for.
//!
//! **Home's own paths** carry home's upload signature
//! (`remote-upload-secret-key-file`, [`Granter::sign_uploads`]), in the
//! NARs' infos and the CAS manifests, so that a peer, which never treats
//! home as a trusted user, can import them (`docs/m6-design.md` §8.2).
//!
//! **Deduplication.** Concurrent stagings to one machine share uploads: a
//! path being uploaded by one staging is not uploaded by another, which
//! waits for it and re-probes.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::io;
use std::sync::Arc;
use std::sync::atomic::Ordering;

use bytes::Bytes;
use ekabuild_core::{Signature, StorePath, UnkeyedValidPathInfo, ValidPathInfo};
use ekabuild_sched::executor::{BuildEvent, EventSink, ExecutorId, Lost, LostAt};
use ekabuild_sched::place::{ObservedSource, StageSource, StagingPlan};
use ekabuild_wire::cas::{ObjectKey, PathManifestBody};
use ekabuild_wire::client::ClientResult;
use ekabuild_wire::worker::TrustedFlag;
use futures::future::BoxFuture;
use futures::{StreamExt, TryStreamExt};
use parking_lot::Mutex;
use tokio::sync::watch;
use tokio::time::Instant;
use tokio_util::io::StreamReader;

use super::cas::CasSource;
use super::grant::Granter;
use super::pool::{Client, RemoteConn};
use super::{Core, NarStream, PathSource, topo_sort};

/// Rounds of waiting for other stagings before uploading regardless.
const MAX_ROUNDS: usize = 8;

/// Paths some staging is uploading now.
#[derive(Debug, Default)]
pub(crate) struct Inflight(Mutex<HashMap<StorePath, watch::Receiver<()>>>);

/// Paths this staging uploads; dropping it wakes the waiters.
struct Claim<'a> {
    inflight: &'a Inflight,
    paths: Vec<StorePath>,
    tx: watch::Sender<()>,
}

impl Drop for Claim<'_> {
    fn drop(&mut self) {
        let mut m = self.inflight.0.lock();
        for p in &self.paths {
            if m.get(p)
                .is_some_and(|rx| rx.same_channel(&self.tx.subscribe()))
            {
                m.remove(p);
            }
        }
    }
}

impl Inflight {
    /// Claim the paths of `missing` nobody uploads; the receivers of the
    /// others.
    fn claim(&self, missing: &[StorePath]) -> (Claim<'_>, Vec<watch::Receiver<()>>) {
        let (tx, rx) = watch::channel(());
        let mut m = self.0.lock();
        let mut mine = Vec::new();
        let mut theirs = Vec::new();
        for p in missing {
            match m.get(p) {
                Some(r) if r.has_changed().is_ok() => theirs.push(r.clone()),
                _ => {
                    m.insert(p.clone(), rx.clone());
                    mine.push(p.clone());
                }
            }
        }
        (
            Claim {
                inflight: self,
                paths: mine,
                tx,
            },
            theirs,
        )
    }
}

/// A NAR read lazily from `src`, once the upload reaches it.
type LazyNar = StreamReader<NarStream, bytes::Bytes>;

fn lazy_nar(src: Arc<dyn PathSource>, path: StorePath) -> LazyNar {
    let s = futures::stream::once(async move { src.nar(path).await.map_err(io::Error::other) })
        .try_flatten()
        .boxed();
    StreamReader::new(s)
}

/// Why a staging failed.
#[derive(Debug)]
pub(crate) enum StageError {
    /// Retry (elsewhere): a connection, a holder that went away.
    Lost(Lost),
    /// An intermediate failed home's import rule, or the machine refused
    /// what its holder sent (`docs/m6-design.md` §4.2): rebuilding or
    /// re-placing would not help. The build fails with this message.
    Rejected(String),
}

impl From<Lost> for StageError {
    fn from(l: Lost) -> Self {
        Self::Lost(l)
    }
}

impl StageError {
    /// As a [`Lost`] at staging (the scheduler's `stage`, which retries:
    /// the run then stages again and fails with the rejection).
    pub(crate) fn into_lost(self) -> Lost {
        match self {
            Self::Lost(l) => l,
            Self::Rejected(m) => Lost::new(LostAt::Staging, m),
        }
    }
}

/// What one staging moved, by link (`docs/m6-design.md` §1.2 E1: the
/// home-link bytes of a build).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct StageBytes {
    /// Sent from home's own store over home's link.
    pub home: u64,
    /// Intermediates relayed from another machine through home (both of
    /// home's links).
    pub relayed: u64,
    /// Intermediates the machine fetched directly from their holders (not
    /// on home's links).
    pub peer: u64,
}

impl StageBytes {
    fn add(&mut self, o: StageBytes) {
        self.home += o.home;
        self.relayed += o.relayed;
        self.peer += o.peer;
    }
}

/// Make `plan`'s closure valid on the machine.
pub(crate) async fn stage(
    core: &Arc<Core>,
    plan: &StagingPlan,
    events: &EventSink,
) -> Result<StageBytes, StageError> {
    let mut moved = StageBytes::default();
    let mut all: BTreeSet<StorePath> = plan.closure.iter().cloned().collect();
    all.extend(plan.missing.iter().map(|m| m.path.clone()));
    if all.is_empty() {
        return Ok(moved);
    }
    let sources: HashMap<&StorePath, &StageSource> =
        plan.missing.iter().map(|m| (&m.path, &m.source)).collect();
    let asked: Vec<StorePath> = all.iter().cloned().collect();
    for round in 0..=MAX_ROUNDS {
        let mut conn = core.transfer.get().await?;
        let t0 = Instant::now();
        let valid =
            match tokio::time::timeout(core.settings.op_timeout, conn.query_valid(&all, false))
                .await
            {
                Ok(Ok(v)) => v,
                Ok(Err(e)) => {
                    return Err(core
                        .lost(LostAt::Staging, Some(&conn), "querying", e)
                        .into());
                }
                Err(_) => {
                    return Err(core
                        .lost(LostAt::Staging, Some(&conn), "querying", "timed out")
                        .into());
                }
            };
        core.calib.lock().c_fixed.update(t0.elapsed().as_secs_f64());
        core.inventory.record_probe(&asked, &valid, Instant::now());
        let missing: Vec<StorePath> = all.difference(&valid).cloned().collect();
        if missing.is_empty() {
            conn.release();
            return Ok(moved);
        }
        let (claim, theirs) = core.inflight.claim(&missing);
        if theirs.is_empty() || round == MAX_ROUNDS {
            moved.add(upload(core, &mut conn, &missing, &sources, events).await?);
            conn.release();
            drop(claim);
            core.inventory
                .mark_present(all.iter(), ObservedSource::Staged, Instant::now());
            return Ok(moved);
        }
        // Someone else is uploading part of it: let them finish (without
        // holding claims they might wait for), then look again.
        conn.release();
        drop(claim);
        for mut rx in theirs {
            let _ = rx.changed().await;
        }
    }
    Err(Lost::new(
        LostAt::Staging,
        format!("copying inputs to '{}': gave up", core.uri),
    )
    .into())
}

/// The paths of one source.
struct Group {
    src: Arc<dyn PathSource>,
    paths: Vec<StorePath>,
    /// The machine holding them (relays and direct fetches).
    holder: Option<ExecutorId>,
    /// Fetched directly by the machine ([`StageSource::Peer`]).
    direct: bool,
}

/// A CAS source whose manifests get home's countersignatures added
/// (relaying an intermediate by CAS, `docs/m6-design.md` §4.2, or home's
/// upload signature on its own paths).
struct Countersigned {
    inner: Arc<dyn CasSource>,
    sigs: Arc<HashMap<StorePath, BTreeSet<Signature>>>,
    granter: Arc<dyn Granter>,
}

impl CasSource for Countersigned {
    fn manifests(
        &self,
        paths: Vec<StorePath>,
    ) -> BoxFuture<'static, Result<Vec<PathManifestBody>, String>> {
        let f = self.inner.manifests(paths);
        let (sigs, granter) = (Arc::clone(&self.sigs), Arc::clone(&self.granter));
        Box::pin(async move {
            let mut ms = f.await?;
            for m in &mut ms {
                if let Some(s) = sigs.get(&m.path) {
                    m.manifest = granter.add_signatures(&m.manifest, s)?;
                }
            }
            Ok(ms)
        })
    }

    fn pack(&self, keys: Vec<ObjectKey>) -> BoxFuture<'static, Result<Bytes, String>> {
        self.inner.pack(keys)
    }

    fn stage_body(
        &self,
        paths: Vec<StorePath>,
        hints: Vec<(StorePath, [u8; 32])>,
        deltas: bool,
        mut sigs: HashMap<StorePath, BTreeSet<Signature>>,
    ) -> Option<Box<dyn ekabuild_wire::cas::BodySource + Send>> {
        for p in &paths {
            if let Some(s) = self.sigs.get(p) {
                sigs.entry(p.clone()).or_default().extend(s.iter().cloned());
            }
        }
        self.inner.stage_body(paths, hints, deltas, sigs)
    }
}

/// Upload `missing` (all invalid on the remote) from their sources.
async fn upload(
    core: &Arc<Core>,
    conn: &mut RemoteConn,
    missing: &[StorePath],
    sources: &HashMap<&StorePath, &StageSource>,
    events: &EventSink,
) -> Result<StageBytes, StageError> {
    let lost = |m: String| {
        Lost::new(
            LostAt::Staging,
            format!("copying inputs to '{}': {m}", core.uri),
        )
    };
    let source_of = |p: &StorePath| -> StageSource {
        sources
            .get(p)
            .map(|s| (*s).clone())
            .unwrap_or(StageSource::Home)
    };
    let mut todo: Vec<StorePath> = missing.to_vec();

    // The remote substitutes what it can.
    let subst: BTreeSet<StorePath> = todo
        .iter()
        .filter(|p| core.settings.use_substitutes && source_of(p) == StageSource::SelfSubstitute)
        .cloned()
        .collect();
    if !subst.is_empty() {
        let got = conn
            .query_valid(&subst, true)
            .await
            .map_err(|e| core.lost(LostAt::Staging, Some(conn), "substituting on", e))?;
        todo.retain(|p| !got.contains(p));
    }
    if todo.is_empty() {
        return Ok(StageBytes::default());
    }

    // Path infos from each source.
    let mut by_source: BTreeMap<String, Group> = BTreeMap::new();
    let mut src_key: HashMap<StorePath, String> = HashMap::new();
    let holder_lost = |e: &ExecutorId, paths: &[StorePath], why: String| {
        lost(why).with_holders_lost(paths.iter().map(|p| (p.clone(), e.clone())).collect())
    };
    for p in &todo {
        let (key, src, holder, direct) = match source_of(p) {
            StageSource::Relay(e) | StageSource::Peer(e) => {
                let direct = matches!(source_of(p), StageSource::Peer(_));
                let s = core.relays.get(&e).ok_or_else(|| {
                    holder_lost(&e, std::slice::from_ref(p), format!("'{}' is gone", e.0))
                })?;
                let kind = if direct { "peer" } else { "relay" };
                (format!("{kind}:{}", e.0), s, Some(e), direct)
            }
            StageSource::Home | StageSource::SelfSubstitute => {
                ("home".to_owned(), Arc::clone(&core.home), None, false)
            }
        };
        by_source
            .entry(key.clone())
            .or_insert_with(|| Group {
                src,
                paths: Vec::new(),
                holder,
                direct,
            })
            .paths
            .push(p.clone());
        src_key.insert(p.clone(), key);
    }
    let mut infos: HashMap<StorePath, UnkeyedValidPathInfo> = HashMap::new();
    for g in by_source.values() {
        let got = match g.src.path_infos(g.paths.clone()).await {
            Ok(got) => got,
            // A holder that cannot even describe its paths is gone.
            Err(e) => match &g.holder {
                Some(h) => return Err(holder_lost(h, &g.paths, e).into()),
                None => return Err(lost(e).into()),
            },
        };
        for p in &g.paths {
            let Some(i) = got.get(p) else {
                let why = format!(
                    "'{}' is not valid at {}",
                    core.store_dir.display(p),
                    g.src.name()
                );
                return Err(match &g.holder {
                    Some(h) => holder_lost(h, std::slice::from_ref(p), why),
                    None => lost(why),
                }
                .into());
            };
            infos.insert(p.clone(), i.clone());
        }
    }

    // Intermediates (`docs/m6-design.md` §4.2): home's import rule on the
    // holder's infos, then its countersignature. A refusal fails a direct
    // fetch; a relay goes on as in M5 (the machine checks for itself).
    let granter = core.relays.granter();
    let mut added: HashMap<StorePath, BTreeSet<Signature>> = HashMap::new();
    if let Some(gr) = &granter {
        for g in by_source.values() {
            let Some(h) = &g.holder else {
                // Home's own paths: its upload signature.
                let before: Vec<ValidPathInfo> = g
                    .paths
                    .iter()
                    .map(|p| ValidPathInfo {
                        path: p.clone(),
                        info: infos[p].clone(),
                    })
                    .collect();
                for v in gr.sign_uploads(before) {
                    let new: BTreeSet<Signature> = v
                        .info
                        .sigs
                        .difference(&infos[&v.path].sigs)
                        .cloned()
                        .collect();
                    if !new.is_empty() {
                        added.insert(v.path.clone(), new);
                    }
                    infos.insert(v.path, v.info);
                }
                continue;
            };
            let class = core
                .relays
                .holder(h)
                .map_or(ekabuild_sched::executor::TrustClass::Trusted, |x| x.class);
            let before: Vec<ValidPathInfo> = g
                .paths
                .iter()
                .map(|p| ValidPathInfo {
                    path: p.clone(),
                    info: infos[p].clone(),
                })
                .collect();
            match gr.countersign(h, class, before) {
                Ok(after) => {
                    for v in after {
                        let new: BTreeSet<Signature> = v
                            .info
                            .sigs
                            .difference(&infos[&v.path].sigs)
                            .cloned()
                            .collect();
                        if !new.is_empty() {
                            added.insert(v.path.clone(), new);
                        }
                        infos.insert(v.path, v.info);
                    }
                }
                Err(why) if g.direct => return Err(StageError::Rejected(why)),
                Err(why) => tracing::debug!(
                    "relaying from '{}' to '{}' without a countersignature: {why}",
                    h.0,
                    core.uri
                ),
            }
        }
    }
    let added = Arc::new(added);

    let order = topo_sort(&todo, |p| {
        infos
            .get(p)
            .map(|i| i.references.iter().cloned().collect())
            .unwrap_or_default()
    });
    let bytes: u64 = order.iter().map(|p| infos[p].nar_size).sum();
    events.send(BuildEvent::Waiting(format!(
        "copying {} paths ({:.2} MiB) to '{}'",
        order.len(),
        bytes as f64 / f64::from(1u32 << 20),
        core.uri
    )));
    tracing::debug!(
        "staging {} paths ({bytes} bytes) to '{}'",
        order.len(),
        core.uri
    );

    // One upload per run of paths from the same source: directly from a
    // peer holder (§4.2 of `docs/m6-design.md`), else by CAS delta when the
    // source and the remote both can (§2.4), the rest as NARs.
    let t0 = Instant::now();
    let mut wire_bytes = 0u64;
    let mut peer_paths = 0u64;
    let mut moved = StageBytes::default();
    let mut i = 0;
    while i < order.len() {
        let key = &src_key[&order[i]];
        let mut j = i;
        while j < order.len() && src_key[&order[j]] == *key {
            j += 1;
        }
        let g = &by_source[key];
        let src = Arc::clone(&g.src);
        let mut run: Vec<StorePath> = order[i..j].to_vec();
        if g.direct
            && let Some(h) = &g.holder
        {
            let holder = core
                .relays
                .holder(h)
                .ok_or_else(|| holder_lost(h, &run, format!("'{}' is gone", h.0)))?;
            let d = super::direct::fetch(core, conn, h, &holder, &run, &infos, &added).await?;
            peer_paths += d.done.len() as u64;
            moved.peer += d.bytes;
            run = d.fallback;
            if run.is_empty() {
                i = j;
                continue;
            }
        }
        let relayed = g.holder.is_some();
        let before = wire_bytes;
        let n_run = run.len() as u64;
        if let Some(cas_src) = src.cas()
            && super::cas::client(conn, super::cas::STAGE).is_some()
        {
            let cas_src: Arc<dyn CasSource> = match &granter {
                Some(gr) if !added.is_empty() => Arc::new(Countersigned {
                    inner: cas_src,
                    sigs: Arc::clone(&added),
                    granter: Arc::clone(gr),
                }),
                _ => cas_src,
            };
            let nar: u64 = run.iter().map(|p| infos[p].nar_size).sum();
            let (rest, sent) = super::cas::stage(core, conn, &cas_src, &run, nar).await?;
            wire_bytes += sent;
            run = rest;
        }
        if relayed {
            core.counters
                .relayed_paths
                .fetch_add(n_run, Ordering::Relaxed);
        }
        if run.is_empty() {
            if relayed {
                moved.relayed += wire_bytes - before;
                core.counters
                    .relayed_bytes
                    .fetch_add(wire_bytes - before, Ordering::Relaxed);
            }
            i = j;
            continue;
        }
        wire_bytes += run.iter().map(|p| infos[p].nar_size).sum::<u64>();
        if relayed {
            moved.relayed += wire_bytes - before;
            core.counters
                .relayed_bytes
                .fetch_add(wire_bytes - before, Ordering::Relaxed);
        }
        let items: Vec<(ValidPathInfo, LazyNar)> = run
            .iter()
            .map(|p| {
                (
                    ValidPathInfo {
                        path: p.clone(),
                        info: infos[p].clone(),
                    },
                    lazy_nar(Arc::clone(&src), p.clone()),
                )
            })
            .collect();
        send(conn, items)
            .await
            .map_err(|e| core.lost(LostAt::Staging, Some(conn), "copying inputs to", e))?;
        i = j;
    }
    let n = order.len() as u64 - peer_paths;
    core.counters.staged_paths.fetch_add(n, Ordering::Relaxed);
    core.counters
        .staged_bytes
        .fetch_add(wire_bytes, Ordering::Relaxed);
    if n > 0 {
        core.calib
            .lock()
            .transfer(true, n, wire_bytes, t0.elapsed().as_secs_f64());
    }
    moved.home = wire_bytes - moved.relayed;
    Ok(moved)
}

/// Upload `items` (references first) on `conn`.
async fn send(conn: &mut RemoteConn, items: Vec<(ValidPathInfo, LazyNar)>) -> ClientResult<()> {
    match &mut conn.client {
        Client::Worker(c) => {
            // Pre-1.35 remotes don't say; like upstream, assume trusted.
            let trusted = c.remote_trusts_us() != Some(TrustedFlag::NotTrusted);
            c.add_multiple_to_store(items, false, trusted).await
        }
        Client::Serve(c) => {
            let plain = items
                .iter()
                .all(|(i, _)| i.info.ca.is_none() && i.info.sigs.is_empty());
            if plain {
                c.import_paths(items).await
            } else {
                for (info, nar) in items {
                    c.add_to_store_nar(&info, nar).await?;
                }
                Ok(())
            }
        }
    }
}
