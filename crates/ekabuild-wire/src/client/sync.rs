//! The receiving side of single-round-trip CAS sync (`CasSync`,
//! `ekabuild-cas-sync-1`, `research/cas/single-round-trip-sync.md` §3):
//! [`sync_paths`].
//!
//! One request names the wanted paths (references first) and a few **have
//! hints** (paths this store holds, with their [`root_id`](crate::cas::root_id)).
//! The sender answers with one stream: per path its manifest (`ekm.v2`,
//! based on a hinted path whose root matches its own copy, else
//! complete), byte deltas against the hinted base, then the objects
//! neither in the base nor covered by a delta, then the path's end.
//!
//! The hints decide only **what is sent**, never what is accepted:
//! 1. each manifest is resolved against this store's own CAS
//!    ([`SyncSink::resolve`]): the elided part of a based tree must be
//!    present here, object by object, or the path is repaired with its
//!    complete manifest (`CasManifests`);
//! 2. every record is verified by its BLAKE3 key and kept only if a
//!    resolved tree needs it; every delta is verified by the sink (its
//!    output must hash to the target); records are committed every
//!    window;
//! 3. at a path's end, this store's exact diff of its tree
//!    ([`PackSink::missing`]) decides: nothing missing, the path is ready;
//!    else the missing objects are **repaired** by `CasFetchStream`, on a
//!    second, already handshaked link when there is one (overlapping the
//!    main stream), else on the main link after the stream;
//! 4. ready paths are adopted in the request's order while the stream
//!    goes on ([`SyncSink::adopt`]: re-render, narHash, signatures, as
//!    `CasAdoptPaths`).
//!
//! **Resumption** (§3.4): after a lost main connection, the paths whose
//! tree is known go to the repair path (only their missing objects are
//! fetched: at most one uncommitted window is sent twice), and the others
//! are asked again with a new `CasSync`, with fresh hints (paths adopted
//! since count). No transfer state is kept by the sender.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use ekabuild_core::StorePath;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::{Notify, mpsc};

use super::cas::{
    Attempts, CasLink, Fail, FetchWindow, PackSink, ResumeOptions, TransferError, TransferReport,
    fetch_resumable, hex_key, recover,
};
use super::{ClientError, WorkerClient};
use crate::cas::{
    self, BoxFuture, DeltaWant, MAX_RESPONSE, ObjectKey, SyncItem, SyncRequest, SyncTrailer,
};

/// A wanted path's tree, resolved against the local store.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedTree {
    /// The complete `ekm.v1` manifest (what [`SyncSink::adopt`] takes).
    pub manifest: Vec<u8>,
    /// Every object of the tree, sorted and unique.
    pub keys: Vec<ObjectKey>,
}

/// Why an adoption failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AdoptFail {
    /// This path is refused (its content, a signature, a reference); the
    /// transfer goes on.
    Refused(String),
    /// The local store failed: the transfer stops.
    Abort(String),
}

/// The local store of a sync.
pub trait SyncSink: PackSink {
    /// Have hints for `want`: for each, up to two base candidates this
    /// store holds (by name, as [`ekacas::delta_base::NameIndex`]), with
    /// their root ids.
    fn hints(&self, want: Vec<StorePath>) -> BoxFuture<'static, Result<crate::cas::Hints, String>>;

    /// Resolve `manifest` (`ekm.v2`, maybe based) of `path` against this
    /// store's CAS: its complete tree. An error means "not here" (the path
    /// is repaired with its complete manifest), not a failure.
    fn resolve(
        &self,
        path: StorePath,
        manifest: Vec<u8>,
    ) -> BoxFuture<'static, Result<ResolvedTree, String>>;

    /// Verify `record` as a delta for `want` (base held here; output
    /// hashing to the target) and store the target's objects durably. An
    /// error leaves them missing.
    fn apply_delta(
        &self,
        want: DeltaWant,
        record: Vec<u8>,
    ) -> BoxFuture<'static, Result<(), String>>;

    /// Make `path` valid from its complete `ekm.v1` manifest, whose
    /// objects and references are present.
    fn adopt(
        &self,
        path: StorePath,
        manifest: Vec<u8>,
    ) -> BoxFuture<'static, Result<(), AdoptFail>>;
}

/// How a sync runs.
#[derive(Debug, Clone)]
pub struct SyncOptions {
    /// Resumption and commit windows, as the resumable fetch.
    pub resume: ResumeOptions,
    /// Ask for deltas (when the sender negotiated `ekabuild-cas-delta-1`).
    pub deltas: bool,
    /// Delta record bytes accepted in all.
    pub delta_budget: u64,
    /// Refuse up front ([`TransferError::Remote`], so the caller runs the
    /// complete sequence) when a wanted path has no hinted base.
    pub require_bases: bool,
}

impl Default for SyncOptions {
    fn default() -> Self {
        Self {
            resume: ResumeOptions::default(),
            deltas: true,
            delta_budget: MAX_RESPONSE,
            require_bases: true,
        }
    }
}

/// What became of one wanted path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SyncOutcome {
    Adopted,
    /// The sender does not hold it (or has no manifest for it).
    Unavailable,
    /// Adoption refused it.
    Refused(String),
    /// Its objects could not be fetched.
    Failed(String),
}

/// What [`sync_paths`] did.
#[derive(Debug, Clone, Default)]
pub struct SyncReport {
    /// Per wanted path, in order.
    pub outcomes: Vec<(StorePath, SyncOutcome)>,
    /// Bytes received: stream entries, repaired records, repair manifests.
    pub bytes: u64,
    /// Request bytes (hints, wanted paths, repair keys).
    pub request_bytes: u64,
    /// Lost connections resumed (main and repair).
    pub resumes: u32,
    /// `CasSync` requests sent.
    pub requests: u32,
    /// Paths that needed a repair, and the objects fetched for them.
    pub repaired_paths: u64,
    pub repaired_objects: u64,
    /// Manifests based on a hint, deltas applied and failed.
    pub based: u64,
    pub deltas_applied: u64,
    pub deltas_failed: u64,
    /// Records dropped: no resolved tree needed them, or they failed
    /// verification.
    pub dropped: u64,
    pub rejected: u64,
    /// The sender's trailers, summed.
    pub sent: SyncTrailer,
    /// Phase timings (§8 step 1): request sent to its first entry, to
    /// its end; repairs; adoptions (summed).
    pub first_entry: Option<Duration>,
    pub stream: Duration,
    pub repair: Duration,
    pub adopt: Duration,
}

impl SyncReport {
    /// Paths adopted.
    pub fn adopted(&self) -> usize {
        self.outcomes
            .iter()
            .filter(|(_, o)| *o == SyncOutcome::Adopted)
            .count()
    }
}

#[derive(Debug)]
enum St {
    /// Nothing known yet: asked by `CasSync`.
    Pending,
    /// Its tree is known; objects may be missing.
    Tree(ResolvedTree),
    /// Every object is present.
    Ready(Vec<u8>),
    Done(SyncOutcome),
}

#[derive(Debug, Default)]
struct Shared {
    st: Vec<St>,
    report: SyncReport,
    /// Producers (stream reader, repairer) still running.
    producers: usize,
    abort: Option<String>,
}

struct State {
    want: Vec<StorePath>,
    index: HashMap<StorePath, usize>,
    inner: Mutex<Shared>,
    changed: Notify,
}

impl State {
    fn lock(&self) -> MutexGuard<'_, Shared> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn set(&self, p: &StorePath, st: St) {
        if let Some(&i) = self.index.get(p) {
            let mut g = self.lock();
            if !matches!(g.st[i], St::Done(_)) {
                g.st[i] = st;
            }
        }
        self.changed.notify_one();
    }

    fn tree(&self, p: &StorePath) -> Option<ResolvedTree> {
        let i = *self.index.get(p)?;
        match &self.lock().st[i] {
            St::Tree(t) => Some(t.clone()),
            _ => None,
        }
    }

    fn producer_done(&self) {
        self.lock().producers -= 1;
        self.changed.notify_one();
    }
}

/// A repair: fetch a path's complete manifest (`None`) or its missing
/// objects.
#[derive(Debug)]
struct Job {
    path: StorePath,
    missing: Option<Vec<ObjectKey>>,
}

/// Sync `want` (references first, none valid here) from the sender on
/// `main` into `sink` (see the module docs). Repairs go to `repair` when
/// given (a second session to the same sender, handshaked alongside the
/// main one), else to `main` after its stream. Errors only when the
/// sender cannot be used at all: a refused `CasSync` before anything was
/// received is [`TransferError::Remote`] and the caller falls back to the
/// complete sequence; per-path failures are in the report.
pub async fn sync_paths<L: CasLink + ?Sized>(
    main: &mut L,
    mut repair: Option<&mut L>,
    want: &[StorePath],
    sink: &Arc<dyn SyncSink>,
    opts: &SyncOptions,
) -> Result<SyncReport, TransferError> {
    let state = State {
        want: want.to_vec(),
        index: want
            .iter()
            .enumerate()
            .map(|(i, p)| (p.clone(), i))
            .collect(),
        inner: Mutex::new(Shared {
            st: want.iter().map(|_| St::Pending).collect(),
            ..Shared::default()
        }),
        changed: Notify::new(),
    };
    let mut att = Attempts {
        opts: &opts.resume,
        stalls: 0,
        best: usize::MAX,
    };
    let mut first = true;
    loop {
        // What is left: paths with a known tree go to the repair path,
        // the others to a new request.
        let (ask, mut known, open) = {
            let g = state.lock();
            let mut ask = Vec::new();
            let mut known = Vec::new();
            let mut open = 0;
            for (i, st) in g.st.iter().enumerate() {
                match st {
                    St::Pending => ask.push(state.want[i].clone()),
                    St::Tree(_) => known.push(state.want[i].clone()),
                    St::Ready(_) => {}
                    St::Done(_) => continue,
                }
                open += 1;
            }
            (ask, known, open)
        };
        if open == 0 {
            break;
        }
        att.start(open);
        let mut jobs = Vec::new();
        for p in known.drain(..) {
            let Some(t) = state.tree(&p) else { continue };
            let missing = sink
                .missing(t.keys.clone())
                .await
                .map_err(TransferError::Local)?;
            if missing.is_empty() {
                state.set(&p, St::Ready(t.manifest));
            } else {
                jobs.push(Job {
                    path: p,
                    missing: Some(missing),
                });
            }
        }
        let hints = if ask.is_empty() {
            Vec::new()
        } else {
            sink.hints(ask.clone())
                .await
                .map_err(TransferError::Local)?
        };
        // A path without a hinted base would come whole, where the
        // complete sequence's exact diff skips every object held here
        // (concern 269): use the complete sequence then.
        if first && opts.require_bases && !every_path_hinted(&ask, &hints) {
            return Err(TransferError::Remote(
                "a wanted path has no base here to sync against".into(),
            ));
        }
        let (tx, rx) = mpsc::unbounded_channel::<Job>();
        for j in jobs {
            let _ = tx.send(j);
        }
        state.lock().producers = 2;
        let separate = repair.is_some();
        let (main_rx, repair_rx) = if separate {
            (None, Some(rx))
        } else {
            (Some(rx), None)
        };
        let reader = async {
            let r = if ask.is_empty() {
                Ok(())
            } else {
                read_stream(main, &state, sink, opts, &ask, hints, &tx).await
            };
            drop(tx);
            let r = match (r, main_rx) {
                (r, None) => r,
                // No second link: the repairs run here, after the stream.
                (r, Some(mut rx)) => {
                    let r = match r {
                        Err(Fail::Remote(e, true)) => {
                            let mut tr = TransferReport::default();
                            let mut a = Attempts {
                                opts: &opts.resume,
                                stalls: 0,
                                best: usize::MAX,
                            };
                            let rec =
                                recover(main, &mut a, &mut tr, Fail::Remote(e.clone(), true)).await;
                            state.lock().report.resumes += tr.resumes;
                            match rec {
                                Ok(()) => Err(Fail::Remote(e, true)),
                                Err(t) => Err(Fail::Remote(t.to_string(), false)),
                            }
                        }
                        r => r,
                    };
                    if !matches!(r, Err(Fail::Remote(_, false)) | Err(Fail::Local(_)))
                        && let Err(e) = run_repairs(main, &state, sink, opts, &mut rx).await
                    {
                        state.lock().abort.get_or_insert(e);
                    }
                    r
                }
            };
            state.producer_done();
            r
        };
        let repairer = async {
            if let (Some(link), Some(mut rx)) = (repair.as_deref_mut(), repair_rx)
                && let Err(e) = run_repairs(link, &state, sink, opts, &mut rx).await
            {
                state.lock().abort.get_or_insert(e);
            }
            state.producer_done();
        };
        let adopter = adopt_in_order(&state, sink);
        let (res, (), ()) = tokio::join!(reader, repairer, adopter);
        if let Some(e) = state.lock().abort.take() {
            return Err(TransferError::Local(e));
        }
        match res {
            Ok(()) => {
                // Anything still open made no progress this round.
                let open = state
                    .lock()
                    .st
                    .iter()
                    .filter(|s| !matches!(s, St::Done(_)))
                    .count();
                if open > 0 {
                    att.failed("paths still incomplete after a sync")?;
                }
            }
            Err(Fail::Local(e)) => return Err(TransferError::Local(e)),
            Err(Fail::Remote(e, false)) => {
                let nothing = first && state.lock().report.bytes == 0;
                if nothing {
                    return Err(TransferError::Remote(e));
                }
                // Refused midway: what is not done fails.
                let mut g = state.lock();
                for s in g.st.iter_mut() {
                    if !matches!(s, St::Done(_)) {
                        *s = St::Done(SyncOutcome::Failed(e.clone()));
                    }
                }
            }
            Err(Fail::Remote(e, true)) => {
                if separate {
                    let mut tr = TransferReport::default();
                    let r = recover(main, &mut att, &mut tr, Fail::Remote(e, true)).await;
                    state.lock().report.resumes += tr.resumes;
                    r?;
                } else {
                    // Reconnected above; count the stall.
                    att.failed(&e)?;
                }
            }
        }
        first = false;
    }
    let mut g = state.lock();
    let mut report = std::mem::take(&mut g.report);
    report.outcomes = state
        .want
        .iter()
        .zip(g.st.iter())
        .map(|(p, s)| {
            let o = match s {
                St::Done(o) => o.clone(),
                _ => SyncOutcome::Failed("not completed".into()),
            };
            (p.clone(), o)
        })
        .collect();
    Ok(report)
}

/// Whether every path of `ask` has a base candidate (by name, as the hints
/// were chosen) among `hints`.
fn every_path_hinted(ask: &[StorePath], hints: &[(StorePath, [u8; 32])]) -> bool {
    let index =
        ekacas::delta_base::NameIndex::new(hints.iter().map(|(p, _)| (p.name(), p.clone())));
    ask.iter()
        .all(|p| !index.candidates(p.name(), p).is_empty())
}

/// One `CasSync` request on `main` and its stream (see the module docs).
async fn read_stream<L: CasLink + ?Sized>(
    main: &mut L,
    state: &State,
    sink: &Arc<dyn SyncSink>,
    opts: &SyncOptions,
    ask: &[StorePath],
    hints: Vec<(StorePath, [u8; 32])>,
    repairs: &mpsc::UnboundedSender<Job>,
) -> Result<(), Fail> {
    let c = main
        .client()
        .ok_or_else(|| Fail::Remote("the connection cannot carry CAS operations".into(), false))?;
    let req = SyncRequest {
        want: ask.to_vec(),
        have: hints,
        deltas: opts.deltas && c.has_cas_delta(),
        budget: opts.delta_budget,
    };
    let body = req.encode();
    {
        let mut g = state.lock();
        g.report.request_bytes += body.len() as u64;
        g.report.requests += 1;
    }
    let asked: HashSet<&StorePath> = ask.iter().collect();
    let t0 = Instant::now();
    let packs: Arc<dyn PackSink> = Arc::clone(sink) as Arc<dyn PackSink>;
    let mut win = FetchWindow::new(opts.resume.window.clone());
    let res = read_entries(c, &req, state, sink, &asked, repairs, &mut win, t0).await;
    // Verified records are kept even after a cut.
    let commit = win.commit(&packs).await;
    state.lock().report.stream += t0.elapsed();
    match (res, commit) {
        (Err(Fail::Local(e)), _) | (_, Err(Fail::Local(e))) => Err(Fail::Local(e)),
        (r, _) => r,
    }
}

#[allow(clippy::too_many_arguments)]
async fn read_entries<R, W>(
    c: &mut WorkerClient<R, W>,
    req: &SyncRequest,
    state: &State,
    sink: &Arc<dyn SyncSink>,
    asked: &HashSet<&StorePath>,
    repairs: &mpsc::UnboundedSender<Job>,
    win: &mut FetchWindow,
    t0: Instant,
) -> Result<(), Fail>
where
    R: AsyncRead + Unpin + Send,
    W: AsyncWrite + Unpin + Send,
{
    let packs: Arc<dyn PackSink> = Arc::clone(sink) as Arc<dyn PackSink>;
    let mut s = match c.cas_sync(req).await {
        Ok(s) => s,
        Err(e) => return Err(Fail::Remote(e.to_string(), !e.is_recoverable())),
    };
    let lost = |e: ClientError| Fail::Remote(e.to_string(), true);
    let proto = |what: &str| Fail::Remote(format!("protocol error: {what}"), true);
    let mut needed: HashSet<ObjectKey> = HashSet::new();
    let mut seen: HashSet<StorePath> = HashSet::new();
    let mut ended: HashSet<StorePath> = HashSet::new();
    let mut first = true;
    let mut trailer = false;
    loop {
        let Some(item) = s.next_sync_item().await.map_err(lost)? else {
            break;
        };
        if first {
            first = false;
            state.lock().report.first_entry.get_or_insert(t0.elapsed());
        }
        if trailer {
            return Err(proto("an entry after the trailer"));
        }
        match item {
            SyncItem::Manifest { path, manifest } => {
                if !asked.contains(&path) || !seen.insert(path.clone()) {
                    return Err(proto("a manifest of a path not asked for"));
                }
                let n = manifest.len() as u64;
                let based = ekacas::ManifestV2::decode(&manifest).is_ok_and(|v| v.base.is_some());
                {
                    let mut g = state.lock();
                    g.report.bytes += n;
                    if based {
                        g.report.based += 1;
                    }
                }
                match sink.resolve(path.clone(), manifest).await {
                    Ok(t) => {
                        needed.extend(t.keys.iter().copied());
                        state.set(&path, St::Tree(t));
                    }
                    Err(e) => {
                        tracing::debug!(
                            "cannot resolve the synced manifest of '{path}' here ({e}); repairing it"
                        );
                        let _ = repairs.send(Job {
                            path: path.clone(),
                            missing: None,
                        });
                    }
                }
            }
            SyncItem::Unavailable(path) => {
                if !asked.contains(&path) || !seen.insert(path.clone()) {
                    return Err(proto("an unavailable path not asked for"));
                }
                ended.insert(path.clone());
                state.set(&path, St::Done(SyncOutcome::Unavailable));
            }
            SyncItem::Delta(rec) => {
                state.lock().report.bytes += rec.len() as u64;
                let Ok((d, _, n)) = ekacas::delta::parse_record(&rec) else {
                    state.lock().report.deltas_failed += 1;
                    continue;
                };
                let (base, target) = (*d.base().as_bytes(), *d.target().as_bytes());
                drop(d);
                let wanted = [cas_kind::BLOB_INDEX, cas_kind::CHUNK].iter().any(|k| {
                    let mut key = [0u8; 33];
                    key[0] = *k;
                    key[1..].copy_from_slice(&target);
                    needed.contains(&key)
                });
                if !wanted || n != rec.len() {
                    state.lock().report.deltas_failed += 1;
                    continue;
                }
                let want = DeltaWant {
                    base,
                    target,
                    budget: rec.len() as u64,
                };
                match sink.apply_delta(want, rec).await {
                    Ok(()) => state.lock().report.deltas_applied += 1,
                    Err(e) => {
                        tracing::debug!("a synced delta failed; its chunks are repaired: {e}");
                        state.lock().report.deltas_failed += 1;
                    }
                }
            }
            SyncItem::Record(r) => {
                state.lock().report.bytes += r.len() as u64;
                let Some(key) = cas::record_key(&r).filter(|k| needed.contains(k)) else {
                    state.lock().report.dropped += 1;
                    continue;
                };
                match cas::verify_record(&r, &key) {
                    Ok(()) => win.push(&r),
                    Err(e) => {
                        tracing::warn!("rejected object {} from the sender: {e}", hex_key(&key));
                        state.lock().report.rejected += 1;
                    }
                }
                if win.due() {
                    win.commit(&packs).await?;
                }
            }
            SyncItem::Absent(_) => {}
            SyncItem::PathDone(path) => {
                if !seen.contains(&path) || !ended.insert(path.clone()) {
                    return Err(proto("the end of a path not started"));
                }
                win.commit(&packs).await?;
                if let Some(t) = state.tree(&path) {
                    let missing = sink.missing(t.keys.clone()).await.map_err(Fail::Local)?;
                    if missing.is_empty() {
                        state.set(&path, St::Ready(t.manifest));
                    } else {
                        let _ = repairs.send(Job {
                            path,
                            missing: Some(missing),
                        });
                    }
                }
            }
            SyncItem::Trailer(t) => {
                trailer = true;
                let mut g = state.lock();
                let sum = &mut g.report.sent;
                sum.paths += t.paths;
                sum.based += t.based;
                sum.objects += t.objects;
                sum.object_bytes += t.object_bytes;
                sum.deltas += t.deltas;
                sum.delta_bytes += t.delta_bytes;
                sum.skipped += t.skipped;
            }
        }
    }
    if !trailer || ended.len() != asked.len() {
        return Err(proto("the sync stream ended early"));
    }
    Ok(())
}

/// Object kinds as their key bytes.
mod cas_kind {
    pub(super) const CHUNK: u8 = ekacas::pack::ObjectKind::Chunk as u8;
    pub(super) const BLOB_INDEX: u8 = ekacas::pack::ObjectKind::BlobIndex as u8;
}

/// Run repair jobs from `rx` on `link` until it closes, a batch at a
/// time: one `CasManifests` for the paths whose manifest could not be
/// resolved, then one resumable `CasFetchStream` for every missing object.
/// Paths whose repair fails are failed. `Err`: the local store failed.
async fn run_repairs<L: CasLink + ?Sized>(
    link: &mut L,
    state: &State,
    sink: &Arc<dyn SyncSink>,
    opts: &SyncOptions,
    rx: &mut mpsc::UnboundedReceiver<Job>,
) -> Result<(), String> {
    let packs: Arc<dyn PackSink> = Arc::clone(sink) as Arc<dyn PackSink>;
    while let Some(j) = rx.recv().await {
        let mut batch = vec![j];
        while let Ok(j) = rx.try_recv() {
            batch.push(j);
        }
        let t0 = Instant::now();
        let mut fetch: Vec<(StorePath, ResolvedTree)> = Vec::new();
        let mut keys: Vec<ObjectKey> = Vec::new();
        let no_tree: Vec<StorePath> = batch
            .iter()
            .filter(|j| j.missing.is_none())
            .map(|j| j.path.clone())
            .collect();
        for j in batch {
            if let Some(m) = j.missing
                && let Some(t) = state.tree(&j.path)
            {
                keys.extend(m);
                fetch.push((j.path, t));
            }
        }
        if !no_tree.is_empty() {
            match repair_manifests(link, &no_tree).await {
                Ok(ms) => {
                    let got: HashSet<&StorePath> = ms.iter().map(|m| &m.path).collect();
                    for p in no_tree.iter().filter(|p| !got.contains(p)) {
                        state.set(p, St::Done(SyncOutcome::Unavailable));
                    }
                    {
                        let mut g = state.lock();
                        for m in &ms {
                            g.report.bytes += m.manifest.len() as u64;
                            g.report.request_bytes += m.path.base_name().len() as u64 + 8;
                        }
                    }
                    for m in ms {
                        if !state.index.contains_key(&m.path) {
                            continue;
                        }
                        let t = ResolvedTree {
                            manifest: m.manifest,
                            keys: m.keys,
                        };
                        let missing = sink.missing(t.keys.clone()).await?;
                        keys.extend(missing);
                        state.set(&m.path, St::Tree(t.clone()));
                        fetch.push((m.path, t));
                    }
                }
                Err(e) => {
                    for p in &no_tree {
                        state.set(p, St::Done(SyncOutcome::Failed(e.clone())));
                    }
                }
            }
        }
        if fetch.is_empty() {
            continue;
        }
        keys.sort_unstable();
        keys.dedup();
        let res = fetch_resumable(link, &keys, &packs, &opts.resume).await;
        {
            let mut g = state.lock();
            g.report.repaired_paths += fetch.len() as u64;
            g.report.repair += t0.elapsed();
        }
        match res {
            Ok(r) => {
                {
                    let mut g = state.lock();
                    g.report.bytes += r.bytes;
                    g.report.request_bytes += r.key_bytes;
                    g.report.resumes += r.resumes;
                    g.report.repaired_objects += r.objects;
                }
                for (p, t) in fetch {
                    state.set(&p, St::Ready(t.manifest));
                }
            }
            Err(TransferError::Local(e)) => return Err(e),
            Err(e) => {
                tracing::info!("repairing synced paths failed: {e}");
                for (p, _) in fetch {
                    state.set(&p, St::Done(SyncOutcome::Failed(e.to_string())));
                }
            }
        }
    }
    Ok(())
}

/// `CasManifests` for `paths` on `link`, reconnecting once after a lost
/// connection.
async fn repair_manifests<L: CasLink + ?Sized>(
    link: &mut L,
    paths: &[StorePath],
) -> Result<Vec<crate::cas::PathManifestBody>, String> {
    for attempt in 0..2 {
        let c = link
            .client()
            .ok_or_else(|| "the connection cannot carry CAS operations".to_owned())?;
        match c.cas_manifests(paths).await {
            Ok(ms) => return Ok(ms),
            Err(e) if attempt == 0 && (c.is_broken() || !e.is_recoverable()) => {
                link.reconnect().await?;
            }
            Err(e) => return Err(e.to_string()),
        }
    }
    Err("the sender is gone".into())
}

/// Adopt ready paths in the request's (reference) order while the
/// producers run; returns once they are done and nothing more can be
/// adopted.
async fn adopt_in_order(state: &State, sink: &Arc<dyn SyncSink>) {
    let mut next = 0;
    loop {
        let job = {
            let g = state.lock();
            while next < g.st.len() && matches!(g.st[next], St::Done(_)) {
                next += 1;
            }
            if next == g.st.len() || g.abort.is_some() {
                None
            } else if let St::Ready(m) = &g.st[next] {
                Some(Some(m.clone()))
            } else if g.producers == 0 {
                None
            } else {
                Some(None)
            }
        };
        match job {
            None => {
                // Paths ready behind one that is not stay for the next round.
                return;
            }
            Some(None) => state.changed.notified().await,
            Some(Some(m)) => {
                let p = state.want[next].clone();
                let t0 = Instant::now();
                let r = sink.adopt(p.clone(), m).await;
                let mut g = state.lock();
                g.report.adopt += t0.elapsed();
                g.st[next] = St::Done(match r {
                    Ok(()) => SyncOutcome::Adopted,
                    Err(AdoptFail::Refused(e)) => SyncOutcome::Refused(e),
                    Err(AdoptFail::Abort(e)) => {
                        g.abort.get_or_insert(e.clone());
                        SyncOutcome::Failed(e)
                    }
                });
            }
        }
    }
}
