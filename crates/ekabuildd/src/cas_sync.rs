//! Single-round-trip CAS sync between ekabuildd peers
//! (`ekabuild-cas-sync-1`, `research/cas/single-round-trip-sync.md`): the
//! store-side halves.
//!
//! - **Sender** ([`SyncSender`]): per wanted path, in order, its manifest
//!   as `ekm.v2` (based on the hinted path this store holds with the same
//!   root that holds most of its objects, candidates found by name and
//!   kind as [`NameIndex`] finds delta bases; else complete), then
//!   `delta.v1` records, each file's base chosen among all those hinted
//!   paths as `CasDeltas` chooses it ([`crate::peer_delta::BaseFiles`]),
//!   computed on demand ([`crate::peer_delta::record_for`], within the
//!   asker's budget and the holder's CPU and memory bounds), then every object of
//!   the tree that is neither in the base, nor covered by a delta, nor
//!   sent earlier in the stream, then the path's end. It serves `CasSync`
//!   ([`serve_sync`]) and produces home's `CasStage` body
//!   ([`StageBody`]).
//! - **Resolver** ([`resolve`]): a received manifest against this
//!   store's CAS: the elided part of a based tree is read object by object
//!   from here (verified), so a hint that was wrong only makes the tree
//!   unresolvable (and repaired), never wrong.
//! - **Hints** ([`hints`]): for each wanted path, up to two base
//!   candidates this store holds (by name), with their root ids.
//! - **`CasStage` receiver** ([`receive_stage`]): resolves each manifest,
//!   verifies and stores records as `CasPushStream` does (windows, the
//!   peer's pending quota), applies deltas, and at each path's end adopts
//!   it if nothing is missing, with `CasAdoptPaths`' rules; the answer
//!   names, per path, what is still missing.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use ekabuild_core::StorePath;
use ekabuild_store::objects::ObjectKind;
use ekabuild_wire::cas::{
    self as wcas, BodySource, DeltaWant, ObjectKey, StageResult, SyncItem, SyncRequest, SyncTrailer,
};
use ekabuild_wire::client::sync::ResolvedTree;
use ekabuild_wire::daemon::{NarSink, OpError, Payload};
use ekacas::chunking::is_chunked;
use ekacas::delta::MAX_DELTA_BLOB;
use ekacas::delta_base::{NameIndex, tree_files, version_of};
use ekacas::{
    BaseContent, BlobDigest, BlobIndex, Directory, DirectoryDigest, Layout, ManifestV2, Node,
    PathManifest, Tree,
};
use parking_lot::Mutex;

use crate::add::Roots;
use crate::cas_ops::{Caller, wire_key};
use crate::peer_auth::PeerSession;
use crate::state::{Daemon, op_err};

/// Base candidates hinted per wanted path (§3.1).
pub(crate) const HINTS_PER_PATH: usize = 2;

/// The root id of `p` here, if it is valid with content in the CAS.
pub(crate) fn root_of(d: &Daemon, p: &StorePath) -> Option<[u8; 32]> {
    if !d.is_valid(p).ok()? {
        return None;
    }
    d.store
        .root_node(p)
        .ok()
        .flatten()
        .map(|n| wcas::root_id(&n))
}

/// The root ids of `paths` (zeros for a path without one): the roots
/// section of an inventory answer.
pub(crate) fn roots_of(d: &Daemon, paths: &[StorePath]) -> Vec<[u8; 32]> {
    paths
        .iter()
        .map(|p| {
            d.store
                .root_node(p)
                .ok()
                .flatten()
                .map_or([0; 32], |n| wcas::root_id(&n))
        })
        .collect()
}

/// Have hints for `want`: per wanted path, up to [`HINTS_PER_PATH`] base
/// candidates this store holds (as the static client's
/// `base_candidates`), with their root ids.
pub(crate) fn hints(d: &Daemon, want: &[StorePath]) -> Result<Vec<(StorePath, [u8; 32])>, String> {
    let local = d.store.materialised_paths().map_err(|e| e.to_string())?;
    let index = NameIndex::new(local.iter().map(|p| (p.name(), p.clone())));
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for p in want {
        let mut c = index.candidates(p.name(), p);
        c.sort();
        c.truncate(HINTS_PER_PATH);
        for b in c {
            if seen.insert(b.clone())
                && let Some(r) = root_of(d, &b)
            {
                out.push((b, r));
            }
        }
    }
    out.truncate(wcas::MAX_SYNC_HINTS);
    Ok(out)
}

/// Every object of `m`'s tree, as wire keys (sorted, unique).
fn tree_keys(m: &PathManifest) -> Result<Vec<ObjectKey>, String> {
    Ok(
        ekabuild_store::manifest::object_keys(&m.tree, &m.statement.root)
            .map_err(|e| e.to_string())?
            .iter()
            .map(|k| wire_key(k.kind, &k.digest))
            .collect(),
    )
}

/// Resolve a received `ekm.v2` manifest of `path` against this store's
/// CAS (see the module docs): the complete `ekm.v1` manifest and the keys
/// of its tree. Inline directories are authenticated by their digests;
/// the rest is read (verified) from here.
pub(crate) fn resolve(d: &Daemon, path: &StorePath, bytes: &[u8]) -> Result<ResolvedTree, String> {
    let v = ManifestV2::decode(bytes).map_err(|e| format!("bad manifest: {e}"))?;
    if v.statement.store_path != d.store_dir().display(path) {
        return Err(format!(
            "the manifest is for '{}', not '{}'",
            v.statement.store_path,
            d.print(path)
        ));
    }
    let objects = d.store.objects();
    let root = v.statement.root.clone();
    let mut dirs: Vec<Directory> = Vec::new();
    let mut seen: HashSet<DirectoryDigest> = HashSet::new();
    let mut blobs: HashMap<BlobDigest, BlobIndex> = HashMap::new();
    let mut stack = vec![root.clone()];
    while let Some(n) = stack.pop() {
        match n {
            Node::Symlink { .. } => {}
            Node::File { digest, size, .. } => {
                if is_chunked(size) && !blobs.contains_key(&digest) {
                    let idx = match v.blob_indexes.get(&digest) {
                        Some(i) => i.clone(),
                        None => objects
                            .get_blob_index(digest)
                            .map_err(|e| format!("blob index {digest} is not here: {e}"))?,
                    };
                    if idx.total_size() != size {
                        return Err(format!("blob index {digest} does not match its size"));
                    }
                    blobs.insert(digest, idx);
                }
            }
            Node::Directory { digest, size } => {
                if !seen.insert(digest) {
                    continue;
                }
                let dir = match v.directories.get(&digest) {
                    Some(x) => x.clone(),
                    None => objects
                        .get_directory(digest)
                        .map_err(|e| format!("directory {digest} is not here: {e}"))?,
                };
                if dir.size() != size {
                    return Err(format!("directory {digest} does not match its size"));
                }
                stack.extend(dir.iter().map(|(_, n)| n.clone()));
                dirs.push(dir);
            }
        }
    }
    let tree = Tree::new(&root, dirs, blobs).map_err(|e| format!("tree: {e}"))?;
    let m = PathManifest {
        statement: v.statement,
        sigs: v.sigs,
        cas_sigs: v.cas_sigs,
        tree,
        layout: Layout::new(),
    };
    m.validate().map_err(|e| format!("bad manifest: {e}"))?;
    Ok(ResolvedTree {
        keys: tree_keys(&m)?,
        manifest: m.encode().map_err(|e| e.to_string())?,
    })
}

// ---------------------------------------------------------------------
// Sender

/// Test lies told to grantees (`crate::cas_ops`'s fault hook).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SyncLie {
    Chunk,
    NarHash,
}

/// One wanted path, planned.
struct PathPlan {
    manifest: Vec<u8>,
    based: bool,
    /// Objects to send if no delta is.
    keys: Vec<ObjectKey>,
    /// Deltas worth computing, and the keys each one covers (only its
    /// target's).
    wants: Vec<(DeltaWant, Vec<ObjectKey>)>,
    /// Objects of the tree left out because the base holds them.
    skipped: u64,
}

/// Every distinct file of `m`'s tree with its keys.
fn file_keys(m: &PathManifest) -> Vec<(BlobDigest, Vec<ObjectKey>)> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    let mut files = vec![&m.statement.root];
    for d in m.tree.directories() {
        files.extend(d.iter().map(|(_, n)| n));
    }
    for n in files {
        let Node::File { digest, size, .. } = n else {
            continue;
        };
        if !seen.insert(*digest) {
            continue;
        }
        let keys = if !is_chunked(*size) {
            vec![wire_key(ObjectKind::Chunk, &digest.digest())]
        } else {
            let mut k = vec![wire_key(ObjectKind::BlobIndex, &digest.digest())];
            if let Some(idx) = m.tree.blob_indexes().get(digest) {
                k.extend(
                    idx.chunks()
                        .iter()
                        .map(|c| wire_key(ObjectKind::Chunk, &c.digest.digest())),
                );
            }
            k
        };
        out.push((*digest, keys));
    }
    out
}

/// Plan `p` (blocking): `None` if this store cannot send it.
#[allow(clippy::too_many_arguments)]
fn plan_path(
    d: &Daemon,
    p: &StorePath,
    index: &NameIndex<StorePath>,
    hint_roots: &HashMap<StorePath, [u8; 32]>,
    sent: &HashSet<ObjectKey>,
    deltas: bool,
    lie: Option<SyncLie>,
    sigs: Vec<ekacas::keys::Signature>,
) -> Option<PathPlan> {
    if !d.is_valid(p).ok()? {
        return None;
    }
    let mut m = match d.store.path_manifest(d.store_dir(), p) {
        Ok(m) => m,
        Err(e) => {
            tracing::debug!("no manifest to sync for '{}': {e}", d.print(p));
            return None;
        }
    };
    m.sigs.extend(sigs);
    let keys = tree_keys(&m).ok()?;
    // Every hinted candidate held here with the same root: the receiver
    // holds each, so deltas may use any of them, file by file, as
    // `CasDeltas` does (concern 301). Candidates are by name and kind, in
    // store path order, as `CasDeltas`' asker has them.
    let mut cands = index.candidates(p.name(), p);
    cands.sort();
    cands.retain(|b| {
        hint_roots
            .get(b)
            .is_some_and(|hr| root_of(d, b).as_ref() == Some(hr))
    });
    // The manifest's base: the candidate holding most of the tree's
    // objects (the first on a tie).
    let mut base: Option<(StorePath, PathManifest, HashSet<ObjectKey>, usize)> = None;
    for b in &cands {
        let Ok(bm) = d.store.path_manifest(d.store_dir(), b) else {
            continue;
        };
        let Ok(bk) = tree_keys(&bm) else { continue };
        let bk: HashSet<ObjectKey> = bk.into_iter().collect();
        let n = keys.iter().filter(|k| bk.contains(*k)).count();
        if base.as_ref().is_none_or(|(_, _, _, best)| n > *best) {
            base = Some((b.clone(), bm, bk, n));
        }
    }
    if lie == Some(SyncLie::NarHash) {
        m.statement.nar_hash[0] ^= 0x01;
        tracing::warn!("lying about the narHash of '{}' in a sync", d.print(p));
    }
    let (v2, base_keys) = match base {
        Some((b, bm, bk, _)) => {
            let content = BaseContent::of(&bm.tree, &bm.statement.root);
            match ManifestV2::based(&m, &d.store_dir().display(&b), &content) {
                Ok(v) => (v, bk),
                Err(e) => {
                    tracing::debug!("no based manifest of '{}': {e}", d.print(p));
                    (ManifestV2::full(&m).ok()?, HashSet::new())
                }
            }
        }
        None => (ManifestV2::full(&m).ok()?, HashSet::new()),
    };
    let based = v2.base.is_some();
    let manifest = v2.encode().ok()?;
    let skipped = keys
        .iter()
        .filter(|k| base_keys.contains(*k) && !sent.contains(*k))
        .count() as u64;
    let send: Vec<ObjectKey> = keys
        .iter()
        .filter(|k| !base_keys.contains(*k) && !sent.contains(*k))
        .copied()
        .collect();
    let mut wants = Vec::new();
    if deltas && !cands.is_empty() {
        let to_send: HashSet<&ObjectKey> = send.iter().collect();
        let files = file_keys(&m);
        let mut refs: HashMap<ObjectKey, u32> = HashMap::new();
        for (_, ks) in &files {
            for k in ks {
                *refs.entry(*k).or_default() += 1;
            }
        }
        let by_digest: HashMap<BlobDigest, &Vec<ObjectKey>> =
            files.iter().map(|(dg, ks)| (*dg, ks)).collect();
        let mut bases = crate::peer_delta::BaseFiles::new(d);
        let pv = version_of(p.name());
        let mut seen = HashSet::new();
        for (rel, target, size) in tree_files(&m.tree, &m.statement.root) {
            if !(crate::peer_delta::MIN_TARGET..=MAX_DELTA_BLOB).contains(&size)
                || !seen.insert(target)
            {
                continue;
            }
            let Some(chunks) = crate::peer_delta::target_chunks(&m, target, size) else {
                continue;
            };
            let mut uniq = HashSet::new();
            let raw: u64 = chunks
                .iter()
                .filter(|(c, _)| {
                    to_send.contains(&wire_key(ObjectKind::Chunk, c)) && uniq.insert(*c)
                })
                .map(|(_, n)| n)
                .sum();
            if raw == 0 {
                continue;
            }
            let Some(bd) = bases.find(&cands, &rel, target, pv) else {
                continue;
            };
            // What a delta replaces: the target's own objects that no
            // other file of the tree needs.
            let cover: Vec<ObjectKey> = by_digest
                .get(&target)
                .map(|ks| {
                    ks.iter()
                        .filter(|k| to_send.contains(k) && refs.get(*k) == Some(&1))
                        .copied()
                        .collect()
                })
                .unwrap_or_default();
            wants.push((
                DeltaWant {
                    base: *bd.as_bytes(),
                    target: *target.as_bytes(),
                    budget: (raw / 2).max(1),
                },
                cover,
            ));
        }
    }
    Some(PathPlan {
        manifest,
        based,
        keys: send,
        wants,
        skipped,
    })
}

/// The path being sent: its objects still to read.
struct Current {
    path: StorePath,
    keys: Vec<ObjectKey>,
    at: usize,
}

/// Produces a sync stream (see the module docs), a few entries at a time.
pub(crate) struct SyncSender {
    d: Arc<Daemon>,
    want: Vec<StorePath>,
    pos: usize,
    index: Arc<NameIndex<StorePath>>,
    hint_roots: Arc<HashMap<StorePath, [u8; 32]>>,
    deltas: bool,
    budget: u64,
    level: i32,
    sent: HashSet<ObjectKey>,
    cur: Option<Current>,
    pub(crate) trailer: SyncTrailer,
    with_trailer: bool,
    finished: bool,
    lie: Option<SyncLie>,
    /// Signatures to add to manifests (`CasStage` from home).
    extra_sigs: HashMap<StorePath, Vec<ekacas::keys::Signature>>,
}

impl SyncSender {
    /// A sender for `req`. `with_trailer`: end with a trailer (`CasSync`).
    pub(crate) fn new(d: &Arc<Daemon>, req: SyncRequest, with_trailer: bool) -> Self {
        let index = NameIndex::new(req.have.iter().map(|(p, _)| (p.name(), p.clone())));
        Self {
            d: Arc::clone(d),
            want: req.want,
            pos: 0,
            index: Arc::new(index),
            hint_roots: Arc::new(req.have.into_iter().collect()),
            deltas: req.deltas,
            budget: req.budget,
            level: crate::peer_delta::level(d),
            sent: HashSet::new(),
            cur: None,
            trailer: SyncTrailer::default(),
            with_trailer,
            finished: false,
            lie: None,
            extra_sigs: HashMap::new(),
        }
    }

    /// Tell grantees the test lie `lie`.
    pub(crate) fn lying(mut self, lie: Option<SyncLie>) -> Self {
        self.lie = lie;
        self
    }

    /// The next entries; `None` at the end.
    pub(crate) async fn next(&mut self) -> Result<Option<Vec<SyncItem>>, String> {
        if self.finished {
            return Ok(None);
        }
        if let Some(cur) = &mut self.cur {
            if cur.at < cur.keys.len() {
                return self.read_batch().await.map(Some);
            }
            let p = cur.path.clone();
            self.cur = None;
            return Ok(Some(vec![SyncItem::PathDone(p)]));
        }
        let Some(p) = self.want.get(self.pos).cloned() else {
            self.finished = true;
            return Ok(self
                .with_trailer
                .then(|| vec![SyncItem::Trailer(self.trailer)]));
        };
        self.pos += 1;
        let plan = {
            let d = Arc::clone(&self.d);
            let (index, roots) = (Arc::clone(&self.index), Arc::clone(&self.hint_roots));
            let sent = std::mem::take(&mut self.sent);
            let (deltas, lie, p2) = (self.deltas, self.lie, p.clone());
            let sigs = self.extra_sigs.get(&p).cloned().unwrap_or_default();
            let (plan, sent) = tokio::task::spawn_blocking(move || {
                let plan = plan_path(&d, &p2, &index, &roots, &sent, deltas, lie, sigs);
                (plan, sent)
            })
            .await
            .map_err(|e| format!("internal error: {e}"))?;
            self.sent = sent;
            plan
        };
        let Some(plan) = plan else {
            return Ok(Some(vec![SyncItem::Unavailable(p)]));
        };
        self.trailer.paths += 1;
        self.trailer.based += u64::from(plan.based);
        self.trailer.skipped += plan.skipped;
        let mut items = vec![SyncItem::Manifest {
            path: p.clone(),
            manifest: plan.manifest,
        }];
        let mut covered: HashSet<ObjectKey> = HashSet::new();
        if !plan.wants.is_empty() {
            // Computed one at a time per stream; the holder's slots
            // (`peer_delta::COMPUTE_SLOTS`) bound them across streams.
            let stats = Mutex::new(crate::peer_delta::ServeStats::default());
            for (w, cover) in &plan.wants {
                let r = crate::peer_delta::record_for(&self.d, *w, self.level, &stats).await;
                let Some(r) = r else { continue };
                let n = r.len() as u64;
                if n > w.budget || n > self.budget {
                    continue;
                }
                self.budget -= n;
                self.trailer.deltas += 1;
                self.trailer.delta_bytes += n;
                covered.extend(cover.iter().copied());
                let mut rec = r.as_ref().clone();
                if self.lie == Some(SyncLie::Chunk)
                    && let Some(b) = rec.last_mut()
                {
                    *b ^= 0x01;
                }
                items.push(SyncItem::Delta(rec));
            }
        }
        let keys: Vec<ObjectKey> = plan
            .keys
            .into_iter()
            .filter(|k| !covered.contains(k))
            .collect();
        self.sent.extend(keys.iter().copied());
        self.sent.extend(covered);
        self.cur = Some(Current {
            path: p,
            keys,
            at: 0,
        });
        Ok(Some(items))
    }

    /// The next records of the current path, about
    /// [`wcas::BATCH_BYTES`] at a time.
    async fn read_batch(&mut self) -> Result<Vec<SyncItem>, String> {
        let Some(cur) = &mut self.cur else {
            return Ok(Vec::new());
        };
        let d = Arc::clone(&self.d);
        let keys: Vec<ObjectKey> = cur.keys[cur.at..].to_vec();
        let lie = self.lie;
        let items = tokio::task::spawn_blocking(move || {
            let objects = d.store.objects();
            let mut out = Vec::new();
            let mut bytes = 0u64;
            for k in &keys {
                if !out.is_empty() && bytes >= wcas::BATCH_BYTES {
                    break;
                }
                let rec = crate::cas_ops::key_of(k).and_then(|(kind, digest)| {
                    objects.read_record(digest, kind).map_err(|e| e.to_string())
                });
                match rec {
                    Ok(mut r) => {
                        bytes += r.len() as u64;
                        if lie == Some(SyncLie::Chunk)
                            && let Some(b) = r.last_mut()
                        {
                            *b ^= 0x01;
                        }
                        out.push(SyncItem::Record(r));
                    }
                    Err(e) => {
                        tracing::debug!("cannot sync a CAS object: {e}");
                        out.push(SyncItem::Absent(*k));
                    }
                }
            }
            out
        })
        .await
        .map_err(|e| format!("internal error: {e}"))?;
        cur.at += items.len();
        for i in &items {
            if let SyncItem::Record(r) = i {
                self.trailer.objects += 1;
                self.trailer.object_bytes += r.len() as u64;
            }
        }
        Ok(items)
    }
}

/// Serve `CasSync`: the sync stream answering `body` (checked already),
/// after `STDERR_LAST`. A peer reading under a grant may ask only for
/// granted paths.
pub(crate) async fn serve_sync(
    d: &Arc<Daemon>,
    peer: Option<&Arc<PeerSession>>,
    body: &[u8],
    out: &mut wcas::StreamWriter<NarSink>,
    lie: Option<SyncLie>,
    cut: Option<u64>,
) -> Result<(), OpError> {
    let req = SyncRequest::decode(body).map_err(op_err)?;
    if let Some(p) = peer
        && let Some(scope) = p.scoped(ekabuild_wire::worker::Op::CasSync)
        && let Some(x) = req.want.iter().find(|x| !scope.paths.contains(*x))
    {
        return Err(OpError::new(format!(
            "peer {} may not use CasSync: '{}' is outside its grant",
            p.peer.short(),
            d.print(x)
        )));
    }
    let _t = crate::peer_ops::TransferGuard::new();
    let (n, hints) = (req.want.len(), req.have.len());
    let t0 = std::time::Instant::now();
    let mut s = SyncSender::new(d, req, true).lying(lie);
    let mut sent = 0u64;
    while let Some(items) = s.next().await.map_err(OpError::new)? {
        for it in &items {
            out.item(it).await.map_err(op_err)?;
            if let SyncItem::Record(r) | SyncItem::Delta(r) = it {
                sent += r.len() as u64;
                if cut.is_some_and(|at| sent >= at) {
                    tracing::warn!("test fault: cutting a sync stream after {sent} bytes");
                    return Err(OpError::new("test fault: sync stream cut"));
                }
            }
        }
        if items.iter().any(|i| matches!(i, SyncItem::PathDone(_))) {
            // A path is complete: let the asker adopt it now.
            out.flush().await.map_err(op_err)?;
        }
    }
    let t = s.trailer;
    tracing::debug!(
        "CasSync: {n} paths ({} sent, {} based on {hints} hints), {} objects ({} bytes), \
         {} deltas ({} bytes), {} objects left to the hints, in {:.3} s",
        t.paths,
        t.based,
        t.objects,
        t.object_bytes,
        t.deltas,
        t.delta_bytes,
        t.skipped,
        t0.elapsed().as_secs_f64()
    );
    Ok(())
}

/// Whether every path of `paths` has a base among `hints` that this store
/// holds with the same root: `CasStage` sends only what such a base lacks,
/// so a path without one would go whole, where `CasMissing` dedups it
/// against every object the builder holds (concern 269).
pub(crate) fn every_path_based(
    d: &Daemon,
    paths: &[StorePath],
    hints: &[(StorePath, [u8; 32])],
) -> bool {
    let index = NameIndex::new(hints.iter().map(|(p, _)| (p.name(), p.clone())));
    let roots: HashMap<&StorePath, &[u8; 32]> = hints.iter().map(|(p, r)| (p, r)).collect();
    paths.iter().all(|p| {
        index.candidates(p.name(), p).iter().any(|b| {
            roots
                .get(b)
                .is_some_and(|r| root_of(d, b).as_ref() == Some(*r))
        })
    })
}

/// Home's `CasStage` body: the sync stream of `paths` against `hints`
/// (no trailer), as encoded entries.
pub(crate) struct StageBody {
    sender: SyncSender,
    /// Entry bytes produced.
    pub(crate) bytes: Arc<std::sync::atomic::AtomicU64>,
}

impl StageBody {
    /// Add `sigs` to the manifests of their paths (home's
    /// countersignatures, as staging adds them to `ekm.v1` manifests).
    pub(crate) fn with_sigs(
        mut self,
        sigs: HashMap<StorePath, std::collections::BTreeSet<ekabuild_core::Signature>>,
    ) -> Self {
        self.sender.extra_sigs = sigs
            .into_iter()
            .map(|(p, s)| {
                let s = s
                    .into_iter()
                    .map(|s| ekacas::keys::Signature {
                        key_name: s.key_name,
                        sig: s.sig,
                    })
                    .collect();
                (p, s)
            })
            .collect();
        self
    }
}

impl StageBody {
    pub(crate) fn new(
        d: &Arc<Daemon>,
        paths: Vec<StorePath>,
        hints: Vec<(StorePath, [u8; 32])>,
        deltas: bool,
    ) -> Self {
        let req = SyncRequest {
            want: paths,
            have: hints,
            deltas,
            budget: wcas::MAX_RESPONSE,
        };
        Self {
            sender: SyncSender::new(d, req, false),
            bytes: Arc::default(),
        }
    }
}

impl BodySource for StageBody {
    fn next_chunk(&mut self) -> wcas::BoxFuture<'_, std::io::Result<Option<Vec<u8>>>> {
        Box::pin(async move {
            let Some(items) = self.sender.next().await.map_err(std::io::Error::other)? else {
                return Ok(None);
            };
            let mut out = Vec::new();
            for i in &items {
                wcas::encode_sync_item(&mut out, i);
            }
            self.bytes
                .fetch_add(out.len() as u64, std::sync::atomic::Ordering::Relaxed);
            Ok(Some(out))
        })
    }
}

// ---------------------------------------------------------------------
// `CasStage` receiver

/// What the receiver knows of one staged path.
struct Staged {
    path: StorePath,
    tree: Option<ResolvedTree>,
    result: Option<StageResult>,
}

/// Receive a `CasStage` body from `payload` (see the module docs) and
/// answer per path.
pub(crate) async fn receive_stage(
    d: &Arc<Daemon>,
    roots: &Roots,
    caller: Caller<'_>,
    payload: &mut Payload<'_>,
) -> Result<Vec<u8>, OpError> {
    use ekabuild_wire::cas::PushSink as _;
    let _t = crate::peer_ops::TransferGuard::new();
    let mut sink = crate::cas_ops::QuotaSink {
        inner: crate::cas_ops::StoreSink::new(Arc::clone(d)),
        peer: caller.peer,
        // `CasStage` answers per path at its end; no mid-stream acks.
        acks: None,
    };
    let mut window = wcas::CommitWindow::default();
    let mut batch: Vec<Vec<u8>> = Vec::new();
    let mut batch_bytes = 0u64;
    let mut paths: Vec<Staged> = Vec::new();
    let mut at: HashMap<StorePath, usize> = HashMap::new();
    let mut needed: HashSet<ObjectKey> = HashSet::new();
    let keys = caller
        .peer
        .is_some()
        .then(|| crate::keys::PublicKeys::from_settings(caller.settings));
    let (mut dropped, mut rejected, mut deltas) = (0u64, 0u64, 0u64);
    let t0 = std::time::Instant::now();

    // Store what is batched, and commit (pack sync, then index rows).
    macro_rules! flush {
        ($commit:expr) => {{
            if !batch.is_empty() {
                let c = sink
                    .ingest(std::mem::take(&mut batch))
                    .await
                    .map_err(OpError::new)?;
                rejected += c.rejected;
            }
            if $commit && window.pending() > 0 {
                sink.commit().await.map_err(OpError::new)?;
                window.reset();
            }
        }};
    }

    let end: Result<(), String> = loop {
        let item = match wcas::read_sync_item(payload).await {
            Ok(Some(i)) => i,
            Ok(None) => break Ok(()),
            Err(e) => break Err(format!("reading the staged stream: {e}")),
        };
        match item {
            SyncItem::Manifest { path, manifest } => {
                if at.contains_key(&path) {
                    break Err("malformed staged stream: a path twice".into());
                }
                let (dd, p2) = (Arc::clone(d), path.clone());
                let tree = tokio::task::spawn_blocking(move || resolve(&dd, &p2, &manifest))
                    .await
                    .map_err(|e| OpError::new(format!("internal error: {e}")))?;
                let tree = match tree {
                    Ok(t) => {
                        needed.extend(t.keys.iter().copied());
                        Some(t)
                    }
                    Err(e) => {
                        tracing::debug!(
                            "a staged manifest of '{}' cannot be resolved here: {e}",
                            d.print(&path)
                        );
                        None
                    }
                };
                at.insert(path.clone(), paths.len());
                paths.push(Staged {
                    path,
                    tree,
                    result: None,
                });
            }
            SyncItem::Record(r) => {
                if !wcas::record_key(&r).is_some_and(|k| needed.contains(&k)) {
                    dropped += 1;
                    continue;
                }
                let n = r.len() as u64;
                batch.push(r);
                batch_bytes += n;
                window.add(n);
                let due = window.due();
                if batch_bytes >= wcas::BATCH_BYTES || due {
                    flush!(due);
                    batch_bytes = 0;
                }
            }
            SyncItem::Delta(r) => {
                let Ok((dl, _, _)) = ekacas::delta::parse_record(&r) else {
                    continue;
                };
                let target = *dl.target().as_bytes();
                let want = DeltaWant {
                    base: *dl.base().as_bytes(),
                    target,
                    budget: r.len() as u64,
                };
                drop(dl);
                let needs = [ObjectKind::BlobIndex, ObjectKind::Chunk]
                    .iter()
                    .any(|k| needed.contains(&wire_key(*k, &ekacas::Digest::from_bytes(target))));
                if !needs {
                    continue;
                }
                if let Some(p) = caller.peer {
                    p.reserve(r.len() as u64).map_err(OpError::new)?;
                }
                match crate::peer_delta::Asker::apply_to(&Arc::downgrade(d), want, r).await {
                    Ok(()) => deltas += 1,
                    Err(e) => tracing::debug!("a staged delta failed: {e}"),
                }
            }
            SyncItem::PathDone(path) => {
                let Some(&i) = at.get(&path) else {
                    break Err("malformed staged stream: the end of a path not started".into());
                };
                flush!(true);
                batch_bytes = 0;
                let r = finish_path(d, roots, keys.as_ref(), &paths[i]).await?;
                paths[i].result = Some(r);
            }
            SyncItem::Absent(_) => {}
            SyncItem::Unavailable(_) | SyncItem::Trailer(_) => {}
        }
    };
    // Whole records that arrived are kept, even after a failure.
    flush!(true);
    end.map_err(OpError::new)?;
    let mut out = Vec::with_capacity(paths.len());
    let mut adopted = Vec::new();
    for s in &mut paths {
        let r = match s.result.take() {
            Some(r) => r,
            None => finish_path(d, roots, keys.as_ref(), s).await?,
        };
        if r == StageResult::Adopted {
            adopted.push(s.path.clone());
        }
        out.push((s.path.clone(), r));
    }
    if let Some(p) = caller.peer
        && !adopted.is_empty()
    {
        p.release();
        if p.lent().is_some() {
            crate::lease::record(d, caller.peer, adopted.clone(), false).await;
        }
    }
    tracing::debug!(
        "CasStage: {} paths ({} adopted), {} deltas applied, {} records dropped, {} rejected, \
         in {:.3} s",
        out.len(),
        adopted.len(),
        deltas,
        dropped,
        rejected,
        t0.elapsed().as_secs_f64()
    );
    Ok(wcas::encode_stage_results(&out))
}

/// A staged path's answer: adopted (or refused) if nothing is missing.
async fn finish_path(
    d: &Arc<Daemon>,
    roots: &Roots,
    keys: Option<&crate::keys::PublicKeys>,
    s: &Staged,
) -> Result<StageResult, OpError> {
    let Some(t) = &s.tree else {
        return Ok(StageResult::NoTree);
    };
    let (dd, tk) = (Arc::clone(d), t.keys.clone());
    let missing = tokio::task::spawn_blocking(move || crate::cas_ops::missing(&dd, &tk))
        .await
        .map_err(|e| OpError::new(format!("internal error: {e}")))?
        .map_err(OpError::new)?;
    if !missing.is_empty() {
        return Ok(StageResult::Missing(missing));
    }
    let (dd, roots, keys, m) = (
        Arc::clone(d),
        Arc::clone(roots),
        keys.cloned(),
        t.manifest.clone(),
    );
    let r = tokio::task::spawn_blocking(move || {
        crate::cas_ops::adopt_pushed(&dd, &roots, keys.as_ref(), &[&m])
    })
    .await
    .map_err(|e| OpError::new(format!("internal error: {e}")))?;
    Ok(match r {
        Ok(mut v) => match v.pop() {
            Some((_, None)) => StageResult::Adopted,
            Some((_, Some(e))) => StageResult::Refused(e),
            None => StageResult::Refused("nothing adopted".into()),
        },
        Err(e) => StageResult::Refused(e),
    })
}

#[cfg(test)]
#[path = "cas_sync_tests.rs"]
mod tests;
