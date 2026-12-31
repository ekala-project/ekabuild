//! On-demand byte deltas between peers (`CasDeltas`, `docs/m6-design.md`
//! §7, D3, M6c WP8): both halves. The object format and its verifier are
//! M4b's [`ekacas::delta`]; bases are chosen as `ekabuild push
//! --delta-base` chooses them ([`ekacas::delta_base`]).
//!
//! **Asker** ([`Asker`], a [`DeltaSink`]): before a peer fetch or a
//! copy-back fetches objects, for every target file (at least
//! [`MIN_TARGET`] bytes) with missing chunks, find the same file of an
//! older path of the same name this store holds and ask for
//! `(base, target, budget)`, the budget being half the raw bytes of the
//! missing chunks (in the experiment, as good as the exact record cost:
//! `research/experiments/dedup-results.md`, "M6 peer deltas"). Each
//! answer is parsed strictly, must name the pair asked and fit the
//! budget, is applied to the base read (verified) from the CAS, and is
//! accepted only if the output's BLAKE3 is the target digest. Its chunks
//! (and blob index) are then stored as fetched records would be.
//! Anything else (no answer, a lying or corrupt delta, a base that went
//! away) leaves the chunks missing: they are fetched as before.
//!
//! **Holder** ([`serve`]): for each pair whose target (and base) this
//! store holds, a delta at `peer-delta-level` (default [`DEFAULT_LEVEL`]:
//! zstd 3 cost 2% of the CPU of level 19 for 1.3× the bytes), from a
//! byte-bounded LRU ([`CACHE_BYTES`]) or computed with at most
//! [`COMPUTE_SLOTS`] at once (the CPU bound) under a memory budget
//! ([`HOLD_MEMORY`]). A delta larger than the pair's budget is "none".
//! A peer reading under a grant may only ask for targets in its grant;
//! it learns whether this store holds the base it names (one bit), never
//! anything of a blob it does not already hold.
//!
//! Memory: computing needs base + target + the zstd tables; applying
//! needs base + target + the record (zstd decodes in one shot with the
//! base as prefix). Both sides take that from a daemon-wide budget
//! (blobs are at most [`MAX_DELTA_BLOB`], so one delta always fits);
//! responses are at most [`MAX_DELTA_RESPONSE`].

use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::{Arc, OnceLock, Weak};

use ekabuild_core::StorePath;
use ekabuild_wire::cas::{DeltaWant, MAX_DELTA_RESPONSE, ObjectKey};
use ekabuild_wire::client::cas::DeltaSink;
use ekacas::delta::{Delta, MAX_DELTA_BLOB, parse_record};
use ekacas::delta_base::{FileMatcher, NameIndex, tree_files, version_of};
use ekacas::pack::{ObjectKind, PackBuilder, prepare_record};
use ekacas::{BlobDigest, BlobIndex, Digest, PathManifest};
use futures::future::BoxFuture;
use futures::stream::{self, StreamExt as _};
use parking_lot::Mutex;
use tokio::sync::Semaphore;

use crate::state::Daemon;

/// The setting for the zstd level of on-demand deltas.
pub(crate) const LEVEL_SETTING: &str = "peer-delta-level";
/// Its default (the experiment's choice, see the module docs).
pub(crate) const DEFAULT_LEVEL: i32 = 3;
/// Targets smaller than this get no delta (the pair and record overhead,
/// ~200 bytes, eats what it would save; as `ekabuild push`).
pub(crate) const MIN_TARGET: u64 = 2048;
/// Deltas computed at once by the holder (the CPU bound).
pub(crate) const COMPUTE_SLOTS: usize = 2;
/// Bytes of computed delta records the holder keeps.
pub(crate) const CACHE_BYTES: u64 = 256 << 20;
/// The holder's memory budget for deltas being computed.
pub(crate) const HOLD_MEMORY: u64 = 1536 << 20;
/// The asker's memory budget for deltas being applied.
pub(crate) const APPLY_MEMORY: u64 = 1536 << 20;
/// zstd tables of one context with long-distance matching, accounted
/// against [`HOLD_MEMORY`].
const CONTEXT_MEMORY: u64 = 128 << 20;

// Both budgets hold the largest delta a record may describe.
const _: () = assert!(HOLD_MEMORY >= 2 * MAX_DELTA_BLOB + CONTEXT_MEMORY);
const _: () = assert!(APPLY_MEMORY >= 2 * MAX_DELTA_BLOB);

/// A byte budget as a semaphore of MiB.
struct Budget {
    sem: Semaphore,
    mib: u32,
}

impl Budget {
    fn new(bytes: u64) -> Self {
        let mib = u32::try_from(bytes >> 20).unwrap_or(u32::MAX).max(1);
        Self {
            sem: Semaphore::new(mib as usize),
            mib,
        }
    }

    /// Hold `bytes` (rounded up, at most the whole budget) until the
    /// permit is dropped.
    async fn take(&self, bytes: u64) -> Option<tokio::sync::SemaphorePermit<'_>> {
        let want = u32::try_from(bytes.div_ceil(1 << 20))
            .unwrap_or(u32::MAX)
            .clamp(1, self.mib);
        self.sem.acquire_many(want).await.ok()
    }
}

/// A delta's cache key: base, target, zstd level.
type CacheKey = ([u8; 32], [u8; 32], i32);

/// A byte-bounded LRU of delta records by `(base, target, level)`.
#[derive(Default)]
struct Cache {
    map: HashMap<CacheKey, (Arc<Vec<u8>>, u64)>,
    order: BTreeMap<u64, CacheKey>,
    tick: u64,
    bytes: u64,
    cap: u64,
}

impl Cache {
    fn get(&mut self, k: &CacheKey) -> Option<Arc<Vec<u8>>> {
        self.tick += 1;
        let tick = self.tick;
        let (rec, t) = self.map.get_mut(k)?;
        self.order.remove(t);
        *t = tick;
        self.order.insert(tick, *k);
        Some(Arc::clone(rec))
    }

    fn put(&mut self, k: CacheKey, rec: Arc<Vec<u8>>) {
        if rec.len() as u64 > self.cap / 4 || self.map.contains_key(&k) {
            return;
        }
        self.tick += 1;
        self.bytes += rec.len() as u64;
        self.order.insert(self.tick, k);
        self.map.insert(k, (rec, self.tick));
        while self.bytes > self.cap {
            let Some((_, old)) = self.order.pop_first() else {
                break;
            };
            if let Some((r, _)) = self.map.remove(&old) {
                self.bytes -= r.len() as u64;
            }
        }
    }
}

/// The holder's delta records, one cache per daemon: a record is served
/// only by a daemon that held both blobs when it was computed. (A cache
/// shared by every daemon of the process let one test's holder answer for
/// a base it never held.)
pub(crate) struct DeltaCache(Mutex<Cache>);

impl Default for DeltaCache {
    fn default() -> Self {
        Self(Mutex::new(Cache {
            cap: CACHE_BYTES,
            ..Cache::default()
        }))
    }
}

impl std::fmt::Debug for DeltaCache {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let c = self.0.lock();
        f.debug_struct("DeltaCache")
            .field("records", &c.map.len())
            .field("bytes", &c.bytes)
            .finish()
    }
}

/// The holder's process-wide bounds (CPU and memory).
struct Holder {
    slots: Semaphore,
    memory: Budget,
}

fn holder() -> &'static Holder {
    static H: OnceLock<Holder> = OnceLock::new();
    H.get_or_init(|| Holder {
        slots: Semaphore::new(COMPUTE_SLOTS),
        memory: Budget::new(HOLD_MEMORY),
    })
}

fn apply_budget() -> &'static Budget {
    static B: OnceLock<Budget> = OnceLock::new();
    B.get_or_init(|| Budget::new(APPLY_MEMORY))
}

/// `peer-delta-level`, clamped to zstd's range.
pub(crate) fn level(d: &Daemon) -> i32 {
    match d.settings.other.get(LEVEL_SETTING) {
        None => DEFAULT_LEVEL,
        Some(v) => match v.trim().parse::<i32>() {
            Ok(l) => l.clamp(1, 19),
            Err(_) => {
                tracing::warn!("ignoring invalid {LEVEL_SETTING} '{v}'");
                DEFAULT_LEVEL
            }
        },
    }
}

/// What the holder did (tests and logs).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ServeStats {
    pub(crate) computed: u64,
    pub(crate) cached: u64,
    pub(crate) sent: u64,
}

/// The size of blob `digest` in this store, if it holds it.
fn blob_size(d: &Daemon, digest: BlobDigest) -> Option<u64> {
    d.store.objects().read_file(digest).ok().map(|r| r.size())
}

fn read_blob(d: &Daemon, digest: BlobDigest) -> Result<Vec<u8>, String> {
    d.store
        .objects()
        .read_file(digest)
        .map_err(|e| e.to_string())?
        .read_all()
        .map_err(|e| e.to_string())
}

/// One pair's record: cached, or computed under the CPU and memory
/// bounds. `None` if this store lacks either blob or no delta can be made.
pub(crate) async fn record_for(
    d: &Arc<Daemon>,
    w: DeltaWant,
    level: i32,
    stats: &Mutex<ServeStats>,
) -> Option<Arc<Vec<u8>>> {
    let h = holder();
    let key = (w.base, w.target, level);
    if let Some(r) = d.delta_cache.0.lock().get(&key) {
        stats.lock().cached += 1;
        return Some(r);
    }
    if w.base == w.target {
        return None;
    }
    let (base, target) = (
        BlobDigest::from_bytes(w.base),
        BlobDigest::from_bytes(w.target),
    );
    let sizes = {
        let d = Arc::clone(d);
        tokio::task::spawn_blocking(move || Some((blob_size(&d, base)?, blob_size(&d, target)?)))
            .await
            .ok()
            .flatten()
    };
    let (bs, ts) = sizes?;
    if !(1..=MAX_DELTA_BLOB).contains(&bs) || !(1..=MAX_DELTA_BLOB).contains(&ts) {
        return None;
    }
    let _mem = h.memory.take(bs + ts + CONTEXT_MEMORY).await?;
    let _slot = h.slots.acquire().await.ok()?;
    let dd = Arc::clone(d);
    let rec = tokio::task::spawn_blocking(move || -> Result<Vec<u8>, String> {
        let b = read_blob(&dd, base)?;
        let t = read_blob(&dd, target)?;
        let delta = Delta::compute(&b, &t, level).map_err(|e| e.to_string())?;
        Ok(delta.record().bytes)
    })
    .await
    .ok()?;
    match rec {
        Ok(r) => {
            stats.lock().computed += 1;
            let r = Arc::new(r);
            d.delta_cache.0.lock().put(key, Arc::clone(&r));
            Some(r)
        }
        Err(e) => {
            tracing::debug!("no delta: {e}");
            None
        }
    }
}

/// `CasDeltas` on the holder: per want, its record if it fits the budget
/// and the response, else `None`.
pub(crate) async fn serve(
    d: &Arc<Daemon>,
    wants: &[DeltaWant],
) -> (Vec<Option<Vec<u8>>>, ServeStats) {
    let level = level(d);
    let stats = Mutex::new(ServeStats::default());
    let records: Vec<Option<Arc<Vec<u8>>>> = stream::iter(wants.iter().copied())
        .map(|w| record_for(d, w, level, &stats))
        .buffered(COMPUTE_SLOTS)
        .collect()
        .await;
    let out = assemble(wants, records, MAX_DELTA_RESPONSE);
    let mut s = stats.into_inner();
    s.sent = out.iter().filter(|r| r.is_some()).count() as u64;
    (out, s)
}

/// The answers: each record that fits its want's budget, while the
/// records sent stay within `cap` bytes.
fn assemble(
    wants: &[DeltaWant],
    records: Vec<Option<Arc<Vec<u8>>>>,
    cap: u64,
) -> Vec<Option<Vec<u8>>> {
    let mut total = 0u64;
    wants
        .iter()
        .zip(records)
        .map(|(w, r)| {
            let r = r?;
            let n = r.len() as u64;
            (n <= w.budget && total + n <= cap).then(|| {
                total += n;
                r.as_ref().clone()
            })
        })
        .collect()
}

/// Whether a `CasDeltas` request stays within a grant's objects: each
/// target must be one of them (as a blob index, or as the single chunk of
/// a small file).
pub(crate) fn targets_in(wants: &[DeltaWant], keys: &HashSet<ObjectKey>) -> bool {
    wants.iter().all(|w| {
        let key = |kind: ObjectKind| {
            let mut k = [0u8; 33];
            k[0] = kind as u8;
            k[1..].copy_from_slice(&w.target);
            k
        };
        keys.contains(&key(ObjectKind::BlobIndex)) || keys.contains(&key(ObjectKind::Chunk))
    })
}

// ---------------------------------------------------------------------
// Asker

/// The chunks of `target` per `m`'s tree, with their lengths.
pub(crate) fn target_chunks(
    m: &PathManifest,
    target: BlobDigest,
    size: u64,
) -> Option<Vec<(Digest, u64)>> {
    match m.tree.blob_indexes().get(&target) {
        Some(idx) => Some(
            idx.chunks()
                .iter()
                .map(|c| (c.digest.digest(), u64::from(c.len)))
                .collect(),
        ),
        None if size <= ekacas::chunking::CHUNK_THRESHOLD => Some(vec![(target.digest(), size)]),
        None => None,
    }
}

fn chunk_key(d: &Digest) -> ObjectKey {
    let mut k = [0u8; 33];
    k[0] = ObjectKind::Chunk as u8;
    k[1..].copy_from_slice(d.as_bytes());
    k
}

/// The base file of a target file among candidate base paths this store
/// holds (`ekacas::delta_base`'s step 2), shared by `CasDeltas`' asker
/// ([`plan`]) and `CasSync`'s sender (`crate::cas_sync`), so both pick
/// the same bases: the first candidate, in order, with a matching file
/// that is not the target itself and is small enough for a delta. Each
/// candidate's files are read once.
pub(crate) struct BaseFiles<'a> {
    d: &'a Daemon,
    matchers: HashMap<StorePath, Option<FileMatcher<(BlobDigest, u64)>>>,
}

impl<'a> BaseFiles<'a> {
    pub(crate) fn new(d: &'a Daemon) -> Self {
        Self {
            d,
            matchers: HashMap::new(),
        }
    }

    /// The base of `target` at `rel` in a path whose version is `pv`,
    /// among `cands` (in order).
    pub(crate) fn find(
        &mut self,
        cands: &[StorePath],
        rel: &[u8],
        target: BlobDigest,
        pv: Option<&str>,
    ) -> Option<BlobDigest> {
        let d = self.d;
        cands.iter().find_map(|b| {
            let mt = self.matchers.entry(b.clone()).or_insert_with(|| {
                let bm = d.store.path_manifest(d.store_dir(), b).ok()?;
                let files = tree_files(&bm.tree, &bm.statement.root)
                    .into_iter()
                    .map(|(r, dg, s)| (r, (dg, s)));
                Some(FileMatcher::new(files, version_of(b.name())))
            });
            let &(bd, bs) = mt.as_ref()?.find(rel, pv)?;
            (bd != target && (1..=MAX_DELTA_BLOB).contains(&bs)).then_some(bd)
        })
    }
}

/// The pairs worth asking for `manifests`, of whose objects this store
/// lacks `missing` (see the module docs).
pub(crate) fn plan(
    d: &Daemon,
    manifests: &[(StorePath, Vec<u8>)],
    missing: &[ObjectKey],
) -> Result<Vec<DeltaWant>, String> {
    let missing: HashSet<ObjectKey> = missing.iter().copied().collect();
    if missing.is_empty() {
        return Ok(Vec::new());
    }
    let local = d.store.materialised_paths().map_err(|e| e.to_string())?;
    let index = NameIndex::new(local.iter().map(|p| (p.name(), p.clone())));
    let objects = d.store.objects();
    let mut bases = BaseFiles::new(d);
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for (p, bytes) in manifests {
        let m = PathManifest::decode(bytes).map_err(|e| format!("bad manifest: {e}"))?;
        let cands = index.candidates(p.name(), p);
        if cands.is_empty() {
            continue;
        }
        let pv = version_of(p.name());
        for (rel, target, size) in tree_files(&m.tree, &m.statement.root) {
            if !(MIN_TARGET..=MAX_DELTA_BLOB).contains(&size) || seen.contains(&target) {
                continue;
            }
            let Some(chunks) = target_chunks(&m, target, size) else {
                continue;
            };
            let mut uniq = HashSet::new();
            let raw: u64 = chunks
                .iter()
                .filter(|(c, _)| missing.contains(&chunk_key(c)) && uniq.insert(*c))
                .map(|(_, n)| n)
                .sum();
            if raw == 0 {
                continue;
            }
            let Some(base) = bases.find(&cands, &rel, target, pv) else {
                continue;
            };
            let held = objects
                .contains(base.digest(), ObjectKind::BlobIndex)
                .unwrap_or(false)
                || objects
                    .contains(base.digest(), ObjectKind::Chunk)
                    .unwrap_or(false);
            if !held {
                continue;
            }
            seen.insert(target);
            out.push(DeltaWant {
                base: *base.as_bytes(),
                target: *target.as_bytes(),
                budget: (raw / 2).max(1),
            });
        }
    }
    Ok(out)
}

/// Verify `record` as the delta of `want`, apply it, and store the
/// target's missing objects (committed). Returns how many were new.
pub(crate) fn apply(d: &Daemon, want: &DeltaWant, record: &[u8]) -> Result<usize, String> {
    if record.len() as u64 > want.budget {
        return Err(format!(
            "the delta is {} bytes, over its budget of {}",
            record.len(),
            want.budget
        ));
    }
    let (delta, _, n) = parse_record(record).map_err(|e| e.to_string())?;
    if n != record.len() {
        return Err("trailing bytes after the delta record".into());
    }
    if *delta.base().as_bytes() != want.base || *delta.target().as_bytes() != want.target {
        return Err("the delta is not for the pair asked".into());
    }
    let base = read_blob(d, delta.base())?;
    let out = delta.apply(&base).map_err(|e| e.to_string())?;
    drop(base);
    // The target, verified: its chunks (and blob index) as records.
    let objects = d.store.objects();
    let mut pack = PackBuilder::published();
    let mut add = |kind: ObjectKind, digest: Digest, raw: &[u8]| -> Result<(), String> {
        if !objects.contains(digest, kind).map_err(|e| e.to_string())? {
            let r = prepare_record(kind, digest, raw).map_err(|e| e.to_string())?;
            pack.push(&r);
        }
        Ok(())
    };
    match BlobIndex::from_contents(&out) {
        Some((digest, idx)) => {
            for c in ekacas::chunking::chunk_boundaries(&out) {
                let r = c.as_range().ok_or("chunk out of range")?;
                add(ObjectKind::Chunk, Digest::of(&out[r.clone()]), &out[r])?;
            }
            add(ObjectKind::BlobIndex, digest.digest(), &idx.encode())?;
        }
        None => add(ObjectKind::Chunk, Digest::of(&out), &out)?,
    }
    if pack.is_empty() {
        return Ok(0);
    }
    crate::cas_ops::ingest_pack(d, &pack.finish())
}

/// This store as the asking side of `CasDeltas`.
pub(crate) struct Asker(pub(crate) Weak<Daemon>);

impl Asker {
    pub(crate) fn wants_of(
        d: &Weak<Daemon>,
        manifests: Vec<(StorePath, Vec<u8>)>,
        missing: Vec<ObjectKey>,
    ) -> BoxFuture<'static, Result<Vec<DeltaWant>, String>> {
        let d = d.clone();
        Box::pin(async move {
            crate::cas_ops::with_daemon(&d, move |d| plan(d, &manifests, &missing)).await
        })
    }

    pub(crate) fn apply_to(
        d: &Weak<Daemon>,
        want: DeltaWant,
        record: Vec<u8>,
    ) -> BoxFuture<'static, Result<(), String>> {
        let d = d.clone();
        Box::pin(async move {
            // Parse the header first to account its sizes.
            let (delta, _, _) = parse_record(&record).map_err(|e| e.to_string())?;
            let need = delta.base_size() + delta.target_size() + record.len() as u64;
            let _mem = apply_budget()
                .take(need)
                .await
                .ok_or("the delta budget is closed")?;
            drop(delta);
            crate::cas_ops::with_daemon(&d, move |d| apply(d, &want, &record).map(drop)).await
        })
    }
}

impl DeltaSink for Asker {
    fn wants(
        &self,
        manifests: Vec<(StorePath, Vec<u8>)>,
        missing: Vec<ObjectKey>,
    ) -> BoxFuture<'static, Result<Vec<DeltaWant>, String>> {
        Self::wants_of(&self.0, manifests, missing)
    }

    fn apply(&self, want: DeltaWant, record: Vec<u8>) -> BoxFuture<'static, Result<(), String>> {
        Self::apply_to(&self.0, want, record)
    }
}

#[cfg(test)]
#[path = "peer_delta_tests.rs"]
pub(crate) mod tests;
