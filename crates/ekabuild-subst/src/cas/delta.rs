//! Byte deltas on the client (M4b, `docs/m4-design.md` §7 step 3; the
//! object format is [`ekacas::delta`]).
//!
//! For each file of a path whose chunks the local CAS lacks, the plan
//! ([`super::plan`]) asks here first. A delta is used when:
//!
//! - the manifest lists one for that target blob from a base blob the
//!   local CAS holds (in practice the same file of the generation being
//!   updated from: the base is pinned by [`CasSession::contains`]); and
//! - its record is smaller than the records of the target's missing
//!   chunks.
//!
//! The delta record is fetched by `Range` (records of one pack coalesced),
//! parsed strictly, applied to the base read from the CAS
//! ([`CasSession::read_blob`], verified), and the output is accepted only
//! if **its BLAKE3 is the target blob digest** and it re-chunks to the
//! chunks the manifest names. Its chunks are then ingested like fetched
//! records. Deltas never touch trust: anything that fails (no base, a
//! fetch error, a corrupt or lying delta) only means the target's chunks
//! are fetched as without deltas.
//!
//! With an `ekm.v2` manifest relative to a base (M7c), a target's blob
//! index may be elided: the delta is then the only way to the file. Its
//! output (verified against the target digest) is chunked here, and its
//! blob index and chunks are ingested; if no delta applies, the path
//! falls back to its complete manifest.
//!
//! Memory: applying a delta holds its base and target (each at most
//! [`MAX_DELTA_BLOB`]) and the record; a daemon-wide budget
//! ([`super::CasConfig::delta_memory`]) bounds what all paths apply at
//! once. zstd decodes in one shot into the target buffer with the base
//! borrowed as its prefix, so no window buffer is allocated beyond them
//! (frames declaring a window above 2^31 are rejected).

use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use bytes::Bytes;
use ekacas::delta::{self, Delta, MAX_DELTA_BLOB, MAX_DELTA_RECORD_LEN};
use ekacas::pack::{self, ObjectKind};
use ekacas::{BlobDigest, Digest, Location, Node, PathManifest};
use futures::stream::{self, StreamExt as _};
use tracing::debug;

use super::CasState;
use super::ranges::{self, Item};
use crate::cache::BinaryCache;
use crate::sink::{CasSession, ObjectKey, VerifiedRecord};
use crate::transfer::RangeBody;

/// Delta records of one pack at most this far apart share a range
/// request (small: unwanted deltas from other bases sit between them).
const DELTA_GAP: u64 = 4 << 10;

/// Delta ranges in flight per path.
const PARALLEL_RUNS: usize = 4;

/// Deltas of one fetched run applied at once (each on a blocking thread,
/// under the daemon-wide memory budget).
const PARALLEL_APPLY: usize = 4;

/// One chosen delta.
#[derive(Debug, Clone)]
struct Chosen {
    target: BlobDigest,
    base: BlobDigest,
    loc: Location,
    /// The target's chunks, in content order; `None` when the manifest
    /// elides its blob index (the output's chunking makes it).
    chunks: Option<Vec<Digest>>,
}

/// What [`apply`] did for one path.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct DeltaOutcome {
    /// Deltas applied (targets now present).
    pub applied: u64,
    /// Record bytes of the deltas fetched (applied or not).
    pub bytes: u64,
}

/// Every file of `m`'s tree: blob digest and size, each once.
fn files(m: &PathManifest) -> Vec<(BlobDigest, u64)> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    let mut add = |n: &Node| {
        if let Node::File { digest, size, .. } = n
            && seen.insert(*digest)
        {
            out.push((*digest, *size));
        }
    };
    add(&m.statement.root);
    for d in m.tree.directories() {
        for (_, n) in d {
            add(n);
        }
    }
    out
}

/// The chunks of a target blob per the manifest's tree.
fn target_chunks(m: &PathManifest, target: BlobDigest, size: u64) -> Option<Vec<Digest>> {
    match m.tree.blob_indexes().get(&target) {
        Some(idx) => Some(idx.chunks().iter().map(|c| c.digest.digest()).collect()),
        None if size <= ekacas::chunking::CHUNK_THRESHOLD => Some(vec![target.digest()]),
        None => None,
    }
}

async fn blocking<T: Send + 'static>(
    f: impl FnOnce() -> Result<T, String> + Send + 'static,
) -> Result<T, String> {
    tokio::task::spawn_blocking(crate::activity::on_thread(f))
        .await
        .map_err(|e| e.to_string())
        .and_then(|r| r)
}

/// Chooses, fetches and applies the deltas worth using for the chunks of
/// `m` in `missing`. Failures are logged and leave the chunks missing.
pub async fn apply(
    state: &CasState,
    cache: &Arc<BinaryCache>,
    m: &Arc<PathManifest>,
    session: &Arc<dyn CasSession>,
    missing: &HashSet<ObjectKey>,
    shown: &str,
) -> DeltaOutcome {
    let deltas = m.layout.deltas();
    if deltas.is_empty() {
        return DeltaOutcome::default();
    }
    // Targets with missing chunks and listed deltas, and what their
    // missing chunks would cost.
    let lo = BlobDigest::from_bytes([0; 32]);
    let hi = BlobDigest::from_bytes([0xff; 32]);
    let mut wanted: Vec<(BlobDigest, Option<Vec<Digest>>, u64)> = Vec::new();
    let mut produced = Vec::new();
    for (target, size) in files(m) {
        if size > MAX_DELTA_BLOB || deltas.range((target, lo)..=(target, hi)).next().is_none() {
            continue;
        }
        let Some(chunks) = target_chunks(m, target, size) else {
            if m.tree.is_partial() {
                produced.push(target);
            }
            continue;
        };
        let mut cost = 0u64;
        let mut seen = HashSet::new();
        for c in &chunks {
            let key = (ObjectKind::Chunk, *c);
            if missing.contains(&key) && seen.insert(*c) {
                cost = cost.saturating_add(
                    m.layout
                        .get(ObjectKind::Chunk, *c)
                        .map_or(u64::MAX, |l| u64::from(l.record_len)),
                );
            }
        }
        if cost > 0 {
            wanted.push((target, Some(chunks), cost));
        }
    }
    // Targets only a delta produces, unless already present.
    if !produced.is_empty() {
        let keys: Vec<ObjectKey> = produced
            .iter()
            .map(|t| (ObjectKind::BlobIndex, t.digest()))
            .collect();
        let s = session.clone();
        match blocking(move || s.contains(&keys).map_err(|e| e.to_string())).await {
            Ok(have) => {
                for (t, h) in produced.into_iter().zip(have) {
                    if !h {
                        wanted.push((t, None, u64::MAX));
                    }
                }
            }
            Err(e) => debug!("delta targets of '{shown}': {e}"),
        }
    }
    if wanted.is_empty() {
        return DeltaOutcome::default();
    }
    // Which bases the local CAS holds (and pin them).
    let mut bases: Vec<BlobDigest> = wanted
        .iter()
        .flat_map(|(t, _, _)| deltas.range((*t, lo)..=(*t, hi)).map(|((_, b), _)| *b))
        .collect();
    bases.sort_unstable();
    bases.dedup();
    let keys: Vec<ObjectKey> = bases
        .iter()
        .flat_map(|b| {
            [
                (ObjectKind::BlobIndex, b.digest()),
                (ObjectKind::Chunk, b.digest()),
            ]
        })
        .collect();
    let s = session.clone();
    let present = match blocking(move || s.contains(&keys).map_err(|e| e.to_string())).await {
        Ok(p) => p,
        Err(e) => {
            debug!("delta bases of '{shown}': {e}");
            return DeltaOutcome::default();
        }
    };
    let held: HashSet<BlobDigest> = bases
        .iter()
        .enumerate()
        .filter(|(i, _)| present.get(2 * i) == Some(&true) || present.get(2 * i + 1) == Some(&true))
        .map(|(_, b)| *b)
        .collect();
    let mut chosen: Vec<Chosen> = Vec::new();
    for (target, chunks, cost) in wanted {
        let best = deltas
            .range((target, lo)..=(target, hi))
            .filter(|((_, b), l)| {
                held.contains(b) && u64::from(l.record_len) <= MAX_DELTA_RECORD_LEN
            })
            .min_by_key(|(_, l)| l.record_len);
        if let Some(((_, base), loc)) = best
            && u64::from(loc.record_len) < cost
        {
            chosen.push(Chosen {
                target,
                base: *base,
                loc: loc.clone(),
                chunks,
            });
        }
    }
    if chosen.is_empty() {
        return DeltaOutcome::default();
    }
    debug!("'{shown}': {} byte deltas to apply", chosen.len());

    // Coalesce per pack and fetch.
    let mut by_pack: HashMap<Arc<str>, Vec<usize>> = HashMap::new();
    for (i, c) in chosen.iter().enumerate() {
        by_pack.entry(c.loc.pack.clone()).or_default().push(i);
    }
    let max_run = state.config().max_run.max(1);
    let mut runs = Vec::new();
    for (pack, idx) in by_pack {
        let items = idx
            .iter()
            .map(|&i| Item {
                offset: chosen[i].loc.offset,
                len: u64::from(chosen[i].loc.record_len),
                idx: i,
            })
            .collect();
        for r in ranges::coalesce(items, DELTA_GAP, max_run) {
            runs.push((pack.clone(), r));
        }
    }
    let chosen = Arc::new(chosen);
    let results: Vec<DeltaOutcome> = stream::iter(runs)
        .map(|(pack, run)| {
            let chosen = chosen.clone();
            async move { fetch_run(state, cache, session, &pack, run, &chosen, shown).await }
        })
        .buffer_unordered(PARALLEL_RUNS)
        .collect()
        .await;
    let mut out = DeltaOutcome::default();
    for r in results {
        out.applied += r.applied;
        out.bytes += r.bytes;
    }
    state.note_deltas(out);
    out
}

/// Fetches one run of delta records and applies each.
async fn fetch_run(
    state: &CasState,
    cache: &Arc<BinaryCache>,
    session: &Arc<dyn CasSession>,
    pack: &str,
    run: ranges::Run,
    chosen: &[Chosen],
    shown: &str,
) -> DeltaOutcome {
    let mut out = DeltaOutcome::default();
    let body = match cache
        .get_range(pack, run.start, run.len(), state.config().max_unranged_pack)
        .await
    {
        Ok(RangeBody::Partial(b)) => b,
        Ok(RangeBody::Full(b)) if (b.len() as u64) >= run.end => {
            b.slice(run.start as usize..run.end as usize)
        }
        Ok(_) => {
            debug!("delta pack '{pack}' of '{}': no usable range", cache.uri());
            return out;
        }
        Err(e) => {
            debug!("delta pack '{pack}' of '{}': {e}", cache.uri());
            return out;
        }
    };
    out.bytes = body.len() as u64;
    if (body.len() as u64) < run.len() {
        debug!("delta pack '{pack}' of '{}': short range", cache.uri());
        return out;
    }
    // A run holds many deltas when they are contiguous (packed per base
    // generation, M7c): apply them in parallel.
    let applies: Vec<_> = run
        .items
        .iter()
        .map(|it| {
            let c = &chosen[it.idx];
            let from = (it.offset - run.start) as usize;
            let rec = body.slice(from..from + it.len as usize);
            async move { (c, apply_one(state, session, c, rec).await) }
        })
        .collect();
    let results: Vec<_> = stream::iter(applies)
        .buffer_unordered(PARALLEL_APPLY)
        .collect()
        .await;
    for (c, r) in results {
        match r {
            Ok(true) => out.applied += 1,
            Ok(false) => {}
            Err(e) => debug!(
                "delta {} -> {} for '{shown}' from '{}': {e}; fetching its chunks",
                c.base,
                c.target,
                cache.uri()
            ),
        }
    }
    out
}

/// Verifies, applies and ingests one delta record. `Ok(false)`: the
/// target arrived meanwhile.
async fn apply_one(
    state: &CasState,
    session: &Arc<dyn CasSession>,
    c: &Chosen,
    rec: Bytes,
) -> Result<bool, String> {
    let (d, _, n) = delta::parse_record(&rec).map_err(|e| e.to_string())?;
    if n != rec.len() {
        return Err(format!(
            "record is {n} bytes, the location says {}",
            rec.len()
        ));
    }
    if d.base() != c.base || d.target() != c.target {
        return Err("the record is for other blobs than the manifest says".into());
    }
    // One application per target daemon-wide; another path may be
    // applying (or have applied) the same one.
    let lock = state.delta_lock(c.target);
    let _guard = lock.lock().await;
    let keys: Vec<ObjectKey> = match &c.chunks {
        Some(chunks) => chunks.iter().map(|d| (ObjectKind::Chunk, *d)).collect(),
        None => vec![(ObjectKind::BlobIndex, c.target.digest())],
    };
    let s = session.clone();
    let k = keys.clone();
    let present = blocking(move || s.contains(&k).map_err(|e| e.to_string())).await?;
    if present.iter().all(|p| *p) {
        return Ok(false);
    }
    let _mem = state
        .delta_memory(d.base_size().saturating_add(d.target_size()))
        .await
        .map_err(|e| e.to_string())?;
    let s = session.clone();
    let chunks = c.chunks.clone();
    blocking(move || apply_blocking(&*s, &d, &chunks, &keys, &present)).await?;
    Ok(true)
}

fn apply_blocking(
    session: &dyn CasSession,
    d: &Delta,
    chunks: &Option<Vec<Digest>>,
    keys: &[ObjectKey],
    present: &[bool],
) -> Result<(), String> {
    let base = session
        .read_blob(d.base(), d.base_size())
        .map_err(|e| e.to_string())?
        .ok_or("the base is not readable from the local CAS")?;
    let out = d.apply(&base).map_err(|e| e.to_string())?;
    drop(base);
    let Some(chunks) = chunks else {
        // The output is the target (`apply` verified its digest): its
        // chunks and blob index are what this store would make of it.
        let Some((digest, idx)) = ekacas::BlobIndex::from_contents(&out) else {
            return Err("the target is not a chunked file".into());
        };
        if digest != d.target() {
            return Err("output does not match the target".into());
        }
        let mut records = Vec::new();
        let mut seen = HashSet::new();
        let mut off = 0usize;
        for c in idx.chunks() {
            let bytes = &out[off..off + c.len as usize];
            off += c.len as usize;
            if !seen.insert(c.digest) {
                continue;
            }
            let rec = pack::prepare_record(ObjectKind::Chunk, c.digest.digest(), bytes)
                .map_err(|e| e.to_string())?;
            let h = pack::parse_header(&rec.bytes).map_err(|e| e.to_string())?;
            records.push(VerifiedRecord::new(h, Bytes::from(rec.bytes)));
        }
        let rec = pack::prepare_record(ObjectKind::BlobIndex, digest.digest(), &idx.encode())
            .map_err(|e| e.to_string())?;
        let h = pack::parse_header(&rec.bytes).map_err(|e| e.to_string())?;
        records.push(VerifiedRecord::new(h, Bytes::from(rec.bytes)));
        return session.ingest_records(&records).map_err(|e| e.to_string());
    };
    // Chunking is deterministic, so a verified output re-chunks to the
    // manifest's blob index unless the index lies.
    let cuts = ekacas::chunking::chunk_boundaries(&out);
    if cuts.len() != chunks.len() {
        return Err("output does not chunk as the manifest's blob index".into());
    }
    let mut records = Vec::new();
    let mut seen = HashSet::new();
    for ((r, want), (key, have)) in cuts.iter().zip(chunks).zip(keys.iter().zip(present)) {
        let range = r.as_range().ok_or("chunk out of range")?;
        let bytes = &out[range];
        let digest = Digest::of(bytes);
        if digest != *want {
            return Err("output does not chunk as the manifest's blob index".into());
        }
        if *have || !seen.insert(digest) {
            continue;
        }
        let rec = pack::prepare_record(key.0, digest, bytes).map_err(|e| e.to_string())?;
        let h = pack::parse_header(&rec.bytes).map_err(|e| e.to_string())?;
        records.push(VerifiedRecord::new(h, Bytes::from(rec.bytes)));
    }
    session.ingest_records(&records).map_err(|e| e.to_string())
}
