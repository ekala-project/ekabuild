//! Per-path plans: the have/need diff, fetching, and adoption
//! (`docs/m4-design.md` §5.2 steps 1–5, §5.4).
//!
//! For one path, the plan:
//!
//! 1. lists the objects of the manifest's tree: every directory and blob
//!    index (inline in the manifest) and every chunk (a file of at most
//!    64 KiB is one chunk; a larger one is its blob index's chunks);
//! 2. asks the local CAS which it has ([`CasSession::contains`], which also
//!    pins them), ingests the missing directories and blob indexes from
//!    the manifest, and plans the missing chunks from the manifest's layout
//!    (level A: also from other CAS caches with the same statement);
//! 3. applies byte deltas (M4b, [`super::delta`]) for files whose base
//!    blob it holds, when cheaper than their missing chunks;
//! 4. refuses plans over budget (level B: narSize; level A: 1.1 × narSize
//!    plus 64 KiB), then fetches in batches of `batch_bytes` through the
//!    [`CasFetcher`](super::CasFetcher); a pack that is gone makes it
//!    re-fetch the manifest once;
//! 5. releases the `max-substitution-jobs` slot (held from the first
//!    object request until the last object arrived) and adopts the tree:
//!    the sink renders the NAR, which must match the signed narHash and
//!    narSize; a mismatch marks the manifest bad.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use bytes::Bytes;
use ekabuild_core::{StoreDir, StorePath};
use ekacas::chunking::CHUNK_THRESHOLD;
use ekacas::pack::{self, ObjectKind};
use ekacas::{Node, PathManifest};
use futures::stream::{self, StreamExt as _};
use tokio::sync::OwnedSemaphorePermit;
use tracing::{debug, warn};

use super::fetch::{Candidate, FetchError, Want};
use super::ranges::max_record_len;
use super::trust::{Assessed, TrustLevel};
use super::{CasError, CasState};
use crate::cache::BinaryCache;
use crate::error::{SinkError, SubstError};
use crate::sink::{CasSession, CasSink, ObjectKey, TreeAdopt, VerifiedRecord, VerifiedTree};

/// The objects of a manifest's tree.
#[derive(Debug, Default)]
pub struct TreeObjects {
    /// Directories and blob indexes, with their content (from the manifest).
    pub inline: Vec<(ObjectKey, Vec<u8>)>,
    /// Distinct chunks and their lengths.
    pub chunks: Vec<(ObjectKey, u32)>,
}

/// List the objects of `m`'s tree, each once.
pub fn tree_objects(m: &PathManifest) -> TreeObjects {
    let mut out = TreeObjects::default();
    let mut files: Vec<(ekacas::BlobDigest, u64)> = Vec::new();
    let mut file = |n: &Node| {
        if let Node::File { digest, size, .. } = n {
            files.push((*digest, *size));
        }
    };
    file(&m.statement.root);
    for d in m.tree.directories() {
        out.inline
            .push(((ObjectKind::Directory, d.digest().digest()), d.encode()));
        for (_, n) in d {
            file(n);
        }
    }
    let mut seen = HashSet::new();
    let mut chunk = |out: &mut TreeObjects, key: ObjectKey, len: u32| {
        if seen.insert(key) {
            out.chunks.push((key, len));
        }
    };
    for (digest, size) in files {
        if size <= CHUNK_THRESHOLD {
            // At most 64 KiB, so it fits a u32.
            chunk(&mut out, (ObjectKind::Chunk, digest.digest()), size as u32);
        } else if let Some(idx) = m.tree.blob_indexes().get(&digest) {
            for c in idx.chunks() {
                chunk(&mut out, (ObjectKind::Chunk, c.digest.digest()), c.len);
            }
        }
    }
    for (d, idx) in m.tree.blob_indexes() {
        out.inline
            .push(((ObjectKind::BlobIndex, d.digest()), idx.encode()));
    }
    out
}

/// For a partial tree (`ekm.v2` with a base): the objects of the base it
/// stops at, which the local CAS must hold (directories not inline, blob
/// indexes of chunked files neither inline nor produced by a delta), and
/// the chunked files whose blob index only a listed delta produces. Both
/// empty for a complete tree.
pub fn partial_boundary(m: &PathManifest) -> (Vec<ObjectKey>, Vec<ekacas::BlobDigest>) {
    let (mut need, mut produced) = (Vec::new(), Vec::new());
    if !m.tree.is_partial() {
        return (need, produced);
    }
    let inline: HashSet<ekacas::DirectoryDigest> =
        m.tree.directories().iter().map(|d| d.digest()).collect();
    let deltas = m.layout.deltas();
    let lo = ekacas::BlobDigest::from_bytes([0; 32]);
    let hi = ekacas::BlobDigest::from_bytes([0xff; 32]);
    let mut seen = HashSet::new();
    let mut node = |n: &Node, need: &mut Vec<ObjectKey>, produced: &mut Vec<_>| match n {
        Node::Directory { digest, .. } if !inline.contains(digest) => {
            if seen.insert((ObjectKind::Directory, digest.digest())) {
                need.push((ObjectKind::Directory, digest.digest()));
            }
        }
        Node::File { digest, size, .. }
            if *size > CHUNK_THRESHOLD && !m.tree.blob_indexes().contains_key(digest) =>
        {
            if !seen.insert((ObjectKind::BlobIndex, digest.digest())) {
                return;
            }
            if deltas.range((*digest, lo)..=(*digest, hi)).next().is_some() {
                produced.push(*digest);
            } else {
                need.push((ObjectKind::BlobIndex, digest.digest()));
            }
        }
        _ => {}
    };
    node(&m.statement.root, &mut need, &mut produced);
    for d in m.tree.directories() {
        for (_, n) in d {
            node(n, &mut need, &mut produced);
        }
    }
    (need, produced)
}

/// A record for an object whose content the manifest authenticated.
fn inline_record(key: ObjectKey, raw: &[u8]) -> Result<VerifiedRecord, String> {
    let rec = pack::prepare_record(key.0, key.1, raw).map_err(|e| e.to_string())?;
    let h = pack::parse_header(&rec.bytes).map_err(|e| e.to_string())?;
    Ok(VerifiedRecord::new(h, Bytes::from(rec.bytes)))
}

async fn blocking<T: Send + 'static>(
    f: impl FnOnce() -> Result<T, SinkError> + Send + 'static,
) -> Result<T, CasError> {
    match tokio::task::spawn_blocking(crate::activity::on_thread(f)).await {
        Ok(r) => r.map_err(|e| CasError::Subst(Box::new(SubstError::Sink(e)))),
        Err(e) => Err(CasError::Subst(Box::new(SubstError::Sink(Box::new(e))))),
    }
}

/// What a plan needs from the substituter.
#[derive(Debug, Clone, Copy)]
pub struct PlanCtx<'a> {
    pub state: &'a CasState,
    pub store_dir: &'a StoreDir,
    /// The active caches (alternative sources for level A).
    pub caches: &'a [Arc<BinaryCache>],
}

/// A path whose tree rendered to its signed narHash, ready to commit.
pub struct Ready {
    pub adopt: Box<dyn TreeAdopt>,
    pub verified: VerifiedTree,
    /// Record bytes planned for the path (after the have/need diff).
    pub fetched_bytes: u64,
    /// Kept until commit: it pins the objects.
    pub session: Arc<dyn CasSession>,
}

impl std::fmt::Debug for Ready {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Ready")
            .field("verified", &self.verified)
            .field("fetched_bytes", &self.fetched_bytes)
            .finish_non_exhaustive()
    }
}

/// Result of [`prepare`].
#[derive(Debug)]
pub enum Prepared {
    /// The path became valid meanwhile.
    AlreadyValid,
    Ready(Ready),
}

/// Fetch the objects of `manifest` that the local CAS lacks and adopt the
/// tree (up to, not including, the commit). `job` is the path's
/// `max-substitution-jobs` slot; it is released once the objects are in.
pub async fn prepare(
    ctx: PlanCtx<'_>,
    cache: &Arc<BinaryCache>,
    manifest: Arc<PathManifest>,
    assessed: &Assessed,
    sink: Arc<dyn CasSink>,
    job: OwnedSemaphorePermit,
) -> Result<Prepared, CasError> {
    let info = &assessed.path.info;
    let shown = ctx.store_dir.display(&info.path);
    let s = sink.clone();
    let session = blocking(move || s.cas_session()).await?;
    let mut manifest = manifest;
    let mut fetched_bytes = 0;
    for attempt in 0..2 {
        match fetch_objects(ctx, cache, &manifest, assessed.level, &session, &shown).await {
            Ok(n) => {
                fetched_bytes = n;
                break;
            }
            Err(
                e @ CasError::Fetch {
                    source: FetchError::Gone { .. },
                    ..
                },
            ) if attempt == 0 => {
                debug!("{e}; re-fetching the manifest");
                match ctx
                    .state
                    .manifest(cache, ctx.store_dir, &info.path, true, None)
                    .await?
                {
                    Some(m) if m.statement == manifest.statement => manifest = m,
                    _ => return Err(e),
                }
            }
            Err(e) => return Err(e),
        }
    }
    drop(job);

    let (s, p) = (session.clone(), assessed.path.clone());
    let Some(adopt) = blocking(move || s.begin_adopt(&p)).await? else {
        return Ok(Prepared::AlreadyValid);
    };
    let (adopt, rendered) = match tokio::task::spawn_blocking(move || {
        let mut adopt = adopt;
        let r = adopt.prepare();
        (adopt, r)
    })
    .await
    {
        Ok(v) => v,
        Err(e) => return Err(CasError::Subst(Box::new(SubstError::Sink(Box::new(e))))),
    };
    let rendered = match rendered {
        Ok(r) => r,
        Err(e) => {
            let err = SubstError::Sink(e);
            abort(adopt, &err).await;
            return Err(CasError::Subst(Box::new(err)));
        }
    };
    if rendered.nar_hash != info.info.nar_hash || rendered.nar_size != info.info.nar_size {
        let err = CasError::NarMismatch {
            path: shown,
            expected: info.info.nar_hash.clone(),
            expected_size: info.info.nar_size,
            got: rendered.nar_hash,
            got_size: rendered.nar_size,
        };
        if !manifest.tree.is_partial() {
            ctx.state.mark_bad(cache, &info.path);
        }
        abort(adopt, &SubstError::Sink(err.to_string().into())).await;
        return Err(err);
    }
    Ok(Prepared::Ready(Ready {
        adopt,
        verified: VerifiedTree {
            nar_hash: info.info.nar_hash.clone(),
            nar_size: info.info.nar_size,
            ca_verified: assessed.ca_verified,
        },
        fetched_bytes,
        session,
    }))
}

/// Abort `adopt` on a blocking thread.
pub async fn abort(adopt: Box<dyn TreeAdopt>, reason: &SubstError) {
    let reason = SubstError::Sink(reason.to_string().into());
    let _ = tokio::task::spawn_blocking(move || adopt.abort(&reason)).await;
}

/// Manifests of other usable CAS caches with the same statement (level A
/// object sources), from the manifest cache.
fn alternatives(
    ctx: PlanCtx<'_>,
    cache: &Arc<BinaryCache>,
    m: &PathManifest,
    path: &StorePath,
) -> Vec<(Arc<BinaryCache>, Arc<PathManifest>)> {
    ctx.caches
        .iter()
        .filter(|c| c.uri() != cache.uri() && ctx.state.usable(c, ctx.store_dir))
        .filter_map(|c| {
            let other = ctx.state.cached_manifest(c, path)?;
            (other.statement == m.statement).then(|| (c.clone(), other))
        })
        .collect()
}

/// The diff and the fetch of one path's objects. Returns the record bytes
/// planned.
async fn fetch_objects(
    ctx: PlanCtx<'_>,
    cache: &Arc<BinaryCache>,
    m: &Arc<PathManifest>,
    level: TrustLevel,
    session: &Arc<dyn CasSession>,
    shown: &str,
) -> Result<u64, CasError> {
    let objs = tree_objects(m);
    let keys: Vec<ObjectKey> = objs
        .inline
        .iter()
        .map(|(k, _)| *k)
        .chain(objs.chunks.iter().map(|(k, _)| *k))
        .collect();
    let s = session.clone();
    let present = blocking(move || s.contains(&keys)).await?;
    let (inline_present, chunk_present) = present.split_at(objs.inline.len().min(present.len()));

    let mut inline = Vec::new();
    for ((key, raw), have) in objs.inline.iter().zip(inline_present) {
        if !have {
            inline.push(
                inline_record(*key, raw).map_err(|reason| CasError::BadStatement {
                    path: shown.to_owned(),
                    reason,
                })?,
            );
        }
    }
    if !inline.is_empty() {
        let s = session.clone();
        blocking(move || s.ingest_records(&inline)).await?;
    }

    // A partial tree (an ekm.v2 manifest relative to a base): the rest is
    // the base's, which must be in the local CAS.
    let (boundary, produced) = partial_boundary(m);
    if !boundary.is_empty() {
        let k = boundary.clone();
        let s = session.clone();
        let have = blocking(move || s.contains(&k)).await?;
        if let Some((key, _)) = boundary.iter().zip(&have).find(|(_, h)| !**h) {
            return Err(CasError::BaseMissing {
                path: shown.to_owned(),
                kind: key.0,
                digest: key.1,
            });
        }
    }

    let path = ctx
        .store_dir
        .parse_path(&m.statement.store_path)
        .map_err(|e| CasError::BadStatement {
            path: shown.to_owned(),
            reason: e.to_string(),
        })?;
    let alts = match level {
        TrustLevel::Bound => alternatives(ctx, cache, m, &path),
        TrustLevel::Hint => Vec::new(),
    };

    // Byte deltas (M4b) for files whose base the local CAS holds; their
    // chunks are then present, and whatever failed is fetched below.
    let mut chunk_present = chunk_present.to_vec();
    let mut planned = 0u64;
    if ctx.state.config().deltas && !m.layout.deltas().is_empty() {
        let missing: HashSet<ObjectKey> = objs
            .chunks
            .iter()
            .zip(&chunk_present)
            .filter(|(_, have)| !**have)
            .map(|((k, _), _)| *k)
            .collect();
        let out = super::delta::apply(ctx.state, cache, m, session, &missing, shown).await;
        planned += out.bytes;
        if out.applied > 0 {
            let keys: Vec<ObjectKey> = objs.chunks.iter().map(|(k, _)| *k).collect();
            let s = session.clone();
            chunk_present = blocking(move || s.contains(&keys)).await?;
        }
    }
    // Files only a delta produces (their blob index is elided): the delta
    // must have applied.
    if !produced.is_empty() {
        let keys: Vec<ObjectKey> = produced
            .iter()
            .map(|d| (ObjectKind::BlobIndex, d.digest()))
            .collect();
        let k = keys.clone();
        let s = session.clone();
        let have = blocking(move || s.contains(&k)).await?;
        if let Some((key, _)) = keys.iter().zip(&have).find(|(_, h)| !**h) {
            return Err(CasError::BaseMissing {
                path: shown.to_owned(),
                kind: key.0,
                digest: key.1,
            });
        }
    }

    let max_run = ctx.state.config().max_run;
    let mut wants = Vec::new();
    for ((key, len), have) in objs.chunks.iter().zip(&chunk_present) {
        if *have {
            continue;
        }
        let candidates: Vec<Candidate> = std::iter::once((cache, m))
            .chain(alts.iter().map(|(c, m)| (c, m)))
            .filter_map(|(c, mm)| {
                let loc = mm.layout.get(key.0, key.1)?;
                (u64::from(loc.record_len) <= max_record_len(key.0, max_run)).then(|| Candidate {
                    source: c.clone(),
                    loc: loc.clone(),
                })
            })
            .collect();
        let Some(first) = candidates.first() else {
            return Err(CasError::MissingLocation {
                path: shown.to_owned(),
                kind: key.0,
                digest: key.1,
            });
        };
        planned += u64::from(first.loc.record_len);
        wants.push(Want {
            key: *key,
            raw_len: Some(*len),
            candidates,
        });
    }
    let nar_size = m.statement.nar_size;
    let cap = match level {
        TrustLevel::Hint => nar_size,
        TrustLevel::Bound => nar_size
            .saturating_add(nar_size / 10)
            .saturating_add(64 << 10),
    };
    if planned > cap {
        return Err(CasError::OverBudget {
            path: shown.to_owned(),
            planned,
            cap,
        });
    }

    // Fetch in batches, so a large path's records are ingested (and
    // dropped from memory) as they come.
    let batch_bytes = ctx.state.config().batch_bytes.max(1);
    let mut batch = Vec::new();
    let mut batch_len = 0u64;
    let mut it = wants.into_iter().peekable();
    while let Some(w) = it.next() {
        batch_len += u64::from(w.candidates[0].loc.record_len);
        batch.push(w);
        if batch_len >= batch_bytes || it.peek().is_none() {
            let results = ctx
                .state
                .fetcher()
                .fetch(session.clone(), std::mem::take(&mut batch))
                .await;
            batch_len = 0;
            let mut errs: Vec<FetchError> = results.into_values().filter_map(Result::err).collect();
            // A stale manifest is recoverable: report it first.
            errs.sort_by_key(|e| !matches!(e, FetchError::Gone { .. }));
            if let Some(source) = errs.into_iter().next() {
                return Err(CasError::Fetch {
                    path: shown.to_owned(),
                    source,
                });
            }
        }
    }
    Ok(planned)
}

/// `QueryMissing.downloadSize` with deduplication (D11): for each path,
/// the record bytes it would fetch that neither the local CAS nor an
/// earlier path of `paths` provides. Per file, that is the records of its
/// missing chunks, or (M4b, concern 160 (d)) the smallest listed delta
/// from a base blob the local CAS holds, when that is smaller, as the
/// substitution chooses. A file without a location for a missing chunk
/// and no usable delta counts as the whole `narSize` (the path would fall
/// back to its NAR).
pub async fn download_sizes(
    sink: Arc<dyn CasSink>,
    paths: &[(StorePath, Arc<PathManifest>)],
) -> Result<HashMap<StorePath, u64>, CasError> {
    let lo = ekacas::BlobDigest::from_bytes([0; 32]);
    let hi = ekacas::BlobDigest::from_bytes([0xff; 32]);
    let mut keys: Vec<ObjectKey> = Vec::new();
    for (_, m) in paths {
        keys.extend(tree_objects(m).chunks.iter().map(|(k, _)| *k));
        for (t, b) in m.layout.deltas().keys() {
            keys.push((ObjectKind::BlobIndex, b.digest()));
            keys.push((ObjectKind::Chunk, b.digest()));
            keys.push((ObjectKind::BlobIndex, t.digest()));
        }
    }
    keys.sort_unstable();
    keys.dedup();
    let s = sink.clone();
    let session = blocking(move || s.cas_session()).await?;
    let k = keys.clone();
    let present = blocking(move || session.contains(&k)).await?;
    let present: HashSet<ObjectKey> = keys
        .into_iter()
        .zip(present)
        .filter_map(|(k, p)| p.then_some(k))
        .collect();
    let held = |b: &ekacas::BlobDigest| {
        present.contains(&(ObjectKind::BlobIndex, b.digest()))
            || present.contains(&(ObjectKind::Chunk, b.digest()))
    };
    let mut counted: HashSet<ObjectKey> = present
        .iter()
        .filter(|k| k.0 == ObjectKind::Chunk)
        .copied()
        .collect();
    let mut out = HashMap::new();
    for (path, m) in paths {
        let deltas = m.layout.deltas();
        let best_delta = |t: &ekacas::BlobDigest| {
            deltas
                .range((*t, lo)..=(*t, hi))
                .filter(|((_, b), _)| held(b))
                .map(|(_, l)| u64::from(l.record_len))
                .min()
        };
        let mut size = 0u64;
        let mut fallback = false;
        let mut seen = HashSet::new();
        let mut files = vec![&m.statement.root];
        for d in m.tree.directories() {
            files.extend(d.iter().map(|(_, n)| n));
        }
        for n in files {
            let Node::File {
                digest, size: len, ..
            } = n
            else {
                continue;
            };
            if !seen.insert(*digest) {
                continue;
            }
            let chunks: Option<Vec<(ObjectKey, u32)>> = if *len <= CHUNK_THRESHOLD {
                Some(vec![((ObjectKind::Chunk, digest.digest()), *len as u32)])
            } else {
                m.tree.blob_indexes().get(digest).map(|idx| {
                    idx.chunks()
                        .iter()
                        .map(|c| ((ObjectKind::Chunk, c.digest.digest()), c.len))
                        .collect()
                })
            };
            let Some(chunks) = chunks else {
                // Not inline: the base's (present), or produced by a delta.
                if present.contains(&(ObjectKind::BlobIndex, digest.digest())) {
                    continue;
                }
                match best_delta(digest) {
                    Some(d) => size += d,
                    None if m.tree.is_partial() => fallback = true,
                    None => {}
                }
                continue;
            };
            let mut cost = 0u64;
            let mut missing = Vec::new();
            for (key, _) in &chunks {
                if counted.contains(key) || missing.contains(key) {
                    continue;
                }
                missing.push(*key);
                match m.layout.get(key.0, key.1) {
                    Some(loc) => cost += u64::from(loc.record_len),
                    None => cost = u64::MAX,
                }
            }
            if missing.is_empty() {
                continue;
            }
            let file_cost = match best_delta(digest) {
                Some(d) if d < cost => d,
                _ if cost == u64::MAX => {
                    fallback = true;
                    0
                }
                _ => cost,
            };
            size = size.saturating_add(file_cost);
            counted.extend(missing);
        }
        out.insert(
            path.clone(),
            if fallback { m.statement.nar_size } else { size },
        );
    }
    Ok(out)
}

/// Fetch the closure listing of a requested path from every usable CAS
/// cache and prefetch the manifests of listed paths that are not valid
/// locally, so discovery takes two round trips instead of the closure's
/// depth (§2.6). Failures are only logged.
pub async fn prefetch_closure(ctx: PlanCtx<'_>, path: &StorePath, sink: Arc<dyn CasSink>) {
    let caches: Vec<&Arc<BinaryCache>> = ctx
        .caches
        .iter()
        .filter(|c| ctx.state.usable(c, ctx.store_dir) && ctx.state.try_listing(c, path))
        .collect();
    let work = caches.into_iter().map(|c| {
        let sink = sink.clone();
        async move {
            let listed = match ctx.state.listing(c, path).await {
                Ok(Some(l)) => l,
                Ok(None) => return,
                Err(e) => {
                    warn!("{e}");
                    return;
                }
            };
            let check = listed.clone();
            let local = sink.clone();
            let missing = match blocking(move || {
                check
                    .into_iter()
                    .filter_map(|p| {
                        // Valid, or restored locally (the cold tier) with no
                        // download: nothing to prefetch.
                        let local = || sink.local_info(&p).map(|i| i.is_some());
                        match sink.is_valid(&p).and_then(|v| Ok(v || local()?)) {
                            Ok(true) => None,
                            Ok(false) => Some(Ok(p)),
                            Err(e) => Some(Err(e)),
                        }
                    })
                    .collect::<Result<Vec<_>, _>>()
            })
            .await
            {
                Ok(m) => m,
                Err(e) => {
                    warn!("{e}");
                    return;
                }
            };
            debug!(
                "closure listing of '{}' in '{}': {} paths, {} missing",
                ctx.store_dir.display(path),
                c.uri(),
                listed.len(),
                missing.len()
            );
            stream::iter(missing)
                .map(|p| {
                    let local = local.clone();
                    async move {
                        let local = Some(&local);
                        if let Err(e) = ctx.state.manifest(c, ctx.store_dir, &p, false, local).await
                        {
                            debug!("{e}");
                        }
                    }
                })
                .buffer_unordered(32)
                .collect::<Vec<()>>()
                .await;
        }
    });
    futures::future::join_all(work).await;
}
