//! Chunk-level substitution from ekacas cache v1 caches
//! (`docs/m4-design.md` §2 and §5, Decision 30; formats in
//! `crates/ekacas/FORMATS.md`).
//!
//! A cache whose `nix-cache-info` says `CASLayout: v1` is asked for the
//! path's **manifest** (`cas/v1/m/<hashpart>.ekm`) first; a 404 falls back
//! to its narinfo, and so to stock behaviour. A manifest carries the signed
//! statement (what a narinfo says), the path's whole Merkle tree, and where
//! each object lives in the cache's packs. The client then:
//!
//! 1. checks the statement's trust exactly as a narinfo's ([`trust`]), and
//!    whether a `CASSig` binds the tree (level A) or not (level B);
//! 2. diffs the tree against the local CAS ([`plan`]): only missing chunks
//!    are fetched; directories and blob indexes come inline;
//! 3. fetches the missing records through the daemon-wide [`CasFetcher`]
//!    ([`fetch`]): requests are keyed by object, so concurrent paths never
//!    fetch one object twice, and coalesced into `Range` runs
//!    ([`ranges`]); every record is BLAKE3-verified on arrival;
//! 4. commits the path through the sink ([`CasSink`](crate::sink::CasSink)),
//!    which renders the NAR from the CAS: the path becomes valid only if the
//!    rendered narHash and narSize equal the signed ones.
//!
//! With byte deltas (M4b, [`delta`]), step 3 first fetches, for files
//! whose base blob the local CAS holds, a `zstd --patch-from` delta
//! instead of the file's missing chunks, applies it and verifies the
//! output against the target blob digest; whatever fails is fetched as
//! chunks.
//!
//! **`ekm.v2` manifests** (M7c WP9, [`ekacas::manifest_v2`]): when the
//! cache says `CASManifests: v1 v2`, the client first asks for the path's
//! manifest **relative to a base path it holds** (the same package among
//! its valid paths, chosen by name as the publisher's delta bases are:
//! [`ekacas::delta_base::NameIndex`]; at most two candidates), which
//! carries only what that base lacks; else the complete `ekm.v2`; else
//! `ekm.v1`. A based manifest becomes a [`PathManifest`] with a *partial*
//! tree: the rest of the tree is the base's, in the local CAS (checked by
//! [`plan`] before anything is fetched). Any failure of a partial
//! manifest (a base object missing, a delta that does not apply, a
//! mismatch) retries the path once with the complete manifest.
//!
//! Any failure falls back, **per path**, to the stock NAR of the same
//! cache: no manifest, an invalid or untrusted manifest, an object that
//! cannot be fetched, a cache that ignores `Range` for large packs, or a
//! narHash mismatch (which also marks the manifest bad for an hour).

pub mod delta;
pub mod fetch;
pub mod local;
pub mod plan;
pub mod ranges;
pub mod trust;

use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use ekabuild_core::{Hash, StoreDir, StorePath};
use ekacas::delta_base::NameIndex;
use ekacas::layout;
use ekacas::{Listing, ManifestV2, PathManifest};
use parking_lot::Mutex;

use crate::cache::BinaryCache;
use crate::error::SubstError;
use crate::sink::CasSink;

pub use fetch::{CasFetcher, CasStats, FetchError};
pub use trust::TrustLevel;

/// Settings of chunk-level substitution. The daemon-wide ones
/// (`cas-substitution`, `cas-fetch-connections`) are not client-settable,
/// like the `cas-*` settings of M1 (§5.4).
#[derive(Debug, Clone)]
pub struct CasConfig {
    /// `cas-substitution`: use CAS caches at all (default true). Without
    /// it, every cache is used through narinfos and NARs.
    pub enabled: bool,
    /// `cas-fetch-connections`: range requests in flight daemon-wide
    /// (default 32).
    pub fetch_connections: usize,
    /// Range requests in flight per host (default 16).
    pub per_host_connections: usize,
    /// Records at most this far apart are fetched in one run (64 KiB).
    pub max_gap: u64,
    /// Largest run (8 MiB, [`layout::MAX_RANGE_RUN`]).
    pub max_run: u64,
    /// Largest pack accepted as a `200` full body when a server ignores
    /// `Range` (8 MiB, [`layout::MAX_UNRANGED_PACK`]).
    pub max_unranged_pack: u64,
    /// Largest manifest file (64 MiB, [`ekacas::manifest::MAX_COMPRESSED_LEN`]).
    pub max_manifest_size: u64,
    /// How long a fetched manifest is reused (`max-age=300`).
    pub manifest_ttl: Duration,
    /// How long a missing manifest is remembered.
    pub manifest_negative_ttl: Duration,
    /// How long a manifest whose tree did not render to its narHash is
    /// ignored (1 h).
    pub bad_manifest_ttl: Duration,
    /// Object failures after which a source is demoted (3).
    pub demote_after: u32,
    /// How long a demoted source is not used for objects (10 min).
    pub demote_for: Duration,
    /// Fetch closure listings (`cas/v1/r/<hashpart>.ekc`) for requested
    /// top-level paths (default true).
    pub listings: bool,
    /// Record bytes fetched and ingested per batch of a path (64 MiB).
    pub batch_bytes: u64,
    /// `cas-prefer-chunked` (D10, default true): when the cache that would
    /// serve a path by upstream's priority order has only a NAR, a
    /// lower-priority CAS cache whose trusted statement has **the same
    /// narHash and narSize** serves it instead (identical content, fewer
    /// bytes).
    pub prefer_chunked: bool,
    /// Use byte deltas (M4b) listed in manifests (default true).
    pub deltas: bool,
    /// Bytes of bases and targets that delta applications may hold at
    /// once, daemon-wide (1 GiB; one delta needs at most 1 GiB).
    pub delta_memory: u64,
}

impl Default for CasConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            fetch_connections: 32,
            per_host_connections: 16,
            max_gap: 64 << 10,
            max_run: layout::MAX_RANGE_RUN,
            max_unranged_pack: layout::MAX_UNRANGED_PACK,
            max_manifest_size: ekacas::manifest::MAX_COMPRESSED_LEN as u64,
            manifest_ttl: Duration::from_secs(300),
            manifest_negative_ttl: Duration::from_secs(300),
            bad_manifest_ttl: Duration::from_secs(3600),
            demote_after: 3,
            demote_for: Duration::from_secs(600),
            listings: true,
            batch_bytes: 64 << 20,
            prefer_chunked: true,
            deltas: true,
            delta_memory: 1 << 30,
        }
    }
}

/// Why chunk-level substitution of a path failed (it then falls back to
/// the NAR).
#[derive(Debug, thiserror::Error)]
pub enum CasError {
    #[error("invalid manifest '{file}' in '{cache}': {reason}")]
    BadManifest {
        cache: String,
        file: String,
        reason: String,
    },
    #[error("invalid closure listing '{file}' in '{cache}': {reason}")]
    BadListing {
        cache: String,
        file: String,
        reason: String,
    },
    #[error("manifest of '{path}': {reason}")]
    BadStatement { path: String, reason: String },
    #[error("manifest of '{0}' lacks a signature by a trusted key")]
    Untrusted(String),
    #[error(
        "manifest of '{0}' is trusted only through its content address, which chunked \
         substitution cannot verify"
    )]
    CaNotVerifiable(String),
    #[error(
        "the base of the ekm.v2 manifest of '{path}' is not in the local CAS ({kind} {digest})"
    )]
    BaseMissing {
        path: String,
        kind: ekacas::ObjectKind,
        digest: ekacas::Digest,
    },
    #[error("manifest of '{path}' gives no location for {kind} {digest}")]
    MissingLocation {
        path: String,
        kind: ekacas::ObjectKind,
        digest: ekacas::Digest,
    },
    #[error("manifest of '{path}' needs {planned} bytes of objects, more than the {cap} allowed")]
    OverBudget {
        path: String,
        planned: u64,
        cap: u64,
    },
    #[error("fetching objects of '{path}': {source}")]
    Fetch {
        path: String,
        #[source]
        source: FetchError,
    },
    #[error(
        "NAR rendered from the CAS for '{path}' does not match the manifest;\n  \
         specified: {expected} ({expected_size} bytes)\n  got:       {got} ({got_size} bytes)"
    )]
    NarMismatch {
        path: String,
        expected: Hash,
        expected_size: u64,
        got: Hash,
        got_size: u64,
    },
    #[error(transparent)]
    Subst(#[from] Box<SubstError>),
}

type CacheKey = (Arc<str>, String);

/// A manifest lookup and when it was made (`None`: the cache had none).
type CachedManifest = (Instant, Option<Arc<PathManifest>>);

/// Daemon-wide CAS state: the fetcher, and the manifest cache.
#[derive(Debug)]
pub struct CasState {
    config: CasConfig,
    fetcher: CasFetcher,
    manifests: Mutex<HashMap<CacheKey, CachedManifest>>,
    bad: Mutex<HashMap<CacheKey, Instant>>,
    listings: Mutex<HashMap<CacheKey, Instant>>,
    /// Delta memory budget, in MiB permits.
    delta_memory: Arc<tokio::sync::Semaphore>,
    delta_memory_mib: u32,
    /// Targets being produced from a delta (one application per target).
    delta_locks: Mutex<HashMap<ekacas::BlobDigest, Arc<tokio::sync::Mutex<()>>>>,
    delta_applied: std::sync::atomic::AtomicU64,
    delta_bytes: std::sync::atomic::AtomicU64,
    /// Valid local paths by name, for `ekm.v2` bases (refreshed every
    /// [`LOCAL_NAMES_TTL`]).
    local_names: Mutex<Option<(Instant, NameIndex<StorePath>)>>,
    /// Manifests fetched as `ekm.v2` (based, complete) and as `ekm.v1`.
    manifest_kinds: [std::sync::atomic::AtomicU64; 3],
}

/// How long the index of local paths for `ekm.v2` bases is reused (paths
/// substituted meanwhile are added as they become valid).
const LOCAL_NAMES_TTL: Duration = Duration::from_secs(300);

/// Base paths tried per manifest (each miss is one 404).
const MAX_BASE_CANDIDATES: usize = 2;

/// Cap on cached manifests (they can be large).
const MAX_CACHED_MANIFESTS: usize = 4096;

impl CasState {
    pub fn new(config: CasConfig) -> Self {
        let mib = u32::try_from((config.delta_memory >> 20).max(1)).unwrap_or(u32::MAX >> 4);
        let mib = mib.min(tokio::sync::Semaphore::MAX_PERMITS as u32);
        Self {
            fetcher: CasFetcher::new(&config),
            delta_memory: Arc::new(tokio::sync::Semaphore::new(mib as usize)),
            delta_memory_mib: mib,
            delta_locks: Mutex::new(HashMap::new()),
            delta_applied: std::sync::atomic::AtomicU64::new(0),
            delta_bytes: std::sync::atomic::AtomicU64::new(0),
            local_names: Mutex::new(None),
            manifest_kinds: Default::default(),
            config,
            manifests: Mutex::new(HashMap::new()),
            bad: Mutex::new(HashMap::new()),
            listings: Mutex::new(HashMap::new()),
        }
    }

    pub fn config(&self) -> &CasConfig {
        &self.config
    }

    pub fn fetcher(&self) -> &CasFetcher {
        &self.fetcher
    }

    /// Manifests fetched since start: `ekm.v2` relative to a base,
    /// complete `ekm.v2`, and `ekm.v1`.
    pub fn manifest_stats(&self) -> (u64, u64, u64) {
        use std::sync::atomic::Ordering::Relaxed;
        let k = &self.manifest_kinds;
        (k[0].load(Relaxed), k[1].load(Relaxed), k[2].load(Relaxed))
    }

    /// Candidate base paths of `path` among the valid paths of `local`.
    async fn base_candidates(&self, local: &Arc<dyn CasSink>, path: &StorePath) -> Vec<StorePath> {
        let pick = |i: &NameIndex<StorePath>| {
            let mut c = i.candidates(path.name(), path);
            c.sort();
            c.truncate(MAX_BASE_CANDIDATES);
            c
        };
        if let Some((at, i)) = &*self.local_names.lock()
            && at.elapsed() < LOCAL_NAMES_TTL
        {
            return pick(i);
        }
        let l = local.clone();
        let paths = match tokio::task::spawn_blocking(move || l.local_paths()).await {
            Ok(Ok(p)) => p,
            Ok(Err(e)) => {
                tracing::debug!("listing local paths: {e}");
                Vec::new()
            }
            Err(e) => {
                tracing::debug!("listing local paths: {e}");
                Vec::new()
            }
        };
        let i = NameIndex::new(paths.iter().map(|p| (p.name(), p.clone())));
        let c = pick(&i);
        *self.local_names.lock() = Some((Instant::now(), i));
        c
    }

    /// `path` became valid locally: a base candidate from now on.
    pub fn note_valid(&self, path: &StorePath) {
        if let Some((_, i)) = &mut *self.local_names.lock() {
            i.insert(path.name(), path.clone());
        }
    }

    /// Fetches and decodes the `ekm.v2` manifest at `file`, as a
    /// [`PathManifest`] for `shown`. `None`: absent, invalid (logged), for
    /// another path, or (with `base`) relative to another base.
    async fn fetch_v2(
        &self,
        cache: &BinaryCache,
        file: &str,
        shown: &str,
        base: Option<&str>,
    ) -> Option<PathManifest> {
        let bytes = match cache.get_capped(file, self.config.max_manifest_size).await {
            Ok(Some(b)) => b,
            Ok(None) => return None,
            Err(e) => {
                tracing::debug!("'{}': {file}: {e}", cache.uri());
                return None;
            }
        };
        let decoded = tokio::task::spawn_blocking(move || {
            ManifestV2::decode(&bytes).and_then(|v| {
                let b = v.base.clone();
                v.into_manifest().map(|m| (m, b))
            })
        })
        .await;
        match decoded {
            Ok(Ok((m, b))) if m.statement.store_path == shown && b.as_deref() == base => Some(m),
            Ok(Ok(_)) => {
                tracing::debug!("'{}': {file} is for another path or base", cache.uri());
                None
            }
            Ok(Err(e)) => {
                tracing::debug!("'{}': invalid manifest {file}: {e}", cache.uri());
                None
            }
            Err(e) => {
                tracing::debug!("'{}': {file}: {e}", cache.uri());
                None
            }
        }
    }

    /// Deltas applied and delta record bytes fetched, since start.
    pub fn delta_stats(&self) -> (u64, u64) {
        use std::sync::atomic::Ordering::Relaxed;
        (
            self.delta_applied.load(Relaxed),
            self.delta_bytes.load(Relaxed),
        )
    }

    fn note_deltas(&self, o: delta::DeltaOutcome) {
        use std::sync::atomic::Ordering::Relaxed;
        self.delta_applied.fetch_add(o.applied, Relaxed);
        self.delta_bytes.fetch_add(o.bytes, Relaxed);
    }

    /// Waits until `bytes` of delta memory are free (at most the whole
    /// budget is taken, so one large delta always proceeds alone).
    async fn delta_memory(
        &self,
        bytes: u64,
    ) -> Result<tokio::sync::OwnedSemaphorePermit, tokio::sync::AcquireError> {
        let mib = u32::try_from(bytes.div_ceil(1 << 20))
            .unwrap_or(u32::MAX)
            .clamp(1, self.delta_memory_mib);
        self.delta_memory.clone().acquire_many_owned(mib).await
    }

    /// The lock of delta target `target`.
    fn delta_lock(&self, target: ekacas::BlobDigest) -> Arc<tokio::sync::Mutex<()>> {
        let mut locks = self.delta_locks.lock();
        if locks.len() >= 1024 {
            locks.retain(|_, l| Arc::strong_count(l) > 1);
        }
        locks.entry(target).or_default().clone()
    }

    /// Whether `cache` is used as a CAS source for paths of `ours`: it
    /// advertises `CASLayout: v1`, serves our store dir, and is neither
    /// demoted nor known to ignore `Range`.
    pub fn usable(&self, cache: &BinaryCache, ours: &StoreDir) -> bool {
        self.config.enabled
            && cache.is_cas()
            && cache.store_dir(ours) == ours
            && self.fetcher.source_usable(cache.uri())
    }

    fn key(cache: &BinaryCache, path: &StorePath) -> CacheKey {
        (cache.uri_arc().clone(), path.hash_part().to_owned())
    }

    /// Ignore the manifest of `path` in `cache` for `bad_manifest_ttl`.
    pub fn mark_bad(&self, cache: &BinaryCache, path: &StorePath) {
        let k = Self::key(cache, path);
        self.manifests.lock().remove(&k);
        self.bad.lock().insert(k, Instant::now());
    }

    fn is_bad(&self, k: &CacheKey) -> bool {
        let mut bad = self.bad.lock();
        match bad.get(k) {
            Some(at) if at.elapsed() < self.config.bad_manifest_ttl => true,
            Some(_) => {
                bad.remove(k);
                false
            }
            None => false,
        }
    }

    /// A cached manifest lookup, if fresh.
    fn cached(&self, k: &CacheKey) -> Option<Option<Arc<PathManifest>>> {
        let m = self.manifests.lock();
        let (at, v) = m.get(k)?;
        let ttl = if v.is_some() {
            self.config.manifest_ttl
        } else {
            self.config.manifest_negative_ttl
        };
        (at.elapsed() < ttl).then(|| v.clone())
    }

    fn remember(&self, k: CacheKey, v: Option<Arc<PathManifest>>) {
        let mut m = self.manifests.lock();
        if m.len() >= MAX_CACHED_MANIFESTS {
            let c = &self.config;
            m.retain(|_, (at, v)| {
                at.elapsed()
                    < if v.is_some() {
                        c.manifest_ttl
                    } else {
                        c.manifest_negative_ttl
                    }
            });
            if m.len() >= MAX_CACHED_MANIFESTS {
                m.clear();
            }
        }
        m.insert(k, (Instant::now(), v));
    }

    /// A manifest already fetched (and fresh) for `path` in `cache`.
    pub fn cached_manifest(
        &self,
        cache: &BinaryCache,
        path: &StorePath,
    ) -> Option<Arc<PathManifest>> {
        let k = Self::key(cache, path);
        if self.is_bad(&k) {
            return None;
        }
        self.cached(&k).flatten()
    }

    /// The manifest of `path` in `cache`: `Ok(None)` if the cache has none
    /// (or it was marked bad, or it describes another path). With `fresh`,
    /// the manifest cache is bypassed (a stale manifest named a pack that
    /// is gone). An invalid manifest is an error and is marked bad.
    ///
    /// With `local` (the store substituting into), an `ekm.v2` manifest
    /// relative to a base path valid there is asked for first; the result
    /// may then have a [partial](ekacas::Tree::is_partial) tree. Without,
    /// the manifest is complete.
    pub async fn manifest(
        &self,
        cache: &BinaryCache,
        store_dir: &StoreDir,
        path: &StorePath,
        fresh: bool,
        local: Option<&Arc<dyn CasSink>>,
    ) -> Result<Option<Arc<PathManifest>>, CasError> {
        use std::sync::atomic::Ordering::Relaxed;
        let k = Self::key(cache, path);
        if self.is_bad(&k) {
            return Ok(None);
        }
        if !fresh
            && let Some(v) = self.cached(&k)
            && (local.is_some() || !v.as_ref().is_some_and(|m| m.tree.is_partial()))
        {
            return Ok(v);
        }
        if cache.has_manifest_v2() {
            let shown = store_dir.display(path);
            let hp = path.hash_part();
            if let Some(local) = local {
                for b in self.base_candidates(local, path).await {
                    let Ok(file) = layout::manifest_v2_based_path(hp, b.hash_part()) else {
                        continue;
                    };
                    let base = store_dir.display(&b);
                    if let Some(m) = self.fetch_v2(cache, &file, &shown, Some(&base)).await {
                        self.manifest_kinds[0].fetch_add(1, Relaxed);
                        let m = Arc::new(m);
                        self.remember(k, Some(m.clone()));
                        return Ok(Some(m));
                    }
                }
            }
            if let Ok(file) = layout::manifest_v2_path(hp)
                && let Some(m) = self.fetch_v2(cache, &file, &shown, None).await
            {
                self.manifest_kinds[1].fetch_add(1, Relaxed);
                let m = Arc::new(m);
                self.remember(k, Some(m.clone()));
                return Ok(Some(m));
            }
        }
        let file = layout::manifest_path(path.hash_part()).map_err(|e| CasError::BadManifest {
            cache: cache.uri().to_owned(),
            file: path.hash_part().to_owned(),
            reason: e.to_string(),
        })?;
        let bytes = cache
            .get_capped(&file, self.config.max_manifest_size)
            .await
            .map_err(|e| CasError::Subst(Box::new(e)))?;
        let Some(bytes) = bytes else {
            self.remember(k, None);
            return Ok(None);
        };
        let bad = |reason: String| CasError::BadManifest {
            cache: cache.uri().to_owned(),
            file: file.clone(),
            reason,
        };
        // Decoding a large manifest is CPU work; keep it off the runtime.
        let decoded = tokio::task::spawn_blocking(move || PathManifest::decode(&bytes))
            .await
            .map_err(|e| bad(e.to_string()))?;
        let m = match decoded {
            Ok(m) => m,
            Err(e) => {
                self.mark_bad(cache, path);
                return Err(bad(e.to_string()));
            }
        };
        if m.statement.store_path != store_dir.display(path) {
            tracing::debug!(
                "'{}' has a manifest for '{}' instead of '{}'",
                cache.uri(),
                m.statement.store_path,
                store_dir.display(path)
            );
            self.remember(k, None);
            return Ok(None);
        }
        self.manifest_kinds[2].fetch_add(1, Relaxed);
        let m = Arc::new(m);
        self.remember(k, Some(m.clone()));
        Ok(Some(m))
    }

    /// Whether to look for the closure listing of `path` in `cache`: once
    /// per `manifest_negative_ttl` (a closure's paths are often requested
    /// one by one).
    pub fn try_listing(&self, cache: &BinaryCache, path: &StorePath) -> bool {
        if !self.config.listings {
            return false;
        }
        let ttl = self.config.manifest_negative_ttl;
        let mut l = self.listings.lock();
        if l.len() >= MAX_CACHED_MANIFESTS {
            l.retain(|_, at| at.elapsed() < ttl);
        }
        match l.get(&Self::key(cache, path)) {
            Some(at) if at.elapsed() < ttl => false,
            _ => {
                l.insert(Self::key(cache, path), Instant::now());
                true
            }
        }
    }

    /// The closure listing of `path` in `cache` (`cas/v1/r/<hashpart>.ekc`),
    /// as store paths; `Ok(None)` if there is none. Listings are unsigned
    /// hints: a lying one only costs manifest lookups.
    pub async fn listing(
        &self,
        cache: &BinaryCache,
        path: &StorePath,
    ) -> Result<Option<Vec<StorePath>>, CasError> {
        let file = layout::listing_path(path.hash_part()).map_err(|e| CasError::BadListing {
            cache: cache.uri().to_owned(),
            file: path.hash_part().to_owned(),
            reason: e.to_string(),
        })?;
        let Some(bytes) = cache
            .get_capped(&file, ekacas::listing::MAX_LISTING_LEN as u64)
            .await
            .map_err(|e| CasError::Subst(Box::new(e)))?
        else {
            return Ok(None);
        };
        let listing = Listing::decode(&bytes).map_err(|e| CasError::BadListing {
            cache: cache.uri().to_owned(),
            file: file.clone(),
            reason: e.to_string(),
        })?;
        Ok(Some(
            listing
                .base_names()
                .iter()
                .filter_map(|b| StorePath::from_base_name(b).ok())
                .collect(),
        ))
    }
}
