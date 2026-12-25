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
//! Any failure falls back, **per path**, to the stock NAR of the same
//! cache: no manifest, an invalid or untrusted manifest, an object that
//! cannot be fetched, a cache that ignores `Range` for large packs, or a
//! narHash mismatch (which also marks the manifest bad for an hour).

pub mod fetch;
pub mod local;
pub mod plan;
pub mod ranges;
pub mod trust;

use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use ekabuild_core::{Hash, StoreDir, StorePath};
use ekacas::layout;
use ekacas::{Listing, PathManifest};
use parking_lot::Mutex;

use crate::cache::BinaryCache;
use crate::error::SubstError;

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
}

/// Cap on cached manifests (they can be large).
const MAX_CACHED_MANIFESTS: usize = 4096;

impl CasState {
    pub fn new(config: CasConfig) -> Self {
        Self {
            fetcher: CasFetcher::new(&config),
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
    pub async fn manifest(
        &self,
        cache: &BinaryCache,
        store_dir: &StoreDir,
        path: &StorePath,
        fresh: bool,
    ) -> Result<Option<Arc<PathManifest>>, CasError> {
        let k = Self::key(cache, path);
        if self.is_bad(&k) {
            return Ok(None);
        }
        if !fresh && let Some(v) = self.cached(&k) {
            return Ok(v);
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
