//! Substitution across all configured binary caches.
//!
//! Mirrors upstream:
//! - `querySubstitutablePathInfos` (`nix:src/libstore/misc.cc`) and
//!   `querySubstitutablePaths` (`store-api.cc`);
//! - `StoreObjectSubstitutionGoal` and `findFromSubstituters`
//!   (`nix:src/libstore/build/store-object-substitution-goal.cc`,
//!   `build/substituters.hh`): caches are tried in priority order; a cache
//!   whose narinfo lacks a trusted signature is skipped (unless the cache
//!   is `trusted`); references are substituted first; a NAR that is gone is
//!   a warning, any other failure marks the result "transient"; an error
//!   while *asking* a cache is logged when the next one is tried and, if
//!   nothing had the path, returned unless `fallback` is set;
//! - a cache for another store dir (`?store=`) only serves content-addressed
//!   paths without references: the path is recomputed in the cache's store
//!   dir from the content address the caller knows (a fixed-output
//!   derivation's), and the object is registered under our path.
//!
//! Improvements adopted from `research/upstream/`:
//! - narinfo lookups go to **all** caches concurrently (NixOS/nix#649,
//!   #5118); the answer is still taken in priority order;
//! - concurrent substitutions of one path share a single download
//!   (NixOS/nix#15555, DetNix #398);
//! - a cache whose `nix-cache-info` cannot be fetched is skipped and
//!   retried later (upstream drops it for the process lifetime);
//! - the signature is checked before the NAR is downloaded (#13339), and
//!   `FileHash`/`FileSize` are verified (upstream ignores them).
//!
//! Chunked (ekacas) substitution ([`crate::cas`]): when the sink is a
//! [`CasSink`] (see [`NarSink::as_cas_sink`]), a cache advertising
//! `CASLayout: v1` is asked for the path's manifest instead of its narinfo.
//! A trusted manifest replaces [`Substituter::fetch_into`] for that path;
//! any failure of the chunked fetch falls back to the same cache's NAR.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt;
use std::io;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use ekabuild_core::{
    ContentAddress, ContentAddressMethod, DrvOutput, StoreDir, StorePath, UnkeyedRealisation,
    ValidPathInfo,
};
use ekacas::PathManifest;
use futures::future::{BoxFuture, FutureExt as _, Shared, join_all};
use futures::stream::{self, StreamExt as _};
use parking_lot::Mutex;
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc, oneshot, watch};
use tracing::{debug, error, info, warn};

use crate::cache::BinaryCache;
use crate::cas::plan::{self, PlanCtx, Prepared, Ready};
use crate::cas::trust::{self, Assessed};
use crate::cas::{CasConfig, CasState, CasStats};
use crate::compression::CompressionError;
use crate::config::SubstConfig;
use crate::error::SubstError;
use crate::narinfo::NarInfo;
use crate::narinfo_cache::{Lookup, NarInfoCache};
use crate::pipeline::{self, ChannelReader, Expected};
use crate::signing::{PublicKeys, TrustPolicy, is_content_addressed};
use crate::sink::{CasSink, LOCAL_SOURCE, NarIngest, NarSink, VerifiedNar};
use crate::store_source::StoreConnector;
use crate::transfer::{Transfer, TransferSettings};

/// Paths whose narinfos are looked up at once by the batch queries.
const QUERY_CONCURRENCY: usize = 256;

/// Download chunks buffered between the network and the decoder.
const CHANNEL_DEPTH: usize = 16;

/// What `QuerySubstitutablePathInfos` reports for a path
/// (`SubstitutablePathInfo`), also the input of `QueryMissing`'s sizes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SubstitutablePathInfo {
    pub deriver: Option<StorePath>,
    pub references: BTreeSet<StorePath>,
    /// `FileSize` (0 if unknown).
    pub download_size: u64,
    pub nar_size: u64,
}

/// A path that was substituted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Substituted {
    /// The cache it came from.
    pub cache: String,
    /// The metadata handed to the sink.
    pub info: ValidPathInfo,
    /// What was verified. For a path substituted chunk by chunk,
    /// `file_hash` is the narHash and `file_size` the record bytes fetched.
    pub verified: VerifiedNar,
}

/// Result of [`Substituter::query_realisation`] (`SubstituterSearch`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RealisationSearch {
    /// The entry, from the first cache that had a usable one.
    pub found: Option<UnkeyedRealisation>,
    /// Some cache failed to answer (as opposed to not having it).
    pub some_failed: bool,
}

/// Result of [`Substituter::substitute`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SubstituteOutcome {
    /// The path was valid already (`AlreadyValid`).
    AlreadyValid,
    /// The path was downloaded and committed (`Substituted`).
    Substituted(Box<Substituted>),
}

fn narinfo_cache(config: &SubstConfig) -> NarInfoCache {
    NarInfoCache::new(
        config.narinfo_cache_positive_ttl,
        config.narinfo_cache_negative_ttl,
        config.narinfo_cache_max_entries,
    )
}

/// State shared by several [`Substituter`]s of one process: the HTTP
/// client, the `max-substitution-jobs` semaphore and the narinfo cache
/// (keyed by cache URI, so caches of different substituters don't mix).
#[derive(Debug, Clone)]
pub struct SubstShared {
    transfer: Arc<Transfer>,
    jobs: Arc<Semaphore>,
    narinfos: Arc<NarInfoCache>,
    cas: Arc<CasState>,
    /// Opens stores used as substituters (`ssh-ng://`, `daemon`, …);
    /// without one they are warned about and skipped.
    stores: Option<Arc<dyn StoreConnector>>,
}

impl SubstShared {
    /// From the daemon-wide settings in `config` (transfer settings, job
    /// limit, narinfo TTLs), with default CAS settings.
    pub fn new(config: &SubstConfig) -> Result<Self, SubstError> {
        Self::with_cas(config, CasConfig::default())
    }

    /// Like [`SubstShared::new`], with the daemon-wide CAS settings `cas`
    /// (the object fetcher and manifest cache are shared too).
    pub fn with_cas(config: &SubstConfig, cas: CasConfig) -> Result<Self, SubstError> {
        Ok(Self {
            transfer: Arc::new(Transfer::new(config.transfer.clone())?),
            jobs: Arc::new(Semaphore::new(config.max_substitution_jobs.max(1))),
            narinfos: Arc::new(narinfo_cache(config)),
            cas: Arc::new(CasState::new(cas)),
            stores: None,
        })
    }

    /// The transfer client for `settings`: the shared one when they are
    /// the daemon's, else a new one (a session's overrides). A client that
    /// cannot be built falls back to the shared one, with a warning.
    pub fn transfer_for(&self, settings: &TransferSettings) -> Arc<Transfer> {
        if settings.fingerprint() == self.transfer.settings().fingerprint() {
            return self.transfer.clone();
        }
        match Transfer::new(TransferSettings {
            proxies: self.transfer.settings().proxies.clone(),
            aws: settings
                .aws
                .clone()
                .or_else(|| self.transfer.settings().aws.clone()),
            ..settings.clone()
        }) {
            Ok(t) => Arc::new(t),
            Err(e) => {
                warn!("{e}");
                self.transfer.clone()
            }
        }
    }

    /// Substitute from stores too (`ssh-ng://`, `ssh://`, `daemon`,
    /// `unix://`, local stores at another root), opened through `stores`
    /// ([`crate::store_source`]).
    pub fn set_store_connector(&mut self, stores: Arc<dyn StoreConnector>) {
        self.stores = Some(stores);
    }

    /// Counters of the daemon-wide CAS object fetcher.
    pub fn cas_stats(&self) -> CasStats {
        self.cas.fetcher().stats()
    }

    /// Keeps HTTP caches' narinfo lookups and `nix-cache-info` in the
    /// SQLite file `path` too, across processes and restarts
    /// ([`crate::narinfo_cache::DiskCache`]).
    pub fn attach_narinfo_disk_cache(&self, path: &std::path::Path) -> Result<(), String> {
        self.narinfos.attach_disk(path)
    }
}

type Flight = Shared<BoxFuture<'static, Result<SubstituteOutcome, Arc<SubstError>>>>;

struct Inner {
    store_dir: StoreDir,
    caches: Vec<Arc<BinaryCache>>,
    policy: TrustPolicy,
    fallback: bool,
    meta_ttl: Duration,
    jobs: Arc<Semaphore>,
    narinfos: Arc<NarInfoCache>,
    cas: Arc<CasState>,
    /// Whether the sink's local source ([`NarSink::local_info`], the
    /// daemon's cold tier) is asked first: only when at least one
    /// substituter is configured (Decision 31), so that with
    /// `substituters = ""` behaviour is exactly upstream's.
    local_tier: bool,
    flights: Mutex<HashMap<StorePath, Flight>>,
    /// Paths in flight whose commit is queued in the sink
    /// ([`TreeAdopt::submit`](crate::TreeAdopt::submit)): their referrers may queue theirs too
    /// (concern 96). Locked after `flights`; an entry lives no longer than
    /// its flight.
    queued: Mutex<HashMap<StorePath, watch::Sender<bool>>>,
}

/// The substituter: all configured caches plus the trust policy. Cheap to
/// clone; clones share caches, the narinfo cache and the job limit.
#[derive(Clone)]
pub struct Substituter {
    inner: Arc<Inner>,
}

impl fmt::Debug for Substituter {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Substituter")
            .field(
                "caches",
                &self
                    .inner
                    .caches
                    .iter()
                    .map(|c| c.uri())
                    .collect::<Vec<_>>(),
            )
            .field("require_sigs", &self.inner.policy.require_sigs)
            .field("fallback", &self.inner.fallback)
            .finish_non_exhaustive()
    }
}

async fn blocking<T: Send + 'static>(
    f: impl FnOnce() -> Result<T, SubstError> + Send + 'static,
) -> Result<T, SubstError> {
    tokio::task::spawn_blocking(crate::activity::on_thread(f))
        .await
        .map_err(|e| SubstError::Sink(Box::new(e)))?
}

impl Substituter {
    /// Set up the caches of `config` (no I/O yet; each cache fetches its
    /// `nix-cache-info` on first use). Fails only if the HTTP client cannot
    /// be created.
    pub fn new(config: &SubstConfig) -> Result<Self, SubstError> {
        Ok(Self::new_shared(config, &SubstShared::new(config)?))
    }

    /// Like [`Substituter::new`], with the HTTP client, the download job
    /// limit and the narinfo cache of `shared`: substituters for different
    /// client settings of one daemon share them (Decision 22:
    /// `max-substitution-jobs` is daemon-wide).
    pub fn new_shared(config: &SubstConfig, shared: &SubstShared) -> Self {
        // The session's transfer settings (a client's `connect-timeout`,
        // `stalled-download-timeout`, `http2`, … overrides): upstream's
        // worker applies them to its own `FileTransfer`.
        let transfer = shared.transfer_for(&config.transfer);
        // Like `getDefaultSubstituters`: an unusable URI is warned about
        // and skipped.
        let caches = config
            .substituters
            .iter()
            .filter_map(|u| {
                match BinaryCache::parse_with(
                    u,
                    transfer.clone(),
                    config.disable_after_error,
                    shared.stores.as_ref(),
                ) {
                    Ok(c) => Some(Arc::new(c)),
                    Err(e) => {
                        warn!("{e}");
                        None
                    }
                }
            })
            .collect();
        let policy = TrustPolicy {
            require_sigs: config.require_sigs,
            keys: PublicKeys::from_settings(&config.trusted_public_keys, &config.secret_key_files),
        };
        Self::build(
            config,
            caches,
            policy,
            shared.jobs.clone(),
            shared.narinfos.clone(),
            shared.cas.clone(),
        )
    }

    /// Like [`Substituter::new`] with caches and policy built by the caller.
    pub fn with_caches(
        config: &SubstConfig,
        caches: Vec<Arc<BinaryCache>>,
        policy: TrustPolicy,
    ) -> Self {
        Self::build(
            config,
            caches,
            policy,
            Arc::new(Semaphore::new(config.max_substitution_jobs.max(1))),
            Arc::new(narinfo_cache(config)),
            Arc::new(CasState::new(CasConfig::default())),
        )
    }

    fn build(
        config: &SubstConfig,
        caches: Vec<Arc<BinaryCache>>,
        policy: TrustPolicy,
        jobs: Arc<Semaphore>,
        narinfos: Arc<NarInfoCache>,
        cas: Arc<CasState>,
    ) -> Self {
        Self {
            inner: Arc::new(Inner {
                store_dir: config.store_dir.clone(),
                caches,
                policy,
                fallback: config.fallback,
                meta_ttl: config.narinfo_cache_meta_ttl,
                jobs,
                narinfos,
                cas,
                local_tier: !config.substituters.is_empty(),
                flights: Mutex::new(HashMap::new()),
                queued: Mutex::new(HashMap::new()),
            }),
        }
    }

    pub fn store_dir(&self) -> &StoreDir {
        &self.inner.store_dir
    }

    /// The caches in configuration order.
    pub fn caches(&self) -> &[Arc<BinaryCache>] {
        &self.inner.caches
    }

    pub fn policy(&self) -> &TrustPolicy {
        &self.inner.policy
    }

    /// The narinfo lookup cache (e.g. to forget a cache on `--refresh`).
    pub fn narinfo_cache(&self) -> &NarInfoCache {
        &self.inner.narinfos
    }

    /// The daemon-wide CAS state (fetcher, manifest cache).
    pub fn cas(&self) -> &Arc<CasState> {
        &self.inner.cas
    }

    /// Counters of the CAS object fetcher.
    pub fn cas_stats(&self) -> CasStats {
        self.inner.cas.fetcher().stats()
    }

    /// Byte deltas applied and delta record bytes fetched (M4b).
    pub fn cas_delta_stats(&self) -> (u64, u64) {
        self.inner.cas.delta_stats()
    }

    /// `sink` as a [`CasSink`], if chunked substitution is enabled and the
    /// sink supports it.
    fn cas_sink(&self, sink: &Arc<dyn NarSink>) -> Option<Arc<dyn CasSink>> {
        if !self.inner.cas.config().enabled {
            return None;
        }
        sink.clone().as_cas_sink()
    }

    /// The caches that are usable now, by priority (stable).
    pub async fn active_caches(&self) -> Vec<Arc<BinaryCache>> {
        let inner = &self.inner;
        let res = join_all(inner.caches.iter().map(|c| async move {
            (
                c.clone(),
                c.ensure_init(
                    c.store_dir(&inner.store_dir),
                    inner.meta_ttl,
                    inner.narinfos.disk(),
                )
                .await,
            )
        }))
        .await;
        let mut caches = Vec::with_capacity(res.len());
        for (c, r) in res {
            match r {
                Ok(()) => caches.push(c),
                Err(e @ SubstError::Disabled { .. }) => debug!("{e}"),
                Err(e) => warn!("{e}"),
            }
        }
        caches.sort_by_key(|c| c.priority());
        caches
    }

    /// The narinfo for `path` in `cache`, through the narinfo cache. A
    /// narinfo for the same hash part but another name counts as absent.
    async fn lookup(
        &self,
        cache: &BinaryCache,
        path: &StorePath,
    ) -> Result<Option<Arc<NarInfo>>, SubstError> {
        let inner = &self.inner;
        let sd = cache.store_dir(&inner.store_dir);
        // Only HTTP caches use the persistent layer, as upstream.
        let persistent = cache.is_http();
        let cached = if persistent {
            let whence = crate::narinfo::narinfo_file_for(path);
            inner
                .narinfos
                .get_persistent(cache.uri_arc(), path.hash_part(), sd, &whence)
        } else {
            inner.narinfos.get(cache.uri_arc(), path.hash_part())
        };
        let ni = match cached {
            Lookup::Present(n) => Some(n),
            Lookup::Absent => None,
            Lookup::Unknown => {
                // `BinaryCacheStore::queryPathInfoUncached`
                // (`nix:src/libstore/binary-cache-store.cc`): an
                // `actQueryPathInfo` parenting the narinfo download.
                let act = (!cache.is_store()).then(|| {
                    let shown = sd.display(path);
                    crate::activity::Activity::start(
                        crate::activity::LVL_TALKATIVE,
                        crate::activity::ACT_QUERY_PATH_INFO,
                        || format!("querying info about '{shown}' on '{}'", cache.uri()),
                        || vec![shown.as_str().into(), cache.uri().into()],
                    )
                });
                let parent = act.as_ref().map_or(0, crate::activity::Activity::id);
                let r = crate::activity::with_parent(parent, cache.get_narinfo(sd, path))
                    .await?
                    .map(Arc::new);
                drop(act);
                if persistent {
                    inner.narinfos.insert_persistent(
                        cache.uri_arc(),
                        path.hash_part(),
                        r.clone(),
                        sd,
                    );
                } else {
                    inner
                        .narinfos
                        .insert(cache.uri_arc(), path.hash_part(), r.clone());
                }
                r
            }
        };
        Ok(ni.filter(|n| {
            let same = n.path == *path;
            if !same {
                debug!("'{}' has '{}' instead of '{}'", cache.uri(), n.path, path);
            }
            same
        }))
    }

    async fn lookup_all(
        &self,
        caches: &[Arc<BinaryCache>],
        path: &StorePath,
    ) -> Vec<Result<Option<Arc<NarInfo>>, SubstError>> {
        join_all(caches.iter().map(|c| self.lookup(c, path))).await
    }

    /// The first cache (by priority) that has `path`, with its narinfo.
    async fn find(
        &self,
        caches: &[Arc<BinaryCache>],
        path: &StorePath,
    ) -> Result<Option<(Arc<BinaryCache>, Arc<NarInfo>)>, SubstError> {
        let mut last_err = None;
        for (c, r) in caches.iter().zip(self.lookup_all(caches, path).await) {
            if let Some(e) = last_err.take() {
                error!("{e}");
            }
            match r {
                Ok(Some(n)) => return Ok(Some((c.clone(), n))),
                Ok(None) => {}
                Err(e) => last_err = Some(e),
            }
        }
        self.settle(last_err)?;
        Ok(None)
    }

    /// The tail of `findFromSubstituters`: a deferred error is returned
    /// unless `fallback` is set, in which case it is only logged.
    fn settle(&self, last_err: Option<SubstError>) -> Result<(), SubstError> {
        if let Some(e) = last_err {
            if !self.inner.fallback {
                return Err(e);
            }
            error!("{e}");
        }
        Ok(())
    }

    /// The narinfo of `path` from the highest-priority cache having it.
    pub async fn query_path_info(
        &self,
        path: &StorePath,
    ) -> Result<Option<(Arc<BinaryCache>, Arc<NarInfo>)>, SubstError> {
        let caches = self.active_caches().await;
        self.find(&caches, path).await
    }

    /// `querySubstitutablePathInfos`: info for every path some cache has.
    /// Paths are queried concurrently. Without `fallback`, an error from
    /// the last cache asked for a path that nobody had fails the query.
    pub async fn query_path_infos(
        &self,
        paths: impl IntoIterator<Item = StorePath>,
    ) -> Result<BTreeMap<StorePath, SubstitutablePathInfo>, SubstError> {
        self.query_path_infos_ca(paths.into_iter().map(|p| (p, None)))
            .await
    }

    /// [`Substituter::query_path_infos`] with each path's content address,
    /// if known (`StorePathCAMap`), as upstream's
    /// `querySubstitutablePathInfos` (`nix:src/libstore/misc.cc:89-150`): a
    /// cache for another store dir is asked only about a path with a
    /// content address, and its answer counts only if content-addressed
    /// there and without references. Upstream recomputes the path in *our*
    /// store dir there (not the cache's, unlike the substitution goal), so
    /// such a cache is asked for our path's hash part; that is kept.
    pub async fn query_path_infos_ca(
        &self,
        paths: impl IntoIterator<Item = (StorePath, Option<ContentAddress>)>,
    ) -> Result<BTreeMap<StorePath, SubstitutablePathInfo>, SubstError> {
        let caches = self.active_caches().await;
        let caches = &caches;
        let results: Vec<_> = stream::iter(paths)
            .map(|(p, ca)| async move {
                let r = self.find_for_query(caches, &p, ca.as_ref()).await;
                (p, r)
            })
            .buffer_unordered(QUERY_CONCURRENCY)
            .collect()
            .await;
        let mut out = BTreeMap::new();
        for (p, r) in results {
            if let Some((_, ni)) = r? {
                out.insert(
                    p,
                    SubstitutablePathInfo {
                        deriver: ni.deriver.clone(),
                        references: ni.references.clone(),
                        download_size: ni.file_size,
                        nar_size: ni.nar_size,
                    },
                );
            }
        }
        Ok(out)
    }

    /// The loop of `querySubstitutablePathInfos` for one path.
    async fn find_for_query(
        &self,
        caches: &[Arc<BinaryCache>],
        path: &StorePath,
        ca: Option<&ContentAddress>,
    ) -> Result<Option<(Arc<BinaryCache>, Arc<NarInfo>)>, SubstError> {
        let ours = &self.inner.store_dir;
        let sub_path = match ca {
            Some(ca) => match fixed_output_path(ours, path.name(), ca) {
                Ok(p) => {
                    if p != *path {
                        debug!(
                            "replaced path '{}' with '{}'",
                            ours.display(path),
                            ours.display(&p)
                        );
                    }
                    p
                }
                Err(e) => {
                    debug!("'{}': {e}", ours.display(path));
                    path.clone()
                }
            },
            None => path.clone(),
        };
        let asked: Vec<&Arc<BinaryCache>> = caches
            .iter()
            .filter(|c| ca.is_some() || c.store_dir(ours) == ours)
            .collect();
        let lookups = join_all(asked.iter().map(|c| self.lookup(c, &sub_path))).await;
        let mut last_err = None;
        for (c, r) in asked.into_iter().zip(lookups) {
            if let Some(e) = last_err.take() {
                error!("{e}");
            }
            match r {
                Ok(Some(n)) => {
                    let sd = c.store_dir(ours);
                    if sd != ours
                        && !(is_content_addressed(sd, &n.to_path_info()) && n.references.is_empty())
                    {
                        continue;
                    }
                    return Ok(Some((c.clone(), n)));
                }
                Ok(None) => {}
                Err(e) => last_err = Some(e),
            }
        }
        self.settle(last_err)?;
        Ok(None)
    }

    /// `querySubstitutablePaths`: which `paths` some cache with
    /// `want-mass-query` has. Errors are logged and count as absent.
    pub async fn query_substitutable_paths(
        &self,
        paths: impl IntoIterator<Item = StorePath>,
    ) -> BTreeSet<StorePath> {
        let mut remaining: BTreeSet<StorePath> = paths.into_iter().collect();
        let mut res = BTreeSet::new();
        for cache in self.active_caches().await {
            if remaining.is_empty() {
                break;
            }
            // `store-api.cc`: only caches for our store dir.
            if cache.store_dir(&self.inner.store_dir) != &self.inner.store_dir
                || !cache.want_mass_query()
            {
                continue;
            }
            let cache = &cache;
            let found: Vec<(StorePath, bool)> = stream::iter(remaining.iter().cloned())
                .map(|p| async move {
                    let r = self.lookup(cache, &p).await;
                    let has = match r {
                        Ok(r) => r.is_some(),
                        Err(e) => {
                            warn!("{e}");
                            false
                        }
                    };
                    (p, has)
                })
                .buffer_unordered(QUERY_CONCURRENCY)
                .collect()
                .await;
            for (p, has) in found {
                if has {
                    remaining.remove(&p);
                    res.insert(p);
                }
            }
        }
        res
    }

    /// The build-trace entry (realisation) of `id` from the first cache,
    /// by priority, that has one we may use: the search of
    /// `BuildTraceEntrySubstitutionGoal`
    /// (`nix:src/libstore/build/build-trace-entry-substitution-goal.cc`,
    /// `findFromSubstituters`). An entry without a signature by a trusted
    /// key is ignored with upstream's warning unless its cache is
    /// `trusted`. Errors are deferred as for narinfos: logged when the next
    /// cache is asked and, if nobody had the entry, returned unless
    /// `fallback` is set. Nothing is registered: that is the caller's job.
    pub async fn query_realisation(&self, id: &DrvOutput) -> Result<RealisationSearch, SubstError> {
        let inner = &self.inner;
        let mut res = RealisationSearch::default();
        let mut last_err = None;
        for cache in self.active_caches().await {
            if let Some(e) = last_err.take() {
                error!("{e}");
            }
            let r = match cache.get_realisation(id).await {
                Ok(Some(r)) => r,
                Ok(None) => continue,
                Err(e) => {
                    res.some_failed = true;
                    last_err = Some(e);
                    continue;
                }
            };
            if !cache.is_trusted() && inner.policy.realisation_is_untrusted(id, &r) {
                warn!(
                    "ignoring substitute for build trace '{}' -> '{}' from '{}', as it's not \
                     signed by any of the keys in 'trusted-public-keys'",
                    id.render(&inner.store_dir),
                    inner.store_dir.display(&r.out_path),
                    cache.uri()
                );
                continue;
            }
            res.found = Some(r);
            return Ok(res);
        }
        self.settle(last_err)?;
        Ok(res)
    }

    /// Substitute `path` and, first, its missing references, into `sink`.
    ///
    /// Concurrent calls for the same path share one attempt. The
    /// daemon-wide `max-substitution-jobs` limit applies to downloads.
    /// Errors map to upstream's `BuildResult` statuses:
    /// [`SubstError::NoSubstituters`] (and [`SubstError::is_no_substituters`]
    /// in general) means "build it instead",
    /// [`SubstError::SubstitutersFailed`] a transient failure, and
    /// [`SubstError::DependencyFailed`] a failed reference.
    pub async fn substitute(
        &self,
        path: &StorePath,
        sink: Arc<dyn NarSink>,
    ) -> Result<SubstituteOutcome, SubstError> {
        self.substitute_ca(path, None, sink).await
    }

    /// [`Substituter::substitute`] for a path whose content address the
    /// caller knows (`StoreObjectSubstitutionGoal`'s `ca`, from a
    /// fixed-output derivation): caches for another store dir can then
    /// serve it. Concurrent substitutions of a path share the first one's
    /// content address, as upstream's goals do.
    pub async fn substitute_ca(
        &self,
        path: &StorePath,
        ca: Option<ContentAddress>,
        sink: Arc<dyn NarSink>,
    ) -> Result<SubstituteOutcome, SubstError> {
        if let Some(cs) = self.cas_sink(&sink) {
            let (s, p) = (sink.clone(), path.clone());
            let local = self.inner.local_tier;
            // Nothing to prefetch for a valid path, or one the local
            // source restores (with its closure) without any download.
            let wanted = move || -> Result<bool, SubstError> {
                Ok(!s.is_valid(&p).map_err(SubstError::Sink)?
                    && !(local && s.local_info(&p).map_err(SubstError::Sink)?.is_some()))
            };
            if blocking(wanted).await? {
                let caches = self.active_caches().await;
                plan::prefetch_closure(self.plan_ctx(&caches), path, cs).await;
            }
        }
        self.substitute_shared(path.clone(), ca, sink, Arc::new(Vec::new()))
            .await
    }

    fn substitute_shared(
        &self,
        path: StorePath,
        ca: Option<ContentAddress>,
        sink: Arc<dyn NarSink>,
        ancestors: Arc<Vec<StorePath>>,
    ) -> BoxFuture<'static, Result<SubstituteOutcome, SubstError>> {
        if ancestors.contains(&path) {
            let p = self.inner.store_dir.display(&path);
            return futures::future::ready(Err(SubstError::ReferenceCycle(p))).boxed();
        }
        let flight = {
            let mut flights = self.inner.flights.lock();
            match flights.get(&path) {
                Some(f) => f.clone(),
                None => {
                    let this = self.clone();
                    let p = path.clone();
                    let f = async move {
                        this.substitute_one(p, ca, sink, ancestors)
                            .await
                            .map_err(Arc::new)
                    }
                    .boxed()
                    .shared();
                    flights.insert(path.clone(), f.clone());
                    f
                }
            }
        };
        let this = self.clone();
        async move {
            let r = flight.clone().await;
            if r.is_ok() {
                this.inner.cas.note_valid(&path);
            }
            let mut flights = this.inner.flights.lock();
            if flights.get(&path).is_some_and(|f| f.ptr_eq(&flight)) {
                flights.remove(&path);
                this.inner.queued.lock().remove(&path);
            }
            r.map_err(SubstError::Shared)
        }
        .boxed()
    }

    /// Marks `path` (in flight) as queued for commit in the sink.
    fn mark_queued(&self, path: &StorePath) {
        let flights = self.inner.flights.lock();
        if flights.contains_key(path) {
            self.inner
                .queued
                .lock()
                .entry(path.clone())
                .or_insert_with(|| watch::channel(false).0)
                .send_replace(true);
        }
    }

    /// Resolves once the reference `r` is queued for commit in the sink
    /// (`true`) or its substitution is over (`done`: whether it succeeded).
    async fn queued_or_done(&self, r: StorePath, mut done: oneshot::Receiver<bool>) -> bool {
        let rx = {
            let flights = self.inner.flights.lock();
            flights.contains_key(&r).then(|| {
                self.inner
                    .queued
                    .lock()
                    .entry(r.clone())
                    .or_insert_with(|| watch::channel(false).0)
                    .subscribe()
            })
        };
        let Some(mut rx) = rx else {
            return done.await.unwrap_or(false);
        };
        let queued = tokio::select! {
            d = &mut done => return d.unwrap_or(false),
            q = rx.wait_for(|q| *q) => q.is_ok(),
        };
        // Not queued: the flight ended without queueing; its outcome decides.
        queued || done.await.unwrap_or(false)
    }

    async fn substitute_one(
        &self,
        path: StorePath,
        ca: Option<ContentAddress>,
        sink: Arc<dyn NarSink>,
        ancestors: Arc<Vec<StorePath>>,
    ) -> Result<SubstituteOutcome, SubstError> {
        let inner = &self.inner;
        let shown = inner.store_dir.display(&path);
        {
            let (s, p) = (sink.clone(), path.clone());
            if blocking(move || s.is_valid(&p).map_err(SubstError::Sink)).await? {
                return Ok(SubstituteOutcome::AlreadyValid);
            }
        }
        if let Some(o) = self.substitute_local(&path, &sink, &ancestors).await? {
            return Ok(o);
        }

        let caches = self.active_caches().await;
        // The path as each cache knows it (`subPath`): recomputed in the
        // cache's store dir from the content address; a cache for another
        // store dir is skipped without one.
        let sub_paths: Vec<Option<StorePath>> = caches
            .iter()
            .map(|c| {
                let sd = c.store_dir(&inner.store_dir);
                match &ca {
                    Some(ca) => match fixed_output_path(sd, path.name(), ca) {
                        Ok(p) => Some(p),
                        Err(e) => {
                            debug!("'{shown}' in '{}': {e}", c.uri());
                            None
                        }
                    },
                    None if sd != &inner.store_dir => None,
                    None => Some(path.clone()),
                }
            })
            .collect();
        let cas_sink = self.cas_sink(&sink);
        let (with_cas, own, cs) = (cas_sink.is_some(), &path, cas_sink.as_ref());
        let lookups = join_all(caches.iter().zip(&sub_paths).map(|(c, p)| async move {
            match p {
                // Chunked substitution only for our store dir.
                Some(p) => self.lookup_found(c, p, cs.filter(|_| p == own)).await,
                None => Ok(None),
            }
        }))
        .await;
        let mut chain = (*ancestors).clone();
        chain.push(path.clone());
        let chain = Arc::new(chain);

        let mut some_failed = false;
        let mut substituter_failed = false;
        let mut last_err: Option<SubstError> = None;
        let mut entries: Vec<_> = caches.iter().cloned().zip(lookups).collect();
        if with_cas {
            self.preferred_order(&mut entries);
        }
        for (cache, r) in entries {
            let cache = &cache;
            if let Some(e) = last_err.take() {
                error!("{e}");
            }
            let found = match r {
                Ok(Some(f)) => f,
                Ok(None) => continue,
                Err(e) => {
                    some_failed = true;
                    last_err = Some(e);
                    continue;
                }
            };
            let cand = match found {
                Found::NarInfo(ni) => Cand::Nar(ni),
                Found::Manifest(m) => {
                    let assessed =
                        trust::assess(&inner.store_dir, &inner.policy, cache.is_trusted(), &m);
                    match (assessed, &cas_sink) {
                        (Ok(a), Some(cs)) => Cand::Cas(m, Box::new(a), cs.clone()),
                        (r, _) => {
                            if let Err(e) = r {
                                warn!(
                                    "not using the manifest of '{shown}' from '{}': {e}",
                                    cache.uri()
                                );
                            }
                            match self.lookup(cache, &path).await {
                                Ok(Some(ni)) => Cand::Nar(ni),
                                Ok(None) => continue,
                                Err(e) => {
                                    some_failed = true;
                                    last_err = Some(e);
                                    continue;
                                }
                            }
                        }
                    }
                }
            };
            let mut info = match &cand {
                Cand::Nar(ni) => ni.to_path_info(),
                Cand::Cas(_, a, _) => a.path.info.clone(),
            };
            if info.path != path {
                // Another store dir: only a content-addressed object
                // without references is the same object here.
                let sd = cache.store_dir(&inner.store_dir);
                if is_content_addressed(sd, &info) && info.info.references.is_empty() {
                    info.path = path.clone();
                } else {
                    error!(
                        "asked '{}' for '{shown}' but got '{}'",
                        cache.uri(),
                        sd.display(&info.path)
                    );
                    continue;
                }
            }

            // Determinate's provenance of a copy: the cache's own wrapped
            // in `copied{from}` (`det:src/libstore/store-api.cc`). A store
            // substituter's info is kept as it is (Determinate wraps it
            // too, except for local stores; ours carry none).
            if !cache.is_store() {
                info.info.provenance = Some(ekabuild_core::provenance::copied(
                    cache.uri(),
                    info.info.provenance.as_deref(),
                ));
            }

            // Bail out before downloading if the signature is missing.
            if !cache.is_trusted() && inner.policy.is_untrusted(&inner.store_dir, &info) {
                warn!(
                    "ignoring substitute for '{shown}' from '{}', as it's not signed by any \
                     of the keys in 'trusted-public-keys'",
                    cache.uri()
                );
                continue;
            }

            // The closure invariant: references are valid before the path
            // is. The NAR is downloaded and ingested while the references
            // are substituted, and committed only once they are valid
            // (upstream downloads after them; the overlap saves a round of
            // downloads per level of the closure).
            let refs: Vec<StorePath> = info
                .info
                .references
                .iter()
                .filter(|r| **r != path)
                .cloned()
                .collect();
            let (gate_tx, gate_rx) = oneshot::channel();
            // `early`: every reference is valid or queued for commit in the
            // sink, so this path may queue its own commit behind them
            // (`TreeAdopt::submits_early`, concern 96).
            let (early_tx, early_rx) = oneshot::channel();
            let refs_done = async {
                let mut dones = Vec::with_capacity(refs.len());
                let subs: Vec<_> = refs
                    .iter()
                    .map(|r| {
                        let (done_tx, done_rx) = oneshot::channel();
                        dones.push((r.clone(), done_rx));
                        let f =
                            self.substitute_shared(r.clone(), None, sink.clone(), chain.clone());
                        async move {
                            let res = f.await;
                            let _ = done_tx.send(res.is_ok());
                            res
                        }
                    })
                    .collect();
                let early = async {
                    let ready =
                        join_all(dones.into_iter().map(|(r, d)| self.queued_or_done(r, d))).await;
                    let _ = early_tx.send(ready.into_iter().all(|b| b));
                };
                let (results, ()) = tokio::join!(join_all(subs), early);
                let failures: Vec<SubstError> =
                    results.into_iter().filter_map(Result::err).collect();
                let res = if failures.is_empty() {
                    let (s, refs) = (sink.clone(), refs.clone());
                    blocking(move || {
                        for r in refs {
                            if !s.is_valid(&r).map_err(SubstError::Sink)? {
                                return Ok(Some(r));
                            }
                        }
                        Ok(None)
                    })
                    .await
                    .map(RefsOutcome::Missing)
                } else {
                    Ok(RefsOutcome::Failed(failures))
                };
                let _ = gate_tx.send(matches!(res, Ok(RefsOutcome::Missing(None))));
                res
            };
            let fetch = async {
                // The job slot is given back once the download is done,
                // before waiting for the references (which need slots).
                let job = Arc::clone(&inner.jobs)
                    .acquire_owned()
                    .await
                    .map_err(|_| SubstError::Cancelled)?;
                info!("copying path '{shown}' from '{}'", cache.uri());
                let file_size = match &cand {
                    Cand::Nar(ni) => Some(ni.file_size).filter(|n| *n > 0),
                    Cand::Cas(..) => None,
                };
                let nar_size = info.info.nar_size;
                let progress = sink.copy_started(&path, cache.uri(), nar_size, file_size);
                let handle = progress.clone();
                // The downloads are children of the `actCopyPath`
                // (`copyStorePath`'s `PushActivity`).
                let parent = progress.as_ref().map_or(0, |p| p.activity());
                let r = match &cand {
                    Cand::Nar(ni) => {
                        let f =
                            self.fetch_into(cache, ni, info, &sink, Some((job, gate_rx)), progress);
                        crate::activity::with_parent(parent, f).await
                    }
                    Cand::Cas(m, a, cs) => {
                        let f = self.fetch_cas(
                            &caches,
                            cache,
                            m,
                            a,
                            cs,
                            &sink,
                            job,
                            (early_rx, gate_rx),
                        );
                        let r = crate::activity::with_parent(parent, f).await;
                        if let (Some(h), Ok(SubstituteOutcome::Substituted(_))) = (&handle, &r) {
                            h.progress(nar_size, nar_size);
                        }
                        r
                    }
                };
                if let (Some(h), Ok(SubstituteOutcome::Substituted(_))) = (&handle, &r) {
                    h.succeeded();
                }
                r
            };
            let (refs_res, fetched) = tokio::join!(refs_done, fetch);
            match refs_res {
                Ok(RefsOutcome::Failed(failures)) => {
                    for f in &failures {
                        debug!("reference of '{shown}': {f}");
                    }
                    return Err(SubstError::DependencyFailed {
                        path: shown,
                        only_lack_of_substituters: failures
                            .iter()
                            .all(SubstError::is_no_substituters),
                    });
                }
                Ok(RefsOutcome::Missing(None)) => {}
                Ok(RefsOutcome::Missing(Some(r))) => {
                    some_failed = true;
                    last_err = Some(SubstError::InvalidReference {
                        reference: inner.store_dir.display(&r),
                        path: shown.clone(),
                    });
                    continue;
                }
                Err(e) => {
                    some_failed = true;
                    last_err = Some(e);
                    continue;
                }
            }

            match fetched {
                Ok(o) => return Ok(o),
                Err(e @ SubstError::Gone { .. }) => warn!("{e}"),
                Err(SubstError::Cancelled) => return Err(SubstError::Cancelled),
                Err(e) => {
                    error!("{e}");
                    substituter_failed = true;
                }
            }
        }

        self.settle(last_err)?;
        if substituter_failed || some_failed {
            Err(SubstError::SubstitutersFailed(shown))
        } else {
            Err(SubstError::NoSubstituters(shown))
        }
    }

    /// The local source first (`docs/m4-design.md` §5.1, Decision 31): a
    /// path the sink can make valid again without any download (the
    /// daemon's cold tier) is restored before any cache is asked, with no
    /// signature check (it was valid in this very store; its narHash is
    /// re-verified on restore). If the sink cannot restore it yet (a
    /// reference is neither valid nor local), the references are
    /// substituted (each from the local source or a cache) and the restore
    /// is tried once more. `Ok(None)` falls through to the caches. Only
    /// when at least one substituter is configured.
    async fn substitute_local(
        &self,
        path: &StorePath,
        sink: &Arc<dyn NarSink>,
        ancestors: &Arc<Vec<StorePath>>,
    ) -> Result<Option<SubstituteOutcome>, SubstError> {
        if !self.inner.local_tier {
            return Ok(None);
        }
        let (s, p) = (sink.clone(), path.clone());
        let Some(info) = blocking(move || s.local_info(&p).map_err(SubstError::Sink)).await? else {
            return Ok(None);
        };
        let shown = self.inner.store_dir.display(path);
        let adopt = || {
            let (s, p) = (sink.clone(), path.clone());
            blocking(move || s.adopt_local(&p).map_err(SubstError::Sink))
        };
        let restored = |info: ValidPathInfo| {
            debug!("restored '{shown}' from the {LOCAL_SOURCE}");
            Some(SubstituteOutcome::Substituted(Box::new(Substituted {
                cache: LOCAL_SOURCE.to_owned(),
                verified: VerifiedNar {
                    nar_hash: info.info.nar_hash.clone(),
                    nar_size: info.info.nar_size,
                    file_hash: info.info.nar_hash.clone(),
                    file_size: 0,
                    ca_verified: false,
                },
                info,
            })))
        };
        match adopt().await {
            Ok(true) => return Ok(restored(info)),
            Ok(false) => {}
            Err(e) => {
                warn!("cannot restore '{shown}' from the {LOCAL_SOURCE}: {e}");
                return Ok(None);
            }
        }
        // Some reference is neither valid nor local: substitute the
        // references (from the local source or the caches), then retry.
        let mut chain = (**ancestors).clone();
        chain.push(path.clone());
        let chain = Arc::new(chain);
        let refs = info.info.references.iter().filter(|r| *r != path);
        let results = join_all(
            refs.map(|r| self.substitute_shared(r.clone(), None, sink.clone(), chain.clone())),
        )
        .await;
        if let Some(e) = results.into_iter().find_map(Result::err) {
            debug!("reference of '{shown}' for the {LOCAL_SOURCE}: {e}");
            return Ok(None);
        }
        match adopt().await {
            Ok(true) => Ok(restored(info)),
            Ok(false) => Ok(None),
            Err(e) => {
                warn!("cannot restore '{shown}' from the {LOCAL_SOURCE}: {e}");
                Ok(None)
            }
        }
    }

    fn plan_ctx<'a>(&'a self, caches: &'a [Arc<BinaryCache>]) -> PlanCtx<'a> {
        PlanCtx {
            state: &self.inner.cas,
            store_dir: &self.inner.store_dir,
            caches,
        }
    }

    /// `cas-prefer-chunked` (D10): if the cache that would serve the path
    /// by priority has only a narinfo, and a lower-priority cache has a
    /// **trusted** manifest for the same path with the same narHash and
    /// narSize (identical content by construction), that CAS cache is
    /// moved just before it. Everything else keeps upstream's order.
    fn preferred_order(&self, entries: &mut Vec<(Arc<BinaryCache>, LookupResult)>) {
        let inner = &self.inner;
        if !inner.cas.config().prefer_chunked {
            return;
        }
        let Some(win) = entries.iter().position(|(_, r)| matches!(r, Ok(Some(_)))) else {
            return;
        };
        let Ok(Some(Found::NarInfo(ni))) = &entries[win].1 else {
            return;
        };
        let ni = Arc::clone(ni);
        let same = |c: &BinaryCache, m: &PathManifest| {
            trust::assess(&inner.store_dir, &inner.policy, c.is_trusted(), m).is_ok_and(|a| {
                let i = &a.path.info;
                i.path == ni.path
                    && i.info.nar_hash == ni.nar_hash
                    && i.info.nar_size == ni.nar_size
            })
        };
        let better = entries.iter().skip(win + 1).position(|(c, r)| match r {
            Ok(Some(Found::Manifest(m))) => same(c, m),
            _ => false,
        });
        if let Some(i) = better {
            let e = entries.remove(win + 1 + i);
            debug!(
                "'{}': preferring the CAS cache '{}' over '{}' (same narHash)",
                inner.store_dir.display(&ni.path),
                e.0.uri(),
                entries[win].0.uri()
            );
            entries.insert(win, e);
        }
    }

    /// The narinfo of `path` in `cache` or, with a CAS store (`cas`) and a
    /// cache that is a usable CAS source, its manifest (a missing or invalid
    /// manifest falls back to the narinfo).
    async fn lookup_found(
        &self,
        cache: &Arc<BinaryCache>,
        path: &StorePath,
        cas: Option<&Arc<dyn CasSink>>,
    ) -> Result<Option<Found>, SubstError> {
        let inner = &self.inner;
        if let Some(cs) = cas
            && inner.cas.usable(cache, &inner.store_dir)
        {
            match inner
                .cas
                .manifest(cache, &inner.store_dir, path, false, Some(cs))
                .await
            {
                Ok(Some(m)) => return Ok(Some(Found::Manifest(m))),
                Ok(None) => {}
                Err(e) => warn!("{e}"),
            }
        }
        Ok(self.lookup(cache, path).await?.map(Found::NarInfo))
    }

    /// [`Substituter::query_path_infos`] for a daemon whose store is a
    /// [`CasSink`] (otherwise the same): CAS caches are asked for manifests
    /// first, and the `download_size` of a path found through a manifest
    /// is the **deduplicated** record bytes it would fetch (D11): chunks
    /// the local CAS has, or that a path earlier in store-path order
    /// already counts, cost nothing. Paths from stock caches report
    /// `FileSize` as before.
    pub async fn query_path_infos_cas(
        &self,
        paths: impl IntoIterator<Item = StorePath>,
        sink: Arc<dyn NarSink>,
    ) -> Result<BTreeMap<StorePath, SubstitutablePathInfo>, SubstError> {
        let Some(cs) = self.cas_sink(&sink) else {
            return self.query_path_infos(paths).await;
        };
        // Only caches for our store dir: without content addresses, no
        // other cache can serve a path (`misc.cc`).
        let ours = &self.inner.store_dir;
        let caches: Vec<_> = self
            .active_caches()
            .await
            .into_iter()
            .filter(|c| c.store_dir(ours) == ours)
            .collect();
        let caches = &caches;
        let cs = &cs;
        let results: Vec<_> = stream::iter(paths)
            .map(|p| async move {
                let lookups =
                    join_all(caches.iter().map(|c| self.lookup_found(c, &p, Some(cs)))).await;
                let mut entries: Vec<_> = caches.iter().cloned().zip(lookups).collect();
                self.preferred_order(&mut entries);
                let mut last_err = None;
                let mut found = None;
                for (_, r) in entries {
                    if let Some(e) = last_err.take() {
                        error!("{e}");
                    }
                    match r {
                        Ok(Some(f)) => {
                            found = Some(f);
                            break;
                        }
                        Ok(None) => {}
                        Err(e) => last_err = Some(e),
                    }
                }
                (p, last_err, found)
            })
            .buffer_unordered(QUERY_CONCURRENCY)
            .collect()
            .await;
        let mut out = BTreeMap::new();
        let mut cas_paths = Vec::new();
        for (p, err, found) in results {
            match found {
                None => self.settle(err)?,
                Some(Found::NarInfo(ni)) => {
                    out.insert(
                        p,
                        SubstitutablePathInfo {
                            deriver: ni.deriver.clone(),
                            references: ni.references.clone(),
                            download_size: ni.file_size,
                            nar_size: ni.nar_size,
                        },
                    );
                }
                Some(Found::Manifest(m)) => {
                    match trust::statement_info(&self.inner.store_dir, &m) {
                        Ok(info) => {
                            out.insert(
                                p.clone(),
                                SubstitutablePathInfo {
                                    deriver: info.info.deriver,
                                    references: info.info.references,
                                    download_size: info.info.nar_size,
                                    nar_size: info.info.nar_size,
                                },
                            );
                            cas_paths.push((p, m));
                        }
                        Err(e) => warn!("{e}"),
                    }
                }
            }
        }
        if cas_paths.is_empty() {
            return Ok(out);
        }
        cas_paths.sort_by(|a, b| a.0.cmp(&b.0));
        match plan::download_sizes(cs.clone(), &cas_paths).await {
            Ok(sizes) => {
                for (p, size) in sizes {
                    if let Some(i) = out.get_mut(&p) {
                        i.download_size = size;
                    }
                }
            }
            Err(e) => warn!("cannot compute download sizes: {e}"),
        }
        Ok(out)
    }

    /// Substitute a path through its manifest; on failure, fall back to the
    /// same cache's NAR. `job` is the path's download slot and `gate` the
    /// references' outcome, as for [`Substituter::fetch_into`].
    #[allow(clippy::too_many_arguments)]
    async fn fetch_cas(
        &self,
        caches: &[Arc<BinaryCache>],
        cache: &Arc<BinaryCache>,
        manifest: &Arc<PathManifest>,
        assessed: &Assessed,
        cas_sink: &Arc<dyn CasSink>,
        sink: &Arc<dyn NarSink>,
        job: OwnedSemaphorePermit,
        gates: (oneshot::Receiver<bool>, oneshot::Receiver<bool>),
    ) -> Result<SubstituteOutcome, SubstError> {
        let (early, gate) = gates;
        let inner = &self.inner;
        let info = &assessed.path.info;
        let shown = inner.store_dir.display(&info.path);
        let res = plan::prepare(
            self.plan_ctx(caches),
            cache,
            manifest.clone(),
            assessed,
            cas_sink.clone(),
            job,
        )
        .await;
        let mut e = match res {
            Ok(Prepared::AlreadyValid) => return Ok(SubstituteOutcome::AlreadyValid),
            Ok(Prepared::Ready(r)) => {
                return self.commit_cas(cache, r, info.clone(), early, gate).await;
            }
            Err(e) => e,
        };
        // An ekm.v2 manifest relative to a base (M7c): retry once with the
        // complete manifest before the NAR.
        if manifest.tree.is_partial() {
            debug!(
                "chunked substitution of '{shown}' from '{}' with its base failed: {e}; \
                 trying its complete manifest",
                cache.uri()
            );
            if let Ok(Some(m)) = inner
                .cas
                .manifest(cache, &inner.store_dir, &info.path, true, None)
                .await
                && m.statement == manifest.statement
                && !m.tree.is_partial()
            {
                let job = Arc::clone(&inner.jobs)
                    .acquire_owned()
                    .await
                    .map_err(|_| SubstError::Cancelled)?;
                match plan::prepare(
                    self.plan_ctx(caches),
                    cache,
                    m,
                    assessed,
                    cas_sink.clone(),
                    job,
                )
                .await
                {
                    Ok(Prepared::AlreadyValid) => return Ok(SubstituteOutcome::AlreadyValid),
                    Ok(Prepared::Ready(r)) => {
                        return self.commit_cas(cache, r, info.clone(), early, gate).await;
                    }
                    Err(e2) => e = e2,
                }
            }
        }
        warn!(
            "chunked substitution of '{shown}' from '{}' failed: {e}; falling back to its NAR",
            cache.uri()
        );
        let Some(ni) = self.lookup(cache, &info.path).await? else {
            return Err(SubstError::Gone {
                file: crate::narinfo::narinfo_file_for(&info.path),
                cache: cache.uri().to_owned(),
            });
        };
        let mut ni_info = ni.to_path_info();
        if !cache.is_store() {
            ni_info.info.provenance = Some(ekabuild_core::provenance::copied(
                cache.uri(),
                ni_info.info.provenance.as_deref(),
            ));
        }
        // The references being substituted are the manifest's: the
        // narinfo must describe the same object.
        if ni_info.info.nar_hash != info.info.nar_hash
            || ni_info.info.nar_size != info.info.nar_size
            || ni_info.info.references != info.info.references
        {
            return Err(SubstError::HashMismatch {
                stream: crate::error::Stream::Nar,
                path: format!("{shown} (narinfo versus manifest)"),
                expected: info.info.nar_hash.clone(),
                got: ni_info.info.nar_hash,
            });
        }
        if !cache.is_trusted() && inner.policy.is_untrusted(&inner.store_dir, &ni_info) {
            return Err(SubstError::Untrusted(shown));
        }
        let job = Arc::clone(&inner.jobs)
            .acquire_owned()
            .await
            .map_err(|_| SubstError::Cancelled)?;
        self.fetch_into(cache, &ni, ni_info, sink, Some((job, gate)), None)
            .await
    }

    /// Commit a prepared CAS path once the references are valid, or, if
    /// the sink allows it ([`TreeAdopt::submits_early`](crate::TreeAdopt::submits_early)), queue its commit
    /// once every reference is valid or queued (`early`).
    async fn commit_cas(
        &self,
        cache: &BinaryCache,
        ready: Ready,
        info: ValidPathInfo,
        early: oneshot::Receiver<bool>,
        gate: oneshot::Receiver<bool>,
    ) -> Result<SubstituteOutcome, SubstError> {
        let Ready {
            adopt,
            verified,
            fetched_bytes,
            session,
        } = ready;
        let go = if adopt.submits_early() && early.await.unwrap_or(false) {
            true
        } else {
            gate.await.unwrap_or(false)
        };
        let v = verified.clone();
        let (wait, session) = blocking(move || {
            if go {
                let w = adopt.submit(&v).map_err(SubstError::Sink)?;
                Ok((w, session))
            } else {
                let reason = SubstError::Sink("a reference was not substituted".into());
                adopt.abort(&reason);
                Err(reason)
            }
        })
        .await?;
        // Queued behind its references: its referrers may queue theirs.
        self.mark_queued(&info.path);
        blocking(move || {
            let _lease = session;
            wait.wait().map_err(SubstError::Sink)
        })
        .await?;
        Ok(SubstituteOutcome::Substituted(Box::new(Substituted {
            cache: cache.uri().to_owned(),
            info,
            verified: VerifiedNar {
                nar_hash: verified.nar_hash.clone(),
                nar_size: verified.nar_size,
                file_hash: verified.nar_hash,
                file_size: fetched_bytes,
                ca_verified: verified.ca_verified,
            },
        })))
    }

    /// Download the NAR of `ni` from `cache`, verify it and hand it to
    /// `sink` (the stock-NAR fetch plan).
    ///
    /// With `gate`, the job permit is released when the download is done,
    /// and the commit waits for the gate: `true` commits, `false` (or a
    /// dropped sender) aborts.
    async fn fetch_into(
        &self,
        cache: &BinaryCache,
        ni: &NarInfo,
        info: ValidPathInfo,
        sink: &Arc<dyn NarSink>,
        gate: Option<(OwnedSemaphorePermit, oneshot::Receiver<bool>)>,
        progress: Option<Arc<dyn crate::sink::CopyProgress>>,
    ) -> Result<SubstituteOutcome, SubstError> {
        if !ni.compression.can_decode() {
            return Err(CompressionError::Unsupported(ni.compression).into());
        }
        let exp = Expected {
            path: self.inner.store_dir.display(&info.path),
            compression: ni.compression,
            file_hash: ni.file_hash.clone(),
            file_size: ni.file_size,
            nar_hash: ni.nar_hash.clone(),
            nar_size: ni.nar_size,
            // A self-referencing path's content address hashes the NAR
            // with its own hash part masked (`MaskedHashSink`, with the
            // positions of NixOS/nix#15837); the sink checks that after
            // the download (`VerifiedNar::ca_verified` stays false).
            ca: ni.ca.clone().filter(|_| !ni.references.contains(&ni.path)),
        };
        let (tx, rx) = mpsc::channel::<io::Result<Bytes>>(CHANNEL_DEPTH);
        let (s, i) = (sink.clone(), info.clone());
        type Verified = Option<(VerifiedNar, Box<dyn NarIngest>)>;
        let pipe = tokio::task::spawn_blocking(crate::activity::on_thread(
            move || -> Result<Verified, SubstError> {
                let Some(ingest) = s.begin(&i).map_err(SubstError::Sink)? else {
                    return Ok(None);
                };
                let ingest: Box<dyn NarIngest> = match progress {
                    Some(progress) => Box::new(crate::sink::CountingIngest {
                        inner: ingest,
                        progress,
                        done: 0,
                        total: i.info.nar_size,
                        last: std::time::Instant::now(),
                    }),
                    None => ingest,
                };
                pipeline::run_verified(ChannelReader::new(rx), &exp, ingest).map(Some)
            },
        ));
        let download = async {
            let r = cache.stream_file(&ni.url, &tx).await;
            if let Err(e) = &r {
                // Make sure the pipeline sees a failure, not a clean EOF.
                let _ = tx.send(Err(io::Error::other(e.to_string()))).await;
            }
            drop(tx);
            r
        };
        let (dl, pipe) = tokio::join!(download, pipe);
        let pipe = pipe.map_err(|e| SubstError::Sink(Box::new(e)))?;
        let (verified, ingest) = match (dl, pipe) {
            (_, Ok(None)) => return Ok(SubstituteOutcome::AlreadyValid),
            (Ok(_), Ok(Some(v))) => v,
            (Err(e), Ok(Some((_, ingest)))) => {
                let _ = blocking(move || {
                    ingest.abort(&SubstError::Cancelled);
                    Ok(())
                })
                .await;
                return Err(e);
            }
            (Err(SubstError::Cancelled), Err(e)) | (Ok(_), Err(e)) => return Err(e),
            (Err(e), _) => return Err(e),
        };
        // Wait for the references without a thread or a job slot.
        let go = match gate {
            None => true,
            Some((permit, gate)) => {
                drop(permit);
                gate.await.unwrap_or(false)
            }
        };
        let v = verified.clone();
        blocking(move || {
            if go {
                ingest.commit(&v).map_err(SubstError::Sink)
            } else {
                let reason = SubstError::Sink("a reference was not substituted".into());
                ingest.abort(&reason);
                Err(reason)
            }
        })
        .await?;
        Ok(SubstituteOutcome::Substituted(Box::new(Substituted {
            cache: cache.uri().to_owned(),
            info,
            verified,
        })))
    }
}

/// One cache's answer for a path.
type LookupResult = Result<Option<Found>, SubstError>;

/// What a cache has for a path.
enum Found {
    NarInfo(Arc<NarInfo>),
    Manifest(Arc<PathManifest>),
}

/// How a path is fetched from a cache.
enum Cand {
    Nar(Arc<NarInfo>),
    Cas(Arc<PathManifest>, Box<Assessed>, Arc<dyn CasSink>),
}

/// What substituting a path's references found.
enum RefsOutcome {
    /// Some failed.
    Failed(Vec<SubstError>),
    /// All substituted; a reference that is still not valid, if any.
    Missing(Option<StorePath>),
}

/// `makeFixedOutputPathFromCA(name, ContentAddressWithReferences::withoutRefs(ca))`
/// in `store_dir`.
fn fixed_output_path(
    store_dir: &StoreDir,
    name: &str,
    ca: &ContentAddress,
) -> Result<StorePath, String> {
    let none = BTreeSet::new();
    if ca.method == ContentAddressMethod::Text {
        store_dir.make_text_path(name, &ca.hash, &none, false)
    } else {
        store_dir.make_fixed_output_path(name, ca.method, &ca.hash, &none, false)
    }
    .map_err(|e| e.to_string())
}
