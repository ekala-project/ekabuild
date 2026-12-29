//! One binary cache: `http(s)://` (`HttpBinaryCacheStore`), `s3://`
//! (`S3BinaryCacheStore`: an HTTP cache whose requests are signed,
//! [`crate::s3`]), `file://`
//! (`LocalBinaryCacheStore`), read-only, or ekabuild's
//! `ekacas+file:///<state dir>`: another ekabuild store on this host, read
//! through its DB and packs as an ekacas cache v1
//! ([`LayoutSource`](crate::cas::local::LayoutSource), `docs/m4-design.md`
//! §5.5).
//!
//! Upstream behaviour kept (`nix:src/libstore/http-binary-cache-store.cc`,
//! `binary-cache-store.cc`):
//! - store URL parameters `priority`, `want-mass-query`, `trusted` and
//!   `retry-attempts`/`retry-delay`/`retry-delay-rate-limited`/
//!   `retry-max-delay` override the cache's own `nix-cache-info`;
//! - the `store` parameter is the cache's store dir (default: ours); a
//!   `nix-cache-info` with a different `StoreDir` makes the cache unusable;
//!   an HTTP cache without `nix-cache-info` "does not appear to be a binary
//!   cache"; a `file://` cache without one uses defaults;
//! - narinfo 404/403/410 means "absent"; a NAR 404/403/410 means the
//!   substitute is gone;
//! - any other transfer error disables an HTTP cache for 60 s
//!   (`HttpBinaryCacheStore::disable`), so later requests fail fast.
//!
//! The NAR is located through the narinfo `URL`, relative to the cache
//! root (never a hard-coded layout).

use std::io;
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::Bytes;
use ekabuild_core::{DrvOutput, StoreDir, StorePath, UnkeyedRealisation};
use parking_lot::Mutex;
use reqwest::Url;
use tokio::io::AsyncReadExt as _;
use tokio::sync::mpsc;
use tracing::{debug, error, warn};

use crate::cache_info::{CACHE_INFO_FILE, CacheInfo};
use crate::cas::local::{Item, LayoutSource, read_range};
use crate::error::SubstError;
use crate::narinfo::{NarInfo, narinfo_file_for};
use crate::store_source::{StoreConnector, StoreSource, StoreSourceError};

/// Where a binary cache keeps the build-trace entry of `id`
/// (`BinaryCacheStore::makeRealisationPath`).
pub fn realisation_file_for(id: &DrvOutput) -> String {
    format!("build-trace-v2/{}/{}.doi", id.drv_path, id.output_name)
}
use crate::transfer::{RangeBody, RetryOverrides, Transfer, TransferError, TransferErrorKind};

/// Largest narinfo / `nix-cache-info` accepted.
pub const MAX_METADATA_SIZE: u64 = 16 << 20;

/// Chunk size for `file://` NAR reads.
const FILE_CHUNK: usize = 256 * 1024;

#[derive(Debug)]
enum Backend {
    Http {
        base: Url,
    },
    File {
        root: PathBuf,
    },
    /// `ekacas+file://`: opened on the first [`BinaryCache::ensure_init`]
    /// (which knows the store dir).
    Local {
        state_dir: PathBuf,
        source: tokio::sync::OnceCell<Arc<LayoutSource>>,
    },
    /// Another store (`ssh-ng://`, `ssh://`, `daemon`, `unix://`, a local
    /// store at another root; [`crate::store_source`]), opened through
    /// the connector on the first [`BinaryCache::ensure_init`].
    Store {
        /// The URI for the connector (with the store's own parameters).
        store: String,
        /// The narinfo-cache key: `store` (the human-readable URI drops
        /// parameters such as `root`).
        key: Arc<str>,
        connector: Arc<dyn StoreConnector>,
        source: tokio::sync::OnceCell<Arc<dyn StoreSource>>,
    },
}

/// The scheme prefix of a local ekabuild store used as a cache.
pub const LOCAL_CAS_SCHEME_PREFIX: &str = "ekacas+";

/// Parameters from the substituter URI's query string.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CacheParams {
    pub priority: Option<i32>,
    pub want_mass_query: Option<bool>,
    /// `trusted`: substitutes need no signature.
    pub trusted: bool,
    /// `store`: the store dir of the cache's paths (`StoreConfig::storeDir`,
    /// canonicalised), if not ours.
    pub store_dir: Option<StoreDir>,
    pub retry: RetryOverrides,
}

#[derive(Debug, Default)]
struct State {
    info: Option<(Instant, Arc<CacheInfo>)>,
    disabled: Option<(Instant, String)>,
}

/// A binary cache used as a substituter.
#[derive(Debug)]
pub struct BinaryCache {
    uri: Arc<str>,
    backend: Backend,
    params: CacheParams,
    transfer: Arc<Transfer>,
    disable_for: Duration,
    state: Mutex<State>,
    init: tokio::sync::Mutex<()>,
}

fn parse_bool(v: &str) -> Option<bool> {
    match v {
        "true" | "1" => Some(true),
        "false" | "0" => Some(false),
        _ => None,
    }
}

impl BinaryCache {
    /// Parse a substituter URI such as `https://cache.nixos.org?priority=40`
    /// or `file:///srv/cache?trusted=1`.
    pub fn parse(
        uri: &str,
        transfer: Arc<Transfer>,
        disable_for: Duration,
    ) -> Result<Self, SubstError> {
        Self::parse_with(uri, transfer, disable_for, None)
    }

    /// Like [`BinaryCache::parse`]; a store URI (`ssh-ng://`, `daemon`, a
    /// path, …; [`crate::store_source::is_store_uri`]) is opened through
    /// `stores`, and without one is an error.
    pub fn parse_with(
        uri: &str,
        transfer: Arc<Transfer>,
        disable_for: Duration,
        stores: Option<&Arc<dyn StoreConnector>>,
    ) -> Result<Self, SubstError> {
        let bad = |reason: &str| SubstError::BadUri {
            uri: uri.to_owned(),
            reason: reason.to_owned(),
        };
        if crate::store_source::is_store_uri(uri) {
            let Some(connector) = stores else {
                return Err(bad(
                    "substituting from this type of store is not supported here",
                ));
            };
            return Self::parse_store(uri, transfer, disable_for, connector.clone());
        }
        // `ekacas+file:///state`: parsed as the `file://` URL it wraps.
        let (local, plain) = match uri.strip_prefix(LOCAL_CAS_SCHEME_PREFIX) {
            Some(rest) if rest.starts_with("file:") => (true, rest),
            _ => (false, uri),
        };
        let mut url = Url::parse(plain).map_err(|e| bad(&e.to_string()))?;
        let is_s3 = url.scheme() == "s3";
        let mut params = CacheParams::default();
        for (k, v) in url.query_pairs() {
            let num = |v: &str| v.parse::<u64>().map_err(|_| bad(&format!("invalid {k}")));
            match &*k {
                "priority" => {
                    params.priority = Some(v.parse().map_err(|_| bad("invalid priority"))?)
                }
                "want-mass-query" => {
                    params.want_mass_query =
                        Some(parse_bool(&v).ok_or_else(|| bad("invalid want-mass-query"))?)
                }
                "trusted" => {
                    params.trusted = parse_bool(&v).ok_or_else(|| bad("invalid trusted"))?
                }
                "store" => {
                    // `StoreDirSetting::parse`: `canonStoreDir`.
                    if v.is_empty() {
                        return Err(bad("setting 'store' is a path and paths cannot be empty"));
                    }
                    let dir = ekabuild_config::paths::canon_path(Path::new(&*v))
                        .ok_or_else(|| bad(&format!("not an absolute path: '{v}'")))?;
                    let dir = dir
                        .to_str()
                        .ok_or_else(|| bad("store dir is not UTF-8"))?
                        .to_owned();
                    params.store_dir = Some(StoreDir::new(&dir));
                }
                "retry-attempts" => params.retry.attempts = Some(num(&v)? as u32),
                "retry-delay" => params.retry.delay = Some(Duration::from_millis(num(&v)?)),
                "retry-delay-rate-limited" => {
                    params.retry.delay_rate_limited = Some(Duration::from_millis(num(&v)?))
                }
                "retry-max-delay" => params.retry.max_delay = Some(Duration::from_millis(num(&v)?)),
                // `HttpBinaryCacheStoreConfig::tlsCert`/`tlsKey`
                // (`nix:src/libstore/include/nix/store/http-binary-cache-store.hh`):
                // absolute paths.
                "tls-certificate" | "tls-private-key" => {
                    let p = PathBuf::from(&*v);
                    if !p.is_absolute() {
                        return Err(bad(&format!("{k}: not an absolute path: '{v}'")));
                    }
                    if k == "tls-certificate" {
                        params.retry.client_cert.cert = Some(p);
                    } else {
                        params.retry.client_cert.key = Some(p);
                    }
                }
                // `S3BinaryCacheStoreConfig`: read by `S3Url::parse`
                // below, or only used for uploads.
                k if is_s3
                    && (crate::s3::S3_URI_PARAMS.contains(&k)
                        || crate::s3::S3_UPLOAD_PARAMS.contains(&k)) => {}
                other => warn!("ignoring unknown setting '{other}' of substituter '{uri}'"),
            }
        }
        url.set_query(None);
        url.set_fragment(None);
        let mut display = url.as_str().trim_end_matches('/').to_owned();
        if local {
            display.insert_str(0, LOCAL_CAS_SCHEME_PREFIX);
        }
        let backend = match url.scheme() {
            "file" if local => Backend::Local {
                state_dir: url.to_file_path().map_err(|()| bad("not a local path"))?,
                source: tokio::sync::OnceCell::new(),
            },
            "http" | "https" => {
                if url.host_str().is_none_or(str::is_empty) {
                    return Err(bad("requires a non-empty authority"));
                }
                let mut base = url.clone();
                if !base.path().ends_with('/') {
                    let p = format!("{}/", base.path());
                    base.set_path(&p);
                }
                Backend::Http { base }
            }
            "file" => Backend::File {
                root: url.to_file_path().map_err(|()| bad("not a local path"))?,
            },
            // An HTTP cache at the bucket's `https://` URL whose requests
            // are signed (`S3BinaryCacheStore`, [`crate::s3`]).
            "s3" => {
                let s3 = crate::s3::S3Url::parse(plain, false).map_err(|e| bad(&e))?;
                let mut base = s3.to_https_url().map_err(|e| bad(&e))?;
                base.set_query(None);
                if !base.path().ends_with('/') {
                    let p = format!("{}/", base.path());
                    base.set_path(&p);
                }
                params.retry.s3 = Some(crate::s3::S3Signing {
                    base: base.clone(),
                    region: s3.signing_region().to_owned(),
                    profile: s3.profile.clone(),
                });
                Backend::Http { base }
            }
            s => return Err(bad(&format!("unsupported scheme '{s}'"))),
        };
        Ok(Self {
            uri: Arc::from(display),
            backend,
            params,
            transfer,
            disable_for,
            state: Mutex::new(State::default()),
            init: tokio::sync::Mutex::new(()),
        })
    }

    /// A store used as a substituter ([`Backend::Store`]): the
    /// substituter's own parameters (`priority`, `want-mass-query`,
    /// `trusted`, `store`) are read here, every other one is the store's.
    fn parse_store(
        uri: &str,
        transfer: Arc<Transfer>,
        disable_for: Duration,
        connector: Arc<dyn StoreConnector>,
    ) -> Result<Self, SubstError> {
        let bad = |reason: &str| SubstError::BadUri {
            uri: uri.to_owned(),
            reason: reason.to_owned(),
        };
        let (shown, store, query) = crate::store_source::split_store_uri(uri);
        let mut params = CacheParams::default();
        for (k, v) in query {
            match &*k {
                "priority" => {
                    params.priority = Some(v.parse().map_err(|_| bad("invalid priority"))?)
                }
                "want-mass-query" => {
                    params.want_mass_query =
                        Some(parse_bool(&v).ok_or_else(|| bad("invalid want-mass-query"))?)
                }
                "trusted" => {
                    params.trusted = parse_bool(&v).ok_or_else(|| bad("invalid trusted"))?
                }
                "store" => {
                    if v.is_empty() {
                        return Err(bad("setting 'store' is a path and paths cannot be empty"));
                    }
                    let dir = ekabuild_config::paths::canon_path(Path::new(&v))
                        .ok_or_else(|| bad(&format!("not an absolute path: '{v}'")))?;
                    let dir = dir.to_str().ok_or_else(|| bad("store dir is not UTF-8"))?;
                    params.store_dir = Some(StoreDir::new(dir));
                }
                _ => {}
            }
        }
        Ok(Self {
            uri: Arc::from(shown),
            backend: Backend::Store {
                key: Arc::from(store.as_str()),
                store,
                connector,
                source: tokio::sync::OnceCell::new(),
            },
            params,
            transfer,
            disable_for,
            state: Mutex::new(State::default()),
            init: tokio::sync::Mutex::new(()),
        })
    }

    /// The URI without parameters (`getHumanReadableURI`).
    pub fn uri(&self) -> &str {
        &self.uri
    }

    /// The key of this cache's entries in the narinfo cache.
    pub(crate) fn uri_arc(&self) -> &Arc<str> {
        match &self.backend {
            Backend::Store { key, .. } => key,
            _ => &self.uri,
        }
    }

    /// Whether this is another store rather than a binary cache
    /// ([`crate::store_source`]).
    pub fn is_store(&self) -> bool {
        matches!(self.backend, Backend::Store { .. })
    }

    pub fn params(&self) -> &CacheParams {
        &self.params
    }

    /// The store dir of the cache's paths: the `store` parameter, else
    /// `ours` (upstream's default is the client's own `store` setting).
    pub fn store_dir<'a>(&'a self, ours: &'a StoreDir) -> &'a StoreDir {
        self.params.store_dir.as_ref().unwrap_or(ours)
    }

    /// `trusted` parameter.
    pub fn is_trusted(&self) -> bool {
        self.params.trusted
    }

    /// The cache's `nix-cache-info`, if fetched.
    pub fn info(&self) -> Option<Arc<CacheInfo>> {
        self.state.lock().info.as_ref().map(|(_, i)| i.clone())
    }

    /// Effective priority: URI parameter, else `nix-cache-info`, else 0.
    pub fn priority(&self) -> i32 {
        self.params
            .priority
            .or_else(|| self.info().and_then(|i| i.priority))
            .unwrap_or(0)
    }

    /// Effective `want-mass-query` (default false).
    pub fn want_mass_query(&self) -> bool {
        self.params
            .want_mass_query
            .or_else(|| self.info().and_then(|i| i.want_mass_query))
            .unwrap_or(false)
    }

    fn check_enabled(&self) -> Result<(), SubstError> {
        let mut st = self.state.lock();
        if let Some((until, cause)) = &st.disabled {
            if Instant::now() < *until {
                return Err(SubstError::Disabled {
                    cache: self.uri.to_string(),
                    cause: cause.clone(),
                });
            }
            debug!("re-enabling binary cache '{}'", self.uri);
            st.disabled = None;
        }
        Ok(())
    }

    fn disable(&self, e: &TransferError) {
        if e.kind == TransferErrorKind::Cancelled || !matches!(self.backend, Backend::Http { .. }) {
            return;
        }
        let mut st = self.state.lock();
        if st.disabled.is_some() || self.disable_for.is_zero() {
            return;
        }
        error!(
            "disabling binary cache '{}' for {} seconds",
            self.uri,
            self.disable_for.as_secs()
        );
        st.disabled = Some((Instant::now() + self.disable_for, e.to_string()));
    }

    /// A store that could not be reached is disabled like an HTTP cache
    /// with a transfer error (upstream's `RemoteStore` fails every later
    /// operation once a connection failed). Returns the error.
    fn store_err(&self, e: StoreSourceError) -> SubstError {
        if e.connect && !self.disable_for.is_zero() {
            let mut st = self.state.lock();
            if st.disabled.is_none() {
                error!(
                    "disabling substituter '{}' for {} seconds",
                    self.uri,
                    self.disable_for.as_secs()
                );
                st.disabled = Some((Instant::now() + self.disable_for, e.message.clone()));
            }
        }
        TransferError::new(TransferErrorKind::Misc, self.uri.to_string(), e.message).into()
    }

    /// The opened source of a store substituter.
    fn store_source(&self) -> Result<Arc<dyn StoreSource>, SubstError> {
        match &self.backend {
            Backend::Store { source, .. } => source
                .get()
                .cloned()
                .ok_or_else(|| self.local_err("", "not initialised".to_owned())),
            _ => Err(self.local_err("", "not a store".to_owned())),
        }
    }

    fn http_url(&self, base: &Url, rel: &str) -> Result<Url, SubstError> {
        let url = base.join(rel).map_err(|e| SubstError::BadUri {
            uri: format!("{base}{rel}"),
            reason: e.to_string(),
        })?;
        Ok(match &self.params.retry.s3 {
            Some(s3) => s3.object_url(url),
            None => url,
        })
    }

    fn file_path(&self, root: &Path, rel: &str) -> Result<PathBuf, SubstError> {
        let p = Path::new(rel);
        if rel.is_empty()
            || !p
                .components()
                .all(|c| matches!(c, Component::Normal(_) | Component::CurDir))
        {
            return Err(SubstError::BadUri {
                uri: format!("{}/{rel}", self.uri),
                reason: "file outside the binary cache".into(),
            });
        }
        Ok(root.join(p))
    }

    /// GET a small file; `Ok(None)` if it is missing.
    async fn get_small(&self, rel: &str) -> Result<Option<Vec<u8>>, SubstError> {
        self.get_capped(rel, MAX_METADATA_SIZE).await
    }

    /// GET a file of at most `max_size` bytes (after any
    /// `Content-Encoding`); `Ok(None)` if it is missing.
    pub(crate) async fn get_capped(
        &self,
        rel: &str,
        max_size: u64,
    ) -> Result<Option<Vec<u8>>, SubstError> {
        self.check_enabled()?;
        match &self.backend {
            Backend::Http { base } => {
                let url = self.http_url(base, rel)?;
                match self.transfer.get(&url, &self.params.retry, max_size).await {
                    Ok(b) => Ok(Some(b)),
                    Err(e) if e.is_missing() => Ok(None),
                    Err(e) => {
                        self.disable(&e);
                        Err(e.into())
                    }
                }
            }
            Backend::Store { .. } => Err(self.local_err(rel, "a store has no files".to_owned())),
            Backend::Local { .. } => {
                let src = self.local_source()?;
                let rel2 = rel.to_owned();
                let item =
                    tokio::task::spawn_blocking(move || -> Result<Option<Vec<u8>>, String> {
                        match src.get(&rel2).map_err(|e| e.to_string())? {
                            None => Ok(None),
                            Some(Item::Bytes { data, .. }) => Ok(Some(data)),
                            Some(Item::Pack { file }) => std::fs::read(&file)
                                .map(Some)
                                .map_err(|e| format!("reading '{}': {e}", file.display())),
                            Some(Item::Nar { path, .. }) => src
                                .write_nar(&path, Vec::new())
                                .map(Some)
                                .map_err(|e| e.to_string()),
                        }
                    })
                    .await
                    .map_err(|e| self.local_err(rel, e.to_string()))?
                    .map_err(|e| self.local_err(rel, e))?;
                match item {
                    Some(b) if b.len() as u64 > max_size => {
                        Err(self.local_err(rel, format!("'{rel}' is too large")))
                    }
                    r => Ok(r),
                }
            }
            Backend::File { root } => {
                let path = self.file_path(root, rel)?;
                match tokio::fs::read(&path).await {
                    Ok(b) if b.len() as u64 > max_size => Err(TransferError::new(
                        TransferErrorKind::Misc,
                        path.display().to_string(),
                        format!("'{}' is too large", path.display()),
                    )
                    .into()),
                    Ok(b) => Ok(Some(b)),
                    Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
                    Err(e) => Err(TransferError::new(
                        TransferErrorKind::Misc,
                        path.display().to_string(),
                        format!("reading '{}': {e}", path.display()),
                    )
                    .into()),
                }
            }
        }
    }

    /// The opened source of an `ekacas+file://` cache.
    fn local_source(&self) -> Result<Arc<LayoutSource>, SubstError> {
        match &self.backend {
            Backend::Local { source, .. } => source
                .get()
                .cloned()
                .ok_or_else(|| self.local_err("", "not initialised".to_owned())),
            _ => Err(self.local_err("", "not a local store".to_owned())),
        }
    }

    fn local_err(&self, rel: &str, msg: String) -> SubstError {
        TransferError::new(
            TransferErrorKind::Misc,
            format!("{}/{rel}", self.uri),
            format!("reading '{rel}' from '{}': {msg}", self.uri),
        )
        .into()
    }

    /// Whether this is an HTTP(S) cache (the only kind upstream keeps in
    /// its narinfo disk cache).
    pub fn is_http(&self) -> bool {
        matches!(self.backend, Backend::Http { .. })
    }

    /// Fetch (or reuse, within `meta_ttl`) `nix-cache-info` and check it.
    /// An HTTP cache's is also reused from, and recorded in, `disk`
    /// (upstream `HttpBinaryCacheStore::init` with `upToDateCacheExists`
    /// and `createCache`, `nix:src/libstore/http-binary-cache-store.cc`).
    pub async fn ensure_init(
        &self,
        store_dir: &StoreDir,
        meta_ttl: Duration,
        disk: Option<&crate::narinfo_cache::DiskCache>,
    ) -> Result<(), SubstError> {
        let fresh = |st: &State| {
            st.info
                .as_ref()
                .is_some_and(|(at, _)| at.elapsed() < meta_ttl)
        };
        if fresh(&self.state.lock()) {
            return Ok(());
        }
        let _guard = self.init.lock().await;
        if fresh(&self.state.lock()) {
            return Ok(());
        }
        if let Backend::Store {
            store,
            connector,
            source,
            ..
        } = &self.backend
        {
            // No `nix-cache-info`: `StoreConfig`'s defaults, unless the
            // URI overrides them. The store dir is ours or `?store=`.
            let src = source.get_or_try_init(|| async {
                connector
                    .open(store, store_dir)
                    .map_err(|e| self.local_err("", e))
            });
            src.await?;
            self.state.lock().info = Some((Instant::now(), Arc::new(CacheInfo::default())));
            return Ok(());
        }
        if let Backend::Local { state_dir, source } = &self.backend {
            let (dir, sd) = (state_dir.clone(), store_dir.clone());
            source
                .get_or_try_init(|| async move {
                    tokio::task::spawn_blocking(move || {
                        LayoutSource::open_read_only(&dir, sd)
                            .map(Arc::new)
                            .map_err(|e| e.to_string())
                    })
                    .await
                    .map_err(|e| e.to_string())?
                })
                .await
                .map_err(|e| self.local_err(CACHE_INFO_FILE, e))?;
        }
        let disk = disk.filter(|_| self.is_http());
        let parse = |text: &str| {
            CacheInfo::parse(text).map_err(|source| SubstError::CacheInfo {
                cache: self.uri.to_string(),
                source,
            })
        };
        let mut fetched_at = Instant::now();
        let stored = disk.and_then(|d| d.cache_info(&self.uri, meta_ttl));
        let info = match stored {
            Some((age, text)) => {
                fetched_at = Instant::now().checked_sub(age).unwrap_or(fetched_at);
                parse(&text)?
            }
            None => match self.get_small(CACHE_INFO_FILE).await? {
                Some(b) => {
                    let text = String::from_utf8_lossy(&b);
                    let info = parse(&text)?;
                    if let Some(d) = disk {
                        d.put_cache_info(&self.uri, &text);
                    }
                    info
                }
                None if !self.is_http() => CacheInfo::default(),
                None => return Err(SubstError::NotABinaryCache(self.uri.to_string())),
            },
        };
        if let Some(sd) = &info.store_dir
            && sd != store_dir.as_str()
        {
            return Err(SubstError::StoreDirMismatch {
                cache: self.uri.to_string(),
                theirs: sd.clone(),
                ours: store_dir.as_str().to_owned(),
            });
        }
        self.state.lock().info = Some((fetched_at, Arc::new(info)));
        Ok(())
    }

    /// Fetch and parse the narinfo for `path`'s hash part; `Ok(None)` if the
    /// cache doesn't have it.
    pub async fn get_narinfo(
        &self,
        store_dir: &StoreDir,
        path: &StorePath,
    ) -> Result<Option<NarInfo>, SubstError> {
        if self.is_store() {
            self.check_enabled()?;
            let src = self.store_source()?;
            let info = src
                .query_path_info(path)
                .await
                .map_err(|e| self.store_err(e))?;
            return Ok(info.map(|info| store_narinfo(path, info)));
        }
        let file = narinfo_file_for(path);
        let Some(bytes) = self.get_small(&file).await? else {
            return Ok(None);
        };
        Ok(Some(NarInfo::parse(
            store_dir,
            &String::from_utf8_lossy(&bytes),
            &file,
        )?))
    }

    /// Fetch and parse the build-trace entry (realisation) of `id`,
    /// `build-trace-v2/<drv>/<output>.doi`
    /// (`BinaryCacheStore::queryRealisationUncached`,
    /// `nix:src/libstore/binary-cache-store.cc:646-680`); `Ok(None)` if the
    /// cache doesn't have it.
    pub async fn get_realisation(
        &self,
        id: &DrvOutput,
    ) -> Result<Option<UnkeyedRealisation>, SubstError> {
        if self.is_store() {
            self.check_enabled()?;
            let src = self.store_source()?;
            return src
                .query_realisation(id)
                .await
                .map_err(|e| self.store_err(e));
        }
        let file = realisation_file_for(id);
        let Some(bytes) = self.get_small(&file).await? else {
            return Ok(None);
        };
        UnkeyedRealisation::from_json(&String::from_utf8_lossy(&bytes))
            .map(Some)
            .map_err(|e| SubstError::BadRealisation {
                file: file.clone(),
                key: id.to_string(),
                reason: e.to_string(),
            })
    }

    /// Whether the cache's `nix-cache-info` advertises the ekacas cache v1
    /// layout (`CASLayout: v1`, `docs/m4-design.md` §2.4). Only meaningful
    /// after [`BinaryCache::ensure_init`].
    pub fn is_cas(&self) -> bool {
        self.info().is_some_and(|i| {
            i.fields
                .get(ekacas::layout::CAS_LAYOUT_KEY)
                .map(String::as_str)
                == Some(ekacas::layout::CAS_LAYOUT_V1)
        })
    }

    /// Whether the cache publishes `ekm.v2` manifests for its paths
    /// (`CASManifests: v1 v2`, M7c; `crates/ekacas/FORMATS.md` §6).
    pub fn has_manifest_v2(&self) -> bool {
        self.is_cas()
            && self.info().is_some_and(|i| {
                i.fields
                    .get(ekacas::layout::CAS_MANIFESTS_KEY)
                    .is_some_and(|v| ekacas::layout::lists_manifest_v2(v))
            })
    }

    /// The key that per-host connection limits are counted under.
    pub(crate) fn host_key(&self) -> String {
        match &self.backend {
            Backend::Http { base } => format!(
                "{}://{}:{}",
                base.scheme(),
                base.host_str().unwrap_or(""),
                base.port_or_known_default().unwrap_or(0)
            ),
            Backend::File { .. } => "file".to_owned(),
            Backend::Local { .. } => "local".to_owned(),
            Backend::Store { key, .. } => format!("store:{key}"),
        }
    }

    /// `len` bytes of the file at `rel` from offset `start`: one `Range`
    /// GET for HTTP (see [`Transfer::get_range`]), a positioned read for
    /// `file://`. A missing file is [`SubstError::Gone`]. Errors here do
    /// not disable the cache (the caller demotes CAS sources itself).
    pub(crate) async fn get_range(
        &self,
        rel: &str,
        start: u64,
        len: u64,
        max_full: u64,
    ) -> Result<RangeBody, SubstError> {
        self.check_enabled()?;
        let gone = || SubstError::Gone {
            file: rel.to_owned(),
            cache: self.uri.to_string(),
        };
        match &self.backend {
            Backend::Http { base } => {
                let url = self.http_url(base, rel)?;
                match self
                    .transfer
                    .get_range(&url, &self.params.retry, start, len, max_full)
                    .await
                {
                    Ok(b) => Ok(b),
                    Err(e) if e.is_missing() => Err(gone()),
                    Err(e) => Err(e.into()),
                }
            }
            Backend::Store { .. } => Err(self.local_err(rel, "a store has no files".to_owned())),
            Backend::Local { .. } => {
                let src = self.local_source()?;
                let rel2 = rel.to_owned();
                let r = tokio::task::spawn_blocking(move || -> Result<Option<Vec<u8>>, String> {
                    match src.get(&rel2).map_err(|e| e.to_string())? {
                        Some(Item::Pack { file }) => read_range(&file, start, len)
                            .map(Some)
                            .map_err(|e| format!("reading '{}': {e}", file.display())),
                        Some(_) => Err(format!("'{rel2}' is not a pack")),
                        None => Ok(None),
                    }
                })
                .await
                .map_err(|e| self.local_err(rel, e.to_string()))?
                .map_err(|e| self.local_err(rel, e))?;
                match r {
                    None => Err(gone()),
                    Some(b) if (b.len() as u64) < len => {
                        Err(self.local_err(rel, format!("'{rel}' is shorter than the range")))
                    }
                    Some(b) => Ok(RangeBody::Partial(Bytes::from(b))),
                }
            }
            Backend::File { root } => {
                use tokio::io::AsyncSeekExt as _;
                let path = self.file_path(root, rel)?;
                let io_err = |e: io::Error| {
                    SubstError::from(TransferError::new(
                        TransferErrorKind::Misc,
                        path.display().to_string(),
                        format!("reading '{}': {e}", path.display()),
                    ))
                };
                let mut f = match tokio::fs::File::open(&path).await {
                    Ok(f) => f,
                    Err(e) if e.kind() == io::ErrorKind::NotFound => return Err(gone()),
                    Err(e) => return Err(io_err(e)),
                };
                let n =
                    usize::try_from(len).map_err(|_| io_err(io::ErrorKind::InvalidInput.into()))?;
                f.seek(io::SeekFrom::Start(start)).await.map_err(io_err)?;
                let mut buf = vec![0u8; n];
                f.read_exact(&mut buf).await.map_err(io_err)?;
                Ok(RangeBody::Partial(Bytes::from(buf)))
            }
        }
    }

    /// Stream the file at `rel` (a narinfo `URL`) into `tx`. Returns the
    /// bytes delivered. A missing file is [`SubstError::Gone`].
    pub async fn stream_file(
        &self,
        rel: &str,
        tx: &mpsc::Sender<io::Result<Bytes>>,
    ) -> Result<u64, SubstError> {
        self.check_enabled()?;
        let gone = || SubstError::Gone {
            file: rel.to_owned(),
            cache: self.uri.to_string(),
        };
        match &self.backend {
            Backend::Http { base } => {
                let url = self.http_url(base, rel)?;
                match self.transfer.stream(&url, &self.params.retry, tx).await {
                    Ok(n) => Ok(n),
                    Err(e) if e.is_missing() => Err(gone()),
                    Err(e) if e.kind == TransferErrorKind::Cancelled => Err(SubstError::Cancelled),
                    Err(e) => {
                        self.disable(&e);
                        Err(e.into())
                    }
                }
            }
            Backend::Store { .. } => {
                let src = self.store_source()?;
                let path = rel
                    .strip_prefix(STORE_NAR_URL_PREFIX)
                    .and_then(|b| StorePath::from_base_name(b).ok())
                    .ok_or_else(|| self.local_err(rel, "not a store path".to_owned()))?;
                match src.nar_from_path(&path, tx).await {
                    Ok(n) => Ok(n),
                    Err(_) if tx.is_closed() => Err(SubstError::Cancelled),
                    Err(e) => Err(self.store_err(e)),
                }
            }
            Backend::Local { .. } => {
                let src = self.local_source()?;
                let rel2 = rel.to_owned();
                let tx2 = tx.clone();
                let r = tokio::task::spawn_blocking(move || -> Result<Option<u64>, String> {
                    let w = std::io::BufWriter::with_capacity(
                        FILE_CHUNK,
                        LocalChanWriter { tx: tx2, total: 0 },
                    );
                    let w = match src.get(&rel2).map_err(|e| e.to_string())? {
                        None => return Ok(None),
                        Some(Item::Nar { path, .. }) => {
                            src.write_nar(&path, w).map_err(|e| e.to_string())?
                        }
                        Some(Item::Pack { file }) => {
                            let mut w = w;
                            let mut f = std::fs::File::open(&file)
                                .map_err(|e| format!("reading '{}': {e}", file.display()))?;
                            std::io::copy(&mut f, &mut w).map_err(|e| e.to_string())?;
                            w
                        }
                        Some(Item::Bytes { data, .. }) => {
                            let mut w = w;
                            std::io::Write::write_all(&mut w, &data).map_err(|e| e.to_string())?;
                            w
                        }
                    };
                    let w = w.into_inner().map_err(|e| e.error().to_string())?;
                    Ok(Some(w.total))
                })
                .await
                .map_err(|e| self.local_err(rel, e.to_string()))?;
                match r {
                    Ok(Some(n)) => Ok(n),
                    Ok(None) => Err(gone()),
                    Err(_) if tx.is_closed() => Err(SubstError::Cancelled),
                    Err(e) => Err(self.local_err(rel, e)),
                }
            }
            Backend::File { root } => {
                let path = self.file_path(root, rel)?;
                let io_err = |e: io::Error| {
                    SubstError::from(TransferError::new(
                        TransferErrorKind::Misc,
                        path.display().to_string(),
                        format!("reading '{}': {e}", path.display()),
                    ))
                };
                let mut f = match tokio::fs::File::open(&path).await {
                    Ok(f) => f,
                    Err(e) if e.kind() == io::ErrorKind::NotFound => return Err(gone()),
                    Err(e) => return Err(io_err(e)),
                };
                let mut total = 0u64;
                loop {
                    let mut buf = vec![0u8; FILE_CHUNK];
                    let n = f.read(&mut buf).await.map_err(io_err)?;
                    if n == 0 {
                        return Ok(total);
                    }
                    buf.truncate(n);
                    total += n as u64;
                    if tx.send(Ok(Bytes::from(buf))).await.is_err() {
                        return Err(SubstError::Cancelled);
                    }
                }
            }
        }
    }
}

/// The `URL` of the NAR of a path from a store substituter: the prefix
/// and the path's base name (never fetched as a file).
const STORE_NAR_URL_PREFIX: &str = "store-nar/";

/// The narinfo standing for `info` of `path` from a store substituter: an
/// uncompressed NAR without `FileHash`/`FileSize`, as upstream's
/// `copyStorePath` has only the `ValidPathInfo` (whose `ultimate` and
/// registration time a copy never keeps).
fn store_narinfo(path: &StorePath, info: ekabuild_core::UnkeyedValidPathInfo) -> NarInfo {
    let info = ekabuild_core::ValidPathInfo {
        path: path.clone(),
        info,
    };
    NarInfo::from_path_info(
        &info,
        format!("{STORE_NAR_URL_PREFIX}{path}"),
        crate::compression::Compression::None,
    )
}

/// A `Write` into a channel of `Bytes`, counting what it sent (NARs from
/// an `ekacas+file://` cache).
struct LocalChanWriter {
    tx: mpsc::Sender<io::Result<Bytes>>,
    total: u64,
}

impl std::io::Write for LocalChanWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.tx
            .blocking_send(Ok(Bytes::copy_from_slice(buf)))
            .map_err(|_| io::Error::from(io::ErrorKind::BrokenPipe))?;
        self.total += buf.len() as u64;
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}
