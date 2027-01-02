//! Substitution: the store as an [`ekabuild_subst::NarSink`], the
//! substituters of each client configuration, and the substituting parts
//! of `EnsurePath`, `BuildPaths`, `QueryValidPaths` and `QueryMissing`.
//!
//! Upstream: `StoreObjectSubstitutionGoal`
//! (`nix:src/libstore/build/store-object-substitution-goal.cc`),
//! `Worker::ensurePath`/`buildPaths` (`build/entry-points.cc`),
//! `Store::queryMissing`, `querySubstitutablePathInfos` (`misc.cc`) and
//! `Store::substitutePaths` (`store-api.cc`).
//!
//! The download pipeline (`ekabuild-subst`) checks signatures, the file
//! hash, the NAR hash and `nar`/`flat`/`text` content addresses before it
//! commits. The sink ingests the NAR while it arrives
//! ([`Store::ingest_nar`](ekabuild_store::Store::ingest_nar)) and, on
//! commit, checks the NAR hash again, checks `git:` content addresses
//! (which the pipeline leaves to it), and only then registers and
//! materialises the path. The path is temp-rooted in the session before
//! anything is written.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::io;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use ekabuild_config::DaemonSettings;
use ekabuild_core::derived_path::SingleDerivedPath;
use ekabuild_core::{
    BuildFailureStatus, BuildSuccessStatus, ContentAddress, DerivedPath, DrvOutput, OutputsSpec,
    Realisation, StoreDir, StorePath, UnkeyedRealisation, ValidPathInfo,
};
use ekabuild_store::objects::{IngestLease, RawRecord};
use ekabuild_store::{AdoptOutcome, AdoptPath, AdoptTicket, IngestedNar, StagedTree};
use ekabuild_subst::cas::CasConfig;
use ekabuild_subst::{
    CasPathInfo, CasSession, CasSink, CommitWait, NarIngest, NarSink, ObjectKey, RenderedNar,
    SinkError, SubstConfig, SubstError, SubstShared, SubstitutablePathInfo, SubstituteOutcome,
    Substituter, TreeAdopt, VerifiedNar, VerifiedRecord, VerifiedTree,
};
use ekabuild_wire::daemon::{MissingInfo, OpError};
use tokio::runtime::Handle;
use tokio::sync::mpsc;

use crate::add::{self, ChanReader, Prepared, Roots};
use crate::drv;
use crate::log::{Captured, capture};
use crate::session::output_map;
use crate::state::{Daemon, PathGuard, lock};

/// The key of a substituter: everything of a session's settings that
/// changes which caches are used, what they are trusted for, and which
/// local sources a substitution may use (the scheduler shares one
/// substitution of a path between sessions with equal keys).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct Key {
    substituters: Vec<String>,
    trusted_public_keys: Vec<String>,
    secret_key_files: Vec<String>,
    require_sigs: bool,
    fallback: bool,
    /// `cas-substitution` of the session.
    cas: bool,
    /// `cas-cold-tier` of the session.
    cold: bool,
    /// The session's transfer settings
    /// ([`ekabuild_subst::transfer::TransferSettings::fingerprint`]): a
    /// client's `connect-timeout`, `stalled-download-timeout`, `http2`, …
    /// reach its substitutions (concern 252).
    transfer: String,
}

impl Key {
    fn of(settings: &DaemonSettings) -> Self {
        let transfer = SubstConfig::from_settings(settings, StoreDir::default())
            .transfer
            .fingerprint();
        Self {
            transfer,
            substituters: settings.substituters.clone(),
            trusted_public_keys: settings.trusted_public_keys.clone(),
            secret_key_files: settings.secret_key_files.clone(),
            require_sigs: settings.require_sigs,
            fallback: settings.fallback,
            cas: settings.cas_substitution,
            cold: settings.cas_cold_tier,
        }
    }
}

/// The daemon's substituters, one per distinct client configuration. All
/// share one HTTP client, one narinfo cache, the CAS object fetcher and
/// the daemon-wide `max-substitution-jobs` limit (Decision 22).
#[derive(Debug)]
pub(crate) struct SubstPool {
    store_dir: StoreDir,
    shared: Option<SubstShared>,
    subs: Mutex<HashMap<Key, Substituter>>,
    /// Paths and file bytes restored from the cold tier.
    cold_paths: AtomicU64,
    cold_bytes: AtomicU64,
    /// Paths substituted from caches.
    substituted: AtomicU64,
    /// When the counters were last written to the state dir.
    last_record: Mutex<Option<Instant>>,
}

/// The daemon-wide CAS substitution settings (`docs/m4-design.md` §5.4).
fn cas_config(settings: &DaemonSettings) -> CasConfig {
    let d = CasConfig::default();
    let conns = settings.cas_fetch_connections.max(1) as usize;
    CasConfig {
        enabled: settings.cas_substitution,
        fetch_connections: conns,
        per_host_connections: d.per_host_connections.min(conns),
        prefer_chunked: settings.cas_prefer_chunked,
        ..d
    }
}

impl SubstPool {
    /// From the daemon's own settings.
    pub(crate) fn new(settings: &DaemonSettings, store_dir: StoreDir) -> Self {
        let config = SubstConfig::from_settings(settings, store_dir.clone());
        let shared = match SubstShared::with_cas(&config, cas_config(settings)) {
            Ok(s) => Some(s),
            Err(e) => {
                eprintln!("warning: substitution is disabled: {e}");
                None
            }
        };
        Self {
            store_dir,
            shared,
            subs: Mutex::new(HashMap::new()),
            cold_paths: AtomicU64::new(0),
            cold_bytes: AtomicU64::new(0),
            substituted: AtomicU64::new(0),
            last_record: Mutex::new(None),
        }
    }

    /// Substitute from stores too (`ssh-ng://`, `ssh://`, `daemon`,
    /// `unix://`, local stores at another root; concern 248), through
    /// `stores`. Before any [`SubstPool::get`].
    pub(crate) fn set_store_connector(&mut self, stores: Arc<dyn ekabuild_subst::StoreConnector>) {
        if let Some(shared) = &mut self.shared {
            shared.set_store_connector(stores);
        }
    }

    /// Persists HTTP caches' narinfo lookups and `nix-cache-info` in
    /// `path` (concerns 26, 95); a failure only logs a warning.
    pub(crate) fn attach_narinfo_disk_cache(&self, path: &std::path::Path) {
        if let Some(shared) = &self.shared
            && let Err(e) = shared.attach_narinfo_disk_cache(path)
        {
            tracing::warn!("the narinfo cache stays in memory only: {e}");
        }
    }

    /// The substituter for a session with `settings`, or `None` if it
    /// does not substitute (`substitute = false`, or no substituters).
    /// Without one, the cold tier is not used either (Decision 31).
    pub(crate) fn get(&self, settings: &DaemonSettings) -> Option<Substituter> {
        if !settings.substitute || settings.substituters.is_empty() {
            return None;
        }
        let shared = self.shared.as_ref()?;
        let key = Key::of(settings);
        let mut subs = lock(&self.subs);
        if let Some(s) = subs.get(&key) {
            return Some(s.clone());
        }
        let config = SubstConfig::from_settings(settings, self.store_dir.clone());
        let s = Substituter::new_shared(&config, shared);
        subs.insert(key, s.clone());
        Some(s)
    }

    /// Counts paths restored from the cold tier.
    pub(crate) fn note_restored(&self, paths: u64, bytes: u64) {
        self.cold_paths.fetch_add(paths, Ordering::Relaxed);
        self.cold_bytes.fetch_add(bytes, Ordering::Relaxed);
    }

    /// Counts a path substituted from a cache.
    fn note_substituted(&self) {
        self.substituted.fetch_add(1, Ordering::Relaxed);
    }

    /// One line of counters, for tracing and `ekabuild-store-check stats`.
    pub(crate) fn stats_line(&self) -> String {
        let cas = self
            .shared
            .as_ref()
            .map(SubstShared::cas_stats)
            .unwrap_or_default();
        format!(
            "substituted {} paths; fetched {} records, {} bytes in {} range \
             requests (at most {} in flight); restored {} paths, {} bytes from the cold tier",
            self.substituted.load(Ordering::Relaxed),
            cas.records,
            cas.bytes,
            cas.ranges,
            cas.max_in_flight,
            self.cold_paths.load(Ordering::Relaxed),
            self.cold_bytes.load(Ordering::Relaxed),
        )
    }

    /// Logs the counters and writes them to the state dir
    /// (`cas/substitution`), at most once per second.
    pub(crate) fn record(&self, store: &ekabuild_store::Store) {
        {
            let mut last = lock(&self.last_record);
            if last.is_some_and(|t| t.elapsed() < Duration::from_secs(1)) {
                return;
            }
            *last = Some(Instant::now());
        }
        let line = self.stats_line();
        tracing::debug!("CAS substitution: {line}");
        if let Err(e) = store.record_cas_substitution(&line) {
            tracing::debug!("recording CAS substitution counters: {e}");
        }
    }
}

/// The identity of the substituters of a session with `settings` (see
/// [`ekabuild_sched::Substitute::key`]).
pub(crate) fn subst_key(settings: &DaemonSettings) -> String {
    format!("{:?}", Key::of(settings))
}

fn sink_err(e: OpError) -> SinkError {
    e.msg.into()
}

/// The store, for one session's substitutions: paths are temp-rooted in
/// that session.
struct DaemonSink {
    daemon: Arc<Daemon>,
    roots: Roots,
    /// The session's `auto-optimise-store`.
    optimise: bool,
    /// The session's `cas-substitution`.
    cas: bool,
    /// The session's `cas-cold-tier`.
    cold: bool,
    /// Where downloads are reported to the client (concern 39).
    log: Captured,
}

/// Free bytes of the file system holding `path` (for unprivileged
/// users), or `None` if unknown.
fn free_bytes(path: &std::path::Path) -> Option<u64> {
    let st = rustix::fs::statvfs(path).ok()?;
    Some(st.f_bavail.saturating_mul(st.f_frsize))
}

impl DaemonSink {
    /// `cas-min-free`: whether both the store dir and the state dir have
    /// room for object-by-object substitution (which keeps the objects as
    /// well as the tree); otherwise paths are substituted as NARs.
    fn room_for_cas(&self) -> bool {
        let d = &self.daemon;
        let min = d.settings.cas_min_free;
        let low = [d.store_dir_path.as_path(), d.store.state_dir()]
            .into_iter()
            .find(|p| free_bytes(p).is_some_and(|f| f < min));
        if let Some(p) = low {
            tracing::debug!(
                "less than cas-min-free ({min} bytes) free in '{}': substituting NARs",
                p.display()
            );
            return false;
        }
        true
    }

    /// Starts ingesting `info.path`'s NAR on its own thread, holding its
    /// path lock.
    fn start_ingest(
        &self,
        info: &ValidPathInfo,
        guard: PathGuard,
    ) -> Result<Option<Box<dyn NarIngest>>, SinkError> {
        let (tx, rx) = mpsc::channel::<io::Result<Vec<u8>>>(8);

        let d = Arc::clone(&self.daemon);
        let size = info.info.nar_size;
        // Its warnings reach the client too (concern 235).
        let log = Arc::clone(&self.log);
        let ingest = std::thread::Builder::new()
            .name("subst-ingest".into())
            .spawn(move || {
                capture(&log, || {
                    d.store
                        .ingest_nar(ChanReader::new(rx), Some(size))
                        .map_err(|e| e.to_string())
                })
            })?;
        Ok(Some(Box::new(DaemonIngest {
            daemon: Arc::clone(&self.daemon),
            info: info.clone(),
            tx: Some(tx),
            ingest: Some(ingest),
            _guard: guard,
            optimise: self.optimise,
        })))
    }
}

/// The store for a **repairing** substitution of one valid path
/// (`StoreObjectSubstitutionGoal` with `Repair`, `copyStorePath(…,
/// repair)` into `LocalStore::addToStore`): the path counts as invalid, so
/// the substituter downloads it again; its NAR is restored into a locked
/// temporary directory in the store dir (as upstream's `addToStore` with
/// `repair`), canonicalised, and swapped with the old tree atomically
/// ([`ekabuild_store::swap`]), once the pipeline verified it and its
/// narHash equals the registered one. The CAS is not involved (its copy
/// may be what is broken). NARs only (no CAS substitution, no cold tier);
/// every other path (its references) goes to the session's ordinary sink.
struct RepairSink {
    inner: DaemonSink,
    target: StorePath,
}

impl NarSink for RepairSink {
    fn copy_started(
        &self,
        path: &StorePath,
        cache: &str,
        nar_size: u64,
        file_size: Option<u64>,
    ) -> Option<Arc<dyn ekabuild_subst::CopyProgress>> {
        self.inner.copy_started(path, cache, nar_size, file_size)
    }

    fn is_valid(&self, path: &StorePath) -> Result<bool, SinkError> {
        if *path == self.target {
            return Ok(false);
        }
        self.inner.is_valid(path)
    }

    fn begin(&self, info: &ValidPathInfo) -> Result<Option<Box<dyn NarIngest>>, SinkError> {
        if info.path != self.target {
            return self.inner.begin(info);
        }
        let d = &self.inner.daemon;
        self.inner.roots.add(&info.path);
        let guard = d.path_lock(&info.path);
        if !d.is_valid(&info.path).map_err(sink_err)? {
            // Invalidated meanwhile: an ordinary substitution.
            drop(guard);
            return self.inner.begin(info);
        }
        let tmp = ekabuild_store::tmpdir::StoreTmpDir::new(&d.store_dir_path)
            .map_err(|e| SinkError::from(format!("creating a temporary directory: {e}")))?;
        let (tx, rx) = mpsc::channel::<io::Result<Vec<u8>>>(8);
        let restore = std::thread::Builder::new()
            .name("subst-repair".into())
            .spawn(move || {
                ekabuild_build::register::restore_nar(ChanReader::new(rx), tmp.fd(), b"x")
                    .map(|()| tmp)
                    .map_err(|e| e.to_string())
            })?;
        Ok(Some(Box::new(RepairIngest {
            daemon: Arc::clone(d),
            info: info.clone(),
            tx: Some(tx),
            restore: Some(restore),
            _guard: guard,
        })))
    }
}

/// One repairing substitution's NAR, restored while it arrives.
struct RepairIngest {
    daemon: Arc<Daemon>,
    info: ValidPathInfo,
    tx: Option<mpsc::Sender<io::Result<Vec<u8>>>>,
    restore: Option<JoinHandle<Result<ekabuild_store::tmpdir::StoreTmpDir, String>>>,
    _guard: PathGuard,
}

impl RepairIngest {
    fn join(&mut self) -> Result<ekabuild_store::tmpdir::StoreTmpDir, SinkError> {
        self.tx = None;
        match self.restore.take() {
            None => Err("internal error: restore already finished".into()),
            Some(h) => match h.join() {
                Ok(r) => r.map_err(Into::into),
                Err(_) => Err("internal error: the restore thread panicked".into()),
            },
        }
    }
}

impl NarIngest for RepairIngest {
    fn write(&mut self, data: &[u8]) -> Result<(), SinkError> {
        let sent = match &self.tx {
            Some(tx) => tx.blocking_send(Ok(data.to_vec())).is_ok(),
            None => false,
        };
        if sent {
            return Ok(());
        }
        match self.join() {
            Err(e) => Err(e),
            Ok(_) => Err("NAR has trailing data".into()),
        }
    }

    fn commit(mut self: Box<Self>, verified: &VerifiedNar) -> Result<(), SinkError> {
        let tmp = self.join()?;
        let d = &self.daemon;
        let shown = d.print(&self.info.path);
        let rec = d
            .valid_record(&self.info.path)
            .map_err(sink_err)?
            .ok_or_else(|| SinkError::from(format!("path '{shown}' is not valid")))?;
        let differs = verified.nar_hash != rec.info.info.nar_hash
            || verified.nar_size != rec.info.info.nar_size;
        let x = tmp.path().join("x");
        let opts = ekabuild_build::register::CanonOptions {
            uid_range: None,
            ignored_acls: ekabuild_build::register::default_ignored_acls(),
        };
        ekabuild_build::register::canonicalise_path_meta_data(
            &x,
            &opts,
            &mut ekabuild_build::register::InodesSeen::new(),
        )
        .map_err(|e| SinkError::from(e.to_string()))?;
        let swap = || {
            ekabuild_store::swap::swap_path_into_place(
                &d.store_dir_path,
                &x,
                self.info.path.base_name(),
            )
            .map_err(|e| SinkError::from(format!("repairing '{shown}': {e}")))
        };
        if differs {
            // A substitute with other contents (a non-reproducible
            // input-addressed path): as upstream, the path is re-registered
            // with the substitute's narHash, narSize, signatures and CA
            // (`LocalStore::addToStore` with repair → `updatePathInfo`).
            // Its CAS content is replaced too.
            let reader = ekabuild_nar::DumpReader::new(
                tmp.fd(),
                b"x",
                ekabuild_nar::DumpOptions {
                    require_canonical: true,
                },
            )
            .map_err(|e| SinkError::from(format!("reading the substitute of '{shown}': {e}")))?;
            let ing = d
                .store
                .ingest_nar(reader, Some(verified.nar_size))
                .map_err(|e| SinkError::from(format!("repairing '{shown}': {e}")))?;
            if ing.nar().hash != verified.nar_hash || ing.nar().size != verified.nar_size {
                return Err(format!(
                    "the restored substitute of '{shown}' does not match its NAR hash"
                )
                .into());
            }
            d.store
                .replace_valid_content(
                    &d.store_dir_path,
                    &self.info.path,
                    ing,
                    &self.info.info,
                    || {
                        swap()
                            .map(drop)
                            .map_err(|e| ekabuild_store::StoreError::Other(e.to_string()))
                    },
                )
                .map_err(|e| SinkError::from(format!("repairing '{shown}': {e}")))?;
        } else {
            swap()?;
        }
        tmp.remove()
            .map_err(|e| SinkError::from(format!("removing a temporary directory: {e}")))?;
        d.subst.note_substituted();
        Ok(())
    }

    fn abort(mut self: Box<Self>, reason: &SubstError) {
        if let Some(tx) = self.tx.take() {
            let _ = tx.blocking_send(Err(io::Error::other(reason.to_string())));
        }
        let _ = self.join();
    }
}

impl NarSink for DaemonSink {
    fn is_valid(&self, path: &StorePath) -> Result<bool, SinkError> {
        self.daemon.is_valid(path).map_err(sink_err)
    }

    fn copy_started(
        &self,
        path: &StorePath,
        cache: &str,
        nar_size: u64,
        file_size: Option<u64>,
    ) -> Option<Arc<dyn ekabuild_subst::CopyProgress>> {
        self.log.copy_started(
            self.daemon.print(path),
            cache.to_owned(),
            nar_size,
            file_size.unwrap_or(0),
        )
    }

    fn begin(&self, info: &ValidPathInfo) -> Result<Option<Box<dyn NarIngest>>, SinkError> {
        // The references are checked at the commit: the substituter
        // downloads while it substitutes them.
        let guard =
            match add::prepare_add_unchecked(&self.daemon, &self.roots, info).map_err(sink_err)? {
                Prepared::Valid => return Ok(None),
                Prepared::Go(g) => g,
            };
        self.start_ingest(info, guard)
    }

    fn as_cas_sink(self: Arc<Self>) -> Option<Arc<dyn CasSink>> {
        (self.cas && self.room_for_cas()).then_some(self as Arc<dyn CasSink>)
    }

    fn local_info(&self, path: &StorePath) -> Result<Option<ValidPathInfo>, SinkError> {
        if !self.cold {
            return Ok(None);
        }
        Ok(self
            .daemon
            .store
            .cold_path(path)
            .map_err(|e| SinkError::from(e.to_string()))?
            .map(|c| c.info))
    }

    fn adopt_local(&self, path: &StorePath) -> Result<bool, SinkError> {
        if !self.cold {
            return Ok(false);
        }
        crate::cold::restore(&self.daemon, &self.roots, self.optimise, path).map_err(sink_err)
    }
}

impl CasSink for DaemonSink {
    fn cas_session(&self) -> Result<Arc<dyn CasSession>, SinkError> {
        Ok(Arc::new(DaemonCasSession {
            daemon: Arc::clone(&self.daemon),
            roots: Arc::clone(&self.roots),
            optimise: self.optimise,
            _lease: self.daemon.store.objects().ingest_lease(),
        }))
    }

    fn local_paths(&self) -> Result<Vec<StorePath>, SinkError> {
        self.daemon
            .store
            .materialised_paths()
            .map_err(|e| SinkError::from(e.to_string()))
    }
}

/// A CAS session for a push received by the HTTP endpoint
/// (`cache_http.rs`): the same verified adoption as a CAS substitution
/// (`begin_adopt`, then `prepare`/`commit` of the tree), with the pushed
/// path temp-rooted in `roots`.
pub(crate) fn push_session(daemon: &Arc<Daemon>, roots: Roots) -> Arc<dyn CasSession> {
    Arc::new(DaemonCasSession {
        daemon: Arc::clone(daemon),
        roots,
        optimise: crate::optimise::auto_optimise(&daemon.settings),
        _lease: daemon.store.objects().ingest_lease(),
    })
}

/// One CAS substitution session: an ingest lease on the object store, so
/// that compaction keeps every object the session found present.
struct DaemonCasSession {
    daemon: Arc<Daemon>,
    roots: Roots,
    optimise: bool,
    _lease: IngestLease,
}

impl CasSession for DaemonCasSession {
    fn contains(&self, keys: &[ObjectKey]) -> Result<Vec<bool>, SinkError> {
        let objects = self.daemon.store.objects();
        keys.iter()
            .map(|(kind, digest)| {
                objects
                    .contains(*digest, *kind)
                    .map_err(|e| SinkError::from(e.to_string()))
            })
            .collect()
    }

    fn ingest_records(&self, records: &[VerifiedRecord]) -> Result<(), SinkError> {
        let raw: Vec<RawRecord<'_>> = records.iter().map(|r| RawRecord(r.bytes())).collect();
        // The objects stay pending: whichever path's adoption needs them
        // commits them with its tree (`Store::stage_tree` collects every
        // pending object of the tree, whoever ingested it). A
        // `VerifiedRecord`'s payload was decompressed and hashed by the
        // substituter, so it is not done twice.
        self.daemon
            .store
            .objects()
            .ingest_verified_records(&raw)
            .map(drop)
            .map_err(|e| SinkError::from(e.to_string()))
    }

    fn read_blob(
        &self,
        digest: ekacas::BlobDigest,
        max_len: u64,
    ) -> Result<Option<Vec<u8>>, SinkError> {
        // Absent, partial or corrupt: no base, so the delta is not used.
        let reader = match self.daemon.store.objects().read_file(digest) {
            Ok(r) if r.size() <= max_len => r,
            Ok(_) => return Ok(None),
            Err(e) => {
                tracing::debug!("no local content for delta base {digest}: {e}");
                return Ok(None);
            }
        };
        match reader.read_all() {
            Ok(b) => Ok(Some(b)),
            Err(e) => {
                tracing::debug!("reading delta base {digest}: {e}");
                Ok(None)
            }
        }
    }

    fn begin_adopt(&self, path: &CasPathInfo) -> Result<Option<Box<dyn TreeAdopt>>, SinkError> {
        let d = &self.daemon;
        let guard =
            match add::prepare_add_unchecked(d, &self.roots, &path.info).map_err(sink_err)? {
                Prepared::Valid => return Ok(None),
                Prepared::Go(g) => g,
            };
        let mut cas_sigs = BTreeSet::new();
        for s in &path.cas_sigs {
            match ekacas::Signature::parse(s) {
                Ok(sig) => {
                    cas_sigs.insert(sig);
                }
                Err(e) => tracing::debug!("ignoring CASSig '{s}': {e}"),
            }
        }
        let mut item = AdoptPath::new(path.info.clone(), path.root.clone());
        item.cas_sigs = cas_sigs;
        Ok(Some(Box::new(DaemonTreeAdopt {
            daemon: Arc::clone(d),
            optimise: self.optimise,
            item: Some(item),
            staged: None,
            _guard: guard,
        })))
    }
}

/// One path being adopted from the CAS: staged by `prepare`, published
/// and registered by `commit`.
struct DaemonTreeAdopt {
    daemon: Arc<Daemon>,
    optimise: bool,
    item: Option<AdoptPath>,
    staged: Option<StagedTree>,
    _guard: PathGuard,
}

impl TreeAdopt for DaemonTreeAdopt {
    fn prepare(&mut self) -> Result<RenderedNar, SinkError> {
        let d = &self.daemon;
        let Some(mut item) = self.item.take() else {
            return Err("internal error: the tree is already staged".into());
        };
        // A `.drv`'s outputs are read from its (present) objects now; its
        // invariants are checked at the commit, once its inputs are valid.
        item.drv_outputs =
            add::drv_outputs_unchecked(d, &item.info.path, &item.root).map_err(sink_err)?;
        let staged = d
            .store
            .stage_tree(&d.store_dir_path, item)
            .map_err(|e| SinkError::from(e.to_string()))?;
        let r = staged.rendered();
        let out = RenderedNar {
            nar_hash: r.hash.clone(),
            nar_size: r.size,
        };
        self.staged = Some(staged);
        Ok(out)
    }

    fn commit(self: Box<Self>, verified: &VerifiedTree) -> Result<(), SinkError> {
        self.submit(verified)?.wait()
    }

    /// Every path but a `.drv` (whose invariants need its inputs valid):
    /// the store's group commit (`Store::submit_staged`) registers a path
    /// only with or after its references, in submission order.
    fn submits_early(&self) -> bool {
        self.staged
            .as_ref()
            .is_some_and(|s| !s.path().is_derivation())
    }

    fn submit(self: Box<Self>, verified: &VerifiedTree) -> Result<Box<dyn CommitWait>, SinkError> {
        let DaemonTreeAdopt {
            daemon,
            optimise,
            staged,
            _guard,
            ..
        } = *self;
        let d = &daemon;
        let Some(staged) = staged else {
            return Err("internal error: committing a tree that was not staged".into());
        };
        let item = staged.item();
        let info = &item.info;
        let p = d.print(&info.path);
        // The store refuses a mismatch too (`commit_staged`).
        if !staged.matches()
            || verified.nar_hash != info.info.nar_hash
            || verified.nar_size != info.info.nar_size
        {
            return Err(format!(
                "the tree of '{p}' renders to {}, but its statement says {}",
                staged.rendered(),
                ekabuild_store::NarDigest {
                    hash: info.info.nar_hash.clone(),
                    size: info.info.nar_size,
                }
            )
            .into());
        }
        if info.info.ca.is_some() && !verified.ca_verified {
            let ca = info.info.ca.as_ref().ok_or("no content address")?;
            add::check_ca_of(d, &item.root, &info.info.nar_hash, info, ca).map_err(sink_err)?;
        }
        if info.path.is_derivation() {
            // Never submitted early: its references (inputs) are valid now.
            add::check_references(d, info).map_err(sink_err)?;
            add::drv_outputs(d, &info.path, &item.root).map_err(sink_err)?;
        }
        // References not yet valid are checked by the group commit: each
        // is in the same batch or an earlier one.
        let path = info.path.clone();
        let ticket = d.store.submit_staged(staged);
        Ok(Box::new(DaemonCommitWait {
            daemon: Arc::clone(d),
            optimise,
            path,
            ticket,
            started: std::time::Instant::now(),
            _guard,
        }))
    }

    fn abort(self: Box<Self>, reason: &SubstError) {
        if let Some(s) = &self.staged {
            tracing::debug!("not adopting '{}': {reason}", self.daemon.print(s.path()));
        }
    }
}

/// A CAS path's commit queued in the store's group commit.
struct DaemonCommitWait {
    daemon: Arc<Daemon>,
    optimise: bool,
    path: StorePath,
    ticket: AdoptTicket,
    started: std::time::Instant,
    _guard: PathGuard,
}

impl CommitWait for DaemonCommitWait {
    fn wait(self: Box<Self>) -> Result<(), SinkError> {
        let d = &self.daemon;
        let p = d.print(&self.path);
        let outcome = d
            .store
            .wait_staged(self.ticket)
            .map_err(|e| SinkError::from(e.to_string()))?;
        match outcome {
            AdoptOutcome::Adopted => {
                d.subst.note_substituted();
                crate::optimise::auto_optimise_path(d, self.optimise, &self.path);
            }
            AdoptOutcome::AlreadyValid => {}
            AdoptOutcome::Failed(f) => return Err(format!("cannot adopt '{p}': {f}").into()),
        }
        tracing::debug!(
            "substituted '{p}' from the CAS: commit took {:.1} ms (group commit {})",
            self.started.elapsed().as_secs_f64() * 1000.0,
            d.store.staged_group_commits()
        );
        Ok(())
    }
}

/// One NAR being substituted: the bytes go to an ingest thread; nothing is
/// registered before [`NarIngest::commit`].
struct DaemonIngest {
    daemon: Arc<Daemon>,
    optimise: bool,
    info: ValidPathInfo,
    tx: Option<mpsc::Sender<io::Result<Vec<u8>>>>,
    ingest: Option<JoinHandle<Result<IngestedNar, String>>>,
    _guard: PathGuard,
}

impl DaemonIngest {
    fn join(&mut self) -> Result<IngestedNar, SinkError> {
        self.tx = None;
        match self.ingest.take() {
            None => Err("internal error: ingest already finished".into()),
            Some(h) => match h.join() {
                Ok(r) => r.map_err(Into::into),
                Err(_) => Err("internal error: the ingest thread panicked".into()),
            },
        }
    }
}

impl NarIngest for DaemonIngest {
    fn write(&mut self, data: &[u8]) -> Result<(), SinkError> {
        let sent = match &self.tx {
            Some(tx) => tx.blocking_send(Ok(data.to_vec())).is_ok(),
            None => false,
        };
        if sent {
            return Ok(());
        }
        // The ingest stopped early: report why.
        match self.join() {
            Err(e) => Err(e),
            Ok(_) => Err("NAR has trailing data".into()),
        }
    }

    fn commit(mut self: Box<Self>, verified: &VerifiedNar) -> Result<(), SinkError> {
        let ing = self.join()?;
        let d = &self.daemon;
        add::check_references(d, &self.info).map_err(sink_err)?;
        // The pipeline verified the download; the store computed its own
        // hash of what it ingested.
        add::check_ingested(d, &ing, &self.info).map_err(sink_err)?;
        if let Some(ca) = &self.info.info.ca
            && !verified.ca_verified
        {
            // `git:` content addresses are left to the store.
            add::check_ca(d, &ing, &self.info, ca).map_err(sink_err)?;
        }
        let started = std::time::Instant::now();
        add::finish_add(d, &self.info, ing, self.optimise).map_err(sink_err)?;
        d.subst.note_substituted();
        // The substituter wrapped the cache's provenance in `copied`.
        if let Some(p) = self.info.info.provenance.clone()
            && crate::provenance::enabled(d)
        {
            crate::provenance::record(d, vec![(self.info.path.clone(), p)]);
        }
        tracing::debug!(
            "substituted '{}': commit took {:.1} ms",
            d.print(&self.info.path),
            started.elapsed().as_secs_f64() * 1000.0
        );
        Ok(())
    }

    fn abort(mut self: Box<Self>, reason: &SubstError) {
        if let Some(tx) = self.tx.take() {
            let _ = tx.blocking_send(Err(io::Error::other(reason.to_string())));
        }
        let _ = self.join();
    }
}

/// A session's substitution context. Its methods block; they run on
/// blocking threads and drive the substituter with [`Handle::block_on`].
#[derive(Clone)]
pub(crate) struct SubstCx {
    pub(crate) daemon: Arc<Daemon>,
    pub(crate) roots: Roots,
    pub(crate) sub: Option<Substituter>,
    pub(crate) settings: Arc<DaemonSettings>,
    pub(crate) rt: Handle,
    /// Warnings and errors for the client.
    pub(crate) log: Captured,
}

/// Upstream's status and message for a failed substitution.
fn failure(e: &SubstError) -> (BuildFailureStatus, String) {
    let e = e.inner();
    let status = match e {
        SubstError::NoSubstituters(_) => BuildFailureStatus::NoSubstituters,
        SubstError::SubstitutersFailed(_) => BuildFailureStatus::TransientFailure,
        SubstError::DependencyFailed {
            only_lack_of_substituters: true,
            ..
        } => BuildFailureStatus::NoSubstituters,
        SubstError::DependencyFailed { .. } => BuildFailureStatus::DependencyFailed,
        _ => BuildFailureStatus::MiscFailure,
    };
    (status, e.to_string())
}

/// The result of realising one target.
pub(crate) type Realised = Result<BuildSuccessStatus, (BuildFailureStatus, String)>;

impl SubstCx {
    /// Drives a substituter future on this (blocking) thread, its
    /// activities going to the session's client (`log`, concern 235).
    fn block_on<F: std::future::Future>(&self, f: F) -> F::Output {
        let log: Arc<dyn ekabuild_subst::activity::ActivityLog> =
            Arc::new(crate::log::ClientLog(Arc::clone(&self.log)));
        self.rt.block_on(ekabuild_subst::activity::scope(log, f))
    }

    fn sink(&self) -> Arc<dyn NarSink> {
        Arc::new(DaemonSink {
            daemon: Arc::clone(&self.daemon),
            roots: Arc::clone(&self.roots),
            optimise: crate::optimise::auto_optimise(&self.settings),
            cas: self.settings.cas_substitution,
            cold: self.settings.cas_cold_tier,
            log: Arc::clone(&self.log),
        })
    }

    fn no_substituters(&self, p: &StorePath) -> (BuildFailureStatus, String) {
        // The path in magenta, as upstream's `HintFmt` (concern 274).
        failure(&SubstError::NoSubstituters(ekabuild_wire::daemon::magenta(
            self.daemon.print(p),
        )))
    }

    /// A repairing substitution of `path` (`bmRepair`,
    /// `makeStoreObjectSubstitutionGoal(path, Repair)`): a valid path is
    /// rewritten from the CAS if its content there verifies (ekabuild's
    /// CAS-first repair, as `VerifyStore`), else substituted again and its
    /// tree replaced ([`RepairSink`]); an invalid one is substituted as
    /// usual. Blocking.
    pub(crate) fn substitute_repair(
        &self,
        path: &StorePath,
        ca: Option<ContentAddress>,
    ) -> Realised {
        self.roots.add(path);
        match self.daemon.is_valid(path) {
            Ok(true) => {}
            Ok(false) => return self.substitute_ca(path, ca),
            Err(e) => return Err((BuildFailureStatus::MiscFailure, e.msg)),
        }
        {
            let _guard = self.daemon.path_lock(path);
            match self
                .daemon
                .store
                .repair_from_cas(&self.daemon.store_dir_path, path)
            {
                Ok(ekabuild_store::CasRepair::Repaired) => {
                    return Ok(BuildSuccessStatus::Substituted);
                }
                Ok(ekabuild_store::CasRepair::NoContent) => {}
                Ok(ekabuild_store::CasRepair::Corrupt(why)) => tracing::debug!(
                    "cannot repair '{}' from the CAS: {why}",
                    self.daemon.print(path)
                ),
                Err(e) => {
                    tracing::debug!("repairing '{}' from the CAS: {e}", self.daemon.print(path))
                }
            }
        }
        let Some(sub) = &self.sub else {
            return Err(self.no_substituters(path));
        };
        let sink: Arc<dyn NarSink> = Arc::new(RepairSink {
            inner: DaemonSink {
                daemon: Arc::clone(&self.daemon),
                roots: Arc::clone(&self.roots),
                optimise: crate::optimise::auto_optimise(&self.settings),
                cas: false,
                cold: false,
                log: Arc::clone(&self.log),
            },
            target: path.clone(),
        });
        match capture(&self.log, || {
            self.block_on(sub.substitute_ca(path, ca, sink))
        }) {
            Ok(_) => Ok(BuildSuccessStatus::Substituted),
            Err(e) => Err(failure(&e)),
        }
    }

    /// Substitutes `path` (and its missing references). Blocking.
    pub(crate) fn substitute(&self, path: &StorePath) -> Realised {
        self.substitute_ca(path, None)
    }

    /// [`SubstCx::substitute`] with `path`'s content address, if known (a
    /// fixed-output derivation's output), for caches of another store dir.
    /// Blocking.
    pub(crate) fn substitute_ca(&self, path: &StorePath, ca: Option<ContentAddress>) -> Realised {
        self.roots.add(path);
        match self.daemon.is_valid(path) {
            Ok(true) => return Ok(BuildSuccessStatus::AlreadyValid),
            Ok(false) => {}
            Err(e) => return Err((BuildFailureStatus::MiscFailure, e.msg)),
        }
        // `PathSubstitutionGoal::init`
        // (`nix:src/libstore/build/store-object-substitution-goal.cc:60`).
        if self.daemon.store.is_read_only() {
            return Err((
                BuildFailureStatus::MiscFailure,
                format!(
                    "cannot substitute path '{}' - no write access to the Nix store",
                    self.daemon.print(path)
                ),
            ));
        }
        let Some(sub) = &self.sub else {
            return Err(self.no_substituters(path));
        };
        match capture(&self.log, || {
            self.block_on(sub.substitute_ca(path, ca, self.sink()))
        }) {
            Ok(SubstituteOutcome::AlreadyValid) => Ok(BuildSuccessStatus::AlreadyValid),
            Ok(SubstituteOutcome::Substituted(_)) => {
                self.daemon.subst.record(&self.daemon.store);
                Ok(BuildSuccessStatus::Substituted)
            }
            Err(e) => Err(failure(&e)),
        }
    }

    /// `BuildTraceEntrySubstitutionGoal`: the build-trace entry of `id`,
    /// locally or from the substituters, registered here with signature
    /// checks. A `NoSubstituters`/`TransientFailure` error carries no
    /// message (the scheduler words it). Blocking.
    pub(crate) fn substitute_trace_entry(
        &self,
        id: &DrvOutput,
    ) -> Result<UnkeyedRealisation, (BuildFailureStatus, String)> {
        let d = &self.daemon;
        let misc = |m: String| (BuildFailureStatus::MiscFailure, m);
        if let Some(r) = d
            .store
            .db()
            .realisation(id)
            .map_err(|e| misc(e.to_string()))?
        {
            return Ok(r.realisation.value);
        }
        let Some(sub) = &self.sub else {
            return Err((BuildFailureStatus::NoSubstituters, String::new()));
        };
        let search = capture(&self.log, || self.block_on(sub.query_realisation(id)))
            .map_err(|e| misc(e.inner().to_string()))?;
        let Some(r) = search.found else {
            let status = if search.some_failed {
                BuildFailureStatus::TransientFailure
            } else {
                BuildFailureStatus::NoSubstituters
            };
            return Err((status, String::new()));
        };
        self.roots.add(&r.out_path);
        crate::session::register_realisation_checked(
            d,
            &self.settings,
            Realisation {
                id: id.clone(),
                value: r.clone(),
            },
        )
        .map_err(|e| misc(e.msg))?;
        Ok(r)
    }

    /// A substituter's build-trace entry for `id` (`queryRealisation`
    /// across the substituters), without registering it. Errors count as
    /// absent. Blocking.
    fn query_trace_entry(&self, id: &DrvOutput) -> Option<UnkeyedRealisation> {
        let sub = self.sub.as_ref()?;
        capture(&self.log, || self.block_on(sub.query_realisation(id)))
            .ok()
            .and_then(|s| s.found)
    }

    /// Substitutes every path in `paths`, `max-substitution-jobs` at a
    /// time. Each substitution holds a blocking thread and needs more
    /// blocking work to finish, so spawning them all at once deadlocked
    /// once they outnumbered tokio's blocking pool (concern 263).
    /// Blocking.
    pub(crate) fn substitute_all(&self, paths: &[StorePath]) -> Vec<Realised> {
        let width = (self.settings.max_substitution_jobs.max(1) as usize).min(64);
        let mut out = Vec::with_capacity(paths.len());
        for chunk in paths.chunks(width) {
            let tasks: Vec<_> = chunk
                .iter()
                .map(|p| {
                    let cx = self.clone();
                    let p = p.clone();
                    self.rt.spawn_blocking(move || cx.substitute(&p))
                })
                .collect();
            out.extend(tasks.into_iter().map(|t| {
                self.rt.block_on(t).unwrap_or_else(|e| {
                    Err((
                        BuildFailureStatus::MiscFailure,
                        format!("internal error: {e}"),
                    ))
                })
            }));
        }
        out
    }

    /// `querySubstitutablePathInfos`: what the substituters know about
    /// `paths` (nothing without substitution). Blocking.
    pub(crate) fn infos(
        &self,
        paths: impl IntoIterator<Item = StorePath>,
    ) -> Result<BTreeMap<StorePath, SubstitutablePathInfo>, OpError> {
        self.infos_ca(paths.into_iter().map(|p| (p, None)))
    }

    /// [`SubstCx::infos`] with each path's content address, if known
    /// (`StorePathCAMap`). Paths in the cold tier are answered locally
    /// (nothing to download) and the caches are not asked about them; only
    /// for a session that substitutes at all (Decision 31). Blocking.
    pub(crate) fn infos_ca(
        &self,
        paths: impl IntoIterator<Item = (StorePath, Option<ContentAddress>)>,
    ) -> Result<BTreeMap<StorePath, SubstitutablePathInfo>, OpError> {
        let Some(sub) = &self.sub else {
            return Ok(BTreeMap::new());
        };
        let mut out = BTreeMap::new();
        let mut rest = Vec::new();
        for (p, ca) in paths {
            match self.cold_info(&p)? {
                Some(i) => {
                    out.insert(p, i);
                }
                None => rest.push((p, ca)),
            }
        }
        if rest.is_empty() {
            return Ok(out);
        }
        // Paths without a known content address are asked of CAS caches
        // by manifest first, as the substitution itself does: a cache
        // pushed with `--no-nar` has no narinfos, and its paths would
        // otherwise be "unknown" to `QueryMissing` while `BuildPaths`
        // substitutes them.
        let (plain, with_ca): (Vec<_>, Vec<_>) = if self.settings.cas_substitution {
            rest.into_iter().partition(|(_, ca)| ca.is_none())
        } else {
            (Vec::new(), rest)
        };
        if !plain.is_empty() {
            let found = capture(&self.log, || {
                self.block_on(
                    sub.query_path_infos_cas(plain.into_iter().map(|(p, _)| p), self.sink()),
                )
            })
            .map_err(|e| OpError::new(e.inner().to_string()))?;
            out.extend(found);
        }
        if !with_ca.is_empty() {
            let found = capture(&self.log, || {
                self.block_on(sub.query_path_infos_ca(with_ca))
            })
            .map_err(|e| OpError::new(e.inner().to_string()))?;
            out.extend(found);
        }
        Ok(out)
    }

    /// What the cold tier offers for `path`, if this session substitutes
    /// (Decision 31) and uses the cold tier. Blocking.
    fn cold_info(&self, path: &StorePath) -> Result<Option<SubstitutablePathInfo>, OpError> {
        if self.sub.is_none() || !self.settings.cas_cold_tier {
            return Ok(None);
        }
        crate::cold::info(&self.daemon, path)
    }

    /// `querySubstitutablePaths` (the cold tier included, as for
    /// [`SubstCx::infos_ca`]). Blocking.
    pub(crate) fn substitutable_paths(&self, paths: BTreeSet<StorePath>) -> BTreeSet<StorePath> {
        let Some(sub) = &self.sub else {
            return BTreeSet::new();
        };
        let (mut cold, mut rest) = (BTreeSet::new(), BTreeSet::new());
        for p in paths {
            match self.cold_info(&p) {
                Ok(Some(_)) => {
                    cold.insert(p);
                }
                Ok(None) => {
                    rest.insert(p);
                }
                Err(e) => {
                    tracing::debug!("cold tier: {}", e.msg);
                    rest.insert(p);
                }
            }
        }
        if !rest.is_empty() {
            cold.extend(capture(&self.log, || {
                self.block_on(sub.query_substitutable_paths(rest))
            }));
        }
        cold
    }

    /// Whether the derivation `drv` allows its outputs to be substituted
    /// (`allowSubstitutes`, or `always-allow-substitutes`).
    fn substitutes_allowed(&self, drv: &drv::Derivation) -> bool {
        drv.allow_substitutes
            || self
                .settings
                .other
                .get("always-allow-substitutes")
                .is_some_and(|v| v.trim() == "true")
    }

    /// `queryMissing`: what must be built, what can be substituted (with
    /// download and NAR sizes), and what is unknown. Blocking.
    pub(crate) fn query_missing(&self, targets: Vec<DerivedPath>) -> Result<MissingInfo, OpError> {
        let d = &self.daemon;
        let mut res = MissingInfo::default();
        let mut todo = targets;
        let mut done: BTreeSet<DerivedPath> = BTreeSet::new();
        // Each path's download size, and the paths the caches serve (not
        // the cold tier), for the deduplicated sizes (D11).
        let mut sizes: BTreeMap<StorePath, u64> = BTreeMap::new();
        let mut from_caches: Vec<StorePath> = Vec::new();
        while let Some(t) = todo.pop() {
            if !done.insert(t.clone()) {
                continue;
            }
            match &t {
                DerivedPath::Opaque(p) => {
                    if d.is_valid(p)? {
                        continue;
                    }
                    let (info, cold) = match self.cold_info(p)? {
                        Some(i) => (Some(i), true),
                        None => (self.infos([p.clone()])?.remove(p), false),
                    };
                    match info {
                        None => {
                            res.unknown.insert(p.clone());
                        }
                        Some(info) => {
                            res.will_substitute.insert(p.clone());
                            sizes.insert(p.clone(), info.download_size);
                            if !cold {
                                from_caches.push(p.clone());
                            }
                            res.nar_size += info.nar_size;
                            todo.extend(info.references.into_iter().map(DerivedPath::Opaque));
                        }
                    }
                }
                DerivedPath::Built { drv_path, outputs } => {
                    let SingleDerivedPath::Opaque(drv) = drv_path else {
                        // Dynamic derivations: the inner derivation first.
                        if let SingleDerivedPath::Built { drv_path, output } = drv_path {
                            todo.push(DerivedPath::Built {
                                drv_path: (**drv_path).clone(),
                                outputs: OutputsSpec::names([output.clone()]),
                            });
                        }
                        continue;
                    };
                    if !d.is_valid(drv)? {
                        res.unknown.insert(drv.clone());
                        continue;
                    }
                    let mut known = true;
                    let mut invalid = BTreeSet::new();
                    let mut unknown_outputs = Vec::new();
                    for (name, p) in output_map(d, drv)? {
                        let Some(p) = p else {
                            known = false;
                            unknown_outputs.push(name);
                            continue;
                        };
                        if outputs.contains(&name) && !d.is_valid(&p)? {
                            invalid.insert(p);
                        }
                    }
                    if known && invalid.is_empty() {
                        continue;
                    }
                    let parsed = read_drv(d, drv)?;
                    let allowed = self.sub.is_some() && self.substitutes_allowed(&parsed);
                    if !known && allowed {
                        // Unknown output paths may be known to the
                        // substituters' build traces (`misc.cc:237-264`).
                        known = true;
                        for name in unknown_outputs.into_iter().filter(|n| outputs.contains(n)) {
                            let id = DrvOutput {
                                drv_path: drv.clone(),
                                output_name: name,
                            };
                            match self.query_trace_entry(&id) {
                                Some(r) => {
                                    if !d.is_valid(&r.out_path)? {
                                        invalid.insert(r.out_path);
                                    }
                                }
                                None => {
                                    known = false;
                                    break;
                                }
                            }
                        }
                    }
                    if known && allowed {
                        let ca = parsed.ca();
                        let infos =
                            self.infos_ca(invalid.iter().map(|p| (p.clone(), ca.cloned())))?;
                        if invalid.iter().all(|p| infos.contains_key(p)) {
                            todo.extend(invalid.into_iter().map(DerivedPath::Opaque));
                            continue;
                        }
                    }
                    res.will_build.insert(drv.clone());
                    for (idrv, names) in parsed.input_drvs {
                        let outputs = if names.is_empty() {
                            OutputsSpec::All
                        } else {
                            OutputsSpec::Names(names)
                        };
                        todo.push(DerivedPath::built(idrv, outputs));
                    }
                }
            }
        }
        self.dedup_download_sizes(&mut sizes, from_caches);
        res.download_size = sizes.values().sum();
        Ok(res)
    }

    /// D11: the download sizes of `paths` (served by caches) recomputed
    /// together, so a chunk that the local CAS has, or that another path
    /// of the set already fetches, counts once. Paths from stock caches
    /// keep their `FileSize`. Errors keep the sizes as they are.
    fn dedup_download_sizes(&self, sizes: &mut BTreeMap<StorePath, u64>, paths: Vec<StorePath>) {
        let Some(sub) = &self.sub else {
            return;
        };
        if paths.is_empty() || !self.settings.cas_substitution {
            return;
        }
        match capture(&self.log, || {
            self.block_on(sub.query_path_infos_cas(paths, self.sink()))
        }) {
            Ok(found) => {
                for (p, i) in found {
                    if let Some(s) = sizes.get_mut(&p) {
                        *s = i.download_size;
                    }
                }
            }
            Err(e) => tracing::debug!("deduplicated download sizes: {e}"),
        }
    }
}

/// Parses a valid derivation from the store dir.
fn read_drv(d: &Daemon, drv: &StorePath) -> Result<drv::Derivation, OpError> {
    let file = d.store_dir_path.join(drv.base_name());
    let text = std::fs::read_to_string(&file)
        .map_err(|e| OpError::new(format!("reading '{}': {e}", file.display())))?;
    drv::parse(d.store_dir(), &text)
        .map_err(|e| OpError::new(format!("error parsing derivation '{}': {e}", d.print(drv))))
}
