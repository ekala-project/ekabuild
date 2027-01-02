//! [`Session`]: the [`OpHandler`] of one connection, over the shared
//! [`Daemon`].
//!
//! Upstream: `performOp`, `nix:src/libstore/daemon.cc:317-1133`, with the
//! `LocalStore` behaviour behind each operation. Store work runs on
//! `spawn_blocking`.

use std::collections::{BTreeMap, BTreeSet};
use std::io::{self, BufWriter, Write};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use ekabuild_config::{ClientOptions, DaemonSettings, apply_client_options};
use ekabuild_core::content_address::ContentAddressMethod;
use ekabuild_core::derivation::ExperimentalFeature;
use ekabuild_core::{
    BuildFailureStatus, BuildResult, ContentAddress, DerivedPath, DrvOutput, KeyedBuildResult,
    Realisation, StorePath, UnkeyedRealisation, UnkeyedValidPathInfo, ValidPathInfo,
};
use ekabuild_db::{Durability, NewPath};
use ekabuild_wire::aio::ReadLimits;
use ekabuild_wire::daemon::{
    AddBuildLogRequest, AddMultipleToStoreReader, AddMultipleToStoreRequest, AddPermRootRequest,
    AddSignaturesRequest, AddTextToStoreRequest, AddToStoreNarRequest, AddToStoreRequest,
    BuildDerivationRequest, BuildPathsRequest, ClientSettings, DumpFormat, GcOptions, GcResults,
    MissingInfo, NarSink, OpContext, OpError, OpHandler, OpResult, Payload, QueryValidPathsRequest,
    Roots, SubstitutablePathInfo, Verbosity, VerifyStoreRequest,
};
use ekabuild_wire::version::FEATURE_PROVENANCE;
use tokio::io::AsyncWriteExt;

use crate::add::{self, Dump};
use crate::build_ops;
use crate::drv;
use crate::gc;
use crate::keys::{self, PublicKeys};
use crate::log::{self, Captured};
use crate::peer_auth::PeerSession;
use crate::state::{Daemon, op_err};
use crate::subst::SubstCx;

/// Session numbers, the `{temp:<n>}` label of a session's temp roots
/// (upstream labels them with the worker's PID).
static SESSIONS: AtomicU64 = AtomicU64::new(1);

/// Most log bytes accepted by `AddBuildLog`.
const MAX_BUILD_LOG: u64 = 1 << 30;

/// One connection's handler.
#[derive(Debug)]
pub(crate) struct Session {
    daemon: Arc<Daemon>,
    /// The session's temp roots (released when the connection ends, and
    /// held by its substitutions while they run).
    roots: add::Roots,
    /// Daemon settings merged with the client's `SetOptions`.
    settings: Arc<DaemonSettings>,
    /// What `SetOptions` merges onto: the daemon's settings, or a shared
    /// `--stdio` server session's own (concern 151,
    /// [`Session::with_base`]).
    base: Arc<DaemonSettings>,
    /// The peer this session serves (`docs/m6-design.md` §8.2), if it
    /// came over iroh: never trusted, every operation role-checked
    /// ([`crate::peer_auth`]).
    peer: Option<Arc<PeerSession>>,
    /// The grant `ReserveBind` bound the session's next build to
    /// (`ekabuild-reserve-1`, [`crate::reserve`]).
    reserved: Option<crate::reserve::Held>,
    /// The session has done evaluation-style traffic (adds, validity
    /// queries) since its last build request: Decision 42 (d),
    /// [`build_ops::request_priority`].
    eval_traffic: bool,
}

async fn blocking<T, F>(daemon: &Arc<Daemon>, f: F) -> OpResult<T>
where
    T: Send + 'static,
    F: FnOnce(&Daemon) -> OpResult<T> + Send + 'static,
{
    let d = Arc::clone(daemon);
    let lines = log::op_lines();
    tokio::task::spawn_blocking(move || log::lines_into(lines.as_ref(), || f(&d)))
        .await
        .map_err(|e| OpError::new(format!("internal error: {e}")))?
}

/// The outputs of a valid derivation: static paths from the derivation,
/// else realisations (`queryPartialDerivationOutputMap`).
pub(crate) fn output_map(
    d: &Daemon,
    drv_path: &StorePath,
) -> OpResult<BTreeMap<String, Option<StorePath>>> {
    if !d.is_valid(drv_path)? {
        return Err(d.invalid_path(drv_path));
    }
    let file = d.store_dir_path.join(drv_path.base_name());
    let text = std::fs::read_to_string(&file)
        .map_err(|e| OpError::new(format!("reading '{}': {e}", file.display())))?;
    let parsed = drv::parse(d.store_dir(), &text).map_err(|e| {
        OpError::new(format!(
            "error parsing derivation '{}': {e}",
            d.print(drv_path)
        ))
    })?;
    let mut out = BTreeMap::new();
    for (name, o) in parsed.outputs {
        let path = match o.path {
            Some(p) => Some(p),
            None => d
                .store
                .db()
                .realisation(&DrvOutput {
                    drv_path: drv_path.clone(),
                    output_name: name.clone(),
                })
                .map_err(op_err)?
                .map(|r| r.realisation.value.out_path),
        };
        out.insert(name, path);
    }
    Ok(out)
}

/// `LocalStore::registerDrvOutput(info, CheckSigs)`
/// (`nix:src/libstore/local-store.cc:673-716`): with `require-sigs`, the
/// realisation needs a signature by a trusted key; a compatible existing
/// entry gets the new signatures merged in. Shared by `RegisterDrvOutput`
/// and build-trace substitution, so both agree with `QueryRealisation`.
pub(crate) fn register_realisation_checked(
    d: &Daemon,
    settings: &DaemonSettings,
    r: Realisation,
) -> OpResult<()> {
    if settings.require_sigs
        && !keys::realisation_is_trusted(&PublicKeys::from_settings(settings), &r.id, &r.value)
    {
        return Err(OpError::new(format!(
            "cannot register realisation '{}' because it lacks a signature by a trusted key",
            r.value.out_path
        )));
    }
    d.store
        .db()
        .register_realisation(r, BTreeSet::new(), Durability::Relaxed)
        .map_err(|e| match e {
            // `registerDrvOutputUnchecked` (`nix:src/libstore/local-store.cc:698`).
            ekabuild_db::DbError::RealisationConflict { id, local, new } => {
                let print = |p: String| {
                    StorePath::from_base_name(&p).map_or(p, |sp| d.print(&sp))
                };
                OpError::new(format!(
                    "Trying to register a realisation of '{id}', but we already have another one locally.\nLocal:  {}\nRemote: {}",
                    print(local),
                    print(new)
                ))
            }
            e => op_err(e),
        })
}

/// A `Write` that sends chunks to an async receiver (for `NarFromPath`).
struct ChanWriter(tokio::sync::mpsc::Sender<Vec<u8>>);

impl Write for ChanWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0
            .blocking_send(buf.to_vec())
            .map_err(|_| io::Error::from(io::ErrorKind::BrokenPipe))?;
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

pub(crate) fn build_log_path(d: &Daemon, drv: &StorePath) -> std::path::PathBuf {
    let base = drv.base_name();
    d.paths
        .log_dir
        .join("drvs")
        .join(&base[..2])
        .join(format!("{}.bz2", &base[2..]))
}

impl Session {
    pub(crate) fn new(daemon: Arc<Daemon>) -> Self {
        let n = SESSIONS.fetch_add(1, Ordering::Relaxed);
        let roots = Arc::new(daemon.temp_roots.session(n.to_string()));
        let settings = Arc::new(daemon.settings.clone());
        Self {
            daemon,
            roots,
            base: Arc::clone(&settings),
            settings,
            peer: None,
            reserved: None,
            eval_traffic: false,
        }
    }

    /// A session whose settings start from `base` instead of the daemon's:
    /// a `--stdio` session on a relocated store's shared server, with its
    /// own `--option`s and store URI parameters (concern 151), as each
    /// upstream `nix-daemon --stdio` process has its own settings.
    pub(crate) fn with_base(daemon: Arc<Daemon>, base: DaemonSettings) -> Self {
        let mut s = Self::new(daemon);
        s.base = Arc::new(base);
        s.settings = Arc::clone(&s.base);
        s
    }

    /// A session serving `peer` (`docs/m6-design.md` §8.2): its imports
    /// always need a content address or a trusted signature, as if
    /// `require-sigs` were set.
    pub(crate) fn for_peer(daemon: Arc<Daemon>, peer: Arc<PeerSession>) -> Self {
        let mut s = Self::new(daemon);
        s.peer = Some(peer);
        s.settings = Arc::new(s.peer_settings((*s.settings).clone()));
        s
    }

    /// A peer's settings: `require-sigs` forced on; a lease's within the
    /// lender's limits (`crate::lease`).
    fn peer_settings(&self, mut s: DaemonSettings) -> DaemonSettings {
        if let Some(p) = &self.peer {
            s.require_sigs = true;
            if let Some(l) = p.lent() {
                l.clamp(&mut s);
            }
        }
        s
    }

    /// The slots a peer's build request waits for: one of its
    /// orchestrator's `remote-orchestrator-max-slots` (Decision 6;
    /// `crate::mesh::Mesh::orchestrator_slot`), then one of its lease's
    /// `jobs` (M6b). None for local clients.
    async fn lease_slot(&self) -> OpResult<Vec<tokio::sync::OwnedSemaphorePermit>> {
        let mut held = Vec::new();
        let Some(p) = &self.peer else {
            return Ok(held);
        };
        if let Some(permit) = self.daemon.mesh.orchestrator_slot(&self.daemon, p).await {
            held.push(permit);
        }
        if let Some(l) = p.lent() {
            held.push(l.build_slot().await.map_err(OpError::new)?);
        }
        Ok(held)
    }

    /// The reservation one build request runs under (M7d,
    /// [`crate::reserve::for_build`]): the bound grant, or for a peer on a
    /// builder with `peer-reservations = on`, an implicit one.
    async fn reservation(&mut self) -> Option<crate::reserve::Held> {
        crate::reserve::for_build(&self.daemon, self.peer.as_ref(), &mut self.reserved).await
    }

    /// Record paths in the session's lease set (M6b).
    async fn lease_record(&self, paths: Vec<StorePath>, charge: bool) {
        crate::lease::record(&self.daemon, self.peer.as_ref(), paths, charge).await;
    }

    /// The peer this session serves.
    pub(crate) fn peer(&self) -> Option<&Arc<PeerSession>> {
        self.peer.as_ref()
    }

    fn keys(&self) -> PublicKeys {
        PublicKeys::from_settings(&self.settings)
    }

    /// The session's temp roots (for a lease after it ends).
    pub(crate) fn roots(&self) -> add::Roots {
        Arc::clone(&self.roots)
    }

    /// The substitution context of this session's settings.
    fn subst(&self) -> SubstCx {
        SubstCx {
            daemon: Arc::clone(&self.daemon),
            roots: Arc::clone(&self.roots),
            sub: self.daemon.subst.get(&self.settings),
            settings: Arc::clone(&self.settings),
            rt: tokio::runtime::Handle::current(),
            log: Captured::default(),
        }
    }

    /// Sends what `cx` captured and did not send live to the client.
    async fn forward_log(cx: &OpContext, s: &SubstCx) {
        for line in log::drain(&s.log) {
            log::send_line(&cx.logger, &line).await;
        }
    }

    /// Runs `f` with the substitution context on a blocking thread; its
    /// warnings, errors and downloads reach the client live (concern 39).
    async fn with_subst<T: Send + 'static>(
        &self,
        cx: &OpContext,
        f: impl FnOnce(&SubstCx) -> OpResult<T> + Send + 'static,
    ) -> OpResult<T> {
        let s = self.subst();
        let s2 = s.clone();
        let live = log::LiveForward::start(&s.log, &cx.logger);
        let r = tokio::task::spawn_blocking(move || f(&s2))
            .await
            .map_err(|e| OpError::new(format!("internal error: {e}")));
        live.finish().await;
        Self::forward_log(cx, &s).await;
        r?
    }

    /// Temp-roots `paths` in this session (blocking while the GC deletes
    /// one of them). In coexistence `guest` they are published to the C++
    /// GC as well, and a failure there fails the op, as upstream's
    /// `addTempRoot` throws.
    async fn temp_root(&self, paths: Vec<StorePath>) -> OpResult<()> {
        let roots = Arc::clone(&self.roots);
        blocking(&self.daemon, move |_| {
            roots
                .try_add_all(&paths)
                .map_err(|e| OpError::new(e.to_string()))
        })
        .await
    }

    async fn spool(
        &self,
        r: &mut (impl tokio::io::AsyncRead + Unpin + ?Sized),
    ) -> OpResult<(add::Spooled, u64)> {
        let id = self.daemon.next_spool_id();
        add::spool(r, &self.daemon.tmp_dir, id)
            .await
            .map_err(op_err)
    }

    /// Records the provenance an add came with (`provenance` negotiated)
    /// and, when the client negotiated the feature, returns `info` with
    /// the path's recorded provenance.
    async fn with_provenance(
        &self,
        cx: &OpContext,
        mut info: ValidPathInfo,
        sent: Option<String>,
    ) -> OpResult<ValidPathInfo> {
        if !cx.version.has_feature(FEATURE_PROVENANCE) {
            return Ok(info);
        }
        let path = info.path.clone();
        blocking(&self.daemon, move |d| {
            if let Some(p) = sent {
                crate::provenance::record(d, vec![(path.clone(), p)]);
            }
            crate::provenance::fill(d, &path, &mut info.info);
            Ok(info)
        })
        .await
    }

    /// [`OpHandler::add_to_store_nar`] (its client lines aside).
    async fn add_to_store_nar_inner(
        &mut self,
        req: AddToStoreNarRequest,
        payload: &mut Payload<'_>,
    ) -> OpResult<()> {
        let path = req.info.path.clone();
        let sent = req.info.info.provenance.clone();
        if let Some(l) = self.peer.as_ref().and_then(|p| p.lent()) {
            l.try_charge(req.info.info.nar_size).map_err(OpError::new)?;
        }
        if req.repair {
            self.check_sigs(&req.info, !req.dont_check_sigs)?;
            let (file, _) = self.spool(payload).await?;
            let roots = Arc::clone(&self.roots);
            let opt = crate::optimise::auto_optimise(&self.settings);
            blocking(&self.daemon, move |d| {
                add::add_nar_repair(d, &roots, req.info, file, opt)
            })
            .await?;
        } else {
            self.add_one_nar(req.info, !req.dont_check_sigs, payload)
                .await?;
        }
        if let Some(p) = sent {
            let path = path.clone();
            let _ = blocking(&self.daemon, move |d| {
                crate::provenance::record(d, vec![(path, p)]);
                Ok(())
            })
            .await;
        }
        self.lease_record(vec![path], false).await;
        Ok(())
    }

    /// [`OpHandler::add_multiple_to_store`] (its client lines aside).
    async fn add_multiple_to_store_inner(
        &mut self,
        cx: &OpContext,
        req: AddMultipleToStoreRequest,
        payload: &mut Payload<'_>,
    ) -> OpResult<()> {
        let limits = ReadLimits {
            max_string: cx.wire.max_string_len,
            max_total: 256 << 20,
        };
        // Determinate's `versionedAddToStoreMultiple`: the infos are at the
        // negotiated version (with provenance if negotiated too).
        let mut reader = AddMultipleToStoreReader::for_version(
            payload,
            cx.store_dir().clone(),
            limits,
            &cx.version,
        );
        let opt = crate::optimise::auto_optimise(&self.settings);
        let mut batch = Some(add::AddBatch::new(opt));
        let mut failed = None;
        let mut added = Vec::new();
        let mut provenance = Vec::new();
        loop {
            let info = match reader.next().await.map_err(op_err) {
                Ok(Some(i)) => i,
                Ok(None) => break,
                Err(e) => {
                    failed = Some(e);
                    break;
                }
            };
            if let Some(p) = &info.info.provenance {
                provenance.push((info.path.clone(), p.clone()));
            }
            if let Err(e) = self.check_sigs(&info, !req.dont_check_sigs) {
                failed = Some(e);
                break;
            }
            if let Some(l) = self.peer.as_ref().and_then(|p| p.lent()) {
                if let Err(e) = l.try_charge(info.info.nar_size) {
                    failed = Some(OpError::new(e));
                    break;
                }
                added.push(info.path.clone());
            }
            if req.repair {
                // Path by path, as upstream (`Store::addMultipleToStore`
                // → `addToStore(…, repair, …)`), after the batch so far.
                let mut b = batch.take().unwrap_or_default();
                let (b, r) = blocking(&self.daemon, move |d| {
                    let r = b.commit(d);
                    Ok((b, r))
                })
                .await?;
                batch = Some(b);
                let r = match r {
                    Ok(()) => match self.spool(&mut reader.nar()).await {
                        Ok((file, _)) => {
                            let roots = Arc::clone(&self.roots);
                            blocking(&self.daemon, move |d| {
                                add::add_nar_repair(d, &roots, info, file, opt)
                            })
                            .await
                        }
                        Err(e) => Err(e),
                    },
                    Err(e) => Err(e),
                };
                if let Err(e) = r {
                    failed = Some(e);
                    break;
                }
                continue;
            }
            let d = Arc::clone(&self.daemon);
            let roots = Arc::clone(&self.roots);
            let mut b = batch.take().unwrap_or_default();
            let (b, r) = add::with_stream(&mut reader.nar(), move |r| {
                let res = b.add(&d, &roots, info, r);
                Ok((b, res))
            })
            .await?;
            batch = Some(b);
            if let Err(e) = r {
                failed = Some(e);
                break;
            }
        }
        // What was added before a failure stays added, as upstream.
        let committed = match batch {
            Some(mut b) => blocking(&self.daemon, move |d| b.commit(d)).await,
            None => Ok(()),
        };
        if committed.is_ok() {
            self.lease_record(added, false).await;
        }
        if !provenance.is_empty() {
            // Only paths that were added (are now registered) get a row.
            let _ = blocking(&self.daemon, move |d| {
                crate::provenance::record(d, provenance);
                Ok(())
            })
            .await;
        }
        match failed {
            Some(e) => Err(e),
            None => committed,
        }
    }

    /// `addToStore(info, nar, repair, checkSigs)` for one path, streaming
    /// the NAR from `nar`.
    /// With `check_sigs` and `require-sigs`, `info` needs a signature by
    /// a trusted key. A `git:` content address needs `git-hashing`, as
    /// upstream's parse of it.
    fn check_sigs(&self, info: &ValidPathInfo, check_sigs: bool) -> OpResult<()> {
        self.check_ca_method(info.info.ca.as_ref().map(|ca| ca.method))?;
        // `checkSignatures` logs a false content-address claim for the
        // client (`isContentAddressed`).
        if check_sigs
            && self.settings.require_sigs
            && !log::lines_into(log::op_lines().as_ref(), || {
                keys::path_info_is_trusted(self.daemon.store_dir(), &self.keys(), info)
            })
        {
            return Err(OpError::new(format!(
                "cannot add path '{}' because it lacks a signature by a trusted key",
                ekabuild_wire::daemon::magenta(self.daemon.print(&info.path))
            )));
        }
        Ok(())
    }

    /// `experimentalFeatureSettings.require` for this session.
    fn require_xp(&self, f: ExperimentalFeature) -> OpResult<()> {
        build_ops::xp_of(&self.settings)
            .require(f, None)
            .map_err(|e| OpError::new(e.to_string()))
    }

    /// A `git:` content address method needs `git-hashing`
    /// (`ContentAddressMethod::parsePrefix`, `nix:src/libstore/content-address.cc`).
    fn check_ca_method(&self, method: Option<ContentAddressMethod>) -> OpResult<()> {
        if method == Some(ContentAddressMethod::Git) {
            self.require_xp(ExperimentalFeature::GitHashing)?;
        }
        Ok(())
    }

    pub(crate) async fn add_one_nar<R>(
        &self,
        info: ValidPathInfo,
        check_sigs: bool,
        nar: &mut R,
    ) -> OpResult<()>
    where
        R: tokio::io::AsyncRead + Unpin + ?Sized,
    {
        self.check_sigs(&info, check_sigs)?;
        let d = Arc::clone(&self.daemon);
        let roots = Arc::clone(&self.roots);
        let opt = crate::optimise::auto_optimise(&self.settings);
        add::with_stream(nar, move |r| {
            add::add_nar_with_info(&d, &roots, info, r, opt)
        })
        .await
    }

    /// The context of this session's build requests.
    fn request_cx(&self) -> build_ops::RequestCx<'_> {
        build_ops::RequestCx {
            daemon: &self.daemon,
            roots: &self.roots,
            settings: &self.settings,
            subst: self.subst(),
            nested: false,
            peer: self.peer.is_some(),
            lease: self.peer.as_ref().and_then(|p| p.lent()).cloned(),
            priority: ekabuild_sched::Priority::Interactive,
        }
    }

    /// The admission class of a build request from this session, and the
    /// start of a new window of evaluation-style traffic (Decision 42 (d)).
    fn build_priority(
        &mut self,
        op: build_ops::BuildOp,
        targets: &[ekabuild_sched::Target],
        mode: ekabuild_sched::BuildMode,
    ) -> ekabuild_sched::Priority {
        let traffic = std::mem::take(&mut self.eval_traffic);
        build_ops::request_priority(op, targets, mode, traffic, self.peer.is_some())
    }

    /// The context of build requests from a running build (recursive Nix).
    pub(crate) fn nested_request_cx(&self) -> build_ops::RequestCx<'_> {
        build_ops::RequestCx {
            nested: true,
            ..self.request_cx()
        }
    }

    /// The daemon.
    pub(crate) fn daemon(&self) -> &Arc<Daemon> {
        &self.daemon
    }
}

impl OpHandler for Session {
    /// A peer's operations: the per-minute quota, then its roles
    /// (`crate::peer_auth`). Other sessions follow the usual rules.
    fn authorize(&mut self, cx: &OpContext) -> Option<Result<(), OpError>> {
        // A store served read-only (`local?read-only=true`): operations
        // that only write metadata are refused up front; adds, builds and
        // substitutions fail when they would write (`Daemon::check_writable`).
        use ekabuild_wire::worker::Op;
        if self.daemon.store.is_read_only()
            && matches!(
                cx.op,
                Op::AddSignatures
                    | Op::RegisterDrvOutput
                    | Op::AddBuildLog
                    | Op::AddPermRoot
                    | Op::AddIndirectRoot
                    | Op::OptimiseStore
            )
            && let Err(e) = self.daemon.check_writable()
        {
            return Some(Err(e));
        }
        let p = self.peer.as_ref()?;
        let r = p
            .count_op()
            .and_then(|()| p.may(cx.op))
            .and_then(|()| p.lent().map_or(Ok(()), |l| l.authorize(cx.op)));
        if let Err(e) = &r {
            tracing::info!("refused: {e}");
        }
        Some(r.map_err(OpError::new))
    }

    /// ekabuild's private operations (`crate::cas_ops`).
    async fn private_op(
        &mut self,
        cx: &OpContext,
        op: ekabuild_wire::worker::Op,
        payload: &mut Payload<'_>,
    ) -> OpResult<Vec<u8>> {
        if crate::reserve::is_reserve_op(op) {
            return crate::reserve::serve_op(
                &self.daemon,
                self.peer.as_ref(),
                op,
                payload,
                &mut self.reserved,
            )
            .await;
        }
        let caller = crate::cas_ops::Caller {
            trusted: cx.trusted,
            peer: self.peer.as_ref(),
            settings: &self.settings,
            acks: cx
                .version
                .has_feature(ekabuild_wire::version::FEATURE_EKABUILD_CAS_STREAM_ACK)
                .then_some(&cx.logger),
        };
        crate::cas_ops::serve_op(&self.daemon, &self.roots, caller, op, payload).await
    }

    /// `CasFetchStream`, `InventoryWatch` (`crate::cas_ops`).
    async fn private_stream(
        &mut self,
        _: &OpContext,
        op: ekabuild_wire::worker::Op,
        body: Vec<u8>,
        out: &mut ekabuild_wire::cas::StreamWriter<ekabuild_wire::daemon::NarSink>,
    ) -> OpResult<()> {
        crate::cas_ops::serve_stream(&self.daemon, self.peer.as_ref(), op, body, out).await
    }

    async fn is_valid_path(&mut self, _: &OpContext, path: StorePath) -> OpResult<bool> {
        self.eval_traffic = true;
        blocking(&self.daemon, move |d| d.is_valid(&path)).await
    }

    async fn query_referrers(
        &mut self,
        _: &OpContext,
        path: StorePath,
    ) -> OpResult<BTreeSet<StorePath>> {
        // `nix:src/libstore/daemon.cc` (`QueryReferrers`) calls
        // `LocalStore::queryReferrers` (`nix:src/libstore/local-store.cc`), a
        // single SQL query with no validity check: a path that is not valid
        // has no referrers, so the reply is the empty set, not `InvalidPath`.
        // A malformed path already failed while reading the request
        // (`parseStorePath`).
        blocking(&self.daemon, move |d| {
            let r: Vec<StorePath> = match d.store.db().referrers(&path) {
                Ok(r) => r.into_iter().collect(),
                Err(ekabuild_db::DbError::InvalidPath(_)) => return Ok(BTreeSet::new()),
                Err(e) => return Err(op_err(e)),
            };
            d.valid_subset(&r)
        })
        .await
    }

    async fn add_to_store(
        &mut self,
        cx: &OpContext,
        req: AddToStoreRequest,
        payload: &mut Payload<'_>,
    ) -> OpResult<ValidPathInfo> {
        self.eval_traffic = true;
        let d = Arc::clone(&self.daemon);
        let roots = Arc::clone(&self.roots);
        let opt = crate::optimise::auto_optimise(&self.settings);
        let AddToStoreRequest {
            name,
            method,
            hash_algo,
            references,
            dump,
            repair,
            provenance,
        } = req;
        self.check_ca_method(Some(method))?;
        let flat = matches!(
            method,
            ContentAddressMethod::Flat | ContentAddressMethod::Text
        );
        let r = match (dump == DumpFormat::Nar, flat) {
            // `repair` (trusted clients only, checked by the server) is sent
            // from 1.25 on, where the dump format is explicit.
            (nar, _) if repair && nar != flat => {
                let (file, size) = self.spool(payload).await?;
                let dump = if nar { Dump::Nar } else { Dump::Flat(size) };
                blocking(&self.daemon, move |d| {
                    add::add_dump_repair(
                        d, &roots, file, dump, method, hash_algo, &name, references, opt,
                    )
                })
                .await
            }
            (true, false) => {
                add::with_stream(payload, move |r| {
                    add::add_dump(
                        &d,
                        &roots,
                        r,
                        Dump::Nar,
                        method,
                        hash_algo,
                        &name,
                        references,
                        opt,
                    )
                })
                .await
            }
            // Protocol < 1.25 wraps flat dumps in a NAR.
            (true, true) => {
                add::with_stream(payload, move |r| {
                    let (file, size) = add::unwrap_flat_nar(&d, r, &name)?;
                    add::add_dump(
                        &d,
                        &roots,
                        file,
                        Dump::Flat(size),
                        method,
                        hash_algo,
                        &name,
                        references,
                        opt,
                    )
                })
                .await
            }
            // The NAR of a file starts with its size: spool first.
            (false, true) => {
                let (file, size) = self.spool(payload).await?;
                blocking(&self.daemon, move |d| {
                    add::add_dump(
                        d,
                        &roots,
                        file,
                        Dump::Flat(size),
                        method,
                        hash_algo,
                        &name,
                        references,
                        opt,
                    )
                })
                .await
            }
            (false, false) => Err(OpError::new(format!(
                "a {}-hashed dump must be a NAR",
                if method == ContentAddressMethod::Git {
                    "Git"
                } else {
                    "NAR"
                }
            ))),
        };
        let r = match r {
            Ok(i) => self.with_provenance(cx, i, provenance).await,
            Err(e) => Err(e),
        };
        if let Ok(i) = &r {
            self.lease_record(vec![i.path.clone()], true).await;
        }
        r
    }

    async fn add_text_to_store(
        &mut self,
        _: &OpContext,
        req: AddTextToStoreRequest,
    ) -> OpResult<StorePath> {
        self.eval_traffic = true;
        let roots = Arc::clone(&self.roots);
        let opt = crate::optimise::auto_optimise(&self.settings);
        let r = blocking(&self.daemon, move |d| {
            let text = req.text.into_bytes();
            let size = text.len() as u64;
            Ok(add::add_dump(
                d,
                &roots,
                &text[..],
                Dump::Flat(size),
                ContentAddressMethod::Text,
                ekabuild_core::HashAlgo::Sha256,
                &req.name,
                req.references,
                opt,
            )?
            .path)
        })
        .await;
        if let Ok(p) = &r {
            self.lease_record(vec![p.clone()], true).await;
        }
        r
    }

    async fn build_paths(&mut self, cx: &OpContext, req: BuildPathsRequest) -> OpResult<()> {
        let targets = build_ops::path_targets(&req.paths);
        let mode = build_ops::sched_mode(req.mode);
        let priority = self.build_priority(build_ops::BuildOp::Paths, &targets, mode);
        let slot = self.lease_slot().await?;
        let reserved = self
            .reservation()
            .await
            .map(|h| h.attach(build_ops::target_drvs(&targets)));
        let results = build_ops::run(
            &build_ops::RequestCx {
                priority,
                ..self.request_cx()
            },
            cx,
            targets.clone(),
            build_ops::sched_mode(req.mode),
        )
        .await?;
        drop(slot);
        drop(reserved);
        self.lease_record(crate::lease::built_paths(&results), true)
            .await;
        // `Worker::buildPaths`: one failure is re-thrown as itself; with
        // several, the others are logged and the error is "build of …
        // failed".
        match ekabuild_sched::build_paths_error(self.daemon.store_dir(), &targets, &results) {
            Ok(()) => Ok(()),
            Err(e) => {
                for m in &e.logged {
                    cx.logger.log_error_info(Verbosity::Error, m).await;
                }
                Err(OpError::new(e.msg))
            }
        }
    }

    async fn ensure_path(&mut self, op: &OpContext, path: StorePath) -> OpResult<()> {
        let p = path.clone();
        self.with_subst(op, move |cx| {
            cx.substitute(&path)
                .map(|_| ())
                .map_err(|(_, msg)| OpError::new(msg))
        })
        .await?;
        self.lease_record(vec![p], true).await;
        Ok(())
    }

    async fn add_temp_root(&mut self, _: &OpContext, path: StorePath) -> OpResult<()> {
        self.temp_root(vec![path]).await
    }

    async fn add_temp_roots(&mut self, _: &OpContext, paths: BTreeSet<StorePath>) -> OpResult<()> {
        self.temp_root(paths.into_iter().collect()).await
    }

    async fn add_indirect_root(&mut self, _: &OpContext, path: String) -> OpResult<()> {
        blocking(&self.daemon, move |d| d.add_indirect_root(&path)).await
    }

    async fn add_perm_root(&mut self, _: &OpContext, req: AddPermRootRequest) -> OpResult<String> {
        self.temp_root(vec![req.path.clone()]).await?;
        blocking(&self.daemon, move |d| {
            d.add_perm_root(&req.path, &req.gc_root)
        })
        .await
    }

    async fn find_roots(&mut self, cx: &OpContext) -> OpResult<Roots> {
        let censor = !cx.trusted;
        let settings = Arc::clone(&self.settings);
        // `cannot read potential root …` and the like reach the client, as
        // upstream's `printInfo` in its worker (concern 76).
        log::with_lines(
            &cx.logger,
            blocking(&self.daemon, move |d| gc::find_roots(d, &settings, censor)),
        )
        .await
    }

    async fn query_deriver(
        &mut self,
        _: &OpContext,
        path: StorePath,
    ) -> OpResult<Option<StorePath>> {
        blocking(&self.daemon, move |d| {
            Ok(d.query_path_info(&path)?.info.deriver)
        })
        .await
    }

    async fn set_options(&mut self, cx: &OpContext, s: ClientSettings) -> OpResult<()> {
        let opts = ClientOptions {
            keep_failed: s.keep_failed,
            keep_going: s.keep_going,
            try_fallback: s.try_fallback,
            verbosity: u64::from(s.verbosity as u8),
            max_build_jobs: u64::from(s.max_build_jobs),
            max_silent_time: u64::from(s.max_silent_time),
            verbose_build: s.verbose_build,
            build_cores: u64::from(s.build_cores),
            use_substitutes: s.use_substitutes,
            overrides: s.overrides.into_iter().collect(),
        };
        let session = apply_client_options(&self.base, &opts, cx.trusted);
        for i in session.ignored.iter().filter(|i| i.warn_client()) {
            cx.logger.warn(&i.message()).await;
        }
        self.settings = Arc::new(self.peer_settings(session.settings));
        Ok(())
    }

    async fn collect_garbage(&mut self, cx: &OpContext, opts: GcOptions) -> OpResult<GcResults> {
        let settings = Arc::clone(&self.settings);
        let daemon = Arc::clone(&self.daemon);
        // Blocking: the whole run happens on one blocking thread. CAS
        // reclamation is only requested here (a `stat` per pack at most)
        // and runs after the reply, in the background (concern 79); it is
        // reported in the daemon's log and `<state>/cas/last-compaction`,
        // apart from `bytesFreed`.
        // The GC's lines (`finding garbage collector roots...`, `deleting
        // '…'`, …) and warnings reach the client as it runs, as upstream's
        // `printInfo` in the daemon's worker (concern 76).
        // Determinate's `CollectGarbage` activity (`named-activities`;
        // nothing otherwise), as its `LocalStore::collectGarbage`
        // (`det:src/libstore/gc.cc`): level Debug, `nix.gc.dry_run` at the
        // start, none for an empty `DeleteSpecific` (it returns early).
        let deleting = matches!(
            opts.action,
            ekabuild_wire::worker::GcAction::DeleteDead
                | ekabuild_wire::worker::GcAction::DeleteSpecific
        );
        let empty = matches!(&opts.paths, ekabuild_wire::daemon::GcPaths::Specific { paths, .. } if paths.is_empty());
        let gc_act = if empty {
            None
        } else {
            cx.logger
                .start_named_activity(
                    Verbosity::Debug,
                    "CollectGarbage",
                    "",
                    vec![(
                        "nix.gc.dry_run".to_owned(),
                        ekabuild_wire::daemon::Field::Int(u64::from(!deleting)),
                    )],
                    0,
                )
                .await
        };
        let progress = Arc::new(gc::LastProgress::default());
        let progress2 = Arc::clone(&progress);
        let cap = Captured::default();
        let live = log::LiveForward::start(&cap, &cx.logger);
        let cap2 = Arc::clone(&cap);
        let r = blocking(&self.daemon, move |d| {
            log::capture(&cap2, || {
                let (r, cas) = gc::collect_garbage(d, &settings, opts, Some(&progress2))?;
                if let Some(req) = cas {
                    gc::schedule_compaction(&daemon, req);
                }
                Ok(r)
            })
        })
        .await;
        live.finish().await;
        for line in log::drain(&cap) {
            log::send_line(&cx.logger, &line).await;
        }
        if let Some(act) = gc_act {
            if let Ok(res) = &r
                && let Some(fields) = gc_result_metadata(res, &progress.get(), deleting)
            {
                cx.logger.named_result(act, fields).await;
            }
            cx.logger.stop_activity(act).await;
        }
        r
    }

    async fn query_substitutable_path_info(
        &mut self,
        op: &OpContext,
        path: StorePath,
    ) -> OpResult<Option<SubstitutablePathInfo>> {
        self.with_subst(op, move |cx| {
            Ok(cx.infos([path.clone()])?.remove(&path).map(wire_info))
        })
        .await
    }

    async fn query_substitutable_path_infos(
        &mut self,
        op: &OpContext,
        paths: BTreeMap<StorePath, Option<ContentAddress>>,
    ) -> OpResult<BTreeMap<StorePath, SubstitutablePathInfo>> {
        // The content addresses only matter for caches of another store
        // dir (`?store=`).
        self.with_subst(op, move |cx| {
            Ok(cx
                .infos_ca(paths)?
                .into_iter()
                .map(|(p, i)| (p, wire_info(i)))
                .collect())
        })
        .await
    }

    async fn query_substitutable_paths(
        &mut self,
        op: &OpContext,
        paths: BTreeSet<StorePath>,
    ) -> OpResult<BTreeSet<StorePath>> {
        self.with_subst(op, move |cx| Ok(cx.substitutable_paths(paths)))
            .await
    }

    async fn query_derivation_outputs(
        &mut self,
        _: &OpContext,
        path: StorePath,
    ) -> OpResult<BTreeSet<StorePath>> {
        blocking(&self.daemon, move |d| {
            Ok(output_map(d, &path)?.into_values().flatten().collect())
        })
        .await
    }

    async fn query_derivation_output_names(
        &mut self,
        _: &OpContext,
        path: StorePath,
    ) -> OpResult<BTreeSet<String>> {
        blocking(&self.daemon, move |d| {
            Ok(output_map(d, &path)?.into_keys().collect())
        })
        .await
    }

    async fn query_all_valid_paths(&mut self, _: &OpContext) -> OpResult<BTreeSet<StorePath>> {
        blocking(&self.daemon, |d| {
            Ok(d.store
                .materialised_paths()
                .map_err(op_err)?
                .into_iter()
                .collect())
        })
        .await
    }

    async fn query_path_info(
        &mut self,
        cx: &OpContext,
        path: StorePath,
    ) -> OpResult<Option<UnkeyedValidPathInfo>> {
        let prov = cx.version.has_feature(FEATURE_PROVENANCE);
        self.eval_traffic = true;
        blocking(&self.daemon, move |d| {
            Ok(d.valid_record(&path)?.map(|r| {
                let mut info = r.info.info;
                if prov {
                    crate::provenance::fill(d, &path, &mut info);
                }
                info
            }))
        })
        .await
    }

    async fn query_path_from_hash_part(
        &mut self,
        _: &OpContext,
        hash_part: String,
    ) -> OpResult<Option<StorePath>> {
        // `LocalStore::queryPathFromHashPart` (`nix:src/libstore/local-store.cc:962`).
        if hash_part.len() != ekabuild_core::store_path::HASH_LEN {
            return Err(OpError::new("invalid hash part"));
        }
        blocking(&self.daemon, move |d| {
            let p = d
                .store
                .db()
                .read(|r| r.query_path_from_hash_part(&hash_part))
                .map_err(op_err)?;
            match p {
                Some(p) if d.is_valid(&p)? => Ok(Some(p)),
                _ => Ok(None),
            }
        })
        .await
    }

    async fn query_valid_paths(
        &mut self,
        cx: &OpContext,
        req: QueryValidPathsRequest,
    ) -> OpResult<BTreeSet<StorePath>> {
        if req.substitute {
            // `Store::substitutePaths`: substitute what can be (not
            // derivations); failures are only warnings.
            let paths: Vec<StorePath> = req.paths.iter().cloned().collect();
            let warnings = self
                .with_subst(cx, move |s| {
                    let targets = paths
                        .into_iter()
                        .filter(|p| !p.is_derivation())
                        .map(DerivedPath::Opaque)
                        .collect();
                    let missing = s.query_missing(targets)?;
                    let subs: Vec<StorePath> = missing.will_substitute.into_iter().collect();
                    Ok(s.substitute_all(&subs)
                        .into_iter()
                        .filter_map(|r| r.err().map(|(_, m)| m))
                        .collect::<Vec<_>>())
                })
                .await;
            match warnings {
                Ok(w) => {
                    for m in w {
                        cx.logger.warn(&m).await;
                    }
                }
                Err(e) => cx.logger.warn(&e.msg).await,
            }
        }
        blocking(&self.daemon, move |d| {
            let v: Vec<StorePath> = req.paths.into_iter().collect();
            d.valid_subset(&v)
        })
        .await
    }

    async fn query_valid_derivers(
        &mut self,
        _: &OpContext,
        path: StorePath,
    ) -> OpResult<BTreeSet<StorePath>> {
        blocking(&self.daemon, move |d| {
            let r: Vec<StorePath> = d
                .store
                .db()
                .read(|r| r.valid_derivers(&path))
                .map_err(op_err)?
                .into_iter()
                .collect();
            d.valid_subset(&r)
        })
        .await
    }

    async fn optimise_store(&mut self, cx: &OpContext) -> OpResult<()> {
        crate::optimise::serve(&self.daemon, &self.roots, cx).await
    }

    async fn verify_store(&mut self, cx: &OpContext, req: VerifyStoreRequest) -> OpResult<bool> {
        crate::verify::serve(&self.request_cx(), cx, req).await
    }

    async fn build_derivation(
        &mut self,
        cx: &OpContext,
        req: BuildDerivationRequest,
    ) -> OpResult<BuildResult> {
        let trusted = cx.trusted;
        let BuildDerivationRequest {
            drv_path,
            drv,
            mode,
        } = req;
        let target = blocking(&self.daemon, move |d| {
            let drv = build_ops::basic_derivation(d, &drv_path, &drv)?;
            build_ops::derivation_target(d, trusted, drv_path, drv)
        })
        .await?;
        let targets = vec![target];
        let mode = build_ops::sched_mode(mode);
        let priority = self.build_priority(build_ops::BuildOp::Derivation, &targets, mode);
        let slot = self.lease_slot().await?;
        let reserved = self
            .reservation()
            .await
            .map(|h| h.attach(build_ops::target_drvs(&targets)));
        let results = build_ops::run(
            &build_ops::RequestCx {
                priority,
                ..self.request_cx()
            },
            cx,
            targets,
            mode,
        )
        .await?;
        drop(slot);
        drop(reserved);
        self.lease_record(crate::lease::built_paths(&results), true)
            .await;
        Ok(results.into_iter().next().flatten().unwrap_or_else(|| {
            BuildResult::failure(BuildFailureStatus::MiscFailure, "the build was cancelled")
        }))
    }

    async fn add_signatures(&mut self, _: &OpContext, req: AddSignaturesRequest) -> OpResult<()> {
        blocking(&self.daemon, move |d| {
            let guard = d.path_lock(&req.path);
            guard.with(|| {
                let rec = d
                    .valid_record(&req.path)?
                    .ok_or_else(|| d.invalid_path(&req.path))?;
                let mut info = rec.info;
                info.info.sigs.extend(req.sigs);
                d.store
                    .db()
                    .register_valid_paths(vec![NewPath::new(info, rec.state)], Durability::Relaxed)
                    .map_err(op_err)
            })
        })
        .await
    }

    async fn nar_from_path(
        &mut self,
        _: &OpContext,
        path: StorePath,
        sink: &mut NarSink,
    ) -> OpResult<()> {
        let p = path.clone();
        blocking(&self.daemon, move |d| {
            if d.is_valid(&p)? {
                Ok(())
            } else {
                Err(d.invalid_path(&p))
            }
        })
        .await?;
        // A lease reads only its lease set (M6b).
        crate::lease::check_path(
            &self.daemon,
            self.peer.as_ref(),
            ekabuild_wire::worker::Op::NarFromPath,
            &path,
        )
        .await?;
        let lent = self.peer.as_ref().and_then(|p| p.lent()).cloned();
        let (tx, mut rx) = tokio::sync::mpsc::channel::<Vec<u8>>(4);
        let d = Arc::clone(&self.daemon);
        let task = tokio::task::spawn_blocking(move || {
            // From the store dir, as upstream's `LocalFSStore` accessor:
            // the store dir is authoritative, the CAS a duplicate.
            let w = BufWriter::with_capacity(256 * 1024, ChanWriter(tx));
            let real = d.store_dir_path.join(path.base_name());
            let mut w = ekabuild_nar::dump_path(&real, w).map_err(op_err)?;
            w.flush().map_err(op_err)
        });
        let mut write_err = None;
        while let Some(chunk) = rx.recv().await {
            if let Some(l) = &lent {
                l.read_bytes(chunk.len() as u64);
            }
            if let Err(e) = sink.write_all(&chunk).await {
                write_err = Some(op_err(e));
                break;
            }
        }
        drop(rx);
        let res = task
            .await
            .map_err(|e| OpError::new(format!("internal error: {e}")))?;
        match write_err {
            Some(e) => Err(e),
            None => res,
        }
    }

    async fn add_to_store_nar(
        &mut self,
        cx: &OpContext,
        req: AddToStoreNarRequest,
        payload: &mut Payload<'_>,
    ) -> OpResult<()> {
        self.eval_traffic = true;
        log::with_lines(&cx.logger, self.add_to_store_nar_inner(req, payload)).await
    }

    async fn query_missing(
        &mut self,
        op: &OpContext,
        targets: Vec<DerivedPath>,
    ) -> OpResult<MissingInfo> {
        // `Store::queryMissing` (`nix:src/libstore/misc.cc`): an
        // `actUnknown` activity around the lookups (not their parent).
        use ekabuild_wire::daemon::{ActivityType, Verbosity};
        let act = op
            .logger
            .start_activity(
                Verbosity::Debug,
                ActivityType::UNKNOWN,
                "querying info about missing paths",
                Vec::new(),
                0,
            )
            .await;
        let r = self
            .with_subst(op, move |cx| cx.query_missing(targets))
            .await;
        op.logger.stop_activity(act).await;
        r
    }

    async fn query_derivation_output_map(
        &mut self,
        _: &OpContext,
        path: StorePath,
    ) -> OpResult<BTreeMap<String, Option<StorePath>>> {
        blocking(&self.daemon, move |d| output_map(d, &path)).await
    }

    async fn register_drv_output(&mut self, _: &OpContext, r: Realisation) -> OpResult<()> {
        // `LocalStore::registerDrvOutput` (`nix:src/libstore/local-store.cc:675`).
        self.require_xp(ExperimentalFeature::CaDerivations)?;
        // Always checked, trusted or not (`daemon.cc:1040-1046`).
        let settings = Arc::clone(&self.settings);
        blocking(&self.daemon, move |d| {
            register_realisation_checked(d, &settings, r)
        })
        .await
    }

    async fn query_realisation(
        &mut self,
        _: &OpContext,
        id: DrvOutput,
    ) -> OpResult<Option<UnkeyedRealisation>> {
        blocking(&self.daemon, move |d| {
            Ok(d.store
                .db()
                .realisation(&id)
                .map_err(op_err)?
                .map(|r| r.realisation.value))
        })
        .await
    }

    async fn add_multiple_to_store(
        &mut self,
        cx: &OpContext,
        req: AddMultipleToStoreRequest,
        payload: &mut Payload<'_>,
    ) -> OpResult<()> {
        log::with_lines(
            &cx.logger,
            self.add_multiple_to_store_inner(cx, req, payload),
        )
        .await
    }

    async fn add_build_log(
        &mut self,
        _: &OpContext,
        req: AddBuildLogRequest,
        payload: &mut Payload<'_>,
    ) -> OpResult<()> {
        let log = payload
            .read_to_end_bounded(MAX_BUILD_LOG)
            .await
            .map_err(op_err)?;
        blocking(&self.daemon, move |d| {
            if !req.drv_path.is_derivation() {
                return Err(OpError::new(format!(
                    "'{}' is not a derivation",
                    d.print(&req.drv_path)
                )));
            }
            let path = build_log_path(d, &req.drv_path);
            if path.exists() {
                return Ok(());
            }
            if let Some(parent) = path.parent() {
                std::fs::create_dir_all(parent).map_err(op_err)?;
            }
            let mut tmp = path.clone().into_os_string();
            tmp.push(format!(".tmp.{}.{}", std::process::id(), d.next_spool_id()));
            let file = std::fs::File::create(&tmp).map_err(op_err)?;
            let mut enc = bzip2::write::BzEncoder::new(file, bzip2::Compression::best());
            enc.write_all(&log).map_err(op_err)?;
            enc.finish().map_err(op_err)?;
            std::fs::rename(&tmp, &path).map_err(op_err)
        })
        .await
    }

    async fn build_paths_with_results(
        &mut self,
        cx: &OpContext,
        req: BuildPathsRequest,
    ) -> OpResult<Vec<KeyedBuildResult>> {
        let targets = build_ops::path_targets(&req.paths);
        let mode = build_ops::sched_mode(req.mode);
        // Ends the window of evaluation-style traffic; never prioritised.
        let _ = self.build_priority(build_ops::BuildOp::PathsWithResults, &targets, mode);
        let slot = self.lease_slot().await?;
        let reserved = self
            .reservation()
            .await
            .map(|h| h.attach(build_ops::target_drvs(&targets)));
        let results = build_ops::run(&self.request_cx(), cx, targets, mode).await?;
        drop(slot);
        drop(reserved);
        self.lease_record(crate::lease::built_paths(&results), true)
            .await;
        // Cancelled goals are omitted (`entry-points.cc:105-115`).
        Ok(req
            .paths
            .into_iter()
            .zip(results)
            .filter_map(|(path, r)| r.map(|result| KeyedBuildResult { path, result }))
            .collect())
    }

    async fn query_active_builds(&mut self, _: &OpContext) -> OpResult<String> {
        Ok(build_ops::active_builds_json(&self.daemon))
    }

    async fn query_path_infos(
        &mut self,
        cx: &OpContext,
        paths: BTreeSet<StorePath>,
    ) -> OpResult<Vec<ValidPathInfo>> {
        let prov = cx.version.has_feature(FEATURE_PROVENANCE);
        blocking(&self.daemon, move |d| {
            let mut out = Vec::new();
            for p in paths {
                if let Some(mut r) = d.valid_record(&p)? {
                    if prov {
                        crate::provenance::fill(d, &p, &mut r.info.info);
                    }
                    out.push(r.info);
                }
            }
            Ok(out)
        })
        .await
    }
}

/// Determinate's GC progress result (`reportProgress` in
/// `det:src/libstore/gc.cc`): `nix.gc.alive_paths`, then
/// `nix.gc.deleted_paths` (the paths deleted) and `nix.gc.freed_bytes`
/// when deleting, `nix.gc.dead_paths` in a dry run. Determinate sends it
/// whenever the counters change while it runs; ekabuildd sends the final
/// counters once, and, as Determinate, nothing when they are all zero.
fn gc_result_metadata(
    res: &GcResults,
    p: &ekabuild_gc::GcProgress,
    deleting: bool,
) -> Option<Vec<(String, ekabuild_wire::daemon::Field)>> {
    use ekabuild_wire::daemon::Field;
    let dead = if deleting {
        res.paths.len() as u64
    } else {
        p.dead_paths
    };
    let freed = res.bytes_freed;
    if p.alive_paths == 0 && dead == 0 && freed == 0 {
        return None;
    }
    let mut out = vec![("nix.gc.alive_paths".to_owned(), Field::Int(p.alive_paths))];
    if deleting {
        out.push(("nix.gc.deleted_paths".to_owned(), Field::Int(dead)));
        out.push(("nix.gc.freed_bytes".to_owned(), Field::Int(freed)));
    } else {
        out.push(("nix.gc.dead_paths".to_owned(), Field::Int(dead)));
    }
    Some(out)
}

/// The wire form of what a substituter knows about a path.
fn wire_info(i: ekabuild_subst::SubstitutablePathInfo) -> SubstitutablePathInfo {
    SubstitutablePathInfo {
        deriver: i.deriver,
        references: i.references,
        download_size: i.download_size,
        nar_size: i.nar_size,
    }
}
