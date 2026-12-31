//! The daemon of a recursive build (M3c WP10): `recursive-nix` and
//! `builder-rpc-v0` sockets, served by the session code over a restricted
//! view of the store.
//!
//! Upstream: `UnixDerivationBuilderImpl::startDaemon`
//! (`nix:src/libstore/unix/build/unix-derivation-builder.cc:666-753`),
//! `RestrictedStore` and `RestrictedBuilder`
//! (`nix:src/libstore/restricted-store.cc`), and the `RecursiveFlag`
//! checks of `performOp` (`nix:src/libstore/daemon.cc:329-357`,
//! `:1081-1126`).
//!
//! [`RecursiveServer`] is the executor's
//! [`RecursiveDaemon`](ekabuild_build::recursive::RecursiveDaemon): it
//! accepts connections on the build's `.nix-socket` and serves each with a
//! [`RestrictedSession`], an untrusted [`Session`] whose operations only
//! see the build's input closure plus what the build added or built
//! through the socket ([`RestrictionContext`]). Builds requested through
//! the socket go to the daemon-wide scheduler as *nested* requests, which
//! are admitted without waiting for a slot (the requesting build holds
//! one); upstream runs them in a fresh `Worker` with its own `max-jobs`.

use std::collections::{BTreeMap, BTreeSet};
use std::os::unix::net::UnixListener as StdUnixListener;
use std::sync::{Arc, Weak};

use ekabuild_build::recursive::{
    RecursiveDaemon, RecursiveHandle, RecursiveMode, RestrictionContext, path_part,
};
use ekabuild_build::register::PathRefScanner;
use ekabuild_core::{
    BuildOutcome, BuildResult, DerivedPath, DrvOutput, KeyedBuildResult, Realisation,
    SingleDerivedPath, StorePath, UnkeyedRealisation, UnkeyedValidPathInfo, ValidPathInfo,
};
use ekabuild_sched::{BuildMode, Target};
use ekabuild_wire::daemon::{
    AddMultipleToStoreReader, AddMultipleToStoreRequest, AddSignaturesRequest,
    AddTextToStoreRequest, AddToStoreNarRequest, AddToStoreRequest, AddToStoreScanningRequest,
    BuildDerivationRequest, BuildPathsRequest, ClientSettings, GcOptions, GcResults, MissingInfo,
    NarSink, OpContext, OpError, OpHandler, OpResult, Payload, QueryValidPathsRequest, Recursion,
    Roots, ServeError, ServerConfig, ServerConnection, SubmitOutputRequest, SubstitutablePathInfo,
    VerifyStoreRequest, magenta, serve_connection,
};
use ekabuild_wire::worker::BuildMode as WireMode;
use tokio::net::UnixListener;
use tokio::sync::oneshot;
use tokio::task::JoinSet;

use crate::build_ops;
use crate::cli::NIX_VERSION;
use crate::session::Session;
use crate::state::{Daemon, op_err};

/// Serves recursive builds' sockets for the executor.
pub(crate) struct RecursiveServer {
    daemon: Weak<Daemon>,
}

impl RecursiveServer {
    pub(crate) fn new(daemon: &Arc<Daemon>) -> Self {
        Self {
            daemon: Arc::downgrade(daemon),
        }
    }
}

/// Aborts a task when dropped.
struct AbortOnDrop(tokio::task::AbortHandle);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

impl RecursiveDaemon for RecursiveServer {
    fn start(
        &self,
        listener: StdUnixListener,
        ctx: Arc<RestrictionContext>,
    ) -> Result<RecursiveHandle, String> {
        let daemon = self
            .daemon
            .upgrade()
            .ok_or_else(|| "the daemon is shutting down".to_owned())?;
        listener.set_nonblocking(true).map_err(|e| e.to_string())?;
        let listener = UnixListener::from_std(listener).map_err(|e| e.to_string())?;
        let (stop_tx, stop_rx) = oneshot::channel::<()>();
        let task = tokio::spawn(accept_loop(listener, daemon, ctx, stop_rx));
        let guard = AbortOnDrop(task.abort_handle());
        Ok(RecursiveHandle::new(move || {
            let _ = stop_tx.send(());
            Box::pin(async move {
                let _guard = guard;
                let _ = task.await;
            })
        }))
    }
}

/// `daemonThread`: accept until stopped, then wait for the connections
/// (`stopDaemon` joins the worker threads). Aborting the task drops the
/// connections.
async fn accept_loop(
    listener: UnixListener,
    daemon: Arc<Daemon>,
    ctx: Arc<RestrictionContext>,
    mut stop: oneshot::Receiver<()>,
) {
    let mut conns = JoinSet::new();
    loop {
        tokio::select! {
            _ = &mut stop => break,
            r = listener.accept() => match r {
                Ok((stream, _)) => {
                    tracing::debug!("received daemon connection");
                    let (d, c) = (Arc::clone(&daemon), Arc::clone(&ctx));
                    conns.spawn(async move {
                        if let Err(e) = serve_one(stream, d, c).await {
                            tracing::debug!("recursive daemon connection: {e}");
                        }
                    });
                }
                Err(e) => {
                    tracing::warn!("accepting a recursive Nix connection: {e}");
                    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                }
            },
            Some(_) = conns.join_next(), if !conns.is_empty() => {}
        }
    }
    drop(listener);
    while conns.join_next().await.is_some() {}
}

async fn serve_one(
    stream: tokio::net::UnixStream,
    daemon: Arc<Daemon>,
    ctx: Arc<RestrictionContext>,
) -> Result<(), ServeError> {
    let recursion = match ctx.mode {
        RecursiveMode::Recursive => Recursion::Recursive,
        RecursiveMode::Submitted => Recursion::Submitted,
    };
    let mut config = ServerConfig::recursive(recursion);
    config.store_dir = daemon.store_dir().clone();
    config.daemon_nix_version = NIX_VERSION.to_owned();
    config.dynamic_derivations = build_ops::xp_of(&daemon.settings).dynamic_derivations;
    let (r, w) = stream.into_split();
    let conn = match ServerConnection::handshake(r, w, config).await {
        Ok(c) => c,
        Err(ServeError::Wire(_)) => return Ok(()),
        Err(e) => return Err(e),
    };
    let mut session = RestrictedSession::new(daemon, ctx);
    match serve_connection(conn, &mut session).await {
        Ok(()) | Err(ServeError::Fatal(_) | ServeError::InputStream(_)) => Ok(()),
        Err(e) => Err(e),
    }
}

/// `RestrictedStore` + `RestrictedBuilder` over a session: the operations
/// of one connection to a recursive build's socket.
pub(crate) struct RestrictedSession {
    inner: Session,
    ctx: Arc<RestrictionContext>,
}

impl std::fmt::Debug for RestrictedSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RestrictedSession")
            .field("ctx", &self.ctx)
            .finish_non_exhaustive()
    }
}

/// `info` with the impure fields removed (`queryPathInfoUncached`).
fn censor(mut info: UnkeyedValidPathInfo) -> UnkeyedValidPathInfo {
    info.deriver = None;
    info.registration_time = 0;
    info.ultimate = false;
    info.sigs.clear();
    info
}

/// An `InvalidPath`-style error about `p` (`... '%s' ...` with the path
/// highlighted).
fn invalid(prefix: &str, p: &str, suffix: &str) -> OpError {
    OpError::new(format!("{prefix} '{}'{suffix}", magenta(p)))
}

impl RestrictedSession {
    pub(crate) fn new(daemon: Arc<Daemon>, ctx: Arc<RestrictionContext>) -> Self {
        Self {
            inner: Session::new(daemon),
            ctx,
        }
    }

    fn daemon(&self) -> &Arc<Daemon> {
        self.inner.daemon()
    }

    fn print(&self, p: &StorePath) -> String {
        self.daemon().print(p)
    }

    /// `addDependency`. In the namespace sandbox this waits for the
    /// helper to bind the path into the chroot (a blocking round trip over
    /// its control channel, served by tasks of this runtime), so the
    /// worker thread is handed over first.
    fn add_dependency(&self, p: &StorePath) -> OpResult<()> {
        let call = || self.ctx.add_dependency(p).map_err(OpError::new);
        match tokio::runtime::Handle::try_current().map(|h| h.runtime_flavor()) {
            Ok(tokio::runtime::RuntimeFlavor::MultiThread) => tokio::task::block_in_place(call),
            _ => call(),
        }
    }

    /// `RestrictedBuilder::buildPathsWithResults`
    /// (`restricted-store.cc:298-343`): only normal builds of allowed
    /// paths; what was built becomes a dependency of the build.
    async fn build(
        &mut self,
        cx: &OpContext,
        paths: &[DerivedPath],
        mode: WireMode,
    ) -> OpResult<Vec<Option<BuildResult>>> {
        if mode != WireMode::Normal {
            return Err(OpError::new("unsupported build mode"));
        }
        let sd = self.daemon().store_dir().clone();
        for p in paths {
            let part = match p {
                DerivedPath::Opaque(p) => p,
                DerivedPath::Built { drv_path, .. } => path_part(drv_path),
            };
            if !self.ctx.is_allowed(part) {
                return Err(invalid(
                    "cannot build",
                    &p.render_with(&sd),
                    " in recursive Nix because path is unknown",
                ));
            }
        }
        let targets: Vec<Target> = paths.iter().cloned().map(Target::Path).collect();
        let results = build_ops::run(
            &self.inner.nested_request_cx(),
            cx,
            targets,
            BuildMode::Normal,
        )
        .await?;
        let mut new_paths = Vec::new();
        let mut new_outputs = Vec::new();
        for (p, r) in paths.iter().zip(&results) {
            let (
                DerivedPath::Built { drv_path, .. },
                Some(BuildResult {
                    outcome: BuildOutcome::Success(s),
                    ..
                }),
            ) = (p, r)
            else {
                continue;
            };
            let drv = resolve_derived_path(self.daemon(), drv_path)?;
            for (name, out) in &s.built_outputs {
                new_paths.push(out.out_path.clone());
                if let Some(drv) = &drv {
                    new_outputs.push(DrvOutput {
                        drv_path: drv.clone(),
                        output_name: name.clone(),
                    });
                }
            }
        }
        let d = Arc::clone(self.daemon());
        let closure = tokio::task::spawn_blocking(move || closure(&d, new_paths))
            .await
            .map_err(|e| OpError::new(format!("internal error: {e}")))??;
        for p in &closure {
            self.add_dependency(p)?;
        }
        for id in new_outputs {
            self.ctx.add_drv_output(id);
        }
        Ok(results)
    }
}

/// `resolveDerivedPath` for the derivation part of a build target: the
/// `.drv` path, following realisations for a dynamic one.
fn resolve_derived_path(d: &Daemon, p: &SingleDerivedPath) -> OpResult<Option<StorePath>> {
    match p {
        SingleDerivedPath::Opaque(p) => Ok(Some(p.clone())),
        SingleDerivedPath::Built { drv_path, output } => {
            let Some(drv) = resolve_derived_path(d, drv_path)? else {
                return Ok(None);
            };
            Ok(d.store
                .db()
                .realisation(&DrvOutput {
                    drv_path: drv,
                    output_name: output.clone(),
                })
                .map_err(op_err)?
                .map(|r| r.realisation.value.out_path))
        }
    }
}

/// `computeFSClosure` over valid paths.
fn closure(d: &Daemon, paths: Vec<StorePath>) -> OpResult<BTreeSet<StorePath>> {
    let mut out = BTreeSet::new();
    let mut todo = paths;
    while let Some(p) = todo.pop() {
        if !out.insert(p.clone()) {
            continue;
        }
        let rec = d.valid_record(&p)?.ok_or_else(|| d.invalid_path(&p))?;
        todo.extend(
            rec.info
                .info
                .references
                .into_iter()
                .filter(|r| !out.contains(r)),
        );
    }
    Ok(out)
}

impl OpHandler for RestrictedSession {
    async fn is_valid_path(&mut self, cx: &OpContext, path: StorePath) -> OpResult<bool> {
        if !self.ctx.is_allowed(&path) {
            return Ok(false);
        }
        self.inner.is_valid_path(cx, path).await
    }

    async fn query_referrers(
        &mut self,
        _: &OpContext,
        _: StorePath,
    ) -> OpResult<BTreeSet<StorePath>> {
        Ok(BTreeSet::new())
    }

    async fn add_to_store(
        &mut self,
        cx: &OpContext,
        req: AddToStoreRequest,
        payload: &mut Payload<'_>,
    ) -> OpResult<ValidPathInfo> {
        let info = self.inner.add_to_store(cx, req, payload).await?;
        self.add_dependency(&info.path)?;
        Ok(info)
    }

    async fn add_text_to_store(
        &mut self,
        cx: &OpContext,
        req: AddTextToStoreRequest,
    ) -> OpResult<StorePath> {
        let p = self.inner.add_text_to_store(cx, req).await?;
        self.add_dependency(&p)?;
        Ok(p)
    }

    async fn build_paths(&mut self, cx: &OpContext, req: BuildPathsRequest) -> OpResult<()> {
        let results = self.build(cx, &req.paths, req.mode).await?;
        let targets: Vec<Target> = req.paths.iter().cloned().map(Target::Path).collect();
        // `buildPaths` → `tryThrowBuildError` for each result.
        for r in results.iter().flatten() {
            if let BuildOutcome::Failure(f) = &r.outcome {
                return Err(OpError::new(f.msg.clone()));
            }
        }
        if results.iter().any(Option::is_none) {
            let e =
                ekabuild_sched::build_paths_error(self.daemon().store_dir(), &targets, &results)
                    .err()
                    .map_or_else(|| "the build was cancelled".to_owned(), |e| e.msg);
            return Err(OpError::new(e));
        }
        Ok(())
    }

    async fn ensure_path(&mut self, _: &OpContext, path: StorePath) -> OpResult<()> {
        if !self.ctx.is_allowed(&path) {
            return Err(invalid(
                "cannot substitute unknown path",
                &self.print(&path),
                " in recursive Nix",
            ));
        }
        // Nothing to be done: the path must already be valid.
        Ok(())
    }

    async fn add_temp_root(&mut self, _: &OpContext, _: StorePath) -> OpResult<()> {
        Ok(())
    }

    async fn add_temp_roots(&mut self, _: &OpContext, _: BTreeSet<StorePath>) -> OpResult<()> {
        Ok(())
    }

    async fn add_indirect_root(&mut self, _: &OpContext, _: String) -> OpResult<()> {
        Ok(())
    }

    async fn find_roots(&mut self, _: &OpContext) -> OpResult<Roots> {
        Ok(Roots::new())
    }

    async fn query_deriver(&mut self, _: &OpContext, _: StorePath) -> OpResult<Option<StorePath>> {
        // Censored by `queryPathInfo`.
        Ok(None)
    }

    async fn set_options(&mut self, cx: &OpContext, s: ClientSettings) -> OpResult<()> {
        self.inner.set_options(cx, s).await
    }

    async fn collect_garbage(&mut self, _: &OpContext, _: GcOptions) -> OpResult<GcResults> {
        Ok(GcResults::default())
    }

    async fn query_substitutable_path_info(
        &mut self,
        _: &OpContext,
        _: StorePath,
    ) -> OpResult<Option<SubstitutablePathInfo>> {
        Ok(None)
    }

    async fn query_substitutable_path_infos(
        &mut self,
        _: &OpContext,
        _: BTreeMap<StorePath, Option<ekabuild_core::ContentAddress>>,
    ) -> OpResult<BTreeMap<StorePath, SubstitutablePathInfo>> {
        Ok(BTreeMap::new())
    }

    async fn query_substitutable_paths(
        &mut self,
        _: &OpContext,
        _: BTreeSet<StorePath>,
    ) -> OpResult<BTreeSet<StorePath>> {
        Ok(BTreeSet::new())
    }

    async fn query_derivation_outputs(
        &mut self,
        cx: &OpContext,
        path: StorePath,
    ) -> OpResult<BTreeSet<StorePath>> {
        Ok(self
            .query_derivation_output_map(cx, path)
            .await?
            .into_values()
            .flatten()
            .collect())
    }

    async fn query_all_valid_paths(&mut self, _: &OpContext) -> OpResult<BTreeSet<StorePath>> {
        Ok(self.ctx.all_paths())
    }

    async fn query_path_info(
        &mut self,
        cx: &OpContext,
        path: StorePath,
    ) -> OpResult<Option<UnkeyedValidPathInfo>> {
        if !self.ctx.is_allowed(&path) {
            return Ok(None);
        }
        Ok(self.inner.query_path_info(cx, path).await?.map(censor))
    }

    async fn query_derivation_output_names(
        &mut self,
        cx: &OpContext,
        path: StorePath,
    ) -> OpResult<BTreeSet<String>> {
        Ok(self
            .query_derivation_output_map(cx, path)
            .await?
            .into_keys()
            .collect())
    }

    async fn query_path_from_hash_part(
        &mut self,
        _: &OpContext,
        _: String,
    ) -> OpResult<Option<StorePath>> {
        Err(OpError::new("queryPathFromHashPart"))
    }

    async fn query_valid_paths(
        &mut self,
        cx: &OpContext,
        req: QueryValidPathsRequest,
    ) -> OpResult<BTreeSet<StorePath>> {
        let paths: BTreeSet<StorePath> = req
            .paths
            .into_iter()
            .filter(|p| self.ctx.is_allowed(p))
            .collect();
        self.inner
            .query_valid_paths(
                cx,
                QueryValidPathsRequest {
                    paths,
                    substitute: false,
                },
            )
            .await
    }

    async fn query_valid_derivers(
        &mut self,
        _: &OpContext,
        _: StorePath,
    ) -> OpResult<BTreeSet<StorePath>> {
        Ok(BTreeSet::new())
    }

    async fn optimise_store(&mut self, _: &OpContext) -> OpResult<()> {
        Ok(())
    }

    async fn verify_store(&mut self, _: &OpContext, _: VerifyStoreRequest) -> OpResult<bool> {
        Err(OpError::new("verifyStore"))
    }

    async fn build_derivation(
        &mut self,
        _: &OpContext,
        _: BuildDerivationRequest,
    ) -> OpResult<BuildResult> {
        Err(OpError::new("buildDerivation"))
    }

    async fn add_signatures(&mut self, _: &OpContext, _: AddSignaturesRequest) -> OpResult<()> {
        Err(OpError::new(format!(
            "operation '{}' is not supported by store '{}'",
            magenta("addSignatures"),
            magenta("restricted")
        )))
    }

    async fn nar_from_path(
        &mut self,
        cx: &OpContext,
        path: StorePath,
        sink: &mut NarSink,
    ) -> OpResult<()> {
        if !self.ctx.is_allowed(&path) {
            return Err(invalid(
                "cannot dump unknown path",
                &self.print(&path),
                " in recursive Nix",
            ));
        }
        self.inner.nar_from_path(cx, path, sink).await
    }

    async fn add_to_store_nar(
        &mut self,
        cx: &OpContext,
        req: AddToStoreNarRequest,
        payload: &mut Payload<'_>,
    ) -> OpResult<()> {
        let path = req.info.path.clone();
        self.inner.add_to_store_nar(cx, req, payload).await?;
        self.add_dependency(&path)
    }

    async fn query_missing(
        &mut self,
        cx: &OpContext,
        targets: Vec<DerivedPath>,
    ) -> OpResult<MissingInfo> {
        let mut allowed = Vec::new();
        let mut unknown = BTreeSet::new();
        for t in targets {
            let part = match &t {
                DerivedPath::Opaque(p) => p.clone(),
                DerivedPath::Built { drv_path, .. } => path_part(drv_path).clone(),
            };
            if self.ctx.is_allowed(&part) {
                allowed.push(t);
            } else {
                unknown.insert(part);
            }
        }
        let mut res = self.inner.query_missing(cx, allowed).await?;
        res.unknown.extend(unknown);
        Ok(res)
    }

    async fn query_derivation_output_map(
        &mut self,
        cx: &OpContext,
        path: StorePath,
    ) -> OpResult<BTreeMap<String, Option<StorePath>>> {
        if !self.ctx.is_allowed(&path) {
            return Err(invalid(
                "cannot query output map for unknown path",
                &self.print(&path),
                " in recursive Nix",
            ));
        }
        self.inner.query_derivation_output_map(cx, path).await
    }

    async fn register_drv_output(&mut self, _: &OpContext, _: Realisation) -> OpResult<()> {
        Err(OpError::new("registerDrvOutput"))
    }

    async fn query_realisation(
        &mut self,
        cx: &OpContext,
        id: DrvOutput,
    ) -> OpResult<Option<UnkeyedRealisation>> {
        if !self.ctx.is_allowed_output(&id) {
            return Ok(None);
        }
        self.inner.query_realisation(cx, id).await
    }

    async fn add_multiple_to_store(
        &mut self,
        cx: &OpContext,
        req: AddMultipleToStoreRequest,
        payload: &mut Payload<'_>,
    ) -> OpResult<()> {
        let limits = ekabuild_wire::aio::ReadLimits {
            max_string: cx.wire.max_string_len,
            max_total: 256 << 20,
        };
        let mut reader = AddMultipleToStoreReader::new(payload, cx.store_dir().clone(), limits);
        while let Some(info) = reader.next().await.map_err(op_err)? {
            let path = info.path.clone();
            self.inner
                .add_one_nar(info, !req.dont_check_sigs, &mut reader.nar())
                .await?;
            self.add_dependency(&path)?;
        }
        Ok(())
    }

    async fn build_paths_with_results(
        &mut self,
        cx: &OpContext,
        req: BuildPathsRequest,
    ) -> OpResult<Vec<KeyedBuildResult>> {
        let results = self.build(cx, &req.paths, req.mode).await?;
        Ok(req
            .paths
            .into_iter()
            .zip(results)
            .filter_map(|(path, r)| r.map(|result| KeyedBuildResult { path, result }))
            .collect())
    }

    async fn query_path_infos(
        &mut self,
        cx: &OpContext,
        paths: BTreeSet<StorePath>,
    ) -> OpResult<Vec<ValidPathInfo>> {
        let paths = paths
            .into_iter()
            .filter(|p| self.ctx.is_allowed(p))
            .collect();
        Ok(self
            .inner
            .query_path_infos(cx, paths)
            .await?
            .into_iter()
            .map(|i| ValidPathInfo {
                path: i.path,
                info: censor(i.info),
            })
            .collect())
    }

    async fn submit_output(&mut self, _: &OpContext, req: SubmitOutputRequest) -> OpResult<()> {
        self.ctx
            .submit_output(&req.path, &req.output)
            .map_err(OpError::new)
    }

    /// `RestrictedStore::addToStoreScanning` (`restricted-store.cc:270-281`):
    /// add the dump with the references found in it among the paths the
    /// build may use (`queryAllValidPaths`).
    async fn add_to_store_scanning(
        &mut self,
        cx: &OpContext,
        req: AddToStoreScanningRequest,
        payload: &mut Payload<'_>,
    ) -> OpResult<ValidPathInfo> {
        let d = Arc::clone(self.daemon());
        let (file, _) = crate::add::spool(payload, &d.tmp_dir, d.next_spool_id())
            .await
            .map_err(op_err)?;
        let candidates = self.ctx.all_paths();
        let (file, references) = tokio::task::spawn_blocking(move || {
            use std::io::{Read, Seek, SeekFrom};
            let mut file = file;
            let mut scanner = PathRefScanner::from_paths(&candidates);
            let mut buf = vec![0u8; 256 * 1024];
            loop {
                let n = file.read(&mut buf)?;
                if n == 0 {
                    break;
                }
                ekabuild_nar::NarTap::tap(&mut scanner, &buf[..n]);
            }
            file.seek(SeekFrom::Start(0))?;
            Ok::<_, std::io::Error>((file, scanner.result_paths()))
        })
        .await
        .map_err(|e| OpError::new(format!("internal error: {e}")))?
        .map_err(op_err)?;
        let mut spooled = match file {
            crate::add::Spooled::Mem(c) => Payload::from_reader(c),
            crate::add::Spooled::File(f) => Payload::from_reader(tokio::fs::File::from_std(f)),
        };
        let info = self
            .inner
            .add_to_store(
                cx,
                AddToStoreRequest {
                    name: req.name,
                    method: req.method,
                    hash_algo: req.hash_algo,
                    references,
                    repair: false,
                    dump: req.dump,
                    provenance: None,
                },
                &mut spooled,
            )
            .await?;
        self.add_dependency(&info.path)?;
        // The restricted store's `queryPathInfo`: censored.
        Ok(ValidPathInfo {
            path: info.path,
            info: censor(info.info),
        })
    }
}
