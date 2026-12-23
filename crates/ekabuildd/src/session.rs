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
use ekabuild_core::build_result::BuildOutcome;
use ekabuild_core::content_address::ContentAddressMethod;
use ekabuild_core::{
    BuildFailureStatus, BuildResult, BuildSuccessStatus, ContentAddress, DerivedPath, DrvOutput,
    KeyedBuildResult, Realisation, StorePath, UnkeyedRealisation, UnkeyedValidPathInfo,
    ValidPathInfo,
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
use ekabuild_wire::worker::BuildMode;
use tokio::io::AsyncWriteExt;

use crate::add::{self, Dump};
use crate::drv;
use crate::gc;
use crate::keys::{self, PublicKeys};
use crate::log::{self, Captured};
use crate::state::{Daemon, op_err};
use crate::subst::{SubstCx, build_result};

/// The stub failure of every build (M3).
pub(crate) const BUILD_STUB: &str = "building is not implemented yet (M3)";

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
}

async fn blocking<T, F>(daemon: &Arc<Daemon>, f: F) -> OpResult<T>
where
    T: Send + 'static,
    F: FnOnce(&Daemon) -> OpResult<T> + Send + 'static,
{
    let d = Arc::clone(daemon);
    tokio::task::spawn_blocking(move || f(&d))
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

fn build_log_path(d: &Daemon, drv: &StorePath) -> std::path::PathBuf {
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
            settings,
        }
    }

    fn keys(&self) -> PublicKeys {
        PublicKeys::parse(&self.settings.trusted_public_keys)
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

    /// Sends what `cx` captured to the client.
    async fn forward_log(cx: &OpContext, s: &SubstCx) {
        for (level, msg) in log::drain(&s.log) {
            if level == tracing::Level::ERROR {
                cx.logger.log_error_info(Verbosity::Error, &msg).await;
            } else {
                cx.logger.warn(&msg).await;
            }
        }
    }

    /// Runs `f` with the substitution context on a blocking thread.
    async fn with_subst<T: Send + 'static>(
        &self,
        cx: &OpContext,
        f: impl FnOnce(&SubstCx) -> OpResult<T> + Send + 'static,
    ) -> OpResult<T> {
        let s = self.subst();
        let s2 = s.clone();
        let r = tokio::task::spawn_blocking(move || f(&s2))
            .await
            .map_err(|e| OpError::new(format!("internal error: {e}")));
        Self::forward_log(cx, &s).await;
        r?
    }

    /// Temp-roots `paths` in this session (blocking while the GC deletes
    /// one of them).
    async fn temp_root(&self, paths: Vec<StorePath>) -> OpResult<()> {
        let roots = Arc::clone(&self.roots);
        blocking(&self.daemon, move |_| {
            roots.add_all(&paths);
            Ok(())
        })
        .await
    }

    async fn spool(
        &self,
        r: &mut (impl tokio::io::AsyncRead + Unpin + ?Sized),
    ) -> OpResult<(std::fs::File, u64)> {
        let id = self.daemon.next_spool_id();
        add::spool(r, &self.daemon.tmp_dir, id)
            .await
            .map_err(op_err)
    }

    /// `addToStore(info, nar, repair, checkSigs)` for one path, streaming
    /// the NAR from `nar`.
    async fn add_one_nar<R>(
        &self,
        info: ValidPathInfo,
        check_sigs: bool,
        nar: &mut R,
    ) -> OpResult<()>
    where
        R: tokio::io::AsyncRead + Unpin + ?Sized,
    {
        if check_sigs
            && self.settings.require_sigs
            && !keys::path_info_is_trusted(self.daemon.store_dir(), &self.keys(), &info)
        {
            return Err(OpError::new(format!(
                "cannot add path '{}' because it lacks a signature by a trusted key",
                self.daemon.print(&info.path)
            )));
        }
        let d = Arc::clone(&self.daemon);
        let roots = Arc::clone(&self.roots);
        add::with_stream(nar, move |r| add::add_nar_with_info(&d, &roots, info, r)).await
    }

    /// `BuildPaths`/`BuildPathsWithResults` without building: every target
    /// is realised (substituted if needed) concurrently.
    async fn realise_all(
        &self,
        op: &OpContext,
        targets: Vec<DerivedPath>,
        mode: BuildMode,
    ) -> OpResult<Vec<(DerivedPath, BuildResult)>> {
        if mode == BuildMode::Check {
            return Ok(targets
                .into_iter()
                .map(|t| {
                    (
                        t,
                        BuildResult::failure(BuildFailureStatus::MiscFailure, BUILD_STUB),
                    )
                })
                .collect());
        }
        let cx = self.subst();
        let tasks: Vec<_> = targets
            .into_iter()
            .map(|t| {
                let cx = cx.clone();
                tokio::task::spawn_blocking(move || {
                    let r = cx.realise(&t)?;
                    Ok::<_, OpError>((t, build_result(r.0, r.1)))
                })
            })
            .collect();
        let mut out = Vec::new();
        let mut err = None;
        for t in tasks {
            match t.await {
                Ok(Ok(r)) => out.push(r),
                Ok(Err(e)) => {
                    err.get_or_insert(e);
                }
                Err(e) => {
                    err.get_or_insert(OpError::new(format!("internal error: {e}")));
                }
            }
        }
        Self::forward_log(op, &cx).await;
        match err {
            Some(e) => Err(e),
            None => Ok(out),
        }
    }
}

impl OpHandler for Session {
    async fn is_valid_path(&mut self, _: &OpContext, path: StorePath) -> OpResult<bool> {
        blocking(&self.daemon, move |d| d.is_valid(&path)).await
    }

    async fn query_referrers(
        &mut self,
        _: &OpContext,
        path: StorePath,
    ) -> OpResult<BTreeSet<StorePath>> {
        blocking(&self.daemon, move |d| {
            let r: Vec<StorePath> = d
                .store
                .db()
                .referrers(&path)
                .map_err(op_err)?
                .into_iter()
                .collect();
            d.valid_subset(&r)
        })
        .await
    }

    async fn add_to_store(
        &mut self,
        _: &OpContext,
        req: AddToStoreRequest,
        payload: &mut Payload<'_>,
    ) -> OpResult<ValidPathInfo> {
        let d = Arc::clone(&self.daemon);
        let roots = Arc::clone(&self.roots);
        let AddToStoreRequest {
            name,
            method,
            hash_algo,
            references,
            dump,
            ..
        } = req;
        let flat = matches!(
            method,
            ContentAddressMethod::Flat | ContentAddressMethod::Text
        );
        match (dump == DumpFormat::Nar, flat) {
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
        }
    }

    async fn add_text_to_store(
        &mut self,
        _: &OpContext,
        req: AddTextToStoreRequest,
    ) -> OpResult<StorePath> {
        let roots = Arc::clone(&self.roots);
        blocking(&self.daemon, move |d| {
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
            )?
            .path)
        })
        .await
    }

    async fn build_paths(&mut self, cx: &OpContext, req: BuildPathsRequest) -> OpResult<()> {
        let results = self.realise_all(cx, req.paths, req.mode).await?;
        // `Worker::buildPaths`: one failure is reported as itself; with
        // several, each is logged and the error is "build of … failed".
        let mut failed = Vec::new();
        let mut msgs = Vec::new();
        for (t, r) in &results {
            if let BuildOutcome::Failure(f) = &r.outcome {
                failed.push(format!("'{}'", t.render_with(self.daemon.store_dir())));
                msgs.push(f.msg.clone());
            }
        }
        match failed.len() {
            0 => Ok(()),
            1 => Err(OpError::new(msgs.remove(0))),
            _ => {
                for m in msgs.iter().skip(1).chain(msgs.first()) {
                    cx.logger.log_error_info(Verbosity::Error, m).await;
                }
                Err(OpError::new(format!(
                    "build of {} failed",
                    failed.join(", ")
                )))
            }
        }
    }

    async fn ensure_path(&mut self, op: &OpContext, path: StorePath) -> OpResult<()> {
        self.with_subst(op, move |cx| {
            cx.substitute(&path)
                .map(|_| ())
                .map_err(|(_, msg)| OpError::new(msg))
        })
        .await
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
        blocking(&self.daemon, move |d| gc::find_roots(d, &settings, censor)).await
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
        let session = apply_client_options(&self.daemon.settings, &opts, cx.trusted);
        for i in session.ignored.iter().filter(|i| i.warn_client()) {
            cx.logger.warn(&i.message()).await;
        }
        self.settings = Arc::new(session.settings);
        Ok(())
    }

    async fn collect_garbage(&mut self, _: &OpContext, opts: GcOptions) -> OpResult<GcResults> {
        let settings = Arc::clone(&self.settings);
        // Blocking: the whole run happens on one blocking thread.
        blocking(&self.daemon, move |d| {
            gc::collect_garbage(d, &settings, opts)
        })
        .await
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
        // dir, which are not supported (docs/concerns.md).
        self.with_subst(op, move |cx| {
            Ok(cx
                .infos(paths.into_keys())?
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
        _: &OpContext,
        path: StorePath,
    ) -> OpResult<Option<UnkeyedValidPathInfo>> {
        blocking(&self.daemon, move |d| {
            Ok(d.valid_record(&path)?.map(|r| r.info.info))
        })
        .await
    }

    async fn query_path_from_hash_part(
        &mut self,
        _: &OpContext,
        hash_part: String,
    ) -> OpResult<Option<StorePath>> {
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

    async fn optimise_store(&mut self, _: &OpContext) -> OpResult<()> {
        // Deduplication happens at ingest (the CAS).
        Ok(())
    }

    async fn verify_store(&mut self, cx: &OpContext, req: VerifyStoreRequest) -> OpResult<bool> {
        if req.repair {
            return Err(OpError::new(
                "repairing the store is not implemented yet (M2b)",
            ));
        }
        let check = req.check_contents;
        let (errors, msgs) = blocking(&self.daemon, move |d| {
            let mut msgs = Vec::new();
            for p in d.store.materialised_paths().map_err(op_err)? {
                let Some(rec) = d.store.path_record(&p).map_err(op_err)? else {
                    continue;
                };
                let fs = d.store_dir_path.join(p.base_name());
                if std::fs::symlink_metadata(&fs).is_err() {
                    msgs.push(format!(
                        "path '{}' disappeared, but it is still valid",
                        d.print(&p)
                    ));
                    continue;
                }
                if check {
                    match ekabuild_store::dump_digest(&fs) {
                        Ok(got) if got.hash == rec.info.info.nar_hash => {}
                        Ok(got) => msgs.push(format!(
                            "path '{}' was modified! expected hash '{}', got '{}'",
                            d.print(&p),
                            rec.info
                                .info
                                .nar_hash
                                .to_string_as(ekabuild_core::HashFormat::Nix32, true),
                            got.hash
                                .to_string_as(ekabuild_core::HashFormat::Nix32, true)
                        )),
                        Err(e) => msgs.push(format!("checking '{}': {e}", d.print(&p))),
                    }
                }
            }
            Ok((!msgs.is_empty(), msgs))
        })
        .await?;
        for m in msgs {
            cx.logger.log_error_info(Verbosity::Error, &m).await;
        }
        Ok(errors)
    }

    async fn build_derivation(
        &mut self,
        cx: &OpContext,
        req: BuildDerivationRequest,
    ) -> OpResult<BuildResult> {
        // Input-addressed: a path, no hash algorithm.
        let input_addressed = req
            .drv
            .outputs
            .values()
            .any(|o| o.hash_algo.is_empty() && !o.path.is_empty())
            || req.drv.outputs.values().all(|o| o.hash_algo.is_empty());
        if !cx.trusted && input_addressed {
            return Err(OpError::new(
                "you are not privileged to build input-addressed derivations",
            ));
        }
        let fail = BuildResult::failure(BuildFailureStatus::MiscFailure, BUILD_STUB);
        blocking(&self.daemon, move |d| {
            if req.mode == BuildMode::Check {
                return Ok(fail);
            }
            let mut built = BTreeMap::new();
            for (name, o) in &req.drv.outputs {
                let Ok(p) = d.store_dir().parse_path(&o.path) else {
                    return Ok(fail);
                };
                if !d.is_valid(&p)? {
                    return Ok(fail);
                }
                built.insert(name.clone(), UnkeyedRealisation::new(p));
            }
            let mut res = BuildResult::success(BuildSuccessStatus::AlreadyValid);
            if let BuildOutcome::Success(s) = &mut res.outcome {
                s.built_outputs = built;
            }
            Ok(res)
        })
        .await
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
        let (tx, mut rx) = tokio::sync::mpsc::channel::<Vec<u8>>(4);
        let d = Arc::clone(&self.daemon);
        let task = tokio::task::spawn_blocking(move || {
            let w = BufWriter::with_capacity(256 * 1024, ChanWriter(tx));
            let mut w = d.store.write_nar(&path, w).map_err(op_err)?;
            w.flush().map_err(op_err)
        });
        let mut write_err = None;
        while let Some(chunk) = rx.recv().await {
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
        _: &OpContext,
        req: AddToStoreNarRequest,
        payload: &mut Payload<'_>,
    ) -> OpResult<()> {
        self.add_one_nar(req.info, !req.dont_check_sigs, payload)
            .await
    }

    async fn query_missing(
        &mut self,
        op: &OpContext,
        targets: Vec<DerivedPath>,
    ) -> OpResult<MissingInfo> {
        self.with_subst(op, move |cx| cx.query_missing(targets))
            .await
    }

    async fn query_derivation_output_map(
        &mut self,
        _: &OpContext,
        path: StorePath,
    ) -> OpResult<BTreeMap<String, Option<StorePath>>> {
        blocking(&self.daemon, move |d| output_map(d, &path)).await
    }

    async fn register_drv_output(&mut self, _: &OpContext, r: Realisation) -> OpResult<()> {
        // Always checked, trusted or not (`daemon.cc:1040-1046`).
        if self.settings.require_sigs
            && !keys::realisation_is_trusted(&self.keys(), &r.id, &r.value)
        {
            return Err(OpError::new(format!(
                "cannot register realisation '{}' because it lacks a signature by a trusted key",
                r.value.out_path
            )));
        }
        blocking(&self.daemon, move |d| {
            d.store
                .db()
                .register_realisation(r, BTreeSet::new(), Durability::Relaxed)
                .map_err(op_err)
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
        let limits = ReadLimits {
            max_string: cx.wire.max_string_len,
            max_total: 256 << 20,
        };
        let mut reader = AddMultipleToStoreReader::new(payload, cx.store_dir().clone(), limits);
        while let Some(info) = reader.next().await.map_err(op_err)? {
            self.add_one_nar(info, !req.dont_check_sigs, &mut reader.nar())
                .await?;
        }
        Ok(())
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
        Ok(self
            .realise_all(cx, req.paths, req.mode)
            .await?
            .into_iter()
            .map(|(path, result)| KeyedBuildResult { path, result })
            .collect())
    }

    async fn query_active_builds(&mut self, _: &OpContext) -> OpResult<String> {
        Ok("[]".to_owned())
    }

    async fn query_path_infos(
        &mut self,
        _: &OpContext,
        paths: BTreeSet<StorePath>,
    ) -> OpResult<Vec<ValidPathInfo>> {
        blocking(&self.daemon, move |d| {
            let mut out = Vec::new();
            for p in paths {
                if let Some(r) = d.valid_record(&p)? {
                    out.push(r.info);
                }
            }
            Ok(out)
        })
        .await
    }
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
