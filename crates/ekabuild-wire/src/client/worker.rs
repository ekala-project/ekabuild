//! The worker-protocol client (`RemoteStore`'s connection).
//!
//! Upstream: `nix:src/libstore/remote-store.cc` (operations and their
//! version gates), `nix:src/libstore/worker-protocol-connection.cc`
//! (handshake, `processStderr`, the shared client operations).

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::future::Future;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};

use ekabuild_core::{
    BuildResult, DerivedPath, DrvOutput, KeyedBuildResult, Signature, StoreDir, StorePath,
    UnkeyedRealisation, UnkeyedValidPathInfo, ValidPathInfo,
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader, BufWriter};
use tokio::net::UnixStream;
use tokio::net::unix::{OwnedReadHalf, OwnedWriteHalf};

use super::{ClientError, ClientResult, DiscardLogs, LogSink, copy_nar};
use crate::aio::{self, ReadLimits, Shape, shapes};
use crate::codec::WireContext;
use crate::daemon::{
    AddMultipleToStoreRequest, AddSignaturesRequest, AddToStoreNarRequest, BasicDerivation,
    BuildDerivationRequest, BuildPathsRequest, ClientSettings, MissingInfo, QueryValidPathsRequest,
    Request, Response, StderrMessage,
};
use crate::error::WireError;
use crate::primitives::{write_bool, write_bytes, write_strings, write_u64};
use crate::version::{
    FEATURE_ADD_TEMP_ROOTS, FEATURE_ADD_TO_STORE_SCANNING, FEATURE_DISABLE_SET_OPTIONS,
    FEATURE_EKABUILD_CAS, FEATURE_EKABUILD_CAS_DELTA, FEATURE_EKABUILD_CAS_STREAM,
    FEATURE_EKABUILD_PEER, FEATURE_EKABUILD_TREES, FEATURE_REALISATION_WITH_PATH,
    FEATURE_SUBMIT_OUTPUT, FEATURES_SINCE, VersionNumber, WorkerVersion,
};
use crate::worker::{
    BuildMode, ClientHandshakeInfo, MINIMUM_HANDSHAKE_VERSION, MINIMUM_PROTOCOL_VERSION,
    PROTOCOL_VERSION, TrustedFlag, WORKER_MAGIC_1, WORKER_MAGIC_2,
};

/// Size of the frames of uploaded streams, and of NAR copy buffers.
pub(super) const CHUNK: usize = 64 << 10;
/// Most bytes sent in reply to one `STDERR_READ`.
const MAX_TUNNEL_CHUNK: u64 = 1 << 20;
/// Max length of a feature name read during the handshake.
const MAX_FEATURE_LEN: u64 = 1024;
/// Max size of the daemon's feature list.
const MAX_FEATURES_SIZE: u64 = 1 << 20;

/// How a [`WorkerClient`] connects.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkerClientConfig {
    /// The version and features offered. Default: upstream's client
    /// (`remote-store.cc:96-101`): [`WorkerVersion::latest`] plus
    /// `disable-set-options`, `add-to-store-scanning` and `submit-output`.
    /// Older numbers emulate older clients (down to 1.18).
    pub version: WorkerVersion,
    /// The remote store's directory, for printing and parsing paths.
    pub store_dir: StoreDir,
    /// Longest string accepted from the daemon (log lines, messages).
    pub max_string: u64,
    /// Limits for one response value.
    pub limits: ReadLimits,
    /// Largest NAR accepted from `NarFromPath`.
    pub max_nar: u64,
}

impl Default for WorkerClientConfig {
    fn default() -> Self {
        Self {
            version: WorkerVersion::latest().with_features([
                FEATURE_DISABLE_SET_OPTIONS,
                FEATURE_ADD_TO_STORE_SCANNING,
                FEATURE_SUBMIT_OUTPUT,
            ]),
            store_dir: StoreDir::default(),
            max_string: crate::primitives::DEFAULT_MAX_STRING_LEN,
            limits: ReadLimits::default(),
            max_nar: u64::MAX,
        }
    }
}

impl WorkerClientConfig {
    /// Defaults for a store in `store_dir`.
    pub fn new(store_dir: StoreDir) -> Self {
        Self {
            store_dir,
            ..Self::default()
        }
    }

    /// Offer `version` instead of the default.
    pub fn with_version(mut self, version: WorkerVersion) -> Self {
        self.version = version;
        self
    }
}

/// One worker-protocol connection, past the handshake.
///
/// Operations take `&mut self`: one runs at a time, as on upstream's
/// connections. `BuildDerivation` and `BuildPaths*` block the connection
/// until the build ends; use one connection per concurrent build.
pub struct WorkerClient<R, W> {
    r: BufReader<R>,
    w: BufWriter<W>,
    version: WorkerVersion,
    ctx: WireContext,
    info: ClientHandshakeInfo,
    config: WorkerClientConfig,
    sink: Box<dyn LogSink>,
    broken: bool,
}

impl<R, W> fmt::Debug for WorkerClient<R, W> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WorkerClient")
            .field("version", &self.version)
            .field("info", &self.info)
            .field("broken", &self.broken)
            .finish_non_exhaustive()
    }
}

impl WorkerClient<OwnedReadHalf, OwnedWriteHalf> {
    /// Connect to a daemon socket and run the handshake.
    pub async fn connect_unix(socket: &Path, config: WorkerClientConfig) -> ClientResult<Self> {
        let s = UnixStream::connect(socket).await.map_err(|e| {
            ClientError::Wire(WireError::Io(std::io::Error::new(
                e.kind(),
                format!("connecting to '{}': {e}", socket.display()),
            )))
        })?;
        let (r, w) = s.into_split();
        Self::handshake(r, w, config).await
    }
}

impl<R, W> WorkerClient<R, W>
where
    R: AsyncRead + Unpin + Send,
    W: AsyncWrite + Unpin + Send,
{
    /// Run the client side of the handshake (`RemoteStore::initConnection`,
    /// `remote-store.cc:86-129`; `BasicClientConnection::handshake` and
    /// `postHandshake`, `worker-protocol-connection.cc:139-225`), then read
    /// the daemon's startup stderr phase. `SetOptions` is not sent: call
    /// [`set_options`](Self::set_options).
    pub async fn handshake(r: R, w: W, config: WorkerClientConfig) -> ClientResult<Self> {
        let mut r = BufReader::new(r);
        let mut w = BufWriter::new(w);
        let local = &config.version;

        let mut out = Vec::new();
        write_u64(&mut out, WORKER_MAGIC_1)?;
        write_u64(&mut out, local.number.to_wire())?;
        aio::write_all_flush(&mut w, &out).await?;

        let magic = aio::read_u64(&mut r).await?;
        if magic != WORKER_MAGIC_2 {
            return Err(WireError::BadMagic {
                expected: WORKER_MAGIC_2,
                got: magic,
            }
            .into());
        }
        let daemon = VersionNumber::from_wire(aio::read_u32(&mut r).await?.into());
        if daemon.major != PROTOCOL_VERSION.major {
            return Err(WireError::UnsupportedVersion {
                major: daemon.major,
                minor: daemon.minor,
                reason: "Nix daemon protocol version not supported",
            }
            .into());
        }
        if daemon < MINIMUM_HANDSHAKE_VERSION {
            return Err(WireError::UnsupportedVersion {
                major: daemon.major,
                minor: daemon.minor,
                reason: "the Nix daemon version is too old",
            }
            .into());
        }
        let number = daemon.min(local.number);
        let mut daemon_features = BTreeSet::<String>::new();
        if number >= FEATURES_SINCE {
            let mut out = Vec::new();
            write_strings(&mut out, local.features.iter().map(String::as_str))?;
            aio::write_all_flush(&mut w, &out).await?;
            let limits = ReadLimits {
                max_string: MAX_FEATURE_LEN,
                max_total: MAX_FEATURES_SIZE,
            };
            daemon_features =
                aio::read_value(&mut r, &WireContext::common(), &shapes::STRS, limits).await?;
        }
        let version = WorkerVersion {
            number,
            features: daemon_features
                .intersection(&local.features)
                .cloned()
                .collect(),
        };
        if number < MINIMUM_PROTOCOL_VERSION {
            return Err(WireError::UnsupportedVersion {
                major: number.major,
                minor: number.minor,
                reason: "the Nix daemon version is too old",
            }
            .into());
        }

        // Post-handshake: obsolete CPU affinity and reserve-space fields.
        let mut out = Vec::new();
        if version.at_least(1, 14) {
            write_u64(&mut out, 0)?;
        }
        if version.at_least(1, 11) {
            write_bool(&mut out, false)?;
        }
        aio::write_all_flush(&mut w, &out).await?;

        let mut ctx = WireContext::worker(version.clone()).with_store_dir(config.store_dir.clone());
        ctx.max_string_len = config.max_string;
        let mut raw = Vec::new();
        let limits = ReadLimits {
            max_string: config.max_string,
            max_total: config.max_string.saturating_add(64),
        };
        if version.at_least(1, 33) {
            aio::read_shaped(&mut r, &Shape::Str, limits, &mut raw).await?;
        }
        if version.at_least(1, 35) {
            aio::read_shaped(&mut r, &Shape::U64, limits, &mut raw).await?;
        }
        let info: ClientHandshakeInfo = ctx.decode_exact(&raw)?;

        let mut client = Self {
            r,
            w,
            version,
            ctx,
            info,
            config,
            sink: Box::new(DiscardLogs),
            broken: false,
        };
        // The greeting ends with a stderr phase (`daemon.cc:1209-1215`).
        let res = read_stderr(
            &mut client.r,
            &mut *client.sink,
            &client.version,
            client.config.max_string,
            None,
        )
        .await;
        res?;
        Ok(client)
    }

    /// The negotiated version and features.
    pub fn version(&self) -> &WorkerVersion {
        &self.version
    }

    /// The daemon's Nix version (sent from 1.33).
    pub fn daemon_nix_version(&self) -> Option<&str> {
        self.info.daemon_nix_version.as_deref()
    }

    /// Whether the daemon trusts us (sent from 1.35; `None` if unknown).
    pub fn remote_trusts_us(&self) -> Option<TrustedFlag> {
        self.info.remote_trusts_us
    }

    /// The wire context: negotiated version and the remote store dir.
    pub fn wire_context(&self) -> &WireContext {
        &self.ctx
    }

    /// Whether an earlier error left the connection unusable.
    pub fn is_broken(&self) -> bool {
        self.broken
    }

    /// Send the daemon's log messages to `sink` from now on; returns the
    /// previous sink. The default discards them.
    pub fn set_log_sink(&mut self, sink: Box<dyn LogSink>) -> Box<dyn LogSink> {
        std::mem::replace(&mut self.sink, sink)
    }

    // -----------------------------------------------------------------
    // Plumbing
    // -----------------------------------------------------------------

    fn ready(&self) -> ClientResult<()> {
        if self.broken {
            Err(ClientError::Broken)
        } else {
            Ok(())
        }
    }

    fn track<T>(&mut self, res: ClientResult<T>) -> ClientResult<T> {
        if let Err(e) = &res
            && !e.is_recoverable()
        {
            self.broken = true;
        }
        res
    }

    fn finish_upload(&mut self, res: ClientResult<()>, poisoned: bool) -> ClientResult<()> {
        if poisoned {
            self.broken = true;
        }
        self.track(res)
    }

    fn unsupported(&self, op: &'static str, reason: &'static str) -> ClientError {
        ClientError::Unsupported {
            op,
            negotiated: format!("worker protocol {}", self.version),
            reason,
        }
    }

    /// Encode `req` (opcode and arguments) without sending it; a failure
    /// leaves the connection untouched.
    fn encode(&self, req: &Request) -> ClientResult<Vec<u8>> {
        let mut buf = Vec::new();
        req.write(&self.ctx, &mut buf)
            .map_err(ClientError::Encode)?;
        Ok(buf)
    }

    async fn stderr(&mut self) -> ClientResult<()> {
        read_stderr(
            &mut self.r,
            &mut *self.sink,
            &self.version,
            self.config.max_string,
            None,
        )
        .await
    }

    /// Send a request without payload, run the stderr phase, read the
    /// response.
    async fn call(&mut self, req: Request) -> ClientResult<Response> {
        self.ready()?;
        let buf = self.encode(&req)?;
        let res = async {
            aio::write_all_flush(&mut self.w, &buf).await?;
            self.stderr().await?;
            Ok(Response::read(req.op(), &self.ctx, &mut self.r, self.config.limits).await?)
        }
        .await;
        self.track(res)
    }

    // -----------------------------------------------------------------
    // Operations
    // -----------------------------------------------------------------

    /// `SetOptions` (`remote-store.cc:131-165`). Refused (nothing sent)
    /// when `disable-set-options` was negotiated.
    pub async fn set_options(&mut self, settings: &ClientSettings) -> ClientResult<()> {
        if self.version.has_feature(FEATURE_DISABLE_SET_OPTIONS) {
            return Err(
                self.unsupported("SetOptions", "the daemon negotiated 'disable-set-options'")
            );
        }
        expect_none(self.call(Request::SetOptions(settings.clone())).await?)
    }

    /// `IsValidPath`.
    pub async fn is_valid_path(&mut self, path: &StorePath) -> ClientResult<bool> {
        match self.call(Request::IsValidPath(path.clone())).await? {
            Response::Bool(b) => Ok(b),
            other => Err(unexpected("IsValidPath", &other)),
        }
    }

    /// `QueryValidPaths` (`worker-protocol-connection.cc:248-259`).
    /// `substitute` is only sent from 1.27; older daemons ignore it.
    pub async fn query_valid_paths(
        &mut self,
        paths: &BTreeSet<StorePath>,
        substitute: bool,
    ) -> ClientResult<BTreeSet<StorePath>> {
        let req = Request::QueryValidPaths(QueryValidPathsRequest {
            paths: paths.clone(),
            substitute,
        });
        match self.call(req).await? {
            Response::PathSet(s) => Ok(s),
            other => Err(unexpected("QueryValidPaths", &other)),
        }
    }

    /// `QueryPathInfo`: `None` if the path is not valid. An error saying
    /// the path "is not valid" also means `None`
    /// (`worker-protocol-connection.cc:227-246`).
    pub async fn query_path_info(
        &mut self,
        path: &StorePath,
    ) -> ClientResult<Option<UnkeyedValidPathInfo>> {
        match self.call(Request::QueryPathInfo(path.clone())).await {
            Ok(Response::PathInfo(i)) => Ok(i),
            Ok(other) => Err(unexpected("QueryPathInfo", &other)),
            Err(ClientError::Remote(e)) if e.msg.contains("is not valid") => Ok(None),
            Err(e) => Err(e),
        }
    }

    /// `QueryDerivationOutputMap` (from 1.22): every output of `drv` with
    /// its path, if known (`remote-store.cc` `queryPartialDerivationOutputMap`).
    pub async fn query_derivation_output_map(
        &mut self,
        drv: &StorePath,
    ) -> ClientResult<BTreeMap<String, Option<StorePath>>> {
        if !self.version.at_least(1, 22) {
            return Err(self.unsupported("QueryDerivationOutputMap", "needs protocol 1.22"));
        }
        match self
            .call(Request::QueryDerivationOutputMap(drv.clone()))
            .await?
        {
            Response::OutputMap(m) => Ok(m),
            other => Err(unexpected("QueryDerivationOutputMap", &other)),
        }
    }

    /// `QueryMissing` (from 1.19, `remote-store.cc:881-900`).
    pub async fn query_missing(&mut self, paths: &[DerivedPath]) -> ClientResult<MissingInfo> {
        if !self.version.at_least(1, 19) {
            return Err(self.unsupported("QueryMissing", "needs protocol 1.19"));
        }
        match self.call(Request::QueryMissing(paths.to_vec())).await? {
            Response::Missing(m) => Ok(m),
            other => Err(unexpected("QueryMissing", &other)),
        }
    }

    /// `AddTempRoot`.
    pub async fn add_temp_root(&mut self, path: &StorePath) -> ClientResult<()> {
        expect_ack(self.call(Request::AddTempRoot(path.clone())).await?)
    }

    /// `AddTempRoots` when `addTempRoots` was negotiated, otherwise one
    /// `AddTempRoot` per path. (Upstream skips old daemons entirely,
    /// `remote-store.cc:760-786`; pins for remote builds must hold.)
    pub async fn add_temp_roots(&mut self, paths: &BTreeSet<StorePath>) -> ClientResult<()> {
        if paths.is_empty() {
            return Ok(());
        }
        if self.version.has_feature(FEATURE_ADD_TEMP_ROOTS) {
            return expect_ack(self.call(Request::AddTempRoots(paths.clone())).await?);
        }
        for p in paths {
            self.add_temp_root(p).await?;
        }
        Ok(())
    }

    /// `AddSignatures`.
    pub async fn add_signatures(
        &mut self,
        path: &StorePath,
        sigs: &BTreeSet<Signature>,
    ) -> ClientResult<()> {
        expect_ack(
            self.call(Request::AddSignatures(AddSignaturesRequest {
                path: path.clone(),
                sigs: sigs.clone(),
            }))
            .await?,
        )
    }

    /// `QueryRealisation`. Without `realisation-with-path-not-hash` this is
    /// `None` and nothing is sent, as upstream (`remote-store.cc:568-576`,
    /// which also warns).
    pub async fn query_realisation(
        &mut self,
        id: &DrvOutput,
    ) -> ClientResult<Option<UnkeyedRealisation>> {
        if !self.version.has_feature(FEATURE_REALISATION_WITH_PATH) {
            return Ok(None);
        }
        match self.call(Request::QueryRealisation(id.clone())).await? {
            Response::Realisation(r) => Ok(r),
            other => Err(unexpected("QueryRealisation", &other)),
        }
    }

    /// `BuildDerivation` (`worker-protocol-connection.cc:269-285`). Blocks
    /// the connection until the build ends; its log arrives at the sink.
    pub async fn build_derivation(
        &mut self,
        drv_path: &StorePath,
        drv: &BasicDerivation,
        mode: BuildMode,
    ) -> ClientResult<BuildResult> {
        let req = Request::BuildDerivation(BuildDerivationRequest {
            drv_path: drv_path.clone(),
            drv: drv.clone(),
            mode,
        });
        match self.call(req).await? {
            Response::BuildResult(r) => Ok(r),
            other => Err(unexpected("BuildDerivation", &other)),
        }
    }

    /// `BuildPaths`: build failures are [`ClientError::Remote`].
    pub async fn build_paths(
        &mut self,
        paths: &[DerivedPath],
        mode: BuildMode,
    ) -> ClientResult<()> {
        expect_ack(
            self.call(Request::BuildPaths(BuildPathsRequest {
                paths: paths.to_vec(),
                mode,
            }))
            .await?,
        )
    }

    /// `BuildPathsWithResults` (from 1.34, `remote-store.cc:660-676`).
    pub async fn build_paths_with_results(
        &mut self,
        paths: &[DerivedPath],
        mode: BuildMode,
    ) -> ClientResult<Vec<KeyedBuildResult>> {
        if !self.version.at_least(1, 34) {
            return Err(self.unsupported("BuildPathsWithResults", "needs protocol 1.34"));
        }
        let req = Request::BuildPathsWithResults(BuildPathsRequest {
            paths: paths.to_vec(),
            mode,
        });
        match self.call(req).await? {
            Response::KeyedBuildResults(r) => Ok(r),
            other => Err(unexpected("BuildPathsWithResults", &other)),
        }
    }

    /// `NarFromPath`: copy the path's NAR to `out` and return its size
    /// (`worker-protocol-connection.cc:287-294`). If `out` fails, the rest
    /// of the NAR is still read, so the connection stays usable, and the
    /// error is [`ClientError::Local`].
    pub async fn nar_from_path<O>(&mut self, path: &StorePath, out: &mut O) -> ClientResult<u64>
    where
        O: AsyncWrite + Unpin + ?Sized,
    {
        self.ready()?;
        let buf = self.encode(&Request::NarFromPath(path.clone()))?;
        let res = async {
            aio::write_all_flush(&mut self.w, &buf).await?;
            self.stderr().await?;
            copy_nar(&mut self.r, self.config.max_nar, out).await
        }
        .await;
        self.track(res)?.map_err(ClientError::Local)
    }

    /// `AddToStoreNar` (`remote-store.cc:444-469`): `nar` must yield the
    /// path's NAR, exactly `info.info.nar_size` bytes. From 1.23 it is a
    /// framed stream; at 1.21–1.22 the daemon pulls it with `STDERR_READ`;
    /// before that it is sent raw.
    pub async fn add_to_store_nar<S>(
        &mut self,
        info: &ValidPathInfo,
        nar: S,
        repair: bool,
        dont_check_sigs: bool,
    ) -> ClientResult<()>
    where
        S: AsyncRead + Unpin + Send,
    {
        self.ready()?;
        let head = self.encode(&Request::AddToStoreNar(AddToStoreNarRequest {
            info: info.clone(),
            repair,
            dont_check_sigs,
        }))?;
        let size = info.info.nar_size;
        let mut nar = ExactSource::new(nar, size);
        if self.version.at_least(1, 23) {
            let abort = AtomicBool::new(false);
            let (w, abort_ref) = (&mut self.w, &abort);
            let up = async move {
                w.write_all(&head).await?;
                let mut f = Framer::new(w, abort_ref);
                f.copy_from(&mut nar).await?;
                f.finish().await
            };
            let (res, poisoned) = drive_upload(
                &mut self.r,
                &mut *self.sink,
                &self.version,
                self.config.max_string,
                &abort,
                up,
            )
            .await;
            self.finish_upload(res, poisoned)
        } else if self.version.at_least(1, 21) {
            let res = async {
                aio::write_all_flush(&mut self.w, &head).await?;
                read_stderr(
                    &mut self.r,
                    &mut *self.sink,
                    &self.version,
                    self.config.max_string,
                    Some((&mut self.w, &mut nar)),
                )
                .await
            }
            .await;
            self.track(res)
        } else {
            let abort = AtomicBool::new(false);
            let (w, abort_ref) = (&mut self.w, &abort);
            let up = async move {
                w.write_all(&head).await?;
                copy_raw(w, &mut nar, abort_ref).await?;
                Ok(w.flush().await?)
            };
            let (res, poisoned) = drive_upload(
                &mut self.r,
                &mut *self.sink,
                &self.version,
                self.config.max_string,
                &abort,
                up,
            )
            .await;
            self.finish_upload(res, poisoned)
        }
    }

    /// `AddToStore` from 1.25 (`remote-store.cc` `addCAToStore`): `name`,
    /// the method with its algorithm, references, `repair`, then `dump` as
    /// a framed stream (the file's bytes for `flat` and `text`, a NAR
    /// otherwise, as `daemon.cc:450-536` expects); the daemon computes the
    /// path and answers with its full `ValidPathInfo`. Any client may use
    /// it; it is the fallback when `ekabuild-trees-1` is not negotiated.
    pub async fn add_to_store(
        &mut self,
        req: crate::daemon::AddToStoreRequest,
        dump: &[u8],
    ) -> ClientResult<ValidPathInfo> {
        if !self.version.at_least(1, 25) {
            return Err(self.unsupported("AddToStore", "needs worker protocol 1.25"));
        }
        self.ready()?;
        let head = self.encode(&Request::AddToStore(req))?;
        let abort = AtomicBool::new(false);
        let (w, abort_ref) = (&mut self.w, &abort);
        let up = async move {
            w.write_all(&head).await?;
            let mut f = Framer::new(w, abort_ref);
            for c in dump.chunks(CHUNK) {
                if f.aborted() {
                    break;
                }
                f.push(c).await?;
            }
            f.finish().await
        };
        let (res, poisoned) = drive_upload(
            &mut self.r,
            &mut *self.sink,
            &self.version,
            self.config.max_string,
            &abort,
            up,
        )
        .await;
        self.finish_upload(res, poisoned)?;
        let res = async {
            Ok(Response::read(
                crate::worker::Op::AddToStore,
                &self.ctx,
                &mut self.r,
                self.config.limits,
            )
            .await?)
        }
        .await;
        match self.track(res)? {
            Response::ValidPathInfo(i) => Ok(i),
            other => Err(unexpected("AddToStore", &other)),
        }
    }

    /// `AddMultipleToStore` (from 1.32, `remote-store.cc:471-514`): each item
    /// is a path's info and a source of exactly `nar_size` NAR bytes, in
    /// the order the daemon should add them (references first). Older
    /// daemons get one `AddToStoreNar` per path, as upstream's fallback.
    pub async fn add_multiple_to_store<I, S>(
        &mut self,
        items: I,
        repair: bool,
        dont_check_sigs: bool,
    ) -> ClientResult<()>
    where
        I: IntoIterator<Item = (ValidPathInfo, S)>,
        I::IntoIter: ExactSizeIterator + Send,
        S: AsyncRead + Unpin + Send,
    {
        if !self.version.at_least(1, 32) {
            for (info, nar) in items {
                self.add_to_store_nar(&info, nar, repair, dont_check_sigs)
                    .await?;
            }
            return Ok(());
        }
        self.ready()?;
        let head = self.encode(&Request::AddMultipleToStore(AddMultipleToStoreRequest {
            repair,
            dont_check_sigs,
        }))?;
        // Path infos inside the stream are encoded at 1.16, or at the
        // negotiated version with Determinate's `versionedAddToStoreMultiple`.
        let inner = if self
            .version
            .has_feature(crate::version::FEATURE_VERSIONED_ADD_TO_STORE_MULTIPLE)
        {
            self.version.clone()
        } else {
            WorkerVersion::new(1, 16)
        };
        let ctx16 = WireContext::worker(inner).with_store_dir(self.config.store_dir.clone());
        let items = items.into_iter();
        let abort = AtomicBool::new(false);
        let (w, abort_ref) = (&mut self.w, &abort);
        let up = async move {
            w.write_all(&head).await?;
            let mut f = Framer::new(w, abort_ref);
            let mut count = Vec::new();
            write_u64(&mut count, items.len() as u64)?;
            f.push(&count).await?;
            for (info, nar) in items {
                if f.aborted() {
                    break;
                }
                let bytes = ctx16.encode_to_vec(&info)?;
                f.push(&bytes).await?;
                let mut nar = ExactSource::new(nar, info.info.nar_size);
                f.copy_from(&mut nar).await?;
            }
            f.finish().await
        };
        let (res, poisoned) = drive_upload(
            &mut self.r,
            &mut *self.sink,
            &self.version,
            self.config.max_string,
            &abort,
            up,
        )
        .await;
        self.finish_upload(res, poisoned)
    }

    /// `AddMultipleToStore` with its payload already encoded (from 1.32):
    /// `body` yields the bytes inside the framed stream (a count, then per
    /// path its `ValidPathInfo` at 1.16 and its NAR), as nix-grpc-store's
    /// `AddMultipleToStore` carries them. The daemon parses and checks
    /// them as any `AddMultipleToStore`. Fails if the session negotiated
    /// Determinate's `versionedAddToStoreMultiple`, under which the infos
    /// would have to be at the negotiated version.
    pub async fn add_multiple_to_store_raw(
        &mut self,
        body: &mut (dyn crate::cas::BodySource + Send),
        repair: bool,
        dont_check_sigs: bool,
    ) -> ClientResult<()> {
        if !self.version.at_least(1, 32) {
            return Err(self.unsupported("AddMultipleToStore", "needs protocol 1.32"));
        }
        if self
            .version
            .has_feature(crate::version::FEATURE_VERSIONED_ADD_TO_STORE_MULTIPLE)
        {
            return Err(self.unsupported(
                "AddMultipleToStore",
                "raw path infos are at 1.16, but versionedAddToStoreMultiple was negotiated",
            ));
        }
        self.ready()?;
        let head = self.encode(&Request::AddMultipleToStore(AddMultipleToStoreRequest {
            repair,
            dont_check_sigs,
        }))?;
        let abort = AtomicBool::new(false);
        let (w, abort_ref) = (&mut self.w, &abort);
        let up = async move {
            w.write_all(&head).await?;
            let mut f = Framer::new(w, abort_ref);
            while !f.aborted() {
                match body.next_chunk().await.map_err(ClientError::Local)? {
                    Some(b) => f.push(&b).await?,
                    None => break,
                }
            }
            f.finish().await
        };
        let (res, poisoned) = drive_upload(
            &mut self.r,
            &mut *self.sink,
            &self.version,
            self.config.max_string,
            &abort,
            up,
        )
        .await;
        self.finish_upload(res, poisoned)
    }
}

impl<R, W> WorkerClient<R, W>
where
    R: AsyncRead + Unpin + Send,
    W: AsyncWrite + Unpin + Send,
{
    /// Whether the daemon negotiated ekabuild's private CAS operations
    /// ([`crate::cas`]).
    pub fn has_cas(&self) -> bool {
        self.version.has_feature(FEATURE_EKABUILD_CAS)
    }

    /// Whether the daemon also negotiated the streamed, resumable CAS
    /// transfers ([`crate::cas`], `ekabuild-cas-stream-1`).
    pub fn has_cas_stream(&self) -> bool {
        self.has_cas() && self.version.has_feature(FEATURE_EKABUILD_CAS_STREAM)
    }

    /// Whether the daemon also negotiated durable commit acks in
    /// `CasPushStream` ([`crate::cas`], `ekabuild-cas-stream-ack-1`).
    pub fn has_cas_stream_ack(&self) -> bool {
        self.has_cas_stream()
            && self
                .version
                .has_feature(crate::version::FEATURE_EKABUILD_CAS_STREAM_ACK)
    }

    /// Whether the daemon also negotiated on-demand deltas
    /// ([`crate::cas`], `ekabuild-cas-delta-1`).
    pub fn has_cas_delta(&self) -> bool {
        self.has_cas() && self.version.has_feature(FEATURE_EKABUILD_CAS_DELTA)
    }

    /// Whether the daemon also negotiated single-round-trip CAS sync
    /// ([`crate::cas`], `ekabuild-cas-sync-1`): `CasSync`, `CasStage` and
    /// `CASRoot`s in inventory answers. It needs the streamed transfers
    /// too (the repair path).
    pub fn has_cas_sync(&self) -> bool {
        self.has_cas_stream()
            && self
                .version
                .has_feature(crate::version::FEATURE_EKABUILD_CAS_SYNC)
    }

    /// Whether the daemon negotiated the peer operations
    /// ([`crate::peer`], `ekabuild-peer-1`).
    pub fn has_peer(&self) -> bool {
        self.version.has_feature(FEATURE_EKABUILD_PEER)
    }

    /// Whether the daemon negotiated slot reservations ([`crate::peer`],
    /// `ekabuild-reserve-1`).
    pub fn has_reserve(&self) -> bool {
        self.version
            .has_feature(crate::version::FEATURE_EKABUILD_RESERVE)
    }

    /// Whether the daemon negotiated the experimental tree uploads
    /// ([`crate::trees`], `ekabuild-trees-1`).
    pub fn has_trees(&self) -> bool {
        self.version.has_feature(FEATURE_EKABUILD_TREES)
    }

    fn check_private(&self, op: crate::worker::Op) -> ClientResult<()> {
        use crate::worker::Op;
        if matches!(
            op,
            Op::PeerHello
                | Op::Ping
                | Op::InventoryWatch
                | Op::PeerGrant
                | Op::PeerFetch
                | Op::LeaseRedeem
                | Op::LeaseStatus
                | Op::LeaseAdmin
                | Op::DialinJoin
                | Op::DialinAdmin
        ) {
            if !self.has_peer() {
                return Err(self.unsupported(op.name(), "needs the ekabuild-peer-1 feature"));
            }
            return self.ready();
        }
        if matches!(
            op,
            Op::ReserveSlot | Op::ReserveCancel | Op::ReserveStatus | Op::ReserveBind
        ) {
            if !self.has_reserve() {
                return Err(self.unsupported(op.name(), "needs the ekabuild-reserve-1 feature"));
            }
            return self.ready();
        }
        if matches!(op, Op::TreesMissing | Op::TreesPush | Op::TreesAdd) {
            if !self.has_trees() {
                return Err(self.unsupported(op.name(), "needs the ekabuild-trees-1 feature"));
            }
            return self.ready();
        }
        if !self.has_cas() {
            return Err(self.unsupported(op.name(), "needs the ekabuild-cas-1 feature"));
        }
        if matches!(
            op,
            crate::worker::Op::CasPushStream | crate::worker::Op::CasFetchStream
        ) && !self.has_cas_stream()
        {
            return Err(self.unsupported(op.name(), "needs the ekabuild-cas-stream-1 feature"));
        }
        if op == crate::worker::Op::CasDeltas && !self.has_cas_delta() {
            return Err(self.unsupported(op.name(), "needs the ekabuild-cas-delta-1 feature"));
        }
        if matches!(op, crate::worker::Op::CasSync | crate::worker::Op::CasStage)
            && !self.has_cas_sync()
        {
            return Err(self.unsupported(op.name(), "needs the ekabuild-cas-sync-1 feature"));
        }
        self.ready()
    }

    /// One operation of ekabuild's private range ([`crate::cas`]): `body`
    /// as a framed stream, then the framed response body (at most
    /// `max_response` bytes). Refused (nothing sent) unless
    /// `ekabuild-cas-1` was negotiated.
    pub async fn private_call(
        &mut self,
        op: crate::worker::Op,
        body: &[u8],
        max_response: u64,
    ) -> ClientResult<Vec<u8>> {
        self.upload_private(op, body).await?;
        self.read_private_response(op, max_response).await
    }

    /// As [`private_call`](Self::private_call), with the request body
    /// produced by `body` while it is sent (bounded memory). If `body`
    /// fails, the connection is broken ([`ClientError::Local`]).
    pub async fn private_call_streamed(
        &mut self,
        op: crate::worker::Op,
        body: &mut (dyn crate::cas::BodySource + Send),
        max_response: u64,
    ) -> ClientResult<Vec<u8>> {
        self.private_call_streamed_with(op, body, max_response, None)
            .await
    }

    /// As [`private_call_streamed`](Self::private_call_streamed), with
    /// the stderr messages that arrive while the body is sent offered to
    /// `intercept` first: those it returns `true` for are consumed, not
    /// logged (`CasPushStream`'s commit acks, [`crate::cas::CommitAck`]).
    pub async fn private_call_streamed_with(
        &mut self,
        op: crate::worker::Op,
        body: &mut (dyn crate::cas::BodySource + Send),
        max_response: u64,
        intercept: Option<&mut (dyn FnMut(&StderrMessage) -> bool + Send)>,
    ) -> ClientResult<Vec<u8>> {
        self.check_private(op)?;
        let head = self.encode(&Request::Private(op))?;
        let abort = AtomicBool::new(false);
        let (w, abort_ref) = (&mut self.w, &abort);
        let up = async move {
            w.write_all(&head).await?;
            let mut f = Framer::new(w, abort_ref);
            while !f.aborted() {
                match body.next_chunk().await.map_err(ClientError::Local)? {
                    Some(b) => f.push(&b).await?,
                    None => break,
                }
            }
            f.finish().await
        };
        let mut filtered;
        let sink: &mut dyn LogSink = match intercept {
            Some(f) => {
                filtered = Intercept {
                    inner: &mut *self.sink,
                    f,
                };
                &mut filtered
            }
            None => &mut *self.sink,
        };
        let (res, poisoned) = drive_upload(
            &mut self.r,
            sink,
            &self.version,
            self.config.max_string,
            &abort,
            up,
        )
        .await;
        self.finish_upload(res, poisoned)?;
        self.read_private_response(op, max_response).await
    }

    /// A private operation whose response is a record stream after
    /// `STDERR_LAST` ([`crate::cas::streams_response`]): sends `body` and
    /// returns the stream. Dropping it before its end breaks the
    /// connection.
    pub async fn private_call_stream_response(
        &mut self,
        op: crate::worker::Op,
        body: &[u8],
    ) -> ClientResult<PrivateStream<'_, R>> {
        self.upload_private(op, body).await?;
        Ok(PrivateStream {
            src: aio::FramedSource::new(&mut self.r, u64::MAX),
            broken: &mut self.broken,
            done: false,
        })
    }

    async fn upload_private(&mut self, op: crate::worker::Op, body: &[u8]) -> ClientResult<()> {
        self.check_private(op)?;
        let head = self.encode(&Request::Private(op))?;
        let abort = AtomicBool::new(false);
        let (w, abort_ref) = (&mut self.w, &abort);
        let up = async move {
            w.write_all(&head).await?;
            let mut f = Framer::new(w, abort_ref);
            f.push(body).await?;
            f.finish().await
        };
        let (res, poisoned) = drive_upload(
            &mut self.r,
            &mut *self.sink,
            &self.version,
            self.config.max_string,
            &abort,
            up,
        )
        .await;
        self.finish_upload(res, poisoned)
    }

    async fn read_private_response(
        &mut self,
        op: crate::worker::Op,
        max_response: u64,
    ) -> ClientResult<Vec<u8>> {
        let limits = ReadLimits {
            max_string: self.config.max_string,
            max_total: max_response,
        };
        let res = async {
            let mut raw = Vec::new();
            crate::daemon::read_framed_raw(&mut self.r, limits, &mut raw).await?;
            match Response::decode(op, &self.ctx, &mut raw.as_slice())? {
                Response::Framed(b) => Ok(b),
                other => Err(unexpected(op.name(), &other)),
            }
        }
        .await;
        self.track(res)
    }
}

/// The record stream of a private operation's response
/// ([`WorkerClient::private_call_stream_response`]). Read it to its end
/// ([`next_item`](Self::next_item) returns `None`); dropping it earlier
/// leaves the connection broken.
pub struct PrivateStream<'a, R> {
    src: aio::FramedSource<&'a mut BufReader<R>>,
    broken: &'a mut bool,
    done: bool,
}

impl<R> fmt::Debug for PrivateStream<'_, R> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PrivateStream")
            .field("done", &self.done)
            .finish_non_exhaustive()
    }
}

impl<R: AsyncRead + Unpin> PrivateStream<'_, R> {
    /// The next entry, or `None` at the end of the stream. An error
    /// breaks the connection.
    pub async fn next_item(&mut self) -> ClientResult<Option<crate::cas::StreamItem>> {
        if self.done {
            return Ok(None);
        }
        match crate::cas::read_item(&mut self.src).await {
            Ok(Some(i)) => Ok(Some(i)),
            Ok(None) => {
                self.done = true;
                Ok(None)
            }
            Err(e) => {
                self.done = true;
                *self.broken = true;
                Err(ClientError::Wire(e))
            }
        }
    }

    /// The next entry of a sync stream (`CasSync`), or `None` at its end.
    /// An error breaks the connection.
    pub async fn next_sync_item(&mut self) -> ClientResult<Option<crate::cas::SyncItem>> {
        if self.done {
            return Ok(None);
        }
        match crate::cas::read_sync_item(&mut self.src).await {
            Ok(Some(i)) => Ok(Some(i)),
            Ok(None) => {
                self.done = true;
                Ok(None)
            }
            Err(e) => {
                self.done = true;
                *self.broken = true;
                Err(ClientError::Wire(e))
            }
        }
    }
}

impl<R> Drop for PrivateStream<'_, R> {
    fn drop(&mut self) {
        if !self.done {
            *self.broken = true;
        }
    }
}

/// Runs an upload (`up`, which owns the connection's writer) concurrently
/// with the stderr phase, as `withFramedSink` does
/// (`remote-store.cc:976-991`).
///
/// If the daemon ends the operation first (with an error), `abort` tells
/// the upload to stop at the next frame boundary and terminate the
/// stream, as upstream's `FramedSink` does (`serialise.hh:726-761`). An
/// upload failure breaks the connection: the daemon is still waiting for
/// data.
async fn drive_upload<R, U>(
    r: &mut R,
    sink: &mut dyn LogSink,
    version: &WorkerVersion,
    max_string: u64,
    abort: &AtomicBool,
    up: U,
) -> (ClientResult<()>, bool)
where
    R: AsyncRead + Unpin + ?Sized,
    U: Future<Output = ClientResult<()>>,
{
    let down = read_stderr(r, sink, version, max_string, None);
    tokio::pin!(up, down);
    let mut up_done = false;
    loop {
        tokio::select! {
            res = &mut up, if !up_done => match res {
                Ok(()) => up_done = true,
                // The connection failed while writing: the daemon may have
                // reported why before closing it.
                Err(e @ ClientError::Wire(_)) => {
                    return match down.as_mut().await {
                        Err(remote @ ClientError::Remote(_)) => (Err(remote), true),
                        _ => (Err(e), true),
                    };
                }
                // A local failure: the daemon still waits for data.
                Err(e) => return (Err(e), true),
            },
            res = &mut down => {
                if up_done {
                    return (res, false);
                }
                abort.store(true, Ordering::Release);
                let poisoned = up.as_mut().await.is_err();
                if res.is_ok() {
                    return (
                        Err(ClientError::Protocol(
                            "the daemon ended the operation before receiving its data".into(),
                        )),
                        true,
                    );
                }
                return (res, poisoned);
            }
        }
    }
}

/// A log sink that offers each message to `f` first
/// ([`WorkerClient::private_call_streamed_with`]).
struct Intercept<'a> {
    inner: &'a mut dyn LogSink,
    f: &'a mut (dyn FnMut(&StderrMessage) -> bool + Send),
}

impl LogSink for Intercept<'_> {
    fn log(&mut self, msg: StderrMessage) {
        if !(self.f)(&msg) {
            self.inner.log(msg);
        }
    }
}

fn unexpected(op: &str, r: &Response) -> ClientError {
    ClientError::Protocol(format!("unexpected {op} response {r:?}"))
}

fn expect_ack(r: Response) -> ClientResult<()> {
    match r {
        Response::Ack => Ok(()),
        other => Err(unexpected("acknowledgement", &other)),
    }
}

fn expect_none(r: Response) -> ClientResult<()> {
    match r {
        Response::None => Ok(()),
        other => Err(unexpected("empty", &other)),
    }
}

/// The stderr phase (`processStderrReturn`,
/// `worker-protocol-connection.cc:39-121`): log messages go to `sink`
/// until `STDERR_LAST` (`Ok`) or `STDERR_ERROR` ([`ClientError::Remote`]).
/// `STDERR_READ` is answered from `tunnel`'s source on its writer.
async fn read_stderr<R: AsyncRead + Unpin + ?Sized>(
    r: &mut R,
    sink: &mut dyn LogSink,
    version: &WorkerVersion,
    max_string: u64,
    mut tunnel: Option<(
        &mut (dyn AsyncWrite + Unpin + Send),
        &mut (dyn AsyncRead + Unpin + Send),
    )>,
) -> ClientResult<()> {
    loop {
        match StderrMessage::read(r, version, max_string).await? {
            StderrMessage::Last => return Ok(()),
            StderrMessage::Error(e) => return Err(ClientError::Remote(e)),
            StderrMessage::Read(len) => {
                let Some((w, src)) = tunnel.as_mut() else {
                    return Err(ClientError::Protocol(
                        "the daemon asked for data (STDERR_READ) the operation does not have"
                            .into(),
                    ));
                };
                let mut buf = vec![0u8; len.min(MAX_TUNNEL_CHUNK) as usize];
                let n = src.read(&mut buf).await.map_err(ClientError::Local)?;
                if n == 0 && !buf.is_empty() {
                    return Err(ClientError::Local(std::io::ErrorKind::UnexpectedEof.into()));
                }
                let mut out = Vec::with_capacity(n + 16);
                write_bytes(&mut out, &buf[..n])?;
                aio::write_all_flush(&mut **w, &out).await?;
            }
            StderrMessage::Write(_) => {
                return Err(ClientError::Protocol(
                    "the daemon sent data (STDERR_WRITE) to an operation without a sink".into(),
                ));
            }
            msg => sink.log(msg),
        }
    }
}

/// A source that must yield exactly `size` bytes: reads past `size` are
/// cut off, and ending early is an error.
pub(super) struct ExactSource<S> {
    inner: S,
    remaining: u64,
    size: u64,
}

impl<S: AsyncRead + Unpin> ExactSource<S> {
    pub(super) fn new(inner: S, size: u64) -> Self {
        Self {
            inner,
            remaining: size,
            size,
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for ExactSource<S> {
    fn poll_read(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        let this = self.get_mut();
        if this.remaining == 0 || buf.remaining() == 0 {
            return std::task::Poll::Ready(Ok(()));
        }
        let want = buf
            .remaining()
            .min(usize::try_from(this.remaining).unwrap_or(usize::MAX));
        let mut sub = tokio::io::ReadBuf::new(buf.initialize_unfilled_to(want));
        std::task::ready!(std::pin::Pin::new(&mut this.inner).poll_read(cx, &mut sub))?;
        let n = sub.filled().len();
        if n == 0 {
            return std::task::Poll::Ready(Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                format!(
                    "NAR source ended after {} of {} bytes",
                    this.size - this.remaining,
                    this.size
                ),
            )));
        }
        buf.advance(n);
        this.remaining -= n as u64;
        std::task::Poll::Ready(Ok(()))
    }
}

/// Writes a framed stream (`FramedSink`) in frames of [`CHUNK`] bytes,
/// stopping early when `abort` is set.
struct Framer<'w, W: ?Sized> {
    w: &'w mut W,
    buf: Vec<u8>,
    abort: &'w AtomicBool,
}

impl<'w, W: AsyncWrite + Unpin + ?Sized> Framer<'w, W> {
    fn new(w: &'w mut W, abort: &'w AtomicBool) -> Self {
        Self {
            w,
            buf: Vec::with_capacity(CHUNK),
            abort,
        }
    }

    fn aborted(&self) -> bool {
        self.abort.load(Ordering::Acquire)
    }

    async fn emit(&mut self) -> ClientResult<()> {
        if !self.buf.is_empty() {
            self.w
                .write_all(&(self.buf.len() as u64).to_le_bytes())
                .await?;
            self.w.write_all(&self.buf).await?;
            self.buf.clear();
        }
        Ok(())
    }

    async fn push(&mut self, mut data: &[u8]) -> ClientResult<()> {
        while !data.is_empty() {
            let n = data.len().min(CHUNK - self.buf.len());
            self.buf.extend_from_slice(&data[..n]);
            data = &data[n..];
            if self.buf.len() == CHUNK {
                self.emit().await?;
            }
        }
        Ok(())
    }

    /// Copy `src` to the end (unless aborted).
    async fn copy_from<S: AsyncRead + Unpin>(
        &mut self,
        src: &mut ExactSource<S>,
    ) -> ClientResult<()> {
        let mut tmp = vec![0u8; CHUNK];
        while !self.aborted() {
            let n = src.read(&mut tmp).await.map_err(ClientError::Local)?;
            if n == 0 {
                break;
            }
            self.push(&tmp[..n]).await?;
        }
        Ok(())
    }

    /// Flush the last frame (unless aborted), write the terminator.
    async fn finish(mut self) -> ClientResult<()> {
        if !self.aborted() {
            self.emit().await?;
        }
        self.w.write_all(&0u64.to_le_bytes()).await?;
        self.w.flush().await?;
        Ok(())
    }
}

/// Copy all of `src` to `w` unframed, stopping early when `abort` is set.
async fn copy_raw<W: AsyncWrite + Unpin + ?Sized, S: AsyncRead + Unpin>(
    w: &mut W,
    src: &mut ExactSource<S>,
    abort: &AtomicBool,
) -> ClientResult<()> {
    let mut tmp = vec![0u8; CHUNK];
    while !abort.load(Ordering::Acquire) {
        let n = src.read(&mut tmp).await.map_err(ClientError::Local)?;
        if n == 0 {
            break;
        }
        w.write_all(&tmp[..n]).await?;
    }
    Ok(())
}
