//! The `NixRemote` RPCs ([module docs](super)): each opens an in-process
//! worker session ([`crate::server::serve`]) with the connection's trust
//! and runs the matching worker operation on it.

use std::collections::{BTreeMap, BTreeSet};
use std::io::Read as _;
use std::pin::Pin;
use std::sync::Arc;

use ekabuild_core::{DerivedPath, StoreDir, StorePath};
use ekabuild_wire::client::{ClientError, LogSink, WorkerClient, WorkerClientConfig};
use ekabuild_wire::daemon::{
    BasicDerivation, ClientSettings, ResultType, StderrMessage, Verbosity,
};
use ekabuild_wire::worker::BuildMode;
use ekabuild_wire::{WireContext, WorkerVersion};
use futures::Stream;
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream, ReadHalf, WriteHalf};
use tokio::sync::mpsc;
use tonic::{Request, Response, Status, Streaming};

use super::ConnTrust;
use super::pb::{self, nix_remote_server::NixRemote};
use super::zstd_stream::{Compressor, Decompressor};
use crate::state::Daemon;

type Client = WorkerClient<ReadHalf<DuplexStream>, WriteHalf<DuplexStream>>;
type RpcStream<T> = Pin<Box<dyn Stream<Item = Result<T, Status>> + Send>>;

/// Bytes of uncompressed payload per outgoing message.
const OUT_PIECE: usize = 256 << 10;

/// The service; cheap to clone per call.
#[derive(Clone)]
pub(crate) struct NixRemoteService {
    daemon: Arc<Daemon>,
}

impl std::fmt::Debug for NixRemoteService {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NixRemoteService").finish_non_exhaustive()
    }
}

fn trusted<T>(req: &Request<T>) -> bool {
    req.extensions().get::<ConnTrust>().is_some_and(|t| t.0)
}

fn status(e: ClientError) -> Status {
    match e {
        ClientError::Remote(e) => {
            let m = e.msg;
            if m.contains("not privileged") || m.contains("not allowed") || m.contains("trusted") {
                Status::permission_denied(m)
            } else {
                Status::internal(m)
            }
        }
        e => Status::internal(e.to_string()),
    }
}

fn io_status(e: std::io::Error) -> Status {
    Status::internal(e.to_string())
}

/// A stream fed by a channel.
fn channel_stream<T: Send + 'static>(rx: mpsc::Receiver<Result<T, Status>>) -> RpcStream<T> {
    Box::pin(futures::stream::unfold(rx, |mut rx| async move {
        rx.recv().await.map(|x| (x, rx))
    }))
}

impl NixRemoteService {
    pub(crate) fn new(daemon: Arc<Daemon>) -> Self {
        Self { daemon }
    }

    fn store_dir(&self) -> &StoreDir {
        self.daemon.store_dir()
    }

    /// A store path from a base name (or a full path in the store dir).
    fn path(&self, s: &str) -> Result<StorePath, Status> {
        let sd = self.store_dir();
        let base = s
            .strip_prefix(sd.as_str())
            .and_then(|r| r.strip_prefix('/'))
            .unwrap_or(s);
        StorePath::from_base_name(base)
            .map_err(|e| Status::invalid_argument(format!("'{s}' is not a store path: {e}")))
    }

    /// The worker byte stream of a new session with `trusted`.
    fn open(&self, trusted: bool) -> DuplexStream {
        let (a, b) = tokio::io::duplex(1 << 20);
        let d = Arc::clone(&self.daemon);
        tokio::spawn(async move {
            let (r, w) = tokio::io::split(b);
            if let Err(e) = crate::server::serve(r, w, d, trusted, None).await {
                tracing::debug!("gRPC session: {e}");
            }
        });
        a
    }

    /// A worker client on a new session with `trusted`.
    async fn session(&self, trusted: bool) -> Result<Client, Status> {
        let (r, w) = tokio::io::split(self.open(trusted));
        let cfg = WorkerClientConfig {
            // No `disable-set-options`: `BuildDerivation` sets options.
            version: WorkerVersion::latest(),
            max_string: 16 << 20,
            ..WorkerClientConfig::new(self.store_dir().clone())
        };
        WorkerClient::handshake(r, w, cfg).await.map_err(status)
    }

    /// The `ValidPathInfo` 1.16 serialisation of `info` (the proto's
    /// `PathInfo.info`, `UnkeyedValidPathInfo`).
    fn info_bytes(&self, info: &ekabuild_core::UnkeyedValidPathInfo) -> Result<Vec<u8>, Status> {
        WireContext::worker(WorkerVersion::new(1, 16))
            .with_store_dir(self.store_dir().clone())
            .encode_to_vec(info)
            .map_err(|e| Status::internal(e.to_string()))
    }
}

/// Sends a session's log messages on as `BuildDerivationChunk`s: log
/// lines (`STDERR_NEXT`, build log lines) and phases.
struct BuildLogs(mpsc::UnboundedSender<pb::build_derivation_chunk::Event>);

impl LogSink for BuildLogs {
    fn log(&mut self, msg: StderrMessage) {
        use ekabuild_wire::daemon::Field;
        use pb::build_derivation_chunk::Event;
        let ev = match msg {
            StderrMessage::Next(s) => Some(Event::LogLine(s.into_bytes())),
            StderrMessage::Result { ty, fields, .. } => match (ty, fields.first()) {
                (ResultType::BUILD_LOG_LINE, Some(Field::String(s))) => {
                    Some(Event::LogLine(s.clone().into_bytes()))
                }
                (ResultType::SET_PHASE, Some(Field::String(s))) => Some(Event::Phase(s.clone())),
                _ => None,
            },
            _ => None,
        };
        if let Some(ev) = ev {
            let _ = self.0.send(ev);
        }
    }
}

#[tonic::async_trait]
impl NixRemote for NixRemoteService {
    type ConnectStream = RpcStream<pb::Chunk>;

    /// The worker protocol itself, as `nix-daemon --stdio` would speak it,
    /// one zstd stream each way.
    async fn connect(
        &self,
        req: Request<Streaming<pb::Chunk>>,
    ) -> Result<Response<Self::ConnectStream>, Status> {
        let t = trusted(&req);
        let mut input = req.into_inner();
        let (mut sr, mut sw) = tokio::io::split(self.open(t));
        tokio::spawn(async move {
            let res = async {
                let mut dec = Decompressor::new()?;
                while let Some(Ok(chunk)) = futures::StreamExt::next(&mut input).await {
                    let mut pos = 0;
                    while let Some(p) = dec.piece(&chunk.data, &mut pos)? {
                        sw.write_all(&p).await?;
                    }
                }
                sw.shutdown().await
            }
            .await;
            if let Err(e) = res {
                tracing::debug!("gRPC Connect input: {e}");
            }
        });
        let (tx, rx) = mpsc::channel(16);
        tokio::spawn(async move {
            let res = async {
                let mut enc = Compressor::new()?;
                let mut buf = vec![0u8; OUT_PIECE];
                loop {
                    let n = sr.read(&mut buf).await?;
                    if n == 0 {
                        let data = enc.finish()?;
                        let _ = tx.send(Ok(pb::Chunk { data })).await;
                        return Ok::<_, std::io::Error>(());
                    }
                    let data = enc.chunk(&buf[..n])?;
                    if tx.send(Ok(pb::Chunk { data })).await.is_err() {
                        return Ok(());
                    }
                }
            }
            .await;
            if let Err(e) = res {
                tracing::debug!("gRPC Connect output: {e}");
            }
        });
        Ok(Response::new(channel_stream(rx)))
    }

    async fn query_valid_paths(
        &self,
        req: Request<pb::QueryValidPathsRequest>,
    ) -> Result<Response<pb::QueryValidPathsReply>, Status> {
        let t = trusted(&req);
        let r = req.into_inner();
        let paths = r
            .paths
            .iter()
            .map(|p| self.path(p))
            .collect::<Result<BTreeSet<_>, _>>()?;
        let mut c = self.session(t).await?;
        let valid = c
            .query_valid_paths(&paths, r.substitute)
            .await
            .map_err(status)?;
        Ok(Response::new(pb::QueryValidPathsReply {
            paths: valid.iter().map(|p| p.base_name().to_owned()).collect(),
        }))
    }

    /// The decompressed stream is already `AddMultipleToStore`'s payload
    /// (`ValidPathInfo`s at 1.16 and NARs): it is passed through, and the
    /// session parses and checks it as for any client (signatures for an
    /// untrusted one, whatever `check_sigs` says).
    async fn add_multiple_to_store(
        &self,
        req: Request<Streaming<pb::AddMultipleChunk>>,
    ) -> Result<Response<pb::AddMultipleReply>, Status> {
        let t = trusted(&req);
        let mut input = req.into_inner();
        let first = futures::StreamExt::next(&mut input)
            .await
            .transpose()?
            .ok_or_else(|| Status::invalid_argument("AddMultipleToStore: no messages"))?;
        let mut body = AddMultipleBody {
            input,
            dec: Decompressor::new().map_err(io_status)?,
            current: first.data,
            pos: 0,
        };
        let mut c = self.session(t).await?;
        c.add_multiple_to_store_raw(&mut body, first.repair, !first.check_sigs)
            .await
            .map_err(status)?;
        Ok(Response::new(pb::AddMultipleReply {}))
    }

    async fn query_path_infos(
        &self,
        req: Request<pb::QueryPathInfosRequest>,
    ) -> Result<Response<pb::QueryPathInfosReply>, Status> {
        let t = trusted(&req);
        let paths = req
            .into_inner()
            .paths
            .iter()
            .map(|p| self.path(p))
            .collect::<Result<Vec<_>, _>>()?;
        let mut c = self.session(t).await?;
        let mut infos = Vec::new();
        for p in paths {
            if let Some(i) = c.query_path_info(&p).await.map_err(status)? {
                infos.push(pb::PathInfo {
                    path: p.base_name().to_owned(),
                    info: self.info_bytes(&i)?,
                });
            }
        }
        Ok(Response::new(pb::QueryPathInfosReply { infos }))
    }

    type FetchNarsStream = RpcStream<pb::NarFrame>;

    /// `NarFromPath` per path, in order, as frames of one zstd stream.
    async fn fetch_nars(
        &self,
        req: Request<pb::FetchNarsRequest>,
    ) -> Result<Response<Self::FetchNarsStream>, Status> {
        let t = trusted(&req);
        let paths = req
            .into_inner()
            .paths
            .iter()
            .map(|p| self.path(p))
            .collect::<Result<Vec<_>, _>>()?;
        let mut c = self.session(t).await?;
        let (tx, rx) = mpsc::channel(16);
        tokio::spawn(async move {
            if let Err(e) = fetch_nars(&mut c, &paths, &tx).await {
                let _ = tx.send(Err(e)).await;
            }
        });
        Ok(Response::new(channel_stream(rx)))
    }

    type BuildDerivationStream = RpcStream<pb::BuildDerivationChunk>;

    async fn build_derivation(
        &self,
        req: Request<pb::BuildDerivationRequest>,
    ) -> Result<Response<Self::BuildDerivationStream>, Status> {
        use pb::build_derivation_chunk::Event;
        let t = trusted(&req);
        let r = req.into_inner();
        let drv_path = self.path(&r.drv_path)?;
        let proto = WorkerVersion::new((r.protocol >> 8) as u8, (r.protocol & 0xff) as u8);
        if !proto.at_least(1, 16) {
            return Err(Status::invalid_argument(format!(
                "BuildDerivation: protocol {} is too old",
                r.protocol
            )));
        }
        let ctx = WireContext::worker(proto).with_store_dir(self.store_dir().clone());
        let drv: BasicDerivation = ctx.decode_exact(&r.drv).map_err(|e| {
            Status::invalid_argument(format!("BuildDerivation: the derivation: {e}"))
        })?;
        let mode = match r.build_mode {
            0 => BuildMode::Normal,
            1 => BuildMode::Repair,
            2 => BuildMode::Check,
            m => return Err(Status::invalid_argument(format!("build mode {m}"))),
        };
        let mut c = self.session(t).await?;
        // Log lines and phases come as `STDERR_*` messages: build logs
        // are sent at `Info` with `verbose-build`.
        let s = &self.daemon.settings;
        let mut overrides = BTreeMap::new();
        if r.build_timeout > 0 {
            overrides.insert("timeout".to_owned(), r.build_timeout.to_string());
        }
        let settings = ClientSettings {
            verbosity: Verbosity::Info,
            verbose_build: true,
            max_build_jobs: s.max_jobs,
            build_cores: s.cores,
            use_substitutes: s.substitute,
            max_silent_time: u32::try_from(r.max_silent_time).unwrap_or(u32::MAX),
            overrides,
            ..ClientSettings::default()
        };
        c.set_options(&settings).await.map_err(status)?;
        let (etx, mut erx) = mpsc::unbounded_channel();
        c.set_log_sink(Box::new(BuildLogs(etx)));
        let (tx, rx) = mpsc::channel(64);
        let sd = self.store_dir().clone();
        tokio::spawn(async move {
            let result = {
                let build = c.build_derivation(&drv_path, &drv, mode);
                tokio::pin!(build);
                loop {
                    tokio::select! {
                        r = &mut build => break r,
                        Some(ev) = erx.recv() => {
                            let _ = tx.send(Ok(pb::BuildDerivationChunk { event: Some(ev) })).await;
                        }
                    }
                }
            };
            while let Ok(ev) = erx.try_recv() {
                let _ = tx
                    .send(Ok(pb::BuildDerivationChunk { event: Some(ev) }))
                    .await;
            }
            let done = async {
                let result = result.map_err(status)?;
                let mut outputs = Vec::new();
                if let ekabuild_core::build_result::BuildOutcome::Success(s) = &result.outcome {
                    for real in s.built_outputs.values() {
                        if let Some(i) = c.query_path_info(&real.out_path).await.map_err(status)? {
                            outputs.push(pb::PathInfo {
                                path: real.out_path.base_name().to_owned(),
                                info: WireContext::worker(WorkerVersion::new(1, 16))
                                    .with_store_dir(sd.clone())
                                    .encode_to_vec(&i)
                                    .map_err(|e| Status::internal(e.to_string()))?,
                            });
                        }
                    }
                }
                let result = ctx
                    .encode_to_vec(&result)
                    .map_err(|e| Status::internal(e.to_string()))?;
                Ok::<_, Status>(pb::BuildDerivationDone { result, outputs })
            }
            .await;
            let msg = done.map(|d| pb::BuildDerivationChunk {
                event: Some(Event::Done(d)),
            });
            let _ = tx.send(msg).await;
        });
        Ok(Response::new(channel_stream(rx)))
    }

    async fn query_missing(
        &self,
        req: Request<pb::QueryMissingRequest>,
    ) -> Result<Response<pb::QueryMissingReply>, Status> {
        let t = trusted(&req);
        let sd = self.store_dir().clone();
        let targets = req
            .into_inner()
            .targets
            .iter()
            .map(|s| {
                let full = if s.starts_with('/') {
                    s.clone()
                } else {
                    format!("{}/{s}", sd.as_str())
                };
                DerivedPath::parse(&sd, &full)
                    .map_err(|e| Status::invalid_argument(format!("'{s}': {e}")))
            })
            .collect::<Result<Vec<_>, _>>()?;
        let mut c = self.session(t).await?;
        let m = c.query_missing(&targets).await.map_err(status)?;
        let names = |s: &BTreeSet<StorePath>| s.iter().map(|p| p.base_name().to_owned()).collect();
        Ok(Response::new(pb::QueryMissingReply {
            will_build: names(&m.will_build),
            will_substitute: names(&m.will_substitute),
            unknown: names(&m.unknown),
            download_size: m.download_size,
            nar_size: m.nar_size,
        }))
    }

    async fn store_info(
        &self,
        req: Request<pb::StoreInfoRequest>,
    ) -> Result<Response<pb::StoreInfoReply>, Status> {
        Ok(Response::new(pb::StoreInfoReply {
            trusted: Some(trusted(&req)),
        }))
    }

    type GetBuildLogStream = RpcStream<pb::GetBuildLogChunk>;

    /// The log the session code stored (`AddBuildLog`, builds), bzip2 on
    /// disk, sent as one zstd stream.
    async fn get_build_log(
        &self,
        req: Request<pb::GetBuildLogRequest>,
    ) -> Result<Response<Self::GetBuildLogStream>, Status> {
        let drv = self.path(&req.into_inner().drv_path)?;
        if !drv.is_derivation() {
            return Err(Status::invalid_argument(format!(
                "'{}' is not a derivation",
                drv.base_name()
            )));
        }
        let file = crate::session::build_log_path(&self.daemon, &drv);
        let text = tokio::task::spawn_blocking(move || -> Result<Vec<u8>, Status> {
            let f = match std::fs::File::open(&file) {
                Ok(f) => f,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    return Err(Status::not_found("no build log"));
                }
                Err(e) => return Err(io_status(e)),
            };
            let mut out = Vec::new();
            bzip2::read::BzDecoder::new(f)
                .read_to_end(&mut out)
                .map_err(|e| Status::data_loss(format!("the build log: {e}")))?;
            Ok(out)
        })
        .await
        .map_err(|e| Status::internal(e.to_string()))??;
        let mut enc = Compressor::new().map_err(io_status)?;
        let mut msgs = Vec::new();
        for piece in text.chunks(OUT_PIECE) {
            msgs.push(Ok(pb::GetBuildLogChunk {
                data: enc.chunk(piece).map_err(io_status)?,
            }));
        }
        msgs.push(Ok(pb::GetBuildLogChunk {
            data: enc.finish().map_err(io_status)?,
        }));
        Ok(Response::new(Box::pin(futures::stream::iter(msgs))))
    }
}

/// The decompressed `AddMultipleToStore` stream, as a request body.
struct AddMultipleBody {
    input: Streaming<pb::AddMultipleChunk>,
    dec: Decompressor,
    current: Vec<u8>,
    pos: usize,
}

impl ekabuild_wire::cas::BodySource for AddMultipleBody {
    fn next_chunk(
        &mut self,
    ) -> ekabuild_wire::cas::BoxFuture<'_, std::io::Result<Option<Vec<u8>>>> {
        Box::pin(async move {
            loop {
                if let Some(p) = self.dec.piece(&self.current, &mut self.pos)? {
                    return Ok(Some(p));
                }
                match futures::StreamExt::next(&mut self.input).await {
                    Some(Ok(m)) => {
                        self.current = m.data;
                        self.pos = 0;
                    }
                    Some(Err(e)) => return Err(std::io::Error::other(e.to_string())),
                    None => return Ok(None),
                }
            }
        })
    }
}

/// `FetchNars`: every path's NAR in order, through one compressor.
async fn fetch_nars(
    c: &mut Client,
    paths: &[StorePath],
    tx: &mpsc::Sender<Result<pb::NarFrame, Status>>,
) -> Result<(), Status> {
    let mut enc = Some(Compressor::new().map_err(io_status)?);
    for (i, p) in paths.iter().enumerate() {
        if c.query_path_info(p).await.map_err(status)?.is_none() {
            return Err(Status::not_found(format!(
                "path '{}' is not valid",
                p.base_name()
            )));
        }
        let index = u32::try_from(i).map_err(|_| Status::invalid_argument("too many paths"))?;
        let (mut nr, mut nw) = tokio::io::duplex(OUT_PIECE);
        let send = async {
            let mut buf = vec![0u8; OUT_PIECE];
            let mut filled = 0;
            loop {
                let n = nr.read(&mut buf[filled..]).await.map_err(io_status)?;
                filled += n;
                if n == 0 || filled == buf.len() {
                    let last = n == 0;
                    let e = enc
                        .as_mut()
                        .ok_or_else(|| Status::internal("compressor gone"))?;
                    let data = e.chunk(&buf[..filled]).map_err(io_status)?;
                    filled = 0;
                    if !data.is_empty() || last {
                        tx.send(Ok(pb::NarFrame {
                            path_index: index,
                            data,
                            eof: last,
                        }))
                        .await
                        .map_err(|_| Status::cancelled("the client went away"))?;
                    }
                    if last {
                        return Ok::<_, Status>(());
                    }
                }
            }
        };
        let dump = async {
            let r = c.nar_from_path(p, &mut nw).await.map_err(status);
            drop(nw);
            r
        };
        let (a, b) = tokio::join!(dump, send);
        a?;
        b?;
    }
    // The zstd stream is left flushed, not ended: a frame after the last
    // path's `eof` would name a path that is complete.
    drop(enc);
    Ok(())
}
