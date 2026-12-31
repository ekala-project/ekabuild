//! A minimal worker-protocol client over `ekabuild-wire`: handshake,
//! `SetOptions`, `BuildPathsWithResults` and `QueryPathInfo`, as the C++
//! `RemoteStore` sends them (`nix:src/libstore/remote-store.cc`).
//!
//! The handshake runs on a blocking socket with the synchronous codecs; the
//! operation loop then switches to tokio to reuse the async `STDERR_*` and
//! response readers.

use std::os::unix::net::UnixStream as StdUnixStream;
use std::path::Path;

use ekabuild_core::build_result::KeyedBuildResult;
use ekabuild_core::path_info::UnkeyedValidPathInfo;
use ekabuild_core::store_path::{StoreDir, StorePath};
use ekabuild_wire::aio::ReadLimits;
use ekabuild_wire::daemon::{ClientSettings, Field, Request, ResultType, StderrMessage, Verbosity};
use ekabuild_wire::worker::{client_handshake, client_post_handshake};
use ekabuild_wire::{WireContext, WorkerVersion};
use tokio::io::{AsyncWriteExt, BufReader};
use tokio::net::UnixStream;
use tokio::net::unix::{OwnedReadHalf, OwnedWriteHalf};

use crate::Error;

/// Longest string accepted from the daemon (log lines, messages).
const MAX_STRING: u64 = 64 << 20;

/// What the daemon sent while an operation ran.
#[derive(Debug, Default)]
pub struct Stderr {
    /// Build log lines (`resBuildLogLine`), in order.
    pub build_log: Vec<String>,
    /// `STDERR_NEXT` messages (warnings, notices).
    pub messages: Vec<String>,
}

/// The result of one operation: its response, or the `STDERR_ERROR`.
pub type OpOutcome<T> = Result<T, String>;

/// One connection to a daemon socket.
#[derive(Debug)]
pub struct Client {
    ctx: WireContext,
    version: WorkerVersion,
    r: BufReader<OwnedReadHalf>,
    w: OwnedWriteHalf,
}

impl Client {
    /// Connects and runs the handshake as a C++ 2.37 client does.
    pub async fn connect(socket: &Path, store_dir: &StoreDir) -> Result<Self, Error> {
        let path = socket.to_owned();
        let store_dir = store_dir.clone();
        let (stream, ctx, version) = tokio::task::spawn_blocking(move || {
            let s = StdUnixStream::connect(&path)
                .map_err(|e| Error::new(format!("connecting to '{}': {e}", path.display())))?;
            let version = client_handshake(&mut &s, &mut &s, &WorkerVersion::latest())?;
            let ctx = WireContext::worker(version.clone()).with_store_dir(store_dir);
            client_post_handshake(&ctx, &mut &s, &mut &s)?;
            s.set_nonblocking(true)
                .map_err(|e| Error::new(format!("socket: {e}")))?;
            Ok::<_, Error>((s, ctx, version))
        })
        .await
        .map_err(|e| Error::new(format!("handshake task: {e}")))??;
        let stream =
            UnixStream::from_std(stream).map_err(|e| Error::new(format!("socket: {e}")))?;
        let (r, w) = stream.into_split();
        let mut c = Self {
            ctx,
            version,
            r: BufReader::new(r),
            w,
        };
        // The daemon ends the greeting with a stderr phase of its own
        // (`processConnection`'s `startWork`/`stopWork`, read by the client's
        // `initConnection` with `processStderr`).
        if let Err(e) = c.stderr_phase(&mut Stderr::default()).await? {
            return Err(Error::new(format!("daemon refused the connection: {e}")));
        }
        Ok(c)
    }

    /// Reads `STDERR_*` messages up to `STDERR_LAST` (`Ok`) or
    /// `STDERR_ERROR` (`Err` with the message and traces).
    async fn stderr_phase(&mut self, stderr: &mut Stderr) -> Result<OpOutcome<()>, Error> {
        loop {
            match StderrMessage::read(&mut self.r, &self.version, MAX_STRING).await? {
                StderrMessage::Last => return Ok(Ok(())),
                StderrMessage::Error(e) => {
                    let mut msg = e.msg;
                    for t in e.traces {
                        msg.push_str("\n… ");
                        msg.push_str(&t);
                    }
                    return Ok(Err(msg));
                }
                StderrMessage::Next(s) => stderr.messages.push(s),
                StderrMessage::Result { ty, fields, .. } if ty == ResultType::BUILD_LOG_LINE => {
                    if let Some(Field::String(line)) = fields.into_iter().next() {
                        stderr.build_log.push(line);
                    }
                }
                StderrMessage::Read(_) => {
                    return Err(Error::new("daemon asked for client data (STDERR_READ)"));
                }
                StderrMessage::Write(_)
                | StderrMessage::StartActivity { .. }
                | StderrMessage::StopActivity(_)
                | StderrMessage::Result { .. }
                | StderrMessage::StartActivityStringly { .. }
                | StderrMessage::ResultStringly { .. } => {}
            }
        }
    }

    /// Sends `req` and reads the stderr phase, then the response.
    pub async fn op(
        &mut self,
        req: &Request,
        stderr: &mut Stderr,
    ) -> Result<OpOutcome<ekabuild_wire::daemon::Response>, Error> {
        let mut buf = Vec::new();
        req.write(&self.ctx, &mut buf)?;
        self.w.write_all(&buf).await.map_err(io_err)?;
        self.w.flush().await.map_err(io_err)?;
        if let Err(e) = self.stderr_phase(stderr).await? {
            return Ok(Err(e));
        }
        let res = ekabuild_wire::daemon::Response::read(
            req.op(),
            &self.ctx,
            &mut self.r,
            ReadLimits::default(),
        )
        .await?;
        Ok(Ok(res))
    }

    /// Sends `req` followed by `payload` as a framed stream (the body of
    /// `AddToStore` ≥ 1.25, `AddToStoreNar` ≥ 1.23 and
    /// `AddMultipleToStore`, `nix:src/libstore/remote-store.cc`), then
    /// reads the stderr phase and the response. The payloads here are
    /// small, so they are written whole before anything is read.
    pub async fn op_with_payload(
        &mut self,
        req: &Request,
        payload: &[u8],
        stderr: &mut Stderr,
    ) -> Result<OpOutcome<ekabuild_wire::daemon::Response>, Error> {
        let mut buf = Vec::new();
        req.write(&self.ctx, &mut buf)?;
        ekabuild_wire::primitives::write_framed(&mut buf, payload, 32 << 10)?;
        self.w.write_all(&buf).await.map_err(io_err)?;
        self.w.flush().await.map_err(io_err)?;
        if let Err(e) = self.stderr_phase(stderr).await? {
            return Ok(Err(e));
        }
        let res = ekabuild_wire::daemon::Response::read(
            req.op(),
            &self.ctx,
            &mut self.r,
            ReadLimits::default(),
        )
        .await?;
        Ok(Ok(res))
    }

    /// The negotiated protocol context (store dir, version).
    pub fn wire_context(&self) -> &WireContext {
        &self.ctx
    }

    /// `SetOptions`.
    pub async fn set_options(&mut self, settings: ClientSettings) -> Result<OpOutcome<()>, Error> {
        let mut ignored = Stderr::default();
        Ok(self
            .op(&Request::SetOptions(settings), &mut ignored)
            .await?
            .map(|_| ()))
    }

    /// `QueryPathInfo`.
    pub async fn query_path_info(
        &mut self,
        path: &StorePath,
    ) -> Result<OpOutcome<Option<UnkeyedValidPathInfo>>, Error> {
        let mut ignored = Stderr::default();
        match self
            .op(&Request::QueryPathInfo(path.clone()), &mut ignored)
            .await?
        {
            Ok(ekabuild_wire::daemon::Response::PathInfo(i)) => Ok(Ok(i)),
            Ok(other) => Err(Error::new(format!(
                "unexpected QueryPathInfo response {other:?}"
            ))),
            Err(e) => Ok(Err(e)),
        }
    }

    /// `BuildPathsWithResults`.
    pub async fn build_paths_with_results(
        &mut self,
        paths: Vec<ekabuild_core::derived_path::DerivedPath>,
        stderr: &mut Stderr,
    ) -> Result<OpOutcome<Vec<KeyedBuildResult>>, Error> {
        self.build_paths_with_results_mode(paths, ekabuild_wire::worker::BuildMode::Normal, stderr)
            .await
    }

    /// `BuildPathsWithResults` with a build mode (e.g. `Check`).
    pub async fn build_paths_with_results_mode(
        &mut self,
        paths: Vec<ekabuild_core::derived_path::DerivedPath>,
        mode: ekabuild_wire::worker::BuildMode,
        stderr: &mut Stderr,
    ) -> Result<OpOutcome<Vec<KeyedBuildResult>>, Error> {
        let req = Request::BuildPathsWithResults(ekabuild_wire::daemon::BuildPathsRequest {
            paths,
            mode,
        });
        match self.op(&req, stderr).await? {
            Ok(ekabuild_wire::daemon::Response::KeyedBuildResults(rs)) => Ok(Ok(rs)),
            Ok(other) => Err(Error::new(format!(
                "unexpected BuildPathsWithResults response {other:?}"
            ))),
            Err(e) => Ok(Err(e)),
        }
    }
}

/// The settings every probe build uses, plus its overrides.
///
/// Mirrors what `nix-store --realise` sends (`remote-store.cc:131-165`),
/// with substitution off, one core, `keep-going`, and verbose build logs so
/// that the daemon streams `resBuildLogLine`.
pub fn probe_settings(overrides: impl IntoIterator<Item = (String, String)>) -> ClientSettings {
    ClientSettings {
        keep_failed: false,
        keep_going: true,
        try_fallback: false,
        verbosity: Verbosity::Error,
        max_build_jobs: 1,
        max_silent_time: 0,
        verbose_build: true,
        build_cores: 1,
        use_substitutes: false,
        overrides: overrides.into_iter().collect(),
    }
}

fn io_err(e: std::io::Error) -> Error {
    Error::new(format!("daemon connection: {e}"))
}
