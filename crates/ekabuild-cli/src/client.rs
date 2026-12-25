//! A minimal worker-protocol client (`ekabuild-wire`'s client side): the
//! handshake and `QueryPathInfo`, as the C++ `RemoteStore` sends them
//! (`nix:src/libstore/remote-store.cc`). Works against ekabuildd and a
//! stock `nix-daemon` alike (`docs/m4-design.md` D7).

use std::os::unix::net::UnixStream as StdUnixStream;
use std::path::Path;

use ekabuild_core::path_info::UnkeyedValidPathInfo;
use ekabuild_core::store_path::{StoreDir, StorePath};
use ekabuild_wire::aio::ReadLimits;
use ekabuild_wire::daemon::{Request, Response, StderrMessage};
use ekabuild_wire::worker::{client_handshake, client_post_handshake};
use ekabuild_wire::{WireContext, WorkerVersion};
use tokio::io::{AsyncWriteExt, BufReader};
use tokio::net::UnixStream;
use tokio::net::unix::{OwnedReadHalf, OwnedWriteHalf};

use crate::error::{Error, Result};

/// Longest `STDERR_*` string accepted from the daemon.
const MAX_STRING: u64 = 16 << 20;

/// One connection to a daemon socket.
#[derive(Debug)]
pub(crate) struct Client {
    ctx: WireContext,
    version: WorkerVersion,
    r: BufReader<OwnedReadHalf>,
    w: OwnedWriteHalf,
}

impl Client {
    /// Connects to `socket` and runs the handshake.
    pub(crate) async fn connect(socket: &Path, store_dir: &StoreDir) -> Result<Self> {
        let path = socket.to_owned();
        let store_dir = store_dir.clone();
        let (stream, ctx, version) = tokio::task::spawn_blocking(move || {
            let s = StdUnixStream::connect(&path)
                .map_err(|e| Error::new(format!("connecting to '{}': {e}", path.display())))?;
            let version = client_handshake(&mut &s, &mut &s, &WorkerVersion::latest())?;
            let ctx = WireContext::worker(version.clone()).with_store_dir(store_dir);
            client_post_handshake(&ctx, &mut &s, &mut &s)?;
            s.set_nonblocking(true)?;
            Ok::<_, Error>((s, ctx, version))
        })
        .await
        .map_err(|e| Error::new(format!("handshake task: {e}")))??;
        let (r, w) = UnixStream::from_std(stream)?.into_split();
        let mut c = Self {
            ctx,
            version,
            r: BufReader::new(r),
            w,
        };
        // The greeting ends with a stderr phase (`processConnection`).
        c.stderr_phase().await?;
        Ok(c)
    }

    async fn stderr_phase(&mut self) -> Result<()> {
        loop {
            match StderrMessage::read(&mut self.r, &self.version, MAX_STRING).await? {
                StderrMessage::Last => return Ok(()),
                StderrMessage::Error(e) => return Err(Error::new(format!("daemon: {}", e.msg))),
                StderrMessage::Read(_) => {
                    return Err(Error::new("daemon asked for client data (STDERR_READ)"));
                }
                _ => {}
            }
        }
    }

    /// `QueryPathInfo`: `None` if `path` is not valid.
    pub(crate) async fn query_path_info(
        &mut self,
        path: &StorePath,
    ) -> Result<Option<UnkeyedValidPathInfo>> {
        let req = Request::QueryPathInfo(path.clone());
        let mut buf = Vec::new();
        req.write(&self.ctx, &mut buf)?;
        self.w.write_all(&buf).await?;
        self.w.flush().await?;
        self.stderr_phase().await?;
        match Response::read(req.op(), &self.ctx, &mut self.r, ReadLimits::default()).await? {
            Response::PathInfo(i) => Ok(i),
            other => Err(Error::new(format!(
                "unexpected QueryPathInfo response {other:?}"
            ))),
        }
    }
}
