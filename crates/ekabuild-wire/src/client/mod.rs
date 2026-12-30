//! Async clients of the worker protocol (`unix://`, `daemon`, `ssh-ng://`)
//! and the serve protocol (`nix-store --serve`, `ssh://`).
//!
//! - [`WorkerClient`]: the handshake as a client (1.18–1.38, feature sets),
//!   the stderr phase (log lines, activities and results go to a
//!   [`LogSink`]; `STDERR_READ` is answered from the operation's source),
//!   and the operations remote building needs, each version-gated as
//!   upstream `RemoteStore` does (`nix:src/libstore/remote-store.cc`,
//!   `nix:src/libstore/worker-protocol-connection.cc`).
//! - [`ServeClient`]: the legacy serve protocol as `LegacySSHStore` speaks it
//!   (`nix:src/libstore/legacy-ssh-store.cc`,
//!   `nix:src/libstore/serve-protocol-connection.cc`).
//!
//! Both are generic over a split [`AsyncRead`](tokio::io::AsyncRead) /
//! [`AsyncWrite`](tokio::io::AsyncWrite) pair, so they run over a Unix
//! socket, an ssh child's stdio, or `tokio::io::duplex` in tests.
//!
//! Requests are encoded with the same codecs as the server
//! ([`Request::write`](crate::daemon::Request::write),
//! [`Response::read`](crate::daemon::Response::read)), so both sides stay
//! byte-exact with the upstream golden data.
//!
//! **Errors.** A [`ClientError::Remote`] is an error the peer reported for
//! one operation (`STDERR_ERROR`); the connection stays usable, as upstream
//! (`daemonException`). Any other error leaves the stream in an unknown
//! state: the client marks itself broken and every later call fails with
//! [`ClientError::Broken`]. Callers drop broken connections.

pub mod cas;
mod serve;
pub mod sync;
mod worker;

use std::io;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::mpsc;

use crate::aio::NarSource;
use crate::daemon::{OpError, StderrMessage};
use crate::error::WireError;

pub use serve::{ServeClient, ServeClientConfig};
pub use worker::{PrivateStream, WorkerClient, WorkerClientConfig};

/// Why a client operation failed.
#[derive(Debug, thiserror::Error)]
pub enum ClientError {
    /// The peer reported an error for this operation (`STDERR_ERROR`). The
    /// connection is still usable, unless the peer closed it (a fatal
    /// error before `startWork`), which the next call reports.
    #[error("{}", .0.msg)]
    Remote(OpError),
    /// Reading or writing the connection failed, or the peer sent
    /// something malformed.
    #[error(transparent)]
    Wire(#[from] WireError),
    /// The peer broke the protocol (an unexpected message or value).
    #[error("protocol error: {0}")]
    Protocol(String),
    /// The request can't be encoded at the negotiated version (e.g. a
    /// derived path without a legacy form). Nothing was sent.
    #[error("cannot encode the request: {0}")]
    Encode(WireError),
    /// The operation is not available at the negotiated version or
    /// features. Nothing was sent.
    #[error("{op} is not supported by the remote ({negotiated}): {reason}")]
    Unsupported {
        op: &'static str,
        negotiated: String,
        reason: &'static str,
    },
    /// The caller's data source (a NAR to upload) or sink (a NAR being
    /// downloaded) failed.
    #[error("local data: {0}")]
    Local(io::Error),
    /// An earlier error left the connection in an unknown state.
    #[error("the connection is unusable after an earlier error")]
    Broken,
}

impl ClientError {
    /// Whether the error leaves the connection usable (the peer reported
    /// it, or nothing was sent).
    pub fn is_recoverable(&self) -> bool {
        matches!(
            self,
            Self::Remote(_) | Self::Unsupported { .. } | Self::Encode(_)
        )
    }

    /// The peer's error, if this is one.
    pub fn remote(&self) -> Option<&OpError> {
        match self {
            Self::Remote(e) => Some(e),
            _ => None,
        }
    }
}

impl From<io::Error> for ClientError {
    fn from(e: io::Error) -> Self {
        Self::Wire(e.into())
    }
}

/// Result alias for client operations.
pub type ClientResult<T> = std::result::Result<T, ClientError>;

/// Where a [`WorkerClient`] forwards the daemon's log messages:
/// [`StderrMessage::Next`], [`StderrMessage::StartActivity`],
/// [`StderrMessage::StopActivity`] and [`StderrMessage::Result`], in the
/// order they arrive (upstream hands them to its `logger`,
/// `worker-protocol-connection.cc:84-105`).
///
/// Called on the connection's task: it must not block.
pub trait LogSink: Send {
    fn log(&mut self, msg: StderrMessage);
}

/// Drops every message.
#[derive(Debug, Clone, Copy, Default)]
pub struct DiscardLogs;

impl LogSink for DiscardLogs {
    fn log(&mut self, _: StderrMessage) {}
}

impl<F: FnMut(StderrMessage) + Send> LogSink for F {
    fn log(&mut self, msg: StderrMessage) {
        self(msg)
    }
}

impl LogSink for Vec<StderrMessage> {
    fn log(&mut self, msg: StderrMessage) {
        self.push(msg);
    }
}

/// Sends each message to a channel; a closed channel drops them.
impl LogSink for mpsc::UnboundedSender<StderrMessage> {
    fn log(&mut self, msg: StderrMessage) {
        let _ = self.send(msg);
    }
}

/// Copy a raw NAR from the connection to `out`, stopping exactly at its
/// end (`copyNAR`). The outer error is the connection's; the inner one is
/// `out`'s, after which the rest of the NAR was still read so the
/// connection stays in sync.
async fn copy_nar<R, O>(r: &mut R, max: u64, out: &mut O) -> ClientResult<Result<u64, io::Error>>
where
    R: AsyncRead + Unpin + ?Sized,
    O: AsyncWrite + Unpin + ?Sized,
{
    let mut src = NarSource::new(r, max);
    let mut buf = vec![0u8; worker::CHUNK];
    let mut out_err = None;
    let mut total = 0u64;
    loop {
        let n = src.read(&mut buf).await?;
        if n == 0 {
            break;
        }
        total += n as u64;
        if out_err.is_none()
            && let Err(e) = out.write_all(&buf[..n]).await
        {
            out_err = Some(e);
        }
    }
    if out_err.is_none()
        && let Err(e) = out.flush().await
    {
        out_err = Some(e);
    }
    Ok(match out_err {
        Some(e) => Err(e),
        None => Ok(total),
    })
}
