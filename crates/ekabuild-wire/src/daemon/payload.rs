//! Streamed data that follows an operation's arguments, and the raw NAR
//! that `NarFromPath` sends.

use std::fmt;
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use ekabuild_core::{StoreDir, ValidPathInfo};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};

use crate::aio::{self, FramedSource, NarSource, ReadLimits, Shape, shapes};
use crate::codec::WireContext;
use crate::error::{Result, WireError};
use crate::version::{FEATURE_PROVENANCE, FEATURE_VERSIONED_ADD_TO_STORE_MULTIPLE, WorkerVersion};

use super::logger::{Channel, ConnReader, ConnWriter, StderrMessage};

type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Upstream `BufferedSource`'s default buffer size, the amount a
/// `TunnelSource` asks for per `STDERR_READ` (`serialise.hh`).
const TUNNEL_CHUNK: u64 = 32 * 1024;

enum TunnelState<'a> {
    Idle(&'a mut ConnReader),
    Busy(BoxFuture<'a, (&'a mut ConnReader, Result<Vec<u8>>)>),
    Failed,
}

/// `TunnelSource` (`nix:src/libstore/daemon.cc:198-218`): data pulled from
/// the client with `STDERR_READ len`, answered by a string of at most `len`
/// bytes; an empty answer is end of file, which is an error. Bounded to
/// `remaining` bytes (the `EnsureRead(narSize)` around it, `:1014-1019`).
struct TunnelSource<'a> {
    state: TunnelState<'a>,
    chan: Arc<Channel>,
    buf: Vec<u8>,
    pos: usize,
    remaining: u64,
}

async fn tunnel_read(r: &mut ConnReader, chan: &Channel, len: u64) -> Result<Vec<u8>> {
    let mut msg = Vec::new();
    StderrMessage::Read(len).encode(&WorkerVersion::new(1, 21), &mut msg)?;
    {
        let mut w = chan.writer.lock().await;
        w.write_all(&msg).await?;
        w.flush().await?;
    }
    let data = aio::read_bytes(r, len).await?;
    if data.is_empty() {
        return Err(WireError::Truncated);
    }
    Ok(data)
}

impl AsyncRead for TunnelSource<'_> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        loop {
            if this.pos < this.buf.len() {
                let n = (this.buf.len() - this.pos).min(out.remaining());
                out.put_slice(&this.buf[this.pos..this.pos + n]);
                this.pos += n;
                return Poll::Ready(Ok(()));
            }
            if this.remaining == 0 || out.remaining() == 0 {
                return Poll::Ready(Ok(()));
            }
            match std::mem::replace(&mut this.state, TunnelState::Failed) {
                TunnelState::Idle(r) => {
                    let len = this.remaining.min(TUNNEL_CHUNK);
                    let chan = this.chan.clone();
                    this.state = TunnelState::Busy(Box::pin(async move {
                        let res = tunnel_read(&mut *r, &chan, len).await;
                        (r, res)
                    }));
                }
                TunnelState::Busy(mut fut) => match fut.as_mut().poll(cx) {
                    Poll::Pending => {
                        this.state = TunnelState::Busy(fut);
                        return Poll::Pending;
                    }
                    Poll::Ready((r, res)) => {
                        this.state = TunnelState::Idle(r);
                        let data = res.map_err(into_io)?;
                        this.remaining = this.remaining.saturating_sub(data.len() as u64);
                        this.buf = data;
                        this.pos = 0;
                    }
                },
                TunnelState::Failed => {
                    return Poll::Ready(Err(io::Error::other("tunnel source failed")));
                }
            }
        }
    }
}

fn into_io(e: WireError) -> io::Error {
    match e {
        WireError::Io(e) => e,
        WireError::Truncated => io::ErrorKind::UnexpectedEof.into(),
        e => io::Error::new(io::ErrorKind::InvalidData, e.to_string()),
    }
}

enum Kind<'a> {
    Empty,
    Framed(FramedSource<&'a mut ConnReader>),
    RawNar(NarSource<&'a mut ConnReader>),
    Tunnel(TunnelSource<'a>),
    Buffered { data: Vec<u8>, pos: usize },
    Reader(Pin<Box<dyn AsyncRead + Send + 'a>>),
}

/// The streamed input of an operation, as an [`AsyncRead`]: a framed
/// stream, a raw NAR, a `STDERR_READ` tunnel or a buffer, depending on the
/// opcode and the negotiated version.
///
/// Handlers may read as much as they need; after the handler returns,
/// [`serve_connection`](super::serve_connection) skips whatever is left (as
/// upstream's `~FramedSource` and `EnsureRead::finish` do), so the stream
/// stays in sync even after an error. A read error (malformed framing,
/// truncation, a bad NAR) means the stream can't be trusted: the error is
/// reported and the connection is closed.
pub struct Payload<'a> {
    kind: Kind<'a>,
    poisoned: bool,
}

impl fmt::Debug for Payload<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let kind = match &self.kind {
            Kind::Empty => "empty",
            Kind::Framed(_) => "framed",
            Kind::RawNar(_) => "raw NAR",
            Kind::Tunnel(_) => "tunnel",
            Kind::Buffered { .. } => "buffered",
            Kind::Reader(_) => "reader",
        };
        f.debug_struct("Payload")
            .field("kind", &kind)
            .field("finished", &self.is_finished())
            .field("poisoned", &self.poisoned)
            .finish()
    }
}

impl<'a> Payload<'a> {
    pub(crate) fn empty() -> Self {
        Self {
            kind: Kind::Empty,
            poisoned: false,
        }
    }

    pub(crate) fn framed(r: &'a mut ConnReader, max_frame: u64) -> Self {
        Self {
            kind: Kind::Framed(FramedSource::new(r, max_frame)),
            poisoned: false,
        }
    }

    pub(crate) fn raw_nar(r: &'a mut ConnReader, max_size: u64) -> Self {
        Self {
            kind: Kind::RawNar(NarSource::new(r, max_size)),
            poisoned: false,
        }
    }

    pub(crate) fn tunnel(r: &'a mut ConnReader, chan: Arc<Channel>, size: u64) -> Self {
        Self {
            kind: Kind::Tunnel(TunnelSource {
                state: TunnelState::Idle(r),
                chan,
                buf: Vec::new(),
                pos: 0,
                remaining: size,
            }),
            poisoned: false,
        }
    }

    pub(crate) fn buffered(data: Vec<u8>) -> Self {
        Self {
            kind: Kind::Buffered { data, pos: 0 },
            poisoned: false,
        }
    }

    /// A payload read from `r` (to hand a handler data that did not come
    /// from the connection, e.g. a spooled dump). It counts as finished
    /// only when empty: the caller owns what is left.
    pub fn from_reader(r: impl AsyncRead + Send + 'a) -> Self {
        Self {
            kind: Kind::Reader(Box::pin(r)),
            poisoned: false,
        }
    }

    /// Whether everything has been read.
    pub fn is_finished(&self) -> bool {
        match &self.kind {
            Kind::Empty => true,
            Kind::Framed(f) => f.is_finished(),
            Kind::RawNar(n) => n.is_finished(),
            Kind::Tunnel(t) => t.remaining == 0 && t.pos == t.buf.len(),
            Kind::Buffered { data, pos } => *pos == data.len(),
            Kind::Reader(_) => false,
        }
    }

    /// Whether a read failed, leaving the connection out of sync.
    pub fn is_poisoned(&self) -> bool {
        self.poisoned
    }

    /// Skip the rest; returns the number of bytes skipped.
    pub async fn drain(&mut self) -> io::Result<u64> {
        tokio::io::copy(self, &mut tokio::io::sink()).await
    }

    /// Read the rest into memory, failing beyond `max` bytes (the rest is
    /// then still unread).
    pub async fn read_to_end_bounded(&mut self, max: u64) -> Result<Vec<u8>> {
        let mut out = Vec::new();
        let n = (&mut *self).take(max).read_to_end(&mut out).await?;
        if n as u64 == max && !self.is_finished() {
            let mut probe = [0u8; 1];
            if self.read(&mut probe).await? > 0 {
                return Err(WireError::ValueTooLarge { len: max + 1, max });
            }
        }
        Ok(out)
    }
}

impl AsyncRead for Payload<'_> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.poisoned {
            return Poll::Ready(Err(io::Error::other(
                "the operation's input stream failed earlier",
            )));
        }
        let res = match &mut this.kind {
            Kind::Empty => Poll::Ready(Ok(())),
            Kind::Framed(f) => Pin::new(f).poll_read(cx, buf),
            Kind::RawNar(n) => Pin::new(n).poll_read(cx, buf),
            Kind::Tunnel(t) => Pin::new(t).poll_read(cx, buf),
            Kind::Buffered { data, pos } => {
                let n = (data.len() - *pos).min(buf.remaining());
                buf.put_slice(&data[*pos..*pos + n]);
                *pos += n;
                Poll::Ready(Ok(()))
            }
            Kind::Reader(r) => r.as_mut().poll_read(cx, buf),
        };
        if let Poll::Ready(Err(_)) = &res {
            this.poisoned = true;
        }
        res
    }
}

/// Reads the framed payload of `AddMultipleToStore` (`daemon.cc:540-569`):
/// a `u64` count, then per path a `ValidPathInfo` encoded at protocol 1.16
/// (whatever was negotiated) followed by exactly `narSize` NAR bytes.
///
/// `ultimate` is forced to false for every path, trusted or not, as
/// upstream does. Unread NAR bytes are skipped by the next
/// [`next`](Self::next) (`EnsureRead`).
#[derive(Debug)]
pub struct AddMultipleToStoreReader<'p, 'a> {
    payload: &'p mut Payload<'a>,
    ctx: WireContext,
    shape: &'static Shape,
    limits: ReadLimits,
    remaining: Option<u64>,
    nar_left: u64,
}

impl<'p, 'a> AddMultipleToStoreReader<'p, 'a> {
    /// Path infos at the fixed 1.16, as upstream.
    pub fn new(payload: &'p mut Payload<'a>, store_dir: StoreDir, limits: ReadLimits) -> Self {
        Self {
            payload,
            ctx: WireContext::worker(WorkerVersion::new(1, 16)).with_store_dir(store_dir),
            shape: &shapes::VALID_PATH_INFO_1_16,
            limits,
            remaining: None,
            nar_left: 0,
        }
    }

    /// Path infos at the session's negotiated `version`: with Determinate's
    /// `versionedAddToStoreMultiple` negotiated, they are encoded at it
    /// (so with provenance when `provenance` is negotiated too;
    /// `det:src/libstore/daemon.cc:623`); otherwise at 1.16, as
    /// [`new`](Self::new).
    pub fn for_version(
        payload: &'p mut Payload<'a>,
        store_dir: StoreDir,
        limits: ReadLimits,
        version: &WorkerVersion,
    ) -> Self {
        let mut r = Self::new(payload, store_dir, limits);
        if version.has_feature(FEATURE_VERSIONED_ADD_TO_STORE_MULTIPLE) {
            r.ctx = WireContext::worker(version.clone()).with_store_dir(r.ctx.store_dir.clone());
            if version.has_feature(FEATURE_PROVENANCE) {
                r.shape = &super::ops::VALID_PATH_INFO_PROV;
            }
        }
        r
    }

    /// The number of paths still to come, once known.
    pub fn remaining(&self) -> Option<u64> {
        self.remaining
    }

    /// The next path's info, or `None` after the last. Read its NAR with
    /// [`nar`](Self::nar).
    pub async fn next(&mut self) -> Result<Option<ValidPathInfo>> {
        if self.nar_left > 0 {
            let n = tokio::io::copy(
                &mut (&mut *self.payload).take(self.nar_left),
                &mut tokio::io::sink(),
            )
            .await?;
            if n != self.nar_left {
                return Err(WireError::Truncated);
            }
            self.nar_left = 0;
        }
        let remaining = match self.remaining {
            Some(n) => n,
            None => aio::read_u64(self.payload).await?,
        };
        if remaining == 0 {
            self.remaining = Some(0);
            return Ok(None);
        }
        self.remaining = Some(remaining - 1);
        let mut info: ValidPathInfo =
            aio::read_value(self.payload, &self.ctx, self.shape, self.limits).await?;
        info.info.ultimate = false;
        self.nar_left = info.info.nar_size;
        Ok(Some(info))
    }

    /// The current path's NAR: exactly `narSize` bytes.
    pub fn nar(&mut self) -> NarReader<'_, 'p, 'a> {
        NarReader { owner: self }
    }
}

/// The NAR of the current path of an [`AddMultipleToStoreReader`].
#[derive(Debug)]
pub struct NarReader<'r, 'p, 'a> {
    owner: &'r mut AddMultipleToStoreReader<'p, 'a>,
}

impl AsyncRead for NarReader<'_, '_, '_> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let owner = &mut *self.get_mut().owner;
        if owner.nar_left == 0 || buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let n = std::task::ready!(aio::poll_read_limited(
            &mut *owner.payload,
            cx,
            buf,
            owner.nar_left
        ))?;
        if n == 0 {
            return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
        }
        owner.nar_left -= n as u64;
        Poll::Ready(Ok(()))
    }
}

/// Where `NarFromPath` writes its raw NAR, after `STDERR_LAST`
/// (`daemon.cc:966-972`). Holds the connection's writer; log messages sent
/// meanwhile are queued for the next operation.
pub struct NarSink {
    guard: tokio::sync::OwnedMutexGuard<ConnWriter>,
    written: u64,
}

impl fmt::Debug for NarSink {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NarSink")
            .field("written", &self.written)
            .finish_non_exhaustive()
    }
}

impl NarSink {
    pub(crate) async fn new(chan: &Channel) -> Self {
        Self {
            guard: chan.writer.clone().lock_owned().await,
            written: 0,
        }
    }

    /// Bytes written so far.
    pub fn written(&self) -> u64 {
        self.written
    }
}

impl AsyncWrite for NarSink {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        let n = std::task::ready!(Pin::new(&mut *this.guard).poll_write(cx, buf))?;
        this.written += n as u64;
        Poll::Ready(Ok(n))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.get_mut().guard).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        // The connection outlives the NAR: shutting down means flushing.
        Pin::new(&mut *self.get_mut().guard).poll_flush(cx)
    }
}
