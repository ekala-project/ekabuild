//! Worker-protocol record and replay (Decision 42 (a),
//! research/conformance-testing.md §2.3).
//!
//! A *recording* holds whole client sessions, each cut into the handshake
//! and one [`OpRecord`] per worker operation: the exact bytes the client
//! sent for it (opcode, arguments, payload) and the exact bytes the daemon
//! answered (the stderr phase, the result, `NarFromPath`'s NAR, and, for the
//! last operation, whatever the daemon sent before closing). The cut is made
//! with this crate's codecs ([`Request::read`], [`StderrMessage::read`],
//! [`Response::read`]), so a recording can be replayed operation by
//! operation against another daemon and the two answers decoded and
//! compared ([`decode_reply`], [`read_reply`]).
//!
//! - [`Recording`]: the file format (below), [`RecordingWriter`] appends
//!   sessions as they end.
//! - [`segment`]: cuts the two raw byte streams of one connection into a
//!   [`Session`].
//! - [`run_proxy`]: a transparent Unix-socket proxy that forwards both
//!   directions unchanged and records every connection.
//! - [`decode_hello`], [`read_daemon_hello`], [`read_reply`],
//!   [`decode_reply`]: typed views of the recorded or live answers.
//!
//! # File format (version 1)
//!
//! All numbers are little-endian `u64`, byte strings are the worker
//! protocol's (length, bytes, zero padding to 8):
//!
//! ```text
//! magic    "EKAWREC\0"
//! version  1
//! meta     count, then (key, value) strings     e.g. storeDir
//! session* tag 1, id, start_ns, end_ns,
//!          hello.client, hello.daemon,
//!          op count, then per op: start_ns, opcode, client, daemon,
//!            has_symlink (0/1), then link, target
//!          has_tail (0/1), then reason, client, daemon
//! ```
//!
//! Sessions are appended when their connection closes, so the file is
//! valid after every session. Times are nanoseconds since the recorder
//! started; a replayer orders operations of concurrent sessions by them.
//! An operation that names a symlink the client made (`AddIndirectRoot`:
//! `nix-store --add-root`, `nix-build`'s `result`) also records where the
//! link pointed when the session ended, so a replay can make it again.
//! A *tail* is what could not be cut into operations (an opcode this crate
//! doesn't know, a connection cut mid-operation), kept for inspection and
//! never replayed.

use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};
use std::time::{Duration, Instant};

use ekabuild_core::store_path::StoreDir;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{UnixListener, UnixStream};

use crate::aio::{self, ReadLimits, Shape, shapes};
use crate::codec::WireContext;
use crate::daemon::{
    InputStream, OpError, Request, Response, StderrMessage, op_info, read_framed_raw,
};
use crate::primitives::{read_bytes, read_string, read_u64, write_bytes, write_string, write_u64};
use crate::version::{FEATURES_SINCE, VersionNumber, WorkerVersion};
use crate::worker::{ClientHandshakeInfo, Op, WORKER_MAGIC_1, WORKER_MAGIC_2};
use crate::{Result, WireError};

/// The file magic.
pub const MAGIC: [u8; 8] = *b"EKAWREC\0";
/// The format version this crate writes and reads.
pub const FORMAT_VERSION: u64 = 1;
/// The `meta` key holding the store dir the session's paths live in.
pub const META_STORE_DIR: &str = "storeDir";

const TAG_SESSION: u64 = 1;
/// Largest byte string in a recording (one direction of one operation).
const MAX_BLOB: u64 = 1 << 36;
/// Largest metadata string or tail reason.
const MAX_TEXT: u64 = 1 << 20;
/// Limits for decoding recorded or live traffic: generous, the input is a
/// test daemon's or a recording's.
const LIMITS: ReadLimits = ReadLimits {
    max_string: 1 << 30,
    max_total: 1 << 36,
};

// ---------------------------------------------------------------------------
// Format
// ---------------------------------------------------------------------------

/// A recording: metadata and sessions in the order their connections
/// closed.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Recording {
    pub meta: BTreeMap<String, String>,
    pub sessions: Vec<Session>,
}

/// One client connection.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Session {
    /// Connection number, in accept order.
    pub id: u64,
    /// When the connection was accepted (ns since the recorder started).
    pub start_ns: u64,
    /// When its last byte passed.
    pub end_ns: u64,
    /// The version handshake, post-handshake and the daemon's startup
    /// stderr phase.
    pub hello: Exchange,
    pub ops: Vec<OpRecord>,
    pub tail: Option<Tail>,
}

/// Bytes each side sent.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Exchange {
    pub client: Vec<u8>,
    pub daemon: Vec<u8>,
}

/// One operation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpRecord {
    /// When its first byte left the client (ns since the recorder started).
    pub start_ns: u64,
    /// The opcode ([`Op::from_u64`]).
    pub op: u64,
    /// Opcode, arguments and payload.
    pub client: Vec<u8>,
    /// Stderr phase, result, NAR (and for the last operation, anything the
    /// daemon sent before closing).
    pub daemon: Vec<u8>,
    /// `AddIndirectRoot`: the client-side symlink (link, target) the
    /// operation registers, as it was when the session ended.
    pub symlink: Option<(String, String)>,
}

impl OpRecord {
    /// The operation's name, or its number if unknown.
    pub fn name(&self) -> String {
        Op::from_u64(self.op).map_or_else(|| format!("op{}", self.op), |o| o.name().to_owned())
    }
}

/// Traffic that could not be cut into operations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tail {
    pub reason: String,
    pub client: Vec<u8>,
    pub daemon: Vec<u8>,
}

fn write_header<W: Write + ?Sized>(w: &mut W, meta: &BTreeMap<String, String>) -> Result<()> {
    w.write_all(&MAGIC)?;
    write_u64(w, FORMAT_VERSION)?;
    write_u64(w, meta.len() as u64)?;
    for (k, v) in meta {
        write_string(w, k)?;
        write_string(w, v)?;
    }
    Ok(())
}

impl Session {
    /// Append this session's record.
    pub fn encode<W: Write + ?Sized>(&self, w: &mut W) -> Result<()> {
        write_u64(w, TAG_SESSION)?;
        write_u64(w, self.id)?;
        write_u64(w, self.start_ns)?;
        write_u64(w, self.end_ns)?;
        write_bytes(w, &self.hello.client)?;
        write_bytes(w, &self.hello.daemon)?;
        write_u64(w, self.ops.len() as u64)?;
        for op in &self.ops {
            write_u64(w, op.start_ns)?;
            write_u64(w, op.op)?;
            write_bytes(w, &op.client)?;
            write_bytes(w, &op.daemon)?;
            match &op.symlink {
                None => write_u64(w, 0)?,
                Some((link, target)) => {
                    write_u64(w, 1)?;
                    write_string(w, link)?;
                    write_string(w, target)?;
                }
            }
        }
        match &self.tail {
            None => write_u64(w, 0)?,
            Some(t) => {
                write_u64(w, 1)?;
                write_string(w, &t.reason)?;
                write_bytes(w, &t.client)?;
                write_bytes(w, &t.daemon)?;
            }
        }
        Ok(())
    }

    fn decode(r: &mut &[u8]) -> Result<Self> {
        let id = read_u64(r)?;
        let start_ns = read_u64(r)?;
        let end_ns = read_u64(r)?;
        let hello = Exchange {
            client: read_bytes(r, MAX_BLOB)?,
            daemon: read_bytes(r, MAX_BLOB)?,
        };
        let n = read_u64(r)?;
        let mut ops = Vec::new();
        for _ in 0..n {
            let start_ns = read_u64(r)?;
            let op = read_u64(r)?;
            let client = read_bytes(r, MAX_BLOB)?;
            let daemon = read_bytes(r, MAX_BLOB)?;
            let symlink = match read_u64(r)? {
                0 => None,
                1 => Some((read_string(r, MAX_TEXT)?, read_string(r, MAX_TEXT)?)),
                t => {
                    return Err(WireError::InvalidTag {
                        what: "recording symlink flag",
                        value: t,
                    });
                }
            };
            ops.push(OpRecord {
                start_ns,
                op,
                client,
                daemon,
                symlink,
            });
        }
        let tail = match read_u64(r)? {
            0 => None,
            1 => Some(Tail {
                reason: read_string(r, MAX_TEXT)?,
                client: read_bytes(r, MAX_BLOB)?,
                daemon: read_bytes(r, MAX_BLOB)?,
            }),
            t => {
                return Err(WireError::InvalidTag {
                    what: "recording tail flag",
                    value: t,
                });
            }
        };
        Ok(Self {
            id,
            start_ns,
            end_ns,
            hello,
            ops,
            tail,
        })
    }
}

impl Recording {
    /// The whole file.
    pub fn encode(&self) -> Result<Vec<u8>> {
        let mut out = Vec::new();
        write_header(&mut out, &self.meta)?;
        for s in &self.sessions {
            s.encode(&mut out)?;
        }
        Ok(out)
    }

    /// Parse a whole file.
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let mut r = bytes;
        if r.len() < MAGIC.len() || r[..MAGIC.len()] != MAGIC {
            return Err(WireError::invalid("recording", "not an ekabuild recording"));
        }
        r = &r[MAGIC.len()..];
        let version = read_u64(&mut r)?;
        if version != FORMAT_VERSION {
            return Err(WireError::invalid(
                "recording",
                format!("format version {version}, this build reads {FORMAT_VERSION}"),
            ));
        }
        let mut meta = BTreeMap::new();
        for _ in 0..read_u64(&mut r)? {
            let k = read_string(&mut r, MAX_TEXT)?;
            let v = read_string(&mut r, MAX_TEXT)?;
            meta.insert(k, v);
        }
        let mut sessions = Vec::new();
        while !r.is_empty() {
            match read_u64(&mut r)? {
                TAG_SESSION => sessions.push(Session::decode(&mut r)?),
                t => {
                    return Err(WireError::InvalidTag {
                        what: "recording record",
                        value: t,
                    });
                }
            }
        }
        Ok(Self { meta, sessions })
    }

    /// Read a file.
    pub fn read_file(path: &Path) -> Result<Self> {
        Self::decode(&std::fs::read(path)?)
    }

    /// The store dir the recording was made in ([`META_STORE_DIR`]).
    pub fn store_dir(&self) -> Option<StoreDir> {
        self.meta.get(META_STORE_DIR).map(|s| StoreDir::new(s))
    }

    /// Number of operations in all sessions.
    pub fn op_count(&self) -> usize {
        self.sessions.iter().map(|s| s.ops.len()).sum()
    }
}

/// Writes a recording one session at a time; the file is complete after
/// each [`append`](Self::append).
#[derive(Debug)]
pub struct RecordingWriter {
    file: std::fs::File,
    sessions: u64,
}

impl RecordingWriter {
    /// Create (truncate) `path` and write the header.
    pub fn create(path: &Path, meta: &BTreeMap<String, String>) -> Result<Self> {
        let mut file = std::fs::File::create(path)?;
        let mut head = Vec::new();
        write_header(&mut head, meta)?;
        file.write_all(&head)?;
        file.flush()?;
        Ok(Self { file, sessions: 0 })
    }

    pub fn append(&mut self, s: &Session) -> Result<()> {
        let mut buf = Vec::new();
        s.encode(&mut buf)?;
        self.file.write_all(&buf)?;
        self.file.flush()?;
        self.sessions += 1;
        Ok(())
    }

    /// Sessions written so far.
    pub fn sessions(&self) -> u64 {
        self.sessions
    }
}

// ---------------------------------------------------------------------------
// Typed views
// ---------------------------------------------------------------------------

/// Run a future that never waits (its reads are from a byte slice).
fn now<F: Future>(f: F) -> Option<F::Output> {
    let mut f = std::pin::pin!(f);
    let mut cx = Context::from_waker(Waker::noop());
    match f.as_mut().poll(&mut cx) {
        Poll::Ready(v) => Some(v),
        Poll::Pending => None,
    }
}

fn now_or<T>(f: impl Future<Output = Result<T>>) -> Result<T> {
    now(f).unwrap_or_else(|| Err(WireError::invalid("recording", "decoder would block")))
}

/// What the daemon sent during the handshake.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DaemonHello {
    /// The daemon's protocol version.
    pub version: VersionNumber,
    /// The features the daemon offered (empty before 1.38).
    pub features: BTreeSet<String>,
    /// The negotiated version and features.
    pub negotiated: WorkerVersion,
    pub info: ClientHandshakeInfo,
    /// The startup stderr phase, without its `STDERR_LAST`.
    pub stderr: Vec<StderrMessage>,
    /// A `STDERR_ERROR` ending the startup phase.
    pub error: Option<OpError>,
}

impl DaemonHello {
    /// The wire context of the session's operations.
    pub fn context(&self, store_dir: &StoreDir) -> WireContext {
        let mut ctx =
            WireContext::worker(self.negotiated.clone()).with_store_dir(store_dir.clone());
        ctx.max_string_len = LIMITS.max_string;
        ctx
    }
}

/// Both sides of a recorded handshake.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hello {
    pub client_version: VersionNumber,
    /// The features the client offered (empty before 1.38).
    pub client_features: BTreeSet<String>,
    pub daemon: DaemonHello,
}

/// Read the daemon's side of the handshake: magic and version, its
/// features (from 1.38), the [`ClientHandshakeInfo`] and the startup stderr
/// phase (`daemon.cc:1209-1215`), given what the client sent.
pub async fn read_daemon_hello<R: AsyncRead + Unpin + ?Sized>(
    r: &mut R,
    client_version: VersionNumber,
    client_features: &BTreeSet<String>,
) -> Result<DaemonHello> {
    let magic = aio::read_u64(r).await?;
    if magic != WORKER_MAGIC_2 {
        return Err(WireError::BadMagic {
            expected: WORKER_MAGIC_2,
            got: magic,
        });
    }
    let version = VersionNumber::from_wire(aio::read_u64(r).await?);
    let number = version.min(client_version);
    let mut features = BTreeSet::new();
    if number >= FEATURES_SINCE {
        features = aio::read_value(r, &WireContext::common(), &shapes::STRS, LIMITS).await?;
    }
    let negotiated = WorkerVersion {
        number,
        features: features.intersection(client_features).cloned().collect(),
    };
    let ctx = WireContext::worker(negotiated.clone());
    let mut raw = Vec::new();
    if negotiated.at_least(1, 33) {
        aio::read_shaped(r, &Shape::Str, LIMITS, &mut raw).await?;
    }
    if negotiated.at_least(1, 35) {
        aio::read_shaped(r, &Shape::U64, LIMITS, &mut raw).await?;
    }
    let info: ClientHandshakeInfo = ctx.decode_exact(&raw)?;
    let mut stderr = Vec::new();
    let mut error = None;
    loop {
        match StderrMessage::read(r, &negotiated, LIMITS.max_string).await? {
            StderrMessage::Last => break,
            StderrMessage::Error(e) => {
                error = Some(e);
                break;
            }
            m => stderr.push(m),
        }
    }
    Ok(DaemonHello {
        version,
        features,
        negotiated,
        info,
        stderr,
        error,
    })
}

/// Parse the client's side of the handshake from `c`, given the daemon's
/// version (it decides whether features are exchanged).
fn parse_client_hello(
    c: &mut &[u8],
    daemon_version: VersionNumber,
) -> Result<(VersionNumber, BTreeSet<String>)> {
    let magic = read_u64(c)?;
    if magic != WORKER_MAGIC_1 {
        return Err(WireError::BadMagic {
            expected: WORKER_MAGIC_1,
            got: magic,
        });
    }
    let version = VersionNumber::from_wire(read_u64(c)?);
    let number = version.min(daemon_version);
    let mut features = BTreeSet::new();
    if number >= FEATURES_SINCE {
        features = crate::primitives::read_strings(c, MAX_TEXT)?
            .into_iter()
            .collect();
    }
    // Post-handshake: obsolete CPU affinity (≥ 1.14) and reserveSpace
    // (≥ 1.11), `worker-protocol-connection.cc:213-223`.
    if number >= VersionNumber::new(1, 14) && read_u64(c)? != 0 {
        read_u64(c)?;
    }
    if number >= VersionNumber::new(1, 11) {
        read_u64(c)?;
    }
    Ok((version, features))
}

/// The daemon's version from the first 16 bytes of its stream.
fn peek_daemon_version(d: &[u8]) -> Result<VersionNumber> {
    let mut r = d;
    let magic = read_u64(&mut r)?;
    if magic != WORKER_MAGIC_2 {
        return Err(WireError::BadMagic {
            expected: WORKER_MAGIC_2,
            got: magic,
        });
    }
    Ok(VersionNumber::from_wire(read_u64(&mut r)?))
}

/// Parse a recorded handshake; returns it and the bytes each side used.
fn parse_hello(c: &mut &[u8], d: &mut &[u8]) -> Result<Hello> {
    let daemon_version = peek_daemon_version(d)?;
    let (client_version, client_features) = parse_client_hello(c, daemon_version)?;
    let daemon = now_or(read_daemon_hello(d, client_version, &client_features))?;
    Ok(Hello {
        client_version,
        client_features,
        daemon,
    })
}

/// Decode a recorded handshake ([`Session::hello`]).
pub fn decode_hello(hello: &Exchange) -> Result<Hello> {
    let mut c = hello.client.as_slice();
    let mut d = hello.daemon.as_slice();
    parse_hello(&mut c, &mut d)
}

/// How an operation's answer ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReplyEnd {
    /// `STDERR_LAST` and the result.
    Last(Response),
    /// `STDERR_ERROR`.
    Error(OpError),
    /// The answer could not be read to its end (end of file, a decoding
    /// error, a `STDERR_READ` this module doesn't serve).
    Broken(String),
}

/// A decoded answer to one operation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reply {
    /// The stderr phase without its final message.
    pub stderr: Vec<StderrMessage>,
    pub end: ReplyEnd,
    /// `NarFromPath`'s NAR.
    pub nar: Option<Vec<u8>>,
    /// Messages after the answer: what a daemon sends before closing (the
    /// second `STDERR_ERROR` of a fatal error, `daemon.cc:1234-1266`).
    pub trailing: Vec<StderrMessage>,
    /// Bytes after the answer that are not stderr messages.
    pub garbage: usize,
}

/// Read the answer to `op` (sent in `ctx`) from a stream: the stderr phase,
/// then the result (or the error), then `NarFromPath`'s NAR. Never fails:
/// what can't be read is [`ReplyEnd::Broken`].
pub async fn read_reply<R: AsyncRead + Unpin + ?Sized>(
    op: Op,
    ctx: &WireContext,
    r: &mut R,
) -> Reply {
    let mut reply = Reply {
        stderr: Vec::new(),
        end: ReplyEnd::Broken(String::new()),
        nar: None,
        trailing: Vec::new(),
        garbage: 0,
    };
    let Some(version) = ctx.worker_version().cloned() else {
        reply.end = ReplyEnd::Broken("not a worker-protocol context".into());
        return reply;
    };
    loop {
        match StderrMessage::read(r, &version, LIMITS.max_string).await {
            Ok(StderrMessage::Last) => break,
            Ok(StderrMessage::Error(e)) => {
                reply.end = ReplyEnd::Error(e);
                return reply;
            }
            Ok(StderrMessage::Read(_)) => {
                reply.end = ReplyEnd::Broken(
                    "the daemon asked for data (STDERR_READ); recordings of that are not replayable"
                        .into(),
                );
                return reply;
            }
            Ok(m) => reply.stderr.push(m),
            Err(e) => {
                reply.end = ReplyEnd::Broken(format!("stderr phase: {e}"));
                return reply;
            }
        }
    }
    match Response::read(op, ctx, r, LIMITS).await {
        Ok(resp) => reply.end = ReplyEnd::Last(resp),
        Err(e) => {
            reply.end = ReplyEnd::Broken(format!("result: {e}"));
            return reply;
        }
    }
    if op_info(op).nar_after_last {
        match aio::read_raw_nar(r, LIMITS.max_total).await {
            Ok(nar) => reply.nar = Some(nar),
            Err(e) => reply.end = ReplyEnd::Broken(format!("NAR: {e}")),
        }
    }
    reply
}

/// Stderr messages until `bytes` ends; returns them and the number of
/// bytes that were not messages.
pub fn decode_trailing(version: &WorkerVersion, bytes: &[u8]) -> (Vec<StderrMessage>, usize) {
    let mut r = bytes;
    let mut out = Vec::new();
    while !r.is_empty() {
        let before = r;
        match now_or(StderrMessage::read(&mut r, version, LIMITS.max_string)) {
            Ok(m) => out.push(m),
            Err(_) => return (out, before.len()),
        }
    }
    (out, 0)
}

/// Decode a recorded answer ([`OpRecord::daemon`]).
pub fn decode_reply(op: Op, ctx: &WireContext, bytes: &[u8]) -> Reply {
    let mut r = bytes;
    let mut reply = now(read_reply(op, ctx, &mut r)).unwrap_or_else(|| Reply {
        stderr: Vec::new(),
        end: ReplyEnd::Broken("decoder would block".into()),
        nar: None,
        trailing: Vec::new(),
        garbage: 0,
    });
    if !matches!(reply.end, ReplyEnd::Broken(_))
        && let Some(v) = ctx.worker_version()
    {
        let (trailing, garbage) = decode_trailing(v, r);
        reply.trailing = trailing;
        reply.garbage = garbage;
    }
    reply
}

// ---------------------------------------------------------------------------
// Segmentation
// ---------------------------------------------------------------------------

/// Which way bytes went.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Direction {
    ToDaemon,
    ToClient,
}

/// Bytes read from one side at one time.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Chunk {
    pub t_ns: u64,
    pub dir: Direction,
    pub data: Vec<u8>,
}

/// One direction of a connection with the time each chunk arrived.
struct Stream {
    buf: Vec<u8>,
    marks: Vec<(usize, u64)>,
}

impl Stream {
    fn collect(chunks: &[Chunk], dir: Direction) -> Self {
        let mut s = Self {
            buf: Vec::new(),
            marks: Vec::new(),
        };
        for c in chunks.iter().filter(|c| c.dir == dir) {
            s.marks.push((s.buf.len(), c.t_ns));
            s.buf.extend_from_slice(&c.data);
        }
        s
    }

    /// When the byte at `pos` arrived.
    fn time_at(&self, pos: usize) -> u64 {
        let i = self.marks.partition_point(|(o, _)| *o <= pos);
        self.marks.get(i.saturating_sub(1)).map_or(0, |(_, t)| *t)
    }
}

/// Read a request and its payload, as the daemon does.
async fn read_request<R: AsyncRead + Unpin + ?Sized>(
    op: Op,
    ctx: &WireContext,
    r: &mut R,
) -> std::result::Result<Request, String> {
    let v = ctx
        .worker_version()
        .ok_or("not a worker-protocol context")?
        .clone();
    let req = Request::read(op, ctx, r, LIMITS)
        .await
        .map_err(|e| format!("{} arguments: {}", op.name(), e.error.msg))?;
    let framed = match op_info(op).input {
        InputStream::None => return Ok(req),
        InputStream::Framed => true,
        InputStream::AddToStore => v.at_least(1, 25),
        InputStream::AddToStoreNar if v.at_least(1, 23) => true,
        InputStream::AddToStoreNar if v.at_least(1, 21) => {
            return Err(
                "AddToStoreNar at protocol 1.21-1.22 tunnels its NAR with STDERR_READ; not recordable"
                    .into(),
            );
        }
        InputStream::AddToStoreNar => false,
    };
    if framed {
        let mut sink = Vec::new();
        read_framed_raw(r, LIMITS, &mut sink)
            .await
            .map_err(|e| format!("{} payload: {e}", op.name()))?;
    } else {
        aio::read_raw_nar(r, LIMITS.max_total)
            .await
            .map_err(|e| format!("{} NAR: {e}", op.name()))?;
    }
    Ok(req)
}

/// Cut one connection's traffic into a [`Session`]. `chunks` are in the
/// order they were read; `store_dir` is the daemon's.
pub fn segment(id: u64, start_ns: u64, chunks: &[Chunk], store_dir: &StoreDir) -> Session {
    let c = Stream::collect(chunks, Direction::ToDaemon);
    let d = Stream::collect(chunks, Direction::ToClient);
    let mut session = Session {
        id,
        start_ns,
        end_ns: chunks.last().map_or(start_ns, |c| c.t_ns),
        ..Session::default()
    };
    let mut cs = c.buf.as_slice();
    let mut ds = d.buf.as_slice();
    let hello = match parse_hello(&mut cs, &mut ds) {
        Ok(h) => h,
        Err(e) => {
            session.tail = Some(Tail {
                reason: format!("handshake: {e}"),
                client: c.buf.clone(),
                daemon: d.buf.clone(),
            });
            return session;
        }
    };
    let used = |all: &[u8], rest: &[u8]| all.len() - rest.len();
    session.hello = Exchange {
        client: c.buf[..used(&c.buf, cs)].to_vec(),
        daemon: d.buf[..used(&d.buf, ds)].to_vec(),
    };
    let ctx = hello.daemon.context(store_dir);
    while !cs.is_empty() {
        let c0 = used(&c.buf, cs);
        let d0 = used(&d.buf, ds);
        let res = (|| {
            let code = read_u64(&mut cs).map_err(|e| format!("opcode: {e}"))?;
            let op = Op::from_u64(code).ok_or_else(|| format!("unknown opcode {code}"))?;
            let req = now(read_request(op, &ctx, &mut cs))
                .unwrap_or(Err("decoder would block".into()))?;
            let reply = now(read_reply(op, &ctx, &mut ds));
            match reply.map(|r| r.end) {
                Some(ReplyEnd::Broken(e)) => Err(format!("{} answer: {e}", op.name())),
                None => Err("decoder would block".into()),
                Some(_) => Ok((code, req)),
            }
        })();
        match res {
            Ok((code, req)) => session.ops.push(OpRecord {
                start_ns: c.time_at(c0),
                op: code,
                client: c.buf[c0..used(&c.buf, cs)].to_vec(),
                daemon: d.buf[d0..used(&d.buf, ds)].to_vec(),
                symlink: match req {
                    Request::AddIndirectRoot(link) => std::fs::read_link(&link)
                        .ok()
                        .map(|t| (link, t.to_string_lossy().into_owned())),
                    _ => None,
                },
            }),
            Err(reason) => {
                session.tail = Some(Tail {
                    reason,
                    client: c.buf[c0..].to_vec(),
                    daemon: d.buf[d0..].to_vec(),
                });
                return session;
            }
        }
    }
    // What the daemon sent after the last answer (before closing) belongs
    // to that answer.
    if !ds.is_empty() {
        match session.ops.last_mut() {
            Some(op) => op.daemon.extend_from_slice(ds),
            None => session.hello.daemon.extend_from_slice(ds),
        }
    }
    session
}

// ---------------------------------------------------------------------------
// Proxy
// ---------------------------------------------------------------------------

/// What [`run_proxy`] records.
#[derive(Debug, Clone)]
pub struct ProxyConfig {
    /// The daemon's socket.
    pub upstream: PathBuf,
    /// The daemon's store dir (store paths are decoded against it).
    pub store_dir: StoreDir,
    /// Stop accepting after this many connections.
    pub max_sessions: Option<u64>,
    /// After `stop`, how long open connections may still run before they
    /// are cut (and recorded with a tail).
    pub drain: Duration,
}

/// One connection's chunks, shared by its two pumps.
type SharedChunks = Arc<Mutex<Vec<Chunk>>>;

fn ns_since(epoch: Instant) -> u64 {
    u64::try_from(epoch.elapsed().as_nanos()).unwrap_or(u64::MAX)
}

/// Copy `r` to `w`, recording each chunk before forwarding it (so a
/// chunk's time is never after the other side could have answered it).
async fn pump<R, W>(mut r: R, mut w: W, dir: Direction, chunks: &Mutex<Vec<Chunk>>, epoch: Instant)
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut buf = vec![0u8; 64 << 10];
    loop {
        let n = match r.read(&mut buf).await {
            Ok(0) | Err(_) => break,
            Ok(n) => n,
        };
        if let Ok(mut c) = chunks.lock() {
            c.push(Chunk {
                t_ns: ns_since(epoch),
                dir,
                data: buf[..n].to_vec(),
            });
        }
        if w.write_all(&buf[..n]).await.is_err() {
            break;
        }
    }
    let _ = w.shutdown().await;
}

/// Forward one connection and cut its traffic into a session.
async fn record_connection(
    client: UnixStream,
    cfg: &ProxyConfig,
    epoch: Instant,
    chunks: &Mutex<Vec<Chunk>>,
) -> std::io::Result<()> {
    let daemon = UnixStream::connect(&cfg.upstream).await?;
    let (cr, cw) = client.into_split();
    let (dr, dw) = daemon.into_split();
    tokio::join!(
        pump(cr, dw, Direction::ToDaemon, chunks, epoch),
        pump(dr, cw, Direction::ToClient, chunks, epoch),
    );
    Ok(())
}

fn finish_session(
    id: u64,
    start_ns: u64,
    chunks: &Mutex<Vec<Chunk>>,
    cfg: &ProxyConfig,
    writer: &Mutex<RecordingWriter>,
    cut: bool,
) -> Result<()> {
    let chunks = chunks.lock().map(|c| c.clone()).unwrap_or_default();
    let mut s = segment(id, start_ns, &chunks, &cfg.store_dir);
    if cut && s.tail.is_none() {
        s.tail = Some(Tail {
            reason: "connection cut by the recorder".into(),
            client: Vec::new(),
            daemon: Vec::new(),
        });
    }
    let mut w = writer
        .lock()
        .map_err(|_| WireError::invalid("recording", "writer lock poisoned"))?;
    w.append(&s)
}

/// Accept clients on `listener`, forward each to `cfg.upstream` unchanged,
/// and append each connection to `writer` as a [`Session`] when it closes.
/// Returns, with the number of sessions written, once `stop` resolves and
/// the open connections have ended or `drain` passed; or, after
/// `max_sessions` connections, once they have all ended (or `stop`
/// resolves, then as before).
pub async fn run_proxy<F: Future<Output = ()>>(
    listener: UnixListener,
    cfg: ProxyConfig,
    writer: Arc<Mutex<RecordingWriter>>,
    stop: F,
) -> std::io::Result<u64> {
    let cfg = Arc::new(cfg);
    let epoch = Instant::now();
    let mut tasks = tokio::task::JoinSet::new();
    let mut accepted = 0u64;
    let mut open: Vec<(u64, u64, SharedChunks)> = Vec::new();
    let done: Arc<Mutex<BTreeSet<u64>>> = Arc::default();
    let mut stop = std::pin::pin!(stop);
    let mut stopped = false;
    loop {
        if cfg.max_sessions.is_some_and(|m| accepted >= m) {
            break;
        }
        tokio::select! {
            () = &mut stop => {
                stopped = true;
                break;
            }
            res = listener.accept() => {
                let (client, _) = res?;
                let id = accepted;
                accepted += 1;
                let start_ns = ns_since(epoch);
                let chunks: SharedChunks = Arc::default();
                open.push((id, start_ns, chunks.clone()));
                let (cfg, writer, done) = (cfg.clone(), writer.clone(), done.clone());
                tasks.spawn(async move {
                    let res = record_connection(client, &cfg, epoch, &chunks).await;
                    if let Err(e) = res {
                        tracing::warn!("recorder: connection {id}: {e}");
                    }
                    if let Err(e) = finish_session(id, start_ns, &chunks, &cfg, &writer, false) {
                        tracing::warn!("recorder: writing connection {id}: {e}");
                    }
                    if let Ok(mut d) = done.lock() {
                        d.insert(id);
                    }
                });
            }
            Some(_) = tasks.join_next(), if !tasks.is_empty() => {}
        }
    }
    drop(listener);
    if !stopped {
        // `max_sessions` reached: let those sessions run to their end.
        tokio::select! {
            () = async { while tasks.join_next().await.is_some() {} } => {}
            () = &mut stop => {}
        }
    }
    let drained = tokio::time::timeout(cfg.drain, async {
        while tasks.join_next().await.is_some() {}
    })
    .await;
    if drained.is_err() {
        tasks.abort_all();
        while tasks.join_next().await.is_some() {}
        let done = done.lock().map(|d| d.clone()).unwrap_or_default();
        for (id, start_ns, chunks) in &open {
            if !done.contains(id)
                && let Err(e) = finish_session(*id, *start_ns, chunks, &cfg, &writer, true)
            {
                tracing::warn!("recorder: writing connection {id}: {e}");
            }
        }
    }
    let n = writer.lock().map(|w| w.sessions()).unwrap_or(0);
    Ok(n)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use super::*;

    fn sample() -> Recording {
        let mut meta = BTreeMap::new();
        meta.insert(META_STORE_DIR.to_owned(), "/tmp/x/store".to_owned());
        meta.insert("note".to_owned(), "ünïcode ok".to_owned());
        Recording {
            meta,
            sessions: vec![
                Session {
                    id: 0,
                    start_ns: 5,
                    end_ns: 99,
                    hello: Exchange {
                        client: vec![1, 2, 3],
                        daemon: vec![4; 17],
                    },
                    ops: vec![
                        OpRecord {
                            start_ns: 10,
                            op: Op::IsValidPath as u64,
                            client: vec![9; 9],
                            daemon: vec![],
                            symlink: None,
                        },
                        OpRecord {
                            start_ns: 20,
                            op: Op::NarFromPath as u64,
                            client: vec![],
                            daemon: vec![7; 1000],
                            symlink: Some(("/tmp/x/result".into(), "/tmp/x/store/a".into())),
                        },
                    ],
                    tail: None,
                },
                Session {
                    id: 1,
                    tail: Some(Tail {
                        reason: "cut".into(),
                        client: vec![1],
                        daemon: vec![],
                    }),
                    ..Session::default()
                },
            ],
        }
    }

    #[test]
    fn format_round_trip() {
        let rec = sample();
        let bytes = rec.encode().unwrap();
        assert_eq!(&bytes[..8], b"EKAWREC\0");
        assert_eq!(Recording::decode(&bytes).unwrap(), rec);
        assert_eq!(rec.op_count(), 2);
        assert_eq!(rec.store_dir().unwrap().as_str(), "/tmp/x/store");
        // A session cut short is an error, not a silently shorter file.
        assert!(Recording::decode(&bytes[..bytes.len() - 8]).is_err());
        assert!(Recording::decode(b"EKAWREC\0\x02\0\0\0\0\0\0\0").is_err());
        assert!(Recording::decode(b"not a recording").is_err());
    }

    #[test]
    fn writer_appends_sessions() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("r.ekwrec");
        let rec = sample();
        let mut w = RecordingWriter::create(&path, &rec.meta).unwrap();
        assert_eq!(Recording::read_file(&path).unwrap().sessions.len(), 0);
        for s in &rec.sessions {
            w.append(s).unwrap();
        }
        assert_eq!(w.sessions(), 2);
        assert_eq!(Recording::read_file(&path).unwrap(), rec);
    }

    #[test]
    fn stream_times() {
        let chunks = vec![
            Chunk {
                t_ns: 1,
                dir: Direction::ToDaemon,
                data: vec![0; 4],
            },
            Chunk {
                t_ns: 2,
                dir: Direction::ToClient,
                data: vec![0; 4],
            },
            Chunk {
                t_ns: 3,
                dir: Direction::ToDaemon,
                data: vec![0; 4],
            },
        ];
        let s = Stream::collect(&chunks, Direction::ToDaemon);
        assert_eq!(s.buf.len(), 8);
        assert_eq!(s.time_at(0), 1);
        assert_eq!(s.time_at(3), 1);
        assert_eq!(s.time_at(4), 3);
        assert_eq!(s.time_at(7), 3);
    }

    #[test]
    fn garbage_is_a_handshake_tail() {
        let chunks = vec![Chunk {
            t_ns: 1,
            dir: Direction::ToDaemon,
            data: b"GET / HTTP/1.1\r\n".to_vec(),
        }];
        let s = segment(3, 0, &chunks, &StoreDir::default());
        assert!(s.ops.is_empty());
        assert!(s.tail.unwrap().reason.starts_with("handshake"));
    }
}
