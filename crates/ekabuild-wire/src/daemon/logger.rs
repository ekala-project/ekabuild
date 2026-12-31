//! The stderr channel: log lines, activities, results, and the
//! `STDERR_LAST` / `STDERR_ERROR` framing of every operation.
//!
//! Mirrors upstream's `TunnelLogger` (`nix:src/libstore/daemon.cc:58-196`)
//! and the client's `processStderrReturn`
//! (`nix:src/libstore/worker-protocol-connection.cc:39-121`).
//!
//! # Lifecycle
//!
//! Upstream every operation calls `startWork()` once, then `stopWork()`
//! once, and only then writes its result (`daemon.cc:124-157`). Here
//! [`serve_connection`](super::serve_connection) owns that lifecycle: it
//! calls `start_work` before handing the request to the
//! [`OpHandler`](super::OpHandler) and `stop_work` (with `STDERR_LAST` and
//! the encoded response, or `STDERR_ERROR`) after the handler returns.
//! Handlers only ever see a [`Logger`], which can send log messages but
//! can't end the stderr phase, so the framing can't be broken by a handler.
//!
//! As upstream, messages logged while the stderr phase is closed (between
//! operations, during the handshake, or while `NarFromPath` streams its
//! NAR) are queued and sent at the next `start_work` (`daemon.cc:80-97`,
//! `:124-137`); the queue is bounded and drops messages beyond its limit.
//! A failed write turns forwarding off silently (`daemon.cc:86-95`).

use std::collections::VecDeque;
use std::fmt;
use std::io;
use std::sync::atomic::{AtomicU8, AtomicU32, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};

use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, BufWriter};

use crate::aio;
use crate::error::{Result, WireError};
use crate::primitives::{write_bytes, write_string, write_u64};
use crate::version::{FEATURE_NAMED_ACTIVITIES, FEATURE_STRINGLY_RESULTS, WorkerVersion};
use crate::worker::StderrCode;

/// The write half of a connection.
pub type ConnWriter = BufWriter<Box<dyn AsyncWrite + Send + Unpin>>;
/// The read half of a connection.
pub type ConnReader = tokio::io::BufReader<Box<dyn AsyncRead + Send + Unpin>>;

/// `ANSI_RED` (`nix:src/libutil/include/nix/util/ansicolor.hh:15`).
pub const ANSI_RED: &str = "\x1b[31;1m";
/// `ANSI_WARNING` (`ansicolor.hh:17`).
pub const ANSI_WARNING: &str = "\x1b[35;1m";
/// `ANSI_GREEN`.
pub const ANSI_GREEN: &str = "\x1b[32;1m";
/// `ANSI_NORMAL` (`ansicolor.hh:11`).
pub const ANSI_NORMAL: &str = "\x1b[0m";

/// Wrap an interpolated value the way upstream's `HintFmt` does
/// (`Magenta`, `nix:src/libutil/include/nix/util/fmt.hh:100-134`), so error
/// messages are byte-identical to upstream's.
pub fn magenta(value: impl fmt::Display) -> String {
    format!("{ANSI_WARNING}{value}{ANSI_NORMAL}")
}

/// Log levels (`Verbosity`, `nix:src/libutil/include/nix/util/error.hh:36-43`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Default)]
#[repr(u8)]
pub enum Verbosity {
    #[default]
    Error = 0,
    Warn = 1,
    Notice = 2,
    Info = 3,
    Talkative = 4,
    Chatty = 5,
    Debug = 6,
    Vomit = 7,
}

impl Verbosity {
    /// `verbosityFromIntClamped` (`error.hh:49-57`).
    pub fn from_u64_clamped(n: u64) -> Self {
        match n {
            0 => Self::Error,
            1 => Self::Warn,
            2 => Self::Notice,
            3 => Self::Info,
            4 => Self::Talkative,
            5 => Self::Chatty,
            6 => Self::Debug,
            _ => Self::Vomit,
        }
    }

    /// The prefix `showErrorInfo` prints (`nix:src/libutil/error.cc:226-267`).
    fn prefix(self) -> String {
        let p = match self {
            Self::Error => format!("{ANSI_RED}error"),
            Self::Warn => format!("{ANSI_WARNING}warning"),
            Self::Notice => format!("{ANSI_RED}note"),
            Self::Info => format!("{ANSI_GREEN}info"),
            Self::Talkative => format!("{ANSI_GREEN}talk"),
            Self::Chatty => format!("{ANSI_GREEN}chat"),
            Self::Vomit => format!("{ANSI_GREEN}vomit"),
            Self::Debug => format!("{ANSI_WARNING}debug"),
        };
        format!("{p}:{ANSI_NORMAL} ")
    }
}

/// An activity id: `(pid << 32) + counter` upstream
/// (`nix:src/libutil/logging.cc:198,217`), so the client can merge daemon
/// activities with its own.
pub type ActivityId = u64;

/// Activity types (`ActivityType`, `nix:src/libutil/include/nix/util/logging.hh:20-46`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ActivityType(pub u64);

impl ActivityType {
    pub const UNKNOWN: Self = Self(0);
    pub const COPY_PATH: Self = Self(100);
    pub const FILE_TRANSFER: Self = Self(101);
    pub const REALISE: Self = Self(102);
    pub const COPY_PATHS: Self = Self(103);
    pub const BUILDS: Self = Self(104);
    pub const BUILD: Self = Self(105);
    pub const OPTIMISE_STORE: Self = Self(106);
    pub const VERIFY_PATHS: Self = Self(107);
    pub const SUBSTITUTE: Self = Self(108);
    pub const QUERY_PATH_INFO: Self = Self(109);
    pub const POST_BUILD_HOOK: Self = Self(110);
    pub const BUILD_WAITING: Self = Self(111);
    pub const FETCH_TREE: Self = Self(112);
    pub const FETCH_TO_STORE: Self = Self(113);
}

/// Result types (`ResultType`, `logging.hh:48-62`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ResultType(pub u64);

impl ResultType {
    pub const FILE_LINKED: Self = Self(100);
    pub const BUILD_LOG_LINE: Self = Self(101);
    pub const UNTRUSTED_PATH: Self = Self(102);
    pub const CORRUPTED_PATH: Self = Self(103);
    pub const SET_PHASE: Self = Self(104);
    pub const PROGRESS: Self = Self(105);
    pub const SET_EXPECTED: Self = Self(106);
    pub const POST_BUILD_LOG_LINE: Self = Self(107);
    pub const FETCH_STATUS: Self = Self(108);
    pub const FETCH_TO_STORE: Self = Self(109);
}

/// A field of an activity or result (`Logger::Field`): tag 0 + `u64`, or
/// tag 1 + string (`daemon.cc:37-54`).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Field {
    Int(u64),
    String(String),
    /// Determinate Nix: a JSON value, sent as tag 2 + its text with the
    /// `stringly-results` feature and as a tag-1 string otherwise
    /// (`det:src/libstore/daemon.cc:49-75`).
    Json(String),
}

impl From<u64> for Field {
    fn from(n: u64) -> Self {
        Self::Int(n)
    }
}

impl From<&str> for Field {
    fn from(s: &str) -> Self {
        Self::String(s.to_owned())
    }
}

impl From<String> for Field {
    fn from(s: String) -> Self {
        Self::String(s)
    }
}

fn write_field(out: &mut Vec<u8>, version: &WorkerVersion, f: &Field) -> Result<()> {
    match f {
        Field::Int(n) => {
            write_u64(out, 0)?;
            write_u64(out, *n)?;
        }
        Field::String(s) => {
            write_u64(out, 1)?;
            write_string(out, s)?;
        }
        Field::Json(s) => {
            let tag = if version.has_feature(FEATURE_STRINGLY_RESULTS) {
                2
            } else {
                1
            };
            write_u64(out, tag)?;
            write_string(out, s)?;
        }
    }
    Ok(())
}

fn write_fields(out: &mut Vec<u8>, version: &WorkerVersion, fields: &[Field]) -> Result<()> {
    write_u64(out, fields.len() as u64)?;
    for f in fields {
        write_field(out, version, f)?;
    }
    Ok(())
}

/// Named fields (`metadata` of Determinate's stringly messages): a count,
/// then per field its key and the field.
fn write_metadata(
    out: &mut Vec<u8>,
    version: &WorkerVersion,
    metadata: &[(String, Field)],
) -> Result<()> {
    write_u64(out, metadata.len() as u64)?;
    for (k, f) in metadata {
        write_string(out, k)?;
        write_field(out, version, f)?;
    }
    Ok(())
}

/// An error reported to the client with `STDERR_ERROR` (upstream `Error`).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{msg}")]
pub struct OpError {
    /// Usually [`Verbosity::Error`].
    pub level: Verbosity,
    /// The message (`HintFmt` text: may contain ANSI escapes, see
    /// [`magenta`]).
    pub msg: String,
    /// Trace hints, outermost last.
    pub traces: Vec<String>,
    /// Exit status, only transmitted before 1.26.
    pub status: u32,
}

impl OpError {
    /// An error at level `Error` with exit status 1.
    pub fn new(msg: impl Into<String>) -> Self {
        Self {
            level: Verbosity::Error,
            msg: msg.into(),
            traces: Vec::new(),
            status: 1,
        }
    }

    /// Add a trace hint.
    pub fn with_trace(mut self, hint: impl Into<String>) -> Self {
        self.traces.push(hint.into());
        self
    }

    /// The error an [`OpHandler`](super::OpHandler) returns by default.
    pub fn unsupported(op: crate::worker::Op) -> Self {
        Self::new(format!(
            "operation {} is not supported by this store",
            magenta(op.name())
        ))
    }

    /// `what()` as upstream's `showErrorInfo` renders it without traces,
    /// which is what protocols < 1.26 send.
    pub fn what(&self) -> String {
        format!("{}{}", self.level.prefix(), self.msg)
    }

    /// Encode after `STDERR_ERROR` (`daemon.cc:150-157`): from 1.26 the
    /// structured form (`nix:src/libutil/serialise.cc:573-584`), before it
    /// `what()` and the exit status.
    pub fn encode(&self, version: &WorkerVersion, out: &mut Vec<u8>) -> Result<()> {
        if version.at_least(1, 26) {
            write_string(out, "Error")?;
            write_u64(out, self.level as u64)?;
            write_string(out, "Error")?;
            write_string(out, &self.msg)?;
            write_u64(out, 0)?;
            write_u64(out, self.traces.len() as u64)?;
            for t in &self.traces {
                write_u64(out, 0)?;
                write_string(out, t)?;
            }
        } else {
            write_string(out, &self.what())?;
            write_u64(out, self.status.into())?;
        }
        Ok(())
    }

    /// Decode, as a client does (`readError`, `serialise.cc:665-690`, and
    /// `worker-protocol-connection.cc:69-77`).
    pub async fn read<R: AsyncRead + Unpin + ?Sized>(
        r: &mut R,
        version: &WorkerVersion,
        max_string: u64,
    ) -> Result<Self> {
        if version.at_least(1, 26) {
            let ty = aio::read_string(r, max_string).await?;
            if ty != "Error" {
                return Err(WireError::invalid(
                    "error",
                    format!("unexpected error type '{ty}'"),
                ));
            }
            let level = Verbosity::from_u64_clamped(aio::read_u32(r).await?.into());
            aio::read_bytes(r, max_string).await?;
            let msg = aio::read_text(r, max_string).await?;
            let no_pos = |n: u64| {
                if n == 0 {
                    Ok(())
                } else {
                    Err(WireError::invalid(
                        "error",
                        "deserializing error positions is not supported",
                    ))
                }
            };
            no_pos(aio::read_u64(r).await?)?;
            let n = aio::read_u64(r).await?;
            let mut traces = Vec::new();
            for _ in 0..n {
                no_pos(aio::read_u64(r).await?)?;
                traces.push(aio::read_text(r, max_string).await?);
            }
            Ok(Self {
                level,
                msg,
                traces,
                status: 1,
            })
        } else {
            let what = aio::read_text(r, max_string).await?;
            let status = aio::read_u32(r).await?;
            Ok(Self {
                level: Verbosity::Error,
                msg: what,
                traces: Vec::new(),
                status,
            })
        }
    }
}

impl From<WireError> for OpError {
    fn from(e: WireError) -> Self {
        Self::new(e.to_string())
    }
}

impl From<io::Error> for OpError {
    fn from(e: io::Error) -> Self {
        WireError::from(e).into()
    }
}

/// A daemon-to-client message of the stderr phase.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StderrMessage {
    /// `STDERR_NEXT`: a log line.
    Next(String),
    /// `STDERR_READ`: the daemon wants at most this many bytes from the
    /// client's source.
    Read(u64),
    /// `STDERR_WRITE`: data for the client's sink (never sent by 2.37).
    Write(Vec<u8>),
    /// `STDERR_LAST`: the operation succeeded; its result follows.
    Last,
    /// `STDERR_ERROR`: the operation failed.
    Error(OpError),
    /// `STDERR_START_ACTIVITY`.
    StartActivity {
        id: ActivityId,
        level: Verbosity,
        ty: ActivityType,
        text: String,
        fields: Vec<Field>,
        parent: ActivityId,
    },
    /// `STDERR_STOP_ACTIVITY`.
    StopActivity(ActivityId),
    /// `STDERR_RESULT`.
    Result {
        id: ActivityId,
        ty: ResultType,
        fields: Vec<Field>,
    },
    /// Determinate Nix's `STDERR_START_ACTIVITY_STRINGLY`: an activity
    /// named by a string instead of an [`ActivityType`], with named fields.
    StartActivityStringly {
        id: ActivityId,
        level: Verbosity,
        name: String,
        text: String,
        metadata: Vec<(String, Field)>,
        parent: ActivityId,
    },
    /// Determinate Nix's `STDERR_RESULT_STRINGLY`: a result with named
    /// fields instead of a [`ResultType`].
    ResultStringly {
        id: ActivityId,
        metadata: Vec<(String, Field)>,
    },
}

async fn read_field<R: AsyncRead + Unpin + ?Sized>(r: &mut R, max: u64) -> Result<Field> {
    Ok(match aio::read_u32(r).await? {
        0 => Field::Int(aio::read_u64(r).await?),
        1 => Field::String(aio::read_text(r, max).await?),
        2 => Field::Json(aio::read_text(r, max).await?),
        t => {
            return Err(WireError::InvalidTag {
                what: "field type",
                value: t.into(),
            });
        }
    })
}

async fn read_fields<R: AsyncRead + Unpin + ?Sized>(r: &mut R, max: u64) -> Result<Vec<Field>> {
    let n = aio::read_u32(r).await?;
    let mut out = Vec::new();
    for _ in 0..n {
        out.push(read_field(r, max).await?);
    }
    Ok(out)
}

async fn read_metadata<R: AsyncRead + Unpin + ?Sized>(
    r: &mut R,
    max: u64,
) -> Result<Vec<(String, Field)>> {
    let n = aio::read_u32(r).await?;
    let mut out = Vec::new();
    for _ in 0..n {
        let k = aio::read_text(r, max).await?;
        out.push((k, read_field(r, max).await?));
    }
    Ok(out)
}

impl StderrMessage {
    /// Encode (`TunnelLogger`, `daemon.cc:99-195`).
    pub fn encode(&self, version: &WorkerVersion, out: &mut Vec<u8>) -> Result<()> {
        match self {
            Self::Next(s) => {
                write_u64(out, StderrCode::Next as u64)?;
                write_string(out, s)?;
            }
            Self::Read(n) => {
                write_u64(out, StderrCode::Read as u64)?;
                write_u64(out, *n)?;
            }
            Self::Write(d) => {
                write_u64(out, StderrCode::Write as u64)?;
                write_bytes(out, d)?;
            }
            Self::Last => write_u64(out, StderrCode::Last as u64)?,
            Self::Error(e) => {
                write_u64(out, StderrCode::Error as u64)?;
                e.encode(version, out)?;
            }
            Self::StartActivity {
                id,
                level,
                ty,
                text,
                fields,
                parent,
            } => {
                write_u64(out, StderrCode::StartActivity as u64)?;
                write_u64(out, *id)?;
                write_u64(out, *level as u64)?;
                write_u64(out, ty.0)?;
                write_string(out, text)?;
                write_fields(out, version, fields)?;
                write_u64(out, *parent)?;
            }
            Self::StopActivity(id) => {
                write_u64(out, StderrCode::StopActivity as u64)?;
                write_u64(out, *id)?;
            }
            Self::Result { id, ty, fields } => {
                write_u64(out, StderrCode::Result as u64)?;
                write_u64(out, *id)?;
                write_u64(out, ty.0)?;
                write_fields(out, version, fields)?;
            }
            Self::StartActivityStringly {
                id,
                level,
                name,
                text,
                metadata,
                parent,
            } => {
                write_u64(out, StderrCode::StartActivityStringly as u64)?;
                write_u64(out, *id)?;
                write_u64(out, *level as u64)?;
                write_string(out, name)?;
                write_string(out, text)?;
                write_metadata(out, version, metadata)?;
                write_u64(out, *parent)?;
            }
            Self::ResultStringly { id, metadata } => {
                write_u64(out, StderrCode::ResultStringly as u64)?;
                write_u64(out, *id)?;
                write_metadata(out, version, metadata)?;
            }
        }
        Ok(())
    }

    /// Decode one message, as a client does (`processStderrReturn`,
    /// `worker-protocol-connection.cc:39-121`). Unknown codes are errors.
    pub async fn read<R: AsyncRead + Unpin + ?Sized>(
        r: &mut R,
        version: &WorkerVersion,
        max_string: u64,
    ) -> Result<Self> {
        let code = aio::read_u64(r).await?;
        let code = StderrCode::from_u64(code).ok_or(WireError::InvalidTag {
            what: "message type",
            value: code,
        })?;
        Ok(match code {
            StderrCode::Next => Self::Next(aio::read_text(r, max_string).await?),
            StderrCode::Read => Self::Read(aio::read_u64(r).await?),
            StderrCode::Write => Self::Write(aio::read_bytes(r, max_string).await?),
            StderrCode::Last => Self::Last,
            StderrCode::Error => Self::Error(OpError::read(r, version, max_string).await?),
            StderrCode::StartActivity => Self::StartActivity {
                id: aio::read_u64(r).await?,
                level: Verbosity::from_u64_clamped(aio::read_u32(r).await?.into()),
                ty: ActivityType(aio::read_u32(r).await?.into()),
                text: aio::read_text(r, max_string).await?,
                fields: read_fields(r, max_string).await?,
                parent: aio::read_u64(r).await?,
            },
            StderrCode::StopActivity => Self::StopActivity(aio::read_u64(r).await?),
            StderrCode::Result => Self::Result {
                id: aio::read_u64(r).await?,
                ty: ResultType(aio::read_u32(r).await?.into()),
                fields: read_fields(r, max_string).await?,
            },
            StderrCode::StartActivityStringly => Self::StartActivityStringly {
                id: aio::read_u64(r).await?,
                level: Verbosity::from_u64_clamped(aio::read_u32(r).await?.into()),
                name: aio::read_text(r, max_string).await?,
                text: aio::read_text(r, max_string).await?,
                metadata: read_metadata(r, max_string).await?,
                parent: aio::read_u64(r).await?,
            },
            StderrCode::ResultStringly => Self::ResultStringly {
                id: aio::read_u64(r).await?,
                metadata: read_metadata(r, max_string).await?,
            },
        })
    }
}

/// Upstream's per-process activity counter (`logging.cc:198`).
static NEXT_ACTIVITY: AtomicU32 = AtomicU32::new(0);

/// A fresh activity id: `(pid << 32) + counter`.
pub fn next_activity_id() -> ActivityId {
    (u64::from(std::process::id()) << 32) + u64::from(NEXT_ACTIVITY.fetch_add(1, Ordering::Relaxed))
}

/// Bounds on the queue of messages logged while the stderr phase is closed.
const MAX_PENDING_MESSAGES: usize = 4096;
const MAX_PENDING_BYTES: usize = 4 << 20;

#[derive(Debug, Default)]
struct LogState {
    can_send: bool,
    pending: VecDeque<Vec<u8>>,
    pending_bytes: usize,
    dropped: u64,
    /// Of `dropped`, how many were already reported.
    dropped_reported: u64,
}

impl LogState {
    fn queue(&mut self, msg: Vec<u8>) {
        if self.pending.len() >= MAX_PENDING_MESSAGES
            || self.pending_bytes + msg.len() > MAX_PENDING_BYTES
        {
            self.dropped += 1;
            return;
        }
        self.pending_bytes += msg.len();
        self.pending.push_back(msg);
    }
}

/// Shared write side of a connection: the writer plus the logger state.
///
/// Lock order: `writer` (async) before `state` (sync, never held across an
/// await).
pub(crate) struct Channel {
    pub(crate) writer: Arc<tokio::sync::Mutex<ConnWriter>>,
    state: Mutex<LogState>,
    verbosity: AtomicU8,
    version: WorkerVersion,
}

impl Drop for Channel {
    /// Drops never followed by another operation are only logged here.
    fn drop(&mut self) {
        let st = self.state.get_mut().unwrap_or_else(|e| e.into_inner());
        let n = st.dropped - st.dropped_reported;
        if n > 0 {
            tracing::warn!(
                "client connection: {n} log message(s) were dropped (queue full) and never sent"
            );
        }
    }
}

/// Handle for sending log messages to the client from an operation
/// (upstream's `TunnelLogger` as seen through `nix::logger`).
///
/// Cheap to clone; clones may outlive the operation (messages sent after it
/// are queued for the next one).
#[derive(Clone)]
pub struct Logger {
    pub(crate) chan: Arc<Channel>,
}

impl fmt::Debug for Logger {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Logger")
            .field("version", &self.chan.version)
            .field("verbosity", &self.verbosity())
            .finish_non_exhaustive()
    }
}

impl Logger {
    pub(crate) fn new(writer: ConnWriter, version: WorkerVersion, verbosity: Verbosity) -> Self {
        Self {
            chan: Arc::new(Channel {
                writer: Arc::new(tokio::sync::Mutex::new(writer)),
                state: Mutex::new(LogState::default()),
                verbosity: AtomicU8::new(verbosity as u8),
                version,
            }),
        }
    }

    fn state(&self) -> MutexGuard<'_, LogState> {
        self.chan.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// The negotiated protocol version.
    pub fn version(&self) -> &WorkerVersion {
        &self.chan.version
    }

    /// Messages above this level are dropped (upstream `nix::verbosity`,
    /// set by `SetOptions`, `daemon.cc:226`).
    pub fn verbosity(&self) -> Verbosity {
        Verbosity::from_u64_clamped(self.chan.verbosity.load(Ordering::Relaxed).into())
    }

    pub fn set_verbosity(&self, v: Verbosity) {
        self.chan.verbosity.store(v as u8, Ordering::Relaxed);
    }

    /// Messages dropped because the queue was full.
    pub fn dropped_messages(&self) -> u64 {
        self.state().dropped
    }

    /// The `STDERR_NEXT` warning for drops not reported yet, marking them
    /// reported; also logged to the daemon's log. Upstream's queue
    /// (`TunnelLogger::enqueueMsg`, `nix:src/libstore/daemon.cc`) is
    /// unbounded and never drops, so this line has no upstream twin; it
    /// keeps the client from silently missing messages (concern 9).
    fn take_dropped_report(&self, st: &mut LogState) -> Option<Vec<u8>> {
        let n = st.dropped - st.dropped_reported;
        if n == 0 {
            return None;
        }
        st.dropped_reported = st.dropped;
        let text = format!(
            "{n} log message(s) were dropped: more than {MAX_PENDING_MESSAGES} messages or \
             {} MiB were logged while no operation was running",
            MAX_PENDING_BYTES >> 20
        );
        tracing::warn!("client connection: {text}");
        if Verbosity::Warn > self.verbosity() {
            return None;
        }
        let mut buf = Vec::new();
        StderrMessage::Next(format!("{}{text}\n", Verbosity::Warn.prefix()))
            .encode(&self.chan.version, &mut buf)
            .ok()?;
        Some(buf)
    }

    /// Send a message now if the stderr phase is open, otherwise queue it
    /// (`enqueueMsg`, `daemon.cc:80-97`).
    async fn enqueue(&self, msg: Vec<u8>) {
        {
            let mut st = self.state();
            if !st.can_send {
                st.queue(msg);
                return;
            }
        }
        let mut w = self.chan.writer.lock().await;
        {
            let mut st = self.state();
            if !st.can_send {
                st.queue(msg);
                return;
            }
        }
        let res = async {
            w.write_all(&msg).await?;
            w.flush().await
        }
        .await;
        if res.is_err() {
            self.state().can_send = false;
        }
    }

    async fn send(&self, msg: StderrMessage) {
        let mut buf = Vec::new();
        // Encoding into a Vec can't fail.
        if msg.encode(&self.chan.version, &mut buf).is_ok() {
            self.enqueue(buf).await;
        }
    }

    /// `log()`: a `STDERR_NEXT` line (`daemon.cc:99-107`). A newline is
    /// appended, as upstream.
    pub async fn log(&self, level: Verbosity, msg: &str) {
        if level > self.verbosity() {
            return;
        }
        self.send(StderrMessage::Next(format!("{msg}\n"))).await;
    }

    /// `logEI()`: a formatted error-info message (`daemon.cc:109-120`),
    /// e.g. what upstream's `warn()` sends.
    pub async fn log_error_info(&self, level: Verbosity, msg: &str) {
        if level > self.verbosity() {
            return;
        }
        self.send(StderrMessage::Next(format!("{}{msg}", level.prefix())))
            .await;
    }

    /// `warn()`.
    pub async fn warn(&self, msg: &str) {
        self.log_error_info(Verbosity::Warn, msg).await;
    }

    /// `startActivity()` (`daemon.cc:159-175`): from 1.20 a
    /// `STDERR_START_ACTIVITY` regardless of level; before, a non-empty
    /// text is logged as `"<text>..."`. Returns the new activity's id.
    pub async fn start_activity(
        &self,
        level: Verbosity,
        ty: ActivityType,
        text: &str,
        fields: Vec<Field>,
        parent: ActivityId,
    ) -> ActivityId {
        let id = next_activity_id();
        if !self.chan.version.at_least(1, 20) {
            if !text.is_empty() {
                self.log(level, &format!("{text}...")).await;
            }
            return id;
        }
        self.send(StderrMessage::StartActivity {
            id,
            level,
            ty,
            text: text.to_owned(),
            fields,
            parent,
        })
        .await;
        id
    }

    /// `stopActivity()` (`daemon.cc:177-183`); dropped before 1.20.
    pub async fn stop_activity(&self, id: ActivityId) {
        if self.chan.version.at_least(1, 20) {
            self.send(StderrMessage::StopActivity(id)).await;
        }
    }

    /// `result()` (`daemon.cc:185-191`); dropped before 1.20.
    pub async fn result(&self, id: ActivityId, ty: ResultType, fields: Vec<Field>) {
        if self.chan.version.at_least(1, 20) {
            self.send(StderrMessage::Result { id, ty, fields }).await;
        }
    }

    /// Whether named activities reach the client (Determinate's
    /// `named-activities`).
    pub fn named_activities(&self) -> bool {
        self.chan.version.has_feature(FEATURE_NAMED_ACTIVITIES)
    }

    /// Whether named results reach the client (Determinate's
    /// `stringly-results`).
    pub fn stringly_results(&self) -> bool {
        self.chan.version.has_feature(FEATURE_STRINGLY_RESULTS)
    }

    /// A named activity (Determinate Nix, `det:src/libstore/daemon.cc:203-220`):
    /// `STDERR_START_ACTIVITY_STRINGLY` with the `named-activities` feature.
    /// Without it nothing is sent and `None` is returned: Determinate's
    /// daemon would send an `actStringly` (10113) activity instead, which
    /// broke clients that do not know the type (nix-output-monitor, Hydra;
    /// `research/upstream/determinate-nix.md` §4.6), so ekabuild never sends
    /// an activity type a stock client does not know.
    pub async fn start_named_activity(
        &self,
        level: Verbosity,
        name: &str,
        text: &str,
        metadata: Vec<(String, Field)>,
        parent: ActivityId,
    ) -> Option<ActivityId> {
        if !self.named_activities() {
            return None;
        }
        let id = next_activity_id();
        self.send(StderrMessage::StartActivityStringly {
            id,
            level,
            name: name.to_owned(),
            text: text.to_owned(),
            metadata,
            parent,
        })
        .await;
        Some(id)
    }

    /// A result with named fields (Determinate Nix,
    /// `det:src/libstore/daemon.cc:241-258`): `STDERR_RESULT_STRINGLY` with
    /// the `stringly-results` feature; nothing without it (Determinate's
    /// daemon would send result type 10114, unknown to stock clients).
    pub async fn named_result(&self, id: ActivityId, metadata: Vec<(String, Field)>) {
        if self.stringly_results() {
            self.send(StderrMessage::ResultStringly { id, metadata })
                .await;
        }
    }

    /// `startWork()` (`daemon.cc:124-137`): open the stderr phase and send
    /// the queued messages.
    pub(crate) async fn start_work(&self) -> io::Result<()> {
        let mut w = self.chan.writer.lock().await;
        let (pending, dropped) = {
            let mut st = self.state();
            st.can_send = true;
            st.pending_bytes = 0;
            let dropped = self.take_dropped_report(&mut st);
            (std::mem::take(&mut st.pending), dropped)
        };
        let res = async {
            for msg in pending {
                w.write_all(&msg).await?;
            }
            // The drops came after the queued messages.
            if let Some(msg) = dropped {
                w.write_all(&msg).await?;
            }
            w.flush().await
        }
        .await;
        if res.is_err() {
            self.state().can_send = false;
        }
        res
    }

    /// `stopWork()` (`daemon.cc:139-157`) followed by the operation's
    /// result: `STDERR_LAST` + `response`, or `STDERR_ERROR`. Flushes.
    pub(crate) async fn stop_work(
        &self,
        outcome: std::result::Result<&[u8], &OpError>,
    ) -> Result<()> {
        let mut buf = Vec::new();
        match outcome {
            Ok(response) => {
                StderrMessage::Last.encode(&self.chan.version, &mut buf)?;
                buf.extend_from_slice(response);
            }
            Err(e) => StderrMessage::Error(e.clone()).encode(&self.chan.version, &mut buf)?,
        }
        let mut w = self.chan.writer.lock().await;
        self.state().can_send = false;
        w.write_all(&buf).await?;
        w.flush().await?;
        Ok(())
    }

    /// Write raw bytes outside the stderr phase (e.g. the second
    /// `STDERR_ERROR` of a fatal error).
    pub(crate) async fn write_raw(&self, bytes: &[u8]) -> Result<()> {
        let mut w = self.chan.writer.lock().await;
        w.write_all(bytes).await?;
        w.flush().await?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    /// A builder's output is bytes: a log line or error message that is
    /// not UTF-8 (as the C++ daemon sends it) is read lossily.
    #[tokio::test]
    async fn non_utf8_text_is_read_lossily() {
        let mut buf = Vec::new();
        crate::primitives::write_u64(&mut buf, StderrCode::Next as u64).unwrap();
        crate::primitives::write_bytes(&mut buf, b"caf\xe9\n").unwrap();
        let v = WorkerVersion::new(1, 38);
        let m = StderrMessage::read(&mut buf.as_slice(), &v, 1024)
            .await
            .unwrap();
        assert_eq!(m, StderrMessage::Next("caf\u{fffd}\n".into()));
    }

    #[tokio::test]
    async fn messages_round_trip() {
        let msgs = [
            StderrMessage::Next("hi\n".into()),
            StderrMessage::Read(42),
            StderrMessage::Write(b"abc".to_vec()),
            StderrMessage::Last,
            StderrMessage::Error(OpError::new("boom").with_trace("while x")),
            StderrMessage::StartActivity {
                id: 7,
                level: Verbosity::Info,
                ty: ActivityType::BUILD,
                text: "building".into(),
                fields: vec![Field::Int(3), Field::String("x".into())],
                parent: 0,
            },
            StderrMessage::StopActivity(7),
            StderrMessage::Result {
                id: 7,
                ty: ResultType::PROGRESS,
                fields: vec![1.into(), 2.into(), 0.into(), 0.into()],
            },
        ];
        for v in [WorkerVersion::new(1, 38), WorkerVersion::new(1, 25)] {
            for m in &msgs {
                let mut buf = Vec::new();
                m.encode(&v, &mut buf).unwrap();
                let got = StderrMessage::read(&mut buf.as_slice(), &v, 1 << 20)
                    .await
                    .unwrap();
                match (m, &got) {
                    // Old errors carry `what()`.
                    (StderrMessage::Error(e), StderrMessage::Error(g)) if !v.at_least(1, 26) => {
                        assert_eq!(g.msg, e.what());
                        assert_eq!(g.status, 1);
                    }
                    _ => assert_eq!(&got, m),
                }
            }
        }
    }

    /// Determinate's stringly messages and JSON fields
    /// (`research/upstream/determinate-nix.md` §2.1).
    #[tokio::test]
    async fn stringly_messages_round_trip() {
        let both = WorkerVersion::new(1, 38).with_features([
            crate::version::FEATURE_NAMED_ACTIVITIES,
            crate::version::FEATURE_STRINGLY_RESULTS,
        ]);
        let msgs = [
            StderrMessage::StartActivityStringly {
                id: 9,
                level: Verbosity::Notice,
                name: "nix.gc".into(),
                text: "collecting garbage".into(),
                metadata: vec![
                    (
                        "nix.store.path".into(),
                        Field::String("/nix/store/x".into()),
                    ),
                    ("n".into(), Field::Int(3)),
                    ("j".into(), Field::Json("{}".into())),
                ],
                parent: 4,
            },
            StderrMessage::ResultStringly {
                id: 9,
                metadata: vec![("nix.gc.freed_bytes".into(), Field::Int(1 << 40))],
            },
            StderrMessage::Result {
                id: 9,
                ty: ResultType(10114),
                fields: vec![Field::Json("[1]".into())],
            },
        ];
        for m in &msgs {
            let mut buf = Vec::new();
            m.encode(&both, &mut buf).unwrap();
            let got = StderrMessage::read(&mut buf.as_slice(), &both, 1 << 20)
                .await
                .unwrap();
            assert_eq!(&got, m);
        }
        // Layout: code, act, lvl, name, text, metadata, parent.
        let mut buf = Vec::new();
        msgs[0].encode(&both, &mut buf).unwrap();
        let mut want = Vec::new();
        write_u64(&mut want, 0x5354_524e).unwrap();
        write_u64(&mut want, 9).unwrap();
        write_u64(&mut want, 2).unwrap();
        write_string(&mut want, "nix.gc").unwrap();
        write_string(&mut want, "collecting garbage").unwrap();
        write_u64(&mut want, 3).unwrap();
        write_string(&mut want, "nix.store.path").unwrap();
        write_u64(&mut want, 1).unwrap();
        write_string(&mut want, "/nix/store/x").unwrap();
        write_string(&mut want, "n").unwrap();
        write_u64(&mut want, 0).unwrap();
        write_u64(&mut want, 3).unwrap();
        write_string(&mut want, "j").unwrap();
        write_u64(&mut want, 2).unwrap();
        write_string(&mut want, "{}").unwrap();
        write_u64(&mut want, 4).unwrap();
        assert_eq!(buf, want);
        // Without `stringly-results` a JSON field is a string (tag 1).
        let plain = WorkerVersion::new(1, 38);
        let mut buf = Vec::new();
        msgs[2].encode(&plain, &mut buf).unwrap();
        let got = StderrMessage::read(&mut buf.as_slice(), &plain, 1 << 20)
            .await
            .unwrap();
        assert_eq!(
            got,
            StderrMessage::Result {
                id: 9,
                ty: ResultType(10114),
                fields: vec![Field::String("[1]".into())],
            }
        );
    }

    /// Without the features the named calls send nothing.
    #[tokio::test]
    async fn named_calls_are_gated() {
        let (client, server) = tokio::io::duplex(1 << 16);
        let w: ConnWriter = BufWriter::new(Box::new(server));
        let logger = Logger::new(w, WorkerVersion::new(1, 38), Verbosity::Info);
        logger.start_work().await.unwrap();
        let id = logger
            .start_named_activity(Verbosity::Info, "nix.gc", "x", Vec::new(), 0)
            .await;
        assert_eq!(id, None);
        logger
            .named_result(1, vec![("k".into(), Field::Int(1))])
            .await;
        logger.log(Verbosity::Info, "end").await;
        drop(logger);
        let mut r = client;
        let v = WorkerVersion::new(1, 38);
        assert_eq!(
            StderrMessage::read(&mut r, &v, 1 << 20).await.unwrap(),
            StderrMessage::Next("end\n".into())
        );
    }

    #[tokio::test]
    async fn dropped_messages_are_reported() {
        let (client, server) = tokio::io::duplex(64 << 20);
        let w: ConnWriter = BufWriter::new(Box::new(server));
        let v = WorkerVersion::new(1, 38);
        let logger = Logger::new(w, v.clone(), Verbosity::Info);
        // Outside the stderr phase: queued up to the cap, then dropped.
        for i in 0..MAX_PENDING_MESSAGES + 3 {
            logger.log(Verbosity::Info, &format!("m{i}")).await;
        }
        assert_eq!(logger.dropped_messages(), 3);
        logger.start_work().await.unwrap();
        // Reported once only.
        logger.start_work().await.unwrap();
        drop(logger);
        let mut r = client;
        let mut got = Vec::new();
        loop {
            match StderrMessage::read(&mut r, &v, 1 << 20).await {
                Ok(StderrMessage::Next(s)) => got.push(s),
                Ok(m) => panic!("unexpected {m:?}"),
                Err(_) => break,
            }
        }
        assert_eq!(got.len(), MAX_PENDING_MESSAGES + 1);
        assert_eq!(got[0], "m0\n");
        let last = got.last().unwrap();
        assert!(
            last.contains("warning") && last.contains("3 log message(s) were dropped"),
            "{last}"
        );
    }

    #[test]
    fn error_layout() {
        let mut buf = Vec::new();
        OpError::new("x")
            .encode(&WorkerVersion::new(1, 38), &mut buf)
            .unwrap();
        let mut want = Vec::new();
        write_string(&mut want, "Error").unwrap();
        write_u64(&mut want, 0).unwrap();
        write_string(&mut want, "Error").unwrap();
        write_string(&mut want, "x").unwrap();
        write_u64(&mut want, 0).unwrap();
        write_u64(&mut want, 0).unwrap();
        assert_eq!(buf, want);
        assert_eq!(OpError::new("x").what(), "\x1b[31;1merror:\x1b[0m x");
    }
}
