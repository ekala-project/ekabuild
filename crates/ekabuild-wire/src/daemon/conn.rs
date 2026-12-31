//! The server side of the worker-protocol handshake.
//!
//! Mirrors `processConnection`'s greeting (`nix:src/libstore/daemon.cc:1166-1215`),
//! `WorkerProto::BasicServerConnection::handshake` and `postHandshake`
//! (`nix:src/libstore/worker-protocol-connection.cc:170-223`):
//!
//! 1. the client sends `WORKER_MAGIC_1` and its version; we answer
//!    `WORKER_MAGIC_2` and ours;
//! 2. the negotiated version is the minimum of both; from 1.38 the client
//!    sends its feature set, we send ours, and the intersection is used;
//! 3. a negotiated version below 1.18 is refused (`the Nix client version
//!    is too old`), with no message to the client: upstream has no logger
//!    yet (`daemon.cc:1182-1183`);
//! 4. the client sends the obsolete CPU affinity (≥ 1.14; a second number
//!    if non-zero) and reserve-space (≥ 1.11) fields, read with `readInt`;
//! 5. we send the daemon Nix version (≥ 1.33) and the trust status
//!    (≥ 1.35).
//!
//! The startup `STDERR_LAST` that follows (`daemon.cc:1209-1215`) is sent by
//! [`serve_connection`](super::serve_connection), so callers can log startup
//! messages through [`ServerConnection::logger`] first.

use std::collections::BTreeSet;

use ekabuild_core::StoreDir;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, BufReader, BufWriter};

use crate::aio::{self, ReadLimits, shapes};
use crate::codec::{WireContext, WireEncode};
use crate::error::WireError;
use crate::primitives::{DEFAULT_MAX_STRING_LEN, write_strings, write_u64};
use crate::trace::TraceParent;
use crate::version::{
    FEATURE_EKABUILD_FORCE_UNTRUSTED, FEATURE_OPEN_TELEMETRY, FEATURES_SINCE, VersionNumber,
    WorkerVersion,
};
use crate::worker::{
    ClientHandshakeInfo, MINIMUM_PROTOCOL_VERSION, TrustedFlag, WORKER_MAGIC_1, WORKER_MAGIC_2,
};

use super::logger::{ConnReader, Logger, OpError, Verbosity};

/// Allocation limits for one connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    /// Longest single string in a request.
    pub max_string: u64,
    /// Largest request (all arguments of one operation).
    pub max_request: u64,
    /// Largest frame of a framed stream (upstream: `u32::MAX`).
    pub max_frame: u64,
    /// Largest raw NAR buffered in memory (`AddToStoreNar` < 1.21, which
    /// upstream also buffers whole, `daemon.cc:1007-1012`).
    pub max_buffered_nar: u64,
    /// Largest raw NAR streamed (`AddToStore` < 1.25).
    pub max_raw_nar: u64,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_string: DEFAULT_MAX_STRING_LEN,
            max_request: 256 << 20,
            max_frame: u32::MAX.into(),
            max_buffered_nar: 1 << 30,
            max_raw_nar: u64::MAX,
        }
    }
}

impl Limits {
    pub(crate) fn read_limits(&self) -> ReadLimits {
        ReadLimits {
            max_string: self.max_string,
            max_total: self.max_request,
        }
    }
}

/// Which daemon a connection is served by (`daemon::RecursiveFlag`,
/// `nix:src/libstore/include/nix/store/daemon.hh`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub enum Recursion {
    /// The daemon socket.
    #[default]
    NotRecursive,
    /// The socket of a `recursive-nix` build (`AddToStoreScanning` is
    /// served).
    Recursive,
    /// The socket of a `builder-rpc-v0` build: only an allowlist of
    /// operations, plus `SubmitOutput` (`daemon.cc:329-347`).
    Submitted,
}

/// How the server greets a client.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerConfig {
    /// Advertised version and feature set (default
    /// [`WorkerVersion::latest`]: 1.38 with upstream's three features).
    pub version: WorkerVersion,
    /// Features of [`version`](Self::version) advertised only to a client
    /// that offered them (concern 450): the client sends its set first and
    /// computes the intersection itself
    /// (`nix:src/libstore/worker-protocol-connection.cc:156-166`, `:182-192`),
    /// so leaving out a feature it did not offer changes nothing it
    /// negotiates, and a client that offers none of these (every stock
    /// Nix) reads exactly the set upstream's daemon sends. Used for
    /// Determinate Nix's features.
    pub on_request: BTreeSet<String>,
    /// Sent from 1.33 (`nixVersion`; `nix-daemon --version` prints
    /// `nix (Nix) 2.37.0`).
    pub daemon_nix_version: String,
    /// Whether the client is trusted (decided by the acceptor).
    pub trusted: bool,
    /// Trust status reported from 1.35: upstream sends
    /// `trusted ? store->isTrustedClient() : NotTrusted` (`daemon.cc:1198-1207`).
    pub remote_trusts_us: Option<TrustedFlag>,
    pub store_dir: StoreDir,
    pub limits: Limits,
    /// Initial log verbosity (upstream's default `lvlInfo`,
    /// `nix:src/libutil/logging.cc:174`).
    pub verbosity: Verbosity,
    /// Whether a successful `SetOptions` sets the logger's verbosity to the
    /// client's (upstream: yes, except in recursive daemons).
    pub apply_client_verbosity: bool,
    /// Which operations are served (see [`Recursion`]).
    pub recursion: Recursion,
    /// The `dynamic-derivations` experimental feature is enabled:
    /// `SubmitOutput` and `AddToStoreScanning` require it before
    /// `startWork`, so a refusal is fatal (`daemon.cc:1085`, `:1114`).
    pub dynamic_derivations: bool,
}

impl ServerConfig {
    /// Defaults for a client with the given trust.
    pub fn new(trusted: bool) -> Self {
        Self {
            version: WorkerVersion::latest(),
            on_request: BTreeSet::new(),
            daemon_nix_version: "2.37.0".to_owned(),
            trusted,
            remote_trusts_us: Some(if trusted {
                TrustedFlag::Trusted
            } else {
                TrustedFlag::NotTrusted
            }),
            store_dir: StoreDir::default(),
            limits: Limits::default(),
            verbosity: Verbosity::Info,
            apply_client_verbosity: true,
            recursion: Recursion::NotRecursive,
            dynamic_derivations: false,
        }
    }

    /// The daemon of a recursive build (`processConnection` with
    /// `NotTrusted` and a `RecursiveFlag`, `daemon.cc:1162-1180`): the
    /// client is untrusted; a `recursive-nix` socket advertises
    /// `disable-set-options` and `add-to-store-scanning` on top of the
    /// latest version, a `builder-rpc-v0` socket the fixed
    /// [`WorkerVersion::builder_rpc_v0`]; the client's verbosity is not
    /// applied.
    pub fn recursive(recursion: Recursion) -> Self {
        let mut c = Self::new(false);
        c.version = match recursion {
            Recursion::NotRecursive => WorkerVersion::latest(),
            Recursion::Recursive => WorkerVersion::latest().with_features([
                crate::version::FEATURE_DISABLE_SET_OPTIONS,
                crate::version::FEATURE_ADD_TO_STORE_SCANNING,
            ]),
            Recursion::Submitted => WorkerVersion::builder_rpc_v0(),
        };
        c.apply_client_verbosity = recursion == Recursion::NotRecursive;
        c.recursion = recursion;
        c
    }
}

/// Why a session ended abnormally.
#[derive(Debug, thiserror::Error)]
pub enum ServeError {
    /// The client's first word was not `WORKER_MAGIC_1`.
    #[error("protocol mismatch")]
    ProtocolMismatch,
    /// The negotiated version is below 1.18.
    #[error("the Nix client version is too old (negotiated {0})")]
    ClientTooOld(VersionNumber),
    /// Reading or writing the connection failed.
    #[error(transparent)]
    Wire(#[from] WireError),
    /// A fatal error was reported to the client and the connection closed.
    #[error("{0}")]
    Fatal(OpError),
    /// An operation's input stream failed; the error was reported once and
    /// the connection closed, since the stream is out of sync.
    #[error("input stream failed: {0}")]
    InputStream(OpError),
}

impl From<std::io::Error> for ServeError {
    fn from(e: std::io::Error) -> Self {
        Self::Wire(e.into())
    }
}

/// A connection past the handshake: negotiated version and features, trust,
/// and the logger.
pub struct ServerConnection {
    pub(crate) reader: ConnReader,
    pub(crate) logger: Logger,
    pub(crate) config: ServerConfig,
    pub(crate) version: WorkerVersion,
    pub(crate) client_version: VersionNumber,
    pub(crate) client_features: BTreeSet<String>,
    /// Watches the transport for a hang-up ([`ServerConnection::with_hangup`]).
    pub(crate) hangup: Option<HangupWatch>,
    /// The session's trace context, with Determinate's `open-telemetry`.
    pub(crate) trace_parent: Option<TraceParent>,
}

/// Upstream's `MonitorFdHup` (`nix:src/libutil/unix/include/nix/util/monitor-fd.hh`,
/// started for the whole connection in `processConnection`,
/// `nix:src/libstore/daemon.cc:1148`): a thread polls the client's fd with
/// no events and interrupts the daemon on `POLLHUP`, which a socket reports
/// only once the client has closed it (or shut down both directions), not
/// when it only shuts down its write side (`shutdown(SHUT_WR)`); a pipe,
/// once its writer is gone.
///
/// Here a duplicate of the client's fd is registered with the runtime's
/// epoll: for a socket, `EPOLLHUP` (or `EPOLLERR`) is tokio's "write
/// closed" readiness, while a half-close (`EPOLLRDHUP`) is only "read
/// closed" and is ignored; for a pipe, `EPOLLHUP` is "read closed".
#[derive(Clone)]
pub struct HangupWatch(std::sync::Arc<HangupFd>);

enum HangupFd {
    Socket(tokio::net::UnixStream),
    Pipe(tokio::net::unix::pipe::Receiver),
}

impl std::fmt::Debug for HangupWatch {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("HangupWatch").finish_non_exhaustive()
    }
}

impl HangupWatch {
    /// Watches `fd`, the client's non-blocking Unix socket (as tokio's)
    /// or the read end of a pipe (a duplicate is taken; it is never read).
    /// `None` for anything else, or outside a runtime.
    pub fn new(fd: std::os::fd::BorrowedFd<'_>) -> Option<Self> {
        use std::os::unix::fs::FileTypeExt as _;
        let fd = fd.try_clone_to_owned().ok()?;
        let file = std::fs::File::from(fd);
        let kind = file.metadata().ok()?.file_type();
        let fd = std::os::fd::OwnedFd::from(file);
        // tokio refuses a blocking socket (e.g. a socketpair as standard
        // input): end of file stays the signal then.
        let nonblocking =
            rustix::fs::fcntl_getfl(&fd).is_ok_and(|f| f.contains(rustix::fs::OFlags::NONBLOCK));
        let watched = if kind.is_socket() && nonblocking {
            HangupFd::Socket(
                tokio::net::UnixStream::from_std(std::os::unix::net::UnixStream::from(fd)).ok()?,
            )
        } else if kind.is_fifo() {
            // Unchecked: leaves the shared file status flags (blocking)
            // as they are, for the reader of the original fd.
            HangupFd::Pipe(tokio::net::unix::pipe::Receiver::from_owned_fd_unchecked(fd).ok()?)
        } else {
            return None;
        };
        Some(Self(std::sync::Arc::new(watched)))
    }

    /// Resolves once the client has hung up (also if watching fails).
    pub async fn hung_up(&self) {
        use tokio::io::Interest;
        let would_block = || Err::<(), _>(std::io::Error::from(std::io::ErrorKind::WouldBlock));
        loop {
            match &*self.0 {
                HangupFd::Socket(s) => match s.ready(Interest::WRITABLE).await {
                    Ok(r) if !r.is_write_closed() => {
                        // Clears the readiness until the next edge.
                        let _ = s.try_io(Interest::WRITABLE, would_block);
                    }
                    _ => return,
                },
                HangupFd::Pipe(p) => match p.ready(Interest::READABLE).await {
                    Ok(r) if !r.is_read_closed() => {
                        let _ = p.try_io(would_block);
                    }
                    _ => return,
                },
            }
        }
    }
}

impl std::fmt::Debug for ServerConnection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ServerConnection")
            .field("version", &self.version)
            .field("client_version", &self.client_version)
            .field("client_features", &self.client_features)
            .field("config", &self.config)
            .finish_non_exhaustive()
    }
}

/// Max length of a `traceparent` (55 bytes in version `00`; later versions
/// may append fields).
pub(crate) const MAX_TRACE_PARENT_LEN: u64 = 1024;

/// Max length of a feature name read during the handshake.
const MAX_FEATURE_LEN: u64 = 1024;
/// Max size of the client's feature list.
const MAX_FEATURES_SIZE: u64 = 1 << 20;

impl ServerConnection {
    /// Run the server side of the handshake on a fresh connection.
    pub async fn handshake<R, W>(
        reader: R,
        writer: W,
        mut config: ServerConfig,
    ) -> Result<Self, ServeError>
    where
        R: AsyncRead + Send + Unpin + 'static,
        W: AsyncWrite + Send + Unpin + 'static,
    {
        let mut r: ConnReader = BufReader::new(Box::new(reader));
        let mut w = BufWriter::new(Box::new(writer) as Box<dyn AsyncWrite + Send + Unpin>);

        // `readInt`: anything above u32 is a serialisation error.
        let magic: u64 = aio::read_u32(&mut r).await?.into();
        if magic != WORKER_MAGIC_1 {
            return Err(ServeError::ProtocolMismatch);
        }
        let mut out = Vec::new();
        write_u64(&mut out, WORKER_MAGIC_2)?;
        write_u64(&mut out, config.version.number.to_wire())?;
        aio::write_all_flush(&mut w, &out).await?;

        let client_version = VersionNumber::from_wire(aio::read_u32(&mut r).await?.into());
        let number = client_version.min(config.version.number);
        let mut client_features = BTreeSet::new();
        if number >= FEATURES_SINCE {
            let limits = ReadLimits {
                max_string: MAX_FEATURE_LEN,
                max_total: MAX_FEATURES_SIZE,
            };
            let ctx = WireContext::common();
            client_features = aio::read_value(&mut r, &ctx, &shapes::STRS, limits).await?;
            let mut out = Vec::new();
            let advertised = config
                .version
                .features
                .iter()
                .filter(|f| !config.on_request.contains(*f) || client_features.contains(*f))
                .map(String::as_str)
                .collect::<Vec<_>>();
            write_strings(&mut out, advertised)?;
            aio::write_all_flush(&mut w, &out).await?;
        }
        let version = WorkerVersion {
            number,
            features: client_features
                .intersection(&config.version.features)
                .cloned()
                .collect(),
        };
        if number < MINIMUM_PROTOCOL_VERSION {
            return Err(ServeError::ClientTooOld(number));
        }
        // A client may ask to be distrusted (never the reverse).
        if client_features.contains(FEATURE_EKABUILD_FORCE_UNTRUSTED) {
            config.trusted = false;
            config.remote_trusts_us = Some(TrustedFlag::NotTrusted);
        }

        // Determinate's `open-telemetry`: the client's trace context of the
        // session, before the post-handshake fields
        // (`det:src/libstore/remote-store.cc:119-125`, `daemon.cc:1306`).
        let trace_parent = if version.has_feature(FEATURE_OPEN_TELEMETRY) {
            TraceParent::parse(&aio::read_string(&mut r, MAX_TRACE_PARENT_LEN).await?)
        } else {
            None
        };

        // Post-handshake (`worker-protocol-connection.cc:213-223`).
        if version.at_least(1, 14) && aio::read_u32(&mut r).await? != 0 {
            aio::read_u32(&mut r).await?; // obsolete CPU affinity
        }
        if version.at_least(1, 11) {
            aio::read_u32(&mut r).await?; // obsolete reserveSpace
        }
        let ctx = WireContext::worker(version.clone()).with_store_dir(config.store_dir.clone());
        let info = ClientHandshakeInfo {
            daemon_nix_version: Some(config.daemon_nix_version.clone()),
            remote_trusts_us: config.remote_trusts_us,
        };
        let mut out = Vec::new();
        info.encode(&ctx, &mut out)?;
        w.write_all(&out).await?;
        w.flush().await?;

        let logger = Logger::new(w, version.clone(), config.verbosity);
        Ok(Self {
            reader: r,
            logger,
            config,
            version,
            client_version,
            client_features,
            hangup: None,
            trace_parent,
        })
    }

    /// Cancels the operation in progress, and ends the session, when
    /// `watch` sees the client hang up (upstream's `MonitorFdHup`). Without
    /// one, only the build operations are cancelled, on end of file.
    pub fn with_hangup(mut self, watch: Option<HangupWatch>) -> Self {
        self.hangup = watch;
        self
    }

    /// The negotiated version and features.
    pub fn version(&self) -> &WorkerVersion {
        &self.version
    }

    /// The version the client announced.
    pub fn client_version(&self) -> VersionNumber {
        self.client_version
    }

    /// The features the client announced (empty below 1.38).
    pub fn client_features(&self) -> &BTreeSet<String> {
        &self.client_features
    }

    /// The trace context the client sent after the handshake (Determinate's
    /// `open-telemetry`; `None` without it, or if it sent none or an
    /// invalid one).
    pub fn trace_parent(&self) -> Option<&TraceParent> {
        self.trace_parent.as_ref()
    }

    /// Whether the client is trusted.
    pub fn trusted(&self) -> bool {
        self.config.trusted
    }

    pub fn config(&self) -> &ServerConfig {
        &self.config
    }

    /// The logger; messages logged before
    /// [`serve_connection`](super::serve_connection) starts are sent with
    /// the startup `STDERR_LAST`.
    pub fn logger(&self) -> &Logger {
        &self.logger
    }

    /// The wire context for the negotiated version and store dir.
    pub fn wire_context(&self) -> WireContext {
        let mut ctx =
            WireContext::worker(self.version.clone()).with_store_dir(self.config.store_dir.clone());
        ctx.max_string_len = self.config.limits.max_string;
        ctx
    }
}
