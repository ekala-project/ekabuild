//! The server side of the worker protocol: async, store-agnostic session
//! machinery for a `nix-daemon` replacement.
//!
//! - [`ServerConnection::handshake`]: magic and version exchange, feature
//!   negotiation (≥ 1.38), obsolete fields, daemon version (≥ 1.33) and
//!   trust status (≥ 1.35).
//! - [`serve_connection`]: the operation loop. It reads opcodes, decodes
//!   [`Request`]s, applies upstream's trust and sanity checks, calls the
//!   [`OpHandler`], and frames the [`Response`] with `STDERR_LAST`, or the
//!   failure with `STDERR_ERROR` (twice and close before `startWork`, once
//!   after it).
//! - [`Logger`]: `STDERR_NEXT`, activities and results from handlers.
//! - [`Payload`]: framed dumps, raw NARs and `STDERR_READ` tunnels that
//!   follow some requests; [`NarSink`] for `NarFromPath`.
//!
//! Upstream: `nix:src/libstore/daemon.cc`,
//! `nix:src/libstore/worker-protocol-connection.cc`,
//! `nix:src/libstore/include/nix/store/worker-protocol.hh`.

mod conn;
mod handler;
mod logger;
mod ops;
mod payload;
mod serve;

pub use conn::{HangupWatch, Limits, Recursion, ServeError, ServerConfig, ServerConnection};
pub use handler::{OpContext, OpHandler, OpResult};
pub use logger::{
    ANSI_GREEN, ANSI_NORMAL, ANSI_RED, ANSI_WARNING, ActivityId, ActivityType, ConnReader,
    ConnWriter, Field, Logger, OpError, ResultType, StderrMessage, Verbosity, magenta,
    next_activity_id,
};
pub(crate) use ops::read_framed_raw;
pub use ops::{
    AddBuildLogRequest, AddMultipleToStoreRequest, AddPermRootRequest, AddSignaturesRequest,
    AddTextToStoreRequest, AddToStoreNarRequest, AddToStoreRequest, AddToStoreScanningRequest,
    BasicDerivation, BuildDerivationRequest, BuildPathsRequest, ClientSettings,
    DerivationOutputRaw, DumpFormat, GcOptions, GcPaths, GcResults, InputStream, MissingInfo,
    OpInfo, QueryValidPathsRequest, Request, RequestError, Response, Roots, SubmitOutputRequest,
    SubstitutablePathInfo, TrustRequirement, VerifyStoreRequest, invalid_op, is_private_op,
    op_info,
};
pub use payload::{AddMultipleToStoreReader, NarReader, NarSink, Payload};
pub use serve::serve_connection;
