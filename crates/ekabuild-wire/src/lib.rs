//! Nix worker, common and serve protocol codecs.
//!
//! Byte-exact with upstream Nix 2.37 (`nix:src/libstore/{common,worker,
//! serve}-protocol.cc`), checked against upstream's golden vectors in
//! `tests/upstream_golden.rs`.
//!
//! - [`primitives`]: integers, booleans, padded strings, framed streams.
//! - [`codec`]: the [`WireEncode`] / [`WireDecode`] traits, the
//!   [`WireContext`] (protocol, version, features, store dir), and
//!   container encodings.
//! - [`version`]: protocol versions and worker features.
//! - [`worker`]: worker magic numbers, opcodes, `STDERR_*` codes,
//!   handshake, and worker-only types.
//! - [`serve`]: serve magic numbers, commands, handshake, `BuildOptions`.
//! - [`types`]: encodings of the core domain types (store paths, content
//!   addresses, derived paths, realisations, build results, path infos).
//! - [`legacy`]: pre-2.37 hash-modulo realisation encodings.
//! - [`aio`]: async primitives over tokio, framed streams, raw NARs.
//! - [`client`]: async worker- and serve-protocol clients.
//! - [`trees`]: `ekabuild-trees-1`, experimental tree uploads (M7f).
//! - [`recording`]: worker-protocol record/replay: the recording format,
//!   the recording proxy, typed views of recorded answers (Decision 42 (a)).
//! - [`trace`]: W3C `traceparent`, for Determinate's `open-telemetry`.
//! - [`daemon`]: the async server side of the worker protocol: handshake,
//!   operation loop, stderr logger, error framing, typed requests and
//!   responses.
//!
//! The codecs are synchronous over [`std::io::Read`] / [`std::io::Write`];
//! [`aio`] and [`daemon`] reuse them over tokio by reading raw values by
//! shape and decoding the buffered bytes.

pub mod aio;
pub mod cas;
pub mod client;
pub mod codec;
pub mod daemon;
pub mod error;
pub mod legacy;
pub mod peer;
pub mod primitives;
pub mod recording;
pub mod serve;
pub mod trace;
pub mod trees;
pub mod types;
pub mod version;
pub mod worker;

pub use codec::{Protocol, WireContext, WireDecode, WireEncode, WireOptional};
pub use error::{Result, WireError};
pub use version::{ServeVersion, VersionNumber, WorkerVersion};
