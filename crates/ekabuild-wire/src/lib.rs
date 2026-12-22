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
//!
//! Everything is synchronous over [`std::io::Read`] / [`std::io::Write`].

pub mod codec;
pub mod error;
pub mod legacy;
pub mod primitives;
pub mod serve;
pub mod types;
pub mod version;
pub mod worker;

pub use codec::{Protocol, WireContext, WireDecode, WireEncode, WireOptional};
pub use error::{Result, WireError};
pub use version::{ServeVersion, VersionNumber, WorkerVersion};
