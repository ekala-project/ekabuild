//! Substitution from stock Nix binary caches (M2b).
//!
//! - [`narinfo`] and [`cache_info`]: the binary-cache metadata formats,
//!   exactly as upstream parses and prints them.
//! - [`signing`]: Ed25519 keys, path fingerprints and the `require-sigs`
//!   policy (content-addressed paths need no signature).
//! - [`compression`]: streaming decoders for `none`, `xz`, `bzip2`, `zstd`,
//!   `br` and `gzip`.
//! - [`transfer`] and [`cache`]: an HTTP(S) client with upstream's retry,
//!   timeout and concurrency behaviour, plus `file://` caches.
//! - [`narinfo_cache`]: positive/negative lookup cache with upstream TTLs.
//! - [`Substituter`]: queries across caches in priority order, and
//!   substitution with signature checks, fallback and verification before
//!   anything is committed to a [`NarSink`].
//!
//! - [`store_source`]: other stores as substituters (`ssh-ng://`,
//!   `ssh://`, `daemon`, local stores), through a daemon-provided
//!   [`StoreConnector`].
//! - [`s3`]: `s3://` caches (SigV4 signing, AWS credential chain).
//! - [`cas`]: chunk-level substitution from ekacas cache v1 caches
//!   (`docs/m4-design.md`), into a [`CasSink`], with per-path fallback to
//!   the NAR.

// The dev shell's nightly (1.100) overflows the default limit (128) proving
// `cas::fetch`'s spawned future `Send`; stable 1.98 does not.
#![recursion_limit = "256"]

pub mod activity;
pub mod cache;
pub mod cache_info;
pub mod cas;
pub mod compression;
pub mod config;
pub mod error;
mod hashing;
pub mod narinfo;
pub mod narinfo_cache;
pub mod netrc;
mod pipeline;
pub mod s3;
pub mod signing;
pub mod sink;
pub mod store_source;
pub mod substituter;
pub mod transfer;

pub use cache::BinaryCache;
pub use cache_info::CacheInfo;
pub use cas::{CasConfig, CasError, CasStats};
pub use compression::Compression;
pub use config::SubstConfig;
pub use error::{SinkError, SubstError};
pub use narinfo::NarInfo;
pub use signing::{PublicKey, PublicKeys, SecretKey, TrustPolicy};
pub use sink::{
    CasPathInfo, CasSession, CasSink, CommitWait, CopyProgress, LOCAL_SOURCE, NarIngest, NarSink,
    ObjectKey, RenderedNar, TreeAdopt, VerifiedNar, VerifiedRecord, VerifiedTree,
};
pub use store_source::{StoreConnector, StoreSource, StoreSourceError};
pub use substituter::{
    RealisationSearch, SubstShared, SubstitutablePathInfo, SubstituteOutcome, Substituted,
    Substituter,
};
pub use transfer::{TransferError, TransferSettings};
