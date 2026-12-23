//! The interface to the local store that substitution writes into.
//!
//! The daemon implements [`NarSink`] on top of `ekabuild-store`; this crate
//! only needs validity checks and a two-phase NAR ingest.
//!
//! # Commit protocol
//!
//! For each path, [`NarSink::begin`] is called with the metadata that will
//! be registered. The decompressed NAR is then passed to
//! [`NarIngest::write`] in order. When the whole download has been read:
//!
//! 1. `FileHash`/`FileSize` of the downloaded bytes, `NarHash`/`NarSize` of
//!    the NAR and (for `nar`, `flat` and `text` content addresses) the CA
//!    hash are checked;
//! 2. only then are the last [`TAIL_HOLDBACK`] bytes of the NAR written,
//!    followed by [`NarIngest::commit`] with the [`VerifiedNar`];
//! 3. on any failure [`NarIngest::abort`] is called instead, and the held
//!    back tail is **never** written.
//!
//! The holdback means that an ingest which parses the NAR incrementally
//! (and would register the path as soon as the NAR's closing `)` arrives)
//! cannot complete a NAR that failed verification: the NAR's final tokens
//! are inside the tail. Such an ingest may therefore be an adapter over a
//! one-shot `add_nar(reader)` API, as long as it registers only after
//! consuming the complete NAR.

use ekabuild_core::{Hash, StorePath, ValidPathInfo};

use crate::error::{SinkError, SubstError};

/// Bytes at the end of a NAR that are only delivered after verification.
/// A NAR always ends with the root's `)` token (16 bytes); 64 covers that
/// with margin.
pub const TAIL_HOLDBACK: usize = 64;

/// The outcome of a verified download, handed to [`NarIngest::commit`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedNar {
    /// The NAR hash, computed with the narinfo's `NarHash` algorithm (in
    /// practice SHA-256); equal to the expected one.
    pub nar_hash: Hash,
    /// NAR size in bytes; equal to the expected one.
    pub nar_size: u64,
    /// Hash of the downloaded file (the narinfo's `FileHash` algorithm, or
    /// SHA-256 when it had none).
    pub file_hash: Hash,
    /// Bytes downloaded.
    pub file_size: u64,
    /// Whether the path's content address (if any) was checked against
    /// the content. `false` for paths without CA and for `git:` CAs, which
    /// the sink must check itself if it relies on them.
    pub ca_verified: bool,
}

/// The local store, as seen by the substituter. Methods are called from
/// blocking threads (`spawn_blocking`), never on the async runtime.
pub trait NarSink: Send + Sync + 'static {
    /// Whether `path` is valid (registered with content) locally.
    fn is_valid(&self, path: &StorePath) -> Result<bool, SinkError>;

    /// Start receiving the NAR of `info.path`. `info` is what should be
    /// registered on commit (from the narinfo; `ultimate` false,
    /// `registration_time` 0 for the store to fill in).
    ///
    /// Returns `Ok(None)` if the path is already valid (e.g. another
    /// substitution finished first): nothing is downloaded then. The sink
    /// is responsible for locking the path against concurrent writers.
    fn begin(&self, info: &ValidPathInfo) -> Result<Option<Box<dyn NarIngest>>, SinkError>;
}

/// One NAR being received; see the [module docs](self) for the protocol.
pub trait NarIngest: Send {
    /// More NAR bytes, in order.
    fn write(&mut self, data: &[u8]) -> Result<(), SinkError>;

    /// Every check passed and all bytes were written: make the path valid.
    fn commit(self: Box<Self>, verified: &VerifiedNar) -> Result<(), SinkError>;

    /// The transfer or a check failed: discard everything written so far.
    fn abort(self: Box<Self>, reason: &SubstError);
}
