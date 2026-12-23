//! Errors of the substitution layer.

use ekabuild_core::Hash;

use crate::cache_info::CacheInfoError;
use crate::compression::CompressionError;
use crate::narinfo::NarInfoError;
use crate::transfer::TransferError;

/// An error reported by a [`NarSink`](crate::sink::NarSink).
pub type SinkError = Box<dyn std::error::Error + Send + Sync>;

/// Which stream a verification failure concerns.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stream {
    /// The downloaded (compressed) file: `FileHash`/`FileSize`.
    File,
    /// The decompressed NAR: `NarHash`/`NarSize`.
    Nar,
}

impl std::fmt::Display for Stream {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::File => "file",
            Self::Nar => "NAR",
        })
    }
}

/// Error from substitution.
#[derive(Debug, thiserror::Error)]
pub enum SubstError {
    #[error(transparent)]
    NarInfo(#[from] NarInfoError),
    #[error("binary cache '{cache}': {source}")]
    CacheInfo {
        cache: String,
        #[source]
        source: CacheInfoError,
    },
    #[error("binary cache '{cache}' is for Nix stores with prefix '{theirs}', not '{ours}'")]
    StoreDirMismatch {
        cache: String,
        theirs: String,
        ours: String,
    },
    #[error("'{0}' does not appear to be a binary cache")]
    NotABinaryCache(String),
    /// A build-trace entry that does not parse
    /// (`while parsing file '…' as a build trace value for key '…'`).
    #[error("while parsing file '{file}' as a build trace value for key '{key}': {reason}")]
    BadRealisation {
        file: String,
        key: String,
        reason: String,
    },
    #[error("invalid substituter URI '{uri}': {reason}")]
    BadUri { uri: String, reason: String },
    #[error(transparent)]
    Transfer(#[from] TransferError),
    #[error("substituter '{cache}' is temporarily disabled because of an earlier error: {cause}")]
    Disabled { cache: String, cause: String },
    /// The narinfo exists but its NAR does not (`SubstituteGone`).
    #[error("file '{file}' does not exist in binary cache '{cache}'")]
    Gone { file: String, cache: String },
    #[error(transparent)]
    Compression(#[from] CompressionError),
    #[error("decompression of '{path}' failed: {reason}")]
    Decompress { path: String, reason: String },
    #[error("{stream} hash mismatch for '{path}';\n  specified: {expected}\n  got:       {got}")]
    HashMismatch {
        stream: Stream,
        path: String,
        expected: Hash,
        got: Hash,
    },
    #[error("{stream} size mismatch for '{path}';\n  specified: {expected}\n  got:       {got}")]
    SizeMismatch {
        stream: Stream,
        path: String,
        expected: u64,
        got: u64,
    },
    #[error(
        "ca hash mismatch importing path '{path}';\n  specified: {expected}\n  got:       {got}"
    )]
    CaMismatch {
        path: String,
        expected: String,
        got: String,
    },
    #[error("cannot add path '{0}' because it lacks a signature by a trusted key")]
    Untrusted(String),
    #[error("reference '{reference}' of path '{path}' is not a valid path")]
    InvalidReference { reference: String, path: String },
    #[error("reference cycle through '{0}' in substituter metadata")]
    ReferenceCycle(String),
    #[error("NAR for '{0}' is incomplete")]
    Incomplete(String),
    #[error("store: {0}")]
    Sink(SinkError),
    #[error("substitution was cancelled")]
    Cancelled,
    /// `BuildResult::Failure::NoSubstituters`.
    #[error("path '{0}' is required, but there is no substituter that can build it")]
    NoSubstituters(String),
    /// `BuildResult::Failure::TransientFailure`.
    #[error(
        "some substituters failed to provide path '{0}' (usually happens due to networking issues)"
    )]
    SubstitutersFailed(String),
    /// References could not be substituted. Upstream reports this as
    /// `NoSubstituters` if every failing reference merely had no
    /// substituter, else as `DependencyFailed`.
    #[error("some references of path '{path}' could not be realised")]
    DependencyFailed {
        path: String,
        only_lack_of_substituters: bool,
    },
    /// A shared (de-duplicated) substitution failed with this error.
    #[error(transparent)]
    Shared(std::sync::Arc<SubstError>),
}

impl SubstError {
    /// Strip [`SubstError::Shared`] wrappers.
    pub fn inner(&self) -> &Self {
        match self {
            Self::Shared(e) => e.inner(),
            e => e,
        }
    }

    /// Whether the failure means "nothing could provide the path" (the
    /// caller should build instead), as opposed to a real failure.
    pub fn is_no_substituters(&self) -> bool {
        matches!(
            self.inner(),
            Self::NoSubstituters(_)
                | Self::DependencyFailed {
                    only_lack_of_substituters: true,
                    ..
                }
        )
    }
}
