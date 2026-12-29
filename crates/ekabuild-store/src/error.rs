//! [`StoreError`], the error type of the store layer above the objects.

use std::io;
use std::path::PathBuf;

use ekabuild_core::Hash;
use ekabuild_db::DbError;
use ekabuild_nar::NarError;

use crate::objects::ObjectError;

/// A NAR's hash and size: a store path's `narHash` (SHA-256) and `narSize`.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct NarDigest {
    /// SHA-256 of the NAR serialisation.
    pub hash: Hash,
    /// Length of the NAR serialisation in bytes.
    pub size: u64,
}

impl std::fmt::Display for NarDigest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} ({} bytes)", self.hash, self.size)
    }
}

/// Errors from [`Store`](crate::Store) operations.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum StoreError {
    /// The object layer failed.
    #[error(transparent)]
    Object(#[from] ObjectError),
    /// The metadata DB failed.
    #[error(transparent)]
    Db(#[from] DbError),
    /// A NAR could not be parsed or written.
    #[error("NAR: {0}")]
    Nar(#[from] NarError),
    /// A filesystem operation failed.
    #[error("{op} {}: {source}", path.display())]
    Io {
        /// What was being done.
        op: &'static str,
        /// The file or directory.
        path: PathBuf,
        /// The underlying error.
        #[source]
        source: io::Error,
    },
    /// The NAR's hash or size differs from the expected (or registered) one.
    /// Nothing was registered.
    #[error("NAR hash mismatch for '{path}': expected {expected}, got {actual}")]
    NarMismatch {
        /// The store path (base name).
        path: String,
        /// The expected value.
        expected: NarDigest,
        /// What the stream actually hashed to.
        actual: NarDigest,
    },
    /// The path is not registered and no metadata was given to register it.
    #[error("path '{0}' is not registered")]
    NotRegistered(String),
    /// The path is registered but its content has not been ingested.
    #[error("path '{0}' has no content in the CAS")]
    NoContent(String),
    /// A NAR entry is not representable (name or symlink target).
    #[error("invalid NAR entry: {0}")]
    InvalidEntry(String),
    /// The state directory is in use by another process.
    #[error("state directory {} is locked by another process", .0.display())]
    Locked(PathBuf),
    /// Materialisation target already exists and does not match.
    #[error("'{}' already exists and is not this path's content: {reason}", path.display())]
    Conflict {
        /// The existing path.
        path: PathBuf,
        /// Why it does not match.
        reason: String,
    },
    /// The coexistence policy decided Refuse ([`crate::coexist`]).
    #[error(
        "refusing to open the store (requested mode {requested}): {}\n--- evidence ---\n{evidence}",
        conflicts.join("; ")
    )]
    Refused {
        /// The requested mode.
        requested: String,
        /// The blocking findings.
        conflicts: Vec<String>,
        /// The detection report the decision rests on.
        evidence: String,
    },
    /// The fence could not be acquired or adopted.
    #[error("fence: {0}")]
    Coexist(#[from] ekabuild_coexist::Error),
    /// A write into a store dir this Store must not write (Guest mode, or
    /// the system store dir of an isolated Store).
    #[error("refusing to write {} in {mode} mode: it is the Nix-owned store dir", path.display())]
    ReadOnlyStoreDir {
        /// The target.
        path: PathBuf,
        /// The Store's mode.
        mode: crate::coexist::StoreMode,
    },
    /// A write into the store dir of a store served read-only
    /// ([`crate::Store::set_read_only`]).
    #[error("cannot write to '{}': the store is read-only", path.display())]
    ReadOnlyStore {
        /// The target.
        path: PathBuf,
    },
    /// Anything else (configuration, inconsistent state).
    #[error("{0}")]
    Other(String),
}

impl StoreError {
    /// Wraps an I/O error with the operation and path.
    pub(crate) fn io(op: &'static str, path: impl Into<PathBuf>) -> impl FnOnce(io::Error) -> Self {
        let path = path.into();
        move |source| Self::Io { op, path, source }
    }
}

impl From<StoreError> for io::Error {
    fn from(e: StoreError) -> Self {
        match e {
            StoreError::Io { source, .. } => source,
            other => io::Error::other(other),
        }
    }
}
