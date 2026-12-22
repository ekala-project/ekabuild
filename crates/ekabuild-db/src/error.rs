//! The crate's error type.

use std::path::PathBuf;

/// Any error from the ekabuild metadata DB or from reading Nix's `db.sqlite`.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum DbError {
    #[error("SQLite: {0}")]
    Sqlite(#[from] rusqlite::Error),

    #[error("I/O on {path}: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },

    /// A migration list is malformed, or an applied migration disagrees with
    /// the one this binary knows under the same version.
    #[error("migration {domain} v{version}: {reason}")]
    Migration {
        domain: String,
        version: u32,
        reason: String,
    },

    /// The DB was migrated by a newer ekabuild; refuse rather than guess.
    #[error("schema domain {domain} is at v{found}, this build only knows up to v{known}")]
    SchemaTooNew {
        domain: String,
        found: u32,
        known: u32,
    },

    /// A path is not registered (as upstream `InvalidPath`).
    #[error("path '{0}' is not valid")]
    InvalidPath(String),

    /// Deleting a path that something outside the deleted set still refers
    /// to (as upstream `PathInUse`).
    #[error("cannot delete path '{path}' because it is in use by '{referrer}'")]
    PathInUse { path: String, referrer: String },

    /// A reference cycle inside one registration batch (upstream message).
    #[error("cycle detected in the references of '{path}' from '{parent}'")]
    Cycle { path: String, parent: String },

    /// The ekabuild DB stores NAR hashes as 32-byte SHA-256 digests only.
    #[error("NAR hash of '{path}' must be SHA-256, got {algo}")]
    NarHashNotSha256 { path: String, algo: String },

    /// Two different outputs for the same derivation output.
    #[error(
        "trying to register a realisation of '{id}', but we already have another one locally \
         (local: {local}, new: {new})"
    )]
    RealisationConflict {
        id: String,
        local: String,
        new: String,
    },

    /// A row (ours or Nix's) that can't be decoded.
    #[error("corrupt row in {table} ({key}): {reason}")]
    Corrupt {
        table: &'static str,
        key: String,
        reason: String,
    },

    /// The Nix DB has an unexpected layout.
    #[error("unsupported Nix database {path}: {reason}")]
    UnsupportedNixDb { path: PathBuf, reason: String },

    /// The batch's transaction failed to commit; the batch did not happen.
    #[error("commit failed: {0}")]
    CommitFailed(String),

    /// A write batch panicked; its savepoint was rolled back.
    #[error("write batch panicked")]
    BatchPanicked,

    /// The DB could not be configured as required.
    #[error("DB setup: {0}")]
    Setup(String),

    /// The writer thread has stopped.
    #[error("the DB writer thread is gone")]
    WriterGone,
}

pub(crate) fn corrupt(table: &'static str, key: impl ToString, reason: impl ToString) -> DbError {
    DbError::Corrupt {
        table,
        key: key.to_string(),
        reason: reason.to_string(),
    }
}
