//! Errors of this crate.

use std::path::PathBuf;
use std::time::Duration;

use crate::FileId;

/// Result alias for this crate.
pub type Result<T, E = Error> = std::result::Result<T, E>;

/// Errors from the fence, the temp-roots helpers and the `/proc` readers.
///
/// Detection itself never fails: it records per-signal errors in the
/// [`Detection`](crate::Detection) report instead.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    /// An I/O operation on `path` failed.
    #[error("{op} {path}: {source}")]
    Io {
        /// What we were doing (`open`, `stat`, `flock`, ...).
        op: &'static str,
        /// The file involved.
        path: PathBuf,
        /// The underlying error.
        #[source]
        source: std::io::Error,
    },
    /// Another open file description holds a conflicting `flock` on the fence
    /// file (a C++ `LocalStore` holds it shared, or another owner exclusively).
    #[error("{path} is locked by another process")]
    Contended {
        /// The lock file.
        path: PathBuf,
    },
    /// The blocking acquisition gave up.
    #[error("timed out after {waited:?} waiting for an exclusive lock on {path}")]
    Timeout {
        /// The lock file.
        path: PathBuf,
        /// How long we waited.
        waited: Duration,
    },
    /// An fd (adopted, or our own after the path was replaced) does not refer
    /// to the file currently at `path`.
    #[error("fd refers to {found}, but {path} is {expected}")]
    InodeMismatch {
        /// The lock file path.
        path: PathBuf,
        /// What the path resolves to now.
        expected: FileId,
        /// What the fd refers to.
        found: FileId,
    },
    /// The fd or path is not a regular file.
    #[error("{path} is not a regular file")]
    NotRegularFile {
        /// The offending path.
        path: PathBuf,
    },
    /// A lock probe was requested on the real system state directory; probes
    /// are only allowed in private (test) state directories.
    #[error("refusing to probe locks under the system state directory {path}")]
    SystemStateDir {
        /// The state directory.
        path: PathBuf,
    },
}

impl Error {
    pub(crate) fn io(op: &'static str, path: impl Into<PathBuf>, source: std::io::Error) -> Self {
        Self::Io {
            op,
            path: path.into(),
            source,
        }
    }
}
