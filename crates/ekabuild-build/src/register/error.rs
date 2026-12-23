//! Registration errors, with upstream's message formatting.

use std::fmt;

use ekabuild_core::BuildFailureStatus;

/// `ANSI_WARNING` (`nix:src/libutil/include/nix/util/ansicolor.hh`).
const ANSI_WARNING: &str = "\x1b[35;1m";
/// `ANSI_NORMAL`.
const ANSI_NORMAL: &str = "\x1b[0m";

/// Wraps an interpolated value the way upstream's `HintFmt` does
/// (`Magenta`, `nix:src/libutil/include/nix/util/fmt.hh:100-134`), so that
/// messages are byte-identical to upstream's.
pub fn magenta(value: impl fmt::Display) -> String {
    format!("{ANSI_WARNING}{value}{ANSI_NORMAL}")
}

/// A path as upstream's `PathFmt` prints it: in double quotes
/// (`nix:src/libutil/include/nix/util/fmt.hh:136-139`).
pub fn path_fmt(p: impl fmt::Display) -> String {
    format!("\"{p}\"")
}

/// Upstream `BuildError`: a status and a message (already formatted, with
/// [`magenta`] around each argument as `HintFmt` does).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{msg}")]
pub struct BuildError {
    pub status: BuildFailureStatus,
    pub msg: String,
    /// Set for `NotDeterministic` (upstream `isNonDeterministic`).
    pub is_non_deterministic: bool,
}

impl BuildError {
    pub fn new(status: BuildFailureStatus, msg: impl Into<String>) -> Self {
        Self {
            status,
            msg: msg.into(),
            is_non_deterministic: false,
        }
    }

    pub(crate) fn rejected(msg: impl Into<String>) -> Self {
        Self::new(BuildFailureStatus::OutputRejected, msg)
    }
}

/// Why registration failed.
#[derive(Debug, thiserror::Error)]
pub enum RegisterError {
    /// A build failure with upstream's status and message (output missing,
    /// rejected, hash mismatch, output checks, not deterministic, ...).
    #[error(transparent)]
    Build(#[from] BuildError),
    /// A store operation failed.
    #[error(transparent)]
    Store(#[from] ekabuild_store::StoreError),
    /// Anything else (upstream `Error`/`SysError`): I/O, NAR, path
    /// computation. The message is upstream's where one exists.
    #[error("{0}")]
    Other(String),
}

impl RegisterError {
    pub(crate) fn sys(what: impl fmt::Display, e: impl fmt::Display) -> Self {
        Self::Other(format!("{what}: {e}"))
    }
}

impl From<ekabuild_nar::NarError> for RegisterError {
    fn from(e: ekabuild_nar::NarError) -> Self {
        Self::Other(e.to_string())
    }
}

impl From<std::io::Error> for RegisterError {
    fn from(e: std::io::Error) -> Self {
        Self::Other(e.to_string())
    }
}

impl From<ekabuild_core::store_path::MakeStorePathError> for RegisterError {
    fn from(e: ekabuild_core::store_path::MakeStorePathError) -> Self {
        Self::Other(e.to_string())
    }
}

impl From<ekabuild_core::store_path::StorePathError> for RegisterError {
    fn from(e: ekabuild_core::store_path::StorePathError) -> Self {
        Self::Other(e.to_string())
    }
}
