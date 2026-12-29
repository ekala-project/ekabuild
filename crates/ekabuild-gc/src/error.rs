//! Errors.

use std::io;
use std::path::Path;

use ekabuild_core::store_path::StorePathError;

use crate::collect::AliveReason;

/// A boxed error from the store backend.
pub type BoxError = Box<dyn std::error::Error + Send + Sync + 'static>;

/// GC error. Messages match upstream where the client sees them.
#[derive(Debug, thiserror::Error)]
pub enum GcError {
    /// An I/O error, with upstream-style context.
    #[error("{context}: {source}")]
    Io {
        context: String,
        #[source]
        source: io::Error,
    },
    /// `DeleteSpecific` on a live path (`nix:src/libstore/gc.cc`, exact text).
    /// `reason` carries Determinate's "why alive" explanation (DetNix #130);
    /// it is not part of the message so the wire text stays upstream's.
    #[error(
        "Cannot delete path '{path}' since it is still alive. To find out why, use: nix-store --query --roots and nix-store --query --referrers"
    )]
    StillAlive {
        path: String,
        reason: Option<AliveReason>,
    },
    /// `DeleteSpecific` with `WholeStore`.
    #[error("Cannot delete the entire store")]
    DeleteEntireStore,
    /// A reference cycle among the paths to delete (`topoSortPaths`).
    #[error("cycle detected in the references of '{path}' from '{parent}'")]
    Cycle { path: String, parent: String },
    /// A malformed store path where upstream uses `parseStorePath` (throws).
    #[error(transparent)]
    BadStorePath(#[from] StorePathError),
    /// The store backend failed.
    #[error(transparent)]
    Store(BoxError),
    /// A deleting GC found potential roots it cannot read (concern 221):
    /// it deletes nothing rather than the paths they may protect. Upstream
    /// runs as root and only logs `cannot read potential root`.
    #[error("{}", unreadable_message(.0))]
    UnreadableRoots(Vec<crate::roots::UnreadableRoot>),
    /// Deleting a path failed (and `ignore_delete_failure` is off). The
    /// message is the failure's; upstream adds the trace
    /// [`GcError::trace`] (`While deleting store path "…"`).
    #[error("{source}")]
    Delete {
        path: String,
        /// A store path (else other garbage in the store dir).
        known: bool,
        #[source]
        source: BoxError,
    },
}

fn unreadable_message(v: &[crate::roots::UnreadableRoot]) -> String {
    let mut m = match v.first() {
        Some(u) => format!("cannot read potential root {u}"),
        None => "cannot read potential roots".to_owned(),
    };
    if v.len() > 1 {
        m.push_str(&format!(" (and {} more)", v.len() - 1));
    }
    m.push_str(
        "; refusing to delete garbage, since the paths such a root protects would be \
         deleted (make it readable by the daemon's user, remove it, or serve indirect \
         roots from the root-run roots daemon)",
    );
    m
}

impl GcError {
    /// Upstream's trace on the error, if any (`deleteStorePath`).
    pub fn trace(&self) -> Option<String> {
        match self {
            Self::Delete { path, known, .. } => Some(if *known {
                format!("While deleting store path \"{path}\"")
            } else {
                format!("While deleting garbage in store directory \"{path}\"")
            }),
            _ => None,
        }
    }

    pub(crate) fn io(context: impl Into<String>, source: io::Error) -> Self {
        Self::Io {
            context: context.into(),
            source,
        }
    }

    pub(crate) fn io_path(what: &str, path: &Path, source: io::Error) -> Self {
        Self::io(format!("{what} '{}'", path.display()), source)
    }
}

/// Error from [`crate::GcStore::delete_path`].
#[derive(Debug, thiserror::Error)]
pub enum DeleteError {
    /// The path still has valid referrers (upstream `PathInUse` from
    /// `invalidatePathChecked`). The GC keeps the path alive (DetNix).
    #[error("{0}")]
    PathInUse(String),
    /// Any other failure.
    #[error(transparent)]
    Other(BoxError),
}

/// Errno helpers for upstream's "ignore only permanent failures" rules.
pub(crate) fn errno_is(e: &io::Error, errs: &[rustix::io::Errno]) -> bool {
    e.raw_os_error()
        .is_some_and(|code| errs.iter().any(|x| x.raw_os_error() == code))
}

pub(crate) use rustix::io::Errno;
