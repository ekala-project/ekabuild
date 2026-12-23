//! Coexistence with C++ Nix when opening a [`Store`](crate::Store): which
//! Nix state directory to respect, the mode to run in, and the fence.
//!
//! [`Store::open`](crate::Store::open) runs [`ekabuild_coexist::detect`] and
//! [`ekabuild_coexist::decide`] (coexistence.md §3, §7.2) before it creates
//! or touches anything:
//!
//! | Decision | Effect |
//! |---|---|
//! | Refuse | `open` fails with [`StoreError::Refused`] (conflicts plus the full detection report); nothing is created. |
//! | Guest | Opens without the fence. ekabuild never writes the shared store dir: [`Store::materialise`](crate::Store::materialise) into it fails with [`StoreError::ReadOnlyStoreDir`]. |
//! | Owner | Holds the [`Fence`] (exclusive `db/big-lock`) for the Store's lifetime, adopting [`NixCoexist::fence_fd`] if given. |
//!
//! **Safe defaults.** [`Coexistence::default`] is `Auto` against the system
//! state dir (`/nix/var/nix`) and `/nix/store`. `Auto` never *takes* the
//! fence: without an adopted fence fd it is Guest of a running nix-daemon,
//! or Refuse. On a machine running nix-daemon, opening with the defaults is
//! therefore Guest (or Refuse), never Owner.
//!
//! **Owner without an adopted fd** first runs detection and the Owner
//! policy *as if* the fence were held; on any conflict (a nix-daemon
//! listening, its units active, a C++ `LocalStore` holding `big-lock`,
//! another exclusive holder) it refuses **without opening `big-lock`**.
//! Only then is the fence tried (`LOCK_EX|LOCK_NB`, never blocking), and the
//! decision is re-run with the fence held.
//!
//! [`Coexistence::Isolated`] is for private stores (tests, the check tool):
//! no Nix state dir is consulted and no lock is taken; materialising into
//! the system store dir `/nix/store` is still refused.

use std::fmt;
use std::os::fd::OwnedFd;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use ekabuild_coexist::{
    DetectOptions, Detection, Fence, Finding, Mode, NixStateDir, PolicyConfig, Requested, decide,
    detect,
};
use parking_lot::Mutex;

use crate::error::StoreError;

/// The system store dir, never written outside Owner mode.
pub const SYSTEM_STORE_DIR: &str = "/nix/store";

/// How a [`Store`](crate::Store) relates to a Nix installation.
#[derive(Debug, Clone)]
pub enum Coexistence {
    /// A private store: no Nix state dir, no detection, no fence.
    Isolated,
    /// Share a Nix store with C++ Nix, under the coexistence policy.
    Nix(NixCoexist),
}

impl Default for Coexistence {
    /// `Auto` against the system state dir and `/nix/store`.
    fn default() -> Self {
        Self::Nix(NixCoexist::system())
    }
}

/// Configuration for [`Coexistence::Nix`].
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct NixCoexist {
    /// The Nix state directory (`/nix/var/nix`).
    pub state: NixStateDir,
    /// The requested mode.
    pub mode: Requested,
    /// The shared store dir (`/nix/store`), written only in Owner mode.
    pub store_dir: PathBuf,
    /// Detection options (tests turn off systemd and the process scan).
    pub detect: DetectOptions,
    /// A fence fd to adopt (systemd fd store, re-exec); taken on open.
    pub fence_fd: Option<FenceFd>,
}

impl NixCoexist {
    /// `Auto` against the system state dir and `/nix/store`.
    pub fn system() -> Self {
        Self::new(NixStateDir::system(), Requested::Auto)
    }

    /// `mode` against `state`, with the shared store dir `/nix/store`.
    pub fn new(state: NixStateDir, mode: Requested) -> Self {
        Self {
            state,
            mode,
            store_dir: PathBuf::from(SYSTEM_STORE_DIR),
            detect: DetectOptions::default(),
            fence_fd: None,
        }
    }

    /// Sets the shared store dir.
    #[must_use]
    pub fn with_store_dir(mut self, dir: impl Into<PathBuf>) -> Self {
        self.store_dir = dir.into();
        self
    }

    /// Sets the detection options.
    #[must_use]
    pub fn with_detect(mut self, detect: DetectOptions) -> Self {
        self.detect = detect;
        self
    }

    /// Adopts `fd` as the fence on open.
    #[must_use]
    pub fn with_fence_fd(mut self, fd: OwnedFd) -> Self {
        self.fence_fd = Some(FenceFd::new(fd));
        self
    }
}

/// An inherited fence fd, shared by clones of the config and taken by the
/// first [`Store::open`](crate::Store::open) that uses it.
#[derive(Debug, Clone)]
pub struct FenceFd(Arc<Mutex<Option<OwnedFd>>>);

impl FenceFd {
    /// Wraps `fd`.
    pub fn new(fd: OwnedFd) -> Self {
        Self(Arc::new(Mutex::new(Some(fd))))
    }

    fn take(&self) -> Option<OwnedFd> {
        self.0.lock().take()
    }
}

/// The mode a [`Store`](crate::Store) was opened in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StoreMode {
    /// [`Coexistence::Isolated`].
    Isolated,
    /// Guest of C++ Nix: the shared store dir is read-only to ekabuild.
    Guest,
    /// Owner: the fence is held.
    Owner,
}

impl fmt::Display for StoreMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Isolated => "isolated",
            Self::Guest => "guest",
            Self::Owner => "owner",
        })
    }
}

/// The outcome of the coexistence negotiation, kept by the Store.
#[derive(Debug)]
pub(crate) struct CoexistState {
    pub(crate) mode: StoreMode,
    /// The final decision's non-blocking findings.
    pub(crate) warnings: Vec<Finding>,
    /// The store dir ekabuild must not write (Guest, Isolated).
    pub(crate) protected_store_dir: Option<PathBuf>,
    pub(crate) fence: Option<Fence>,
}

fn refused(
    requested: Requested,
    conflicts: impl IntoIterator<Item = String>,
    d: &Detection,
) -> StoreError {
    StoreError::Refused {
        requested: format!("{requested:?}"),
        conflicts: conflicts.into_iter().collect(),
        evidence: d.to_string(),
    }
}

/// Runs detection and the policy for `cfg` (see the [module docs](self)).
pub(crate) fn negotiate(cfg: &Coexistence) -> Result<CoexistState, StoreError> {
    let c = match cfg {
        Coexistence::Isolated => {
            return Ok(CoexistState {
                mode: StoreMode::Isolated,
                warnings: Vec::new(),
                protected_store_dir: Some(PathBuf::from(SYSTEM_STORE_DIR)),
                fence: None,
            });
        }
        Coexistence::Nix(c) => c,
    };
    let adopt = c.fence_fd.as_ref().and_then(FenceFd::take);
    let wants_owner = match c.mode {
        Requested::Owner => true,
        Requested::Guest => false,
        Requested::Auto => adopt.is_some(),
    };
    let mut fence = None;
    if wants_owner {
        match adopt {
            Some(fd) => fence = Some(Fence::adopt(fd, &c.state)?),
            None => {
                // Refuse on any evidence before touching big-lock at all.
                let d = detect(&c.state, &c.detect);
                let pre = decide(
                    &d,
                    &PolicyConfig {
                        requested: Requested::Owner,
                        fence_held: false,
                    },
                );
                let blocking: Vec<String> = pre
                    .conflicts
                    .iter()
                    .filter(|f| **f != Finding::FenceNotHeld)
                    .map(ToString::to_string)
                    .collect();
                if !blocking.is_empty() {
                    return Err(refused(c.mode, blocking, &d));
                }
                match Fence::try_acquire(&c.state) {
                    Ok(f) => fence = Some(f),
                    Err(ekabuild_coexist::Error::Contended { path }) => {
                        let d = detect(&c.state, &c.detect);
                        return Err(refused(
                            c.mode,
                            [format!("{} is locked by another process", path.display())],
                            &d,
                        ));
                    }
                    Err(e) => return Err(e.into()),
                }
            }
        }
    } else if let Some(fd) = adopt {
        // Explicit guest with a fence fd: never hold it.
        drop(fd);
    }

    let d = detect(&c.state, &c.detect);
    let decision = decide(
        &d,
        &PolicyConfig {
            requested: c.mode,
            fence_held: fence.is_some(),
        },
    );
    match decision.mode {
        Mode::Refuse => Err(refused(
            c.mode,
            decision.conflicts.iter().map(ToString::to_string),
            &d,
        )),
        Mode::Guest => Ok(CoexistState {
            mode: StoreMode::Guest,
            warnings: decision.warnings,
            protected_store_dir: Some(c.store_dir.clone()),
            fence: None,
        }),
        Mode::Owner => Ok(CoexistState {
            mode: StoreMode::Owner,
            warnings: decision.warnings,
            protected_store_dir: None,
            fence,
        }),
    }
}

/// Whether `target` is (or is inside) `protected`: same inode as it or one
/// of its ancestors, or the same path after canonicalisation.
pub(crate) fn is_within(target: &Path, protected: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    let Ok(p) = std::fs::metadata(protected) else {
        return std::fs::canonicalize(target).is_ok_and(|t| t.starts_with(protected));
    };
    let mut cur = std::fs::canonicalize(target).unwrap_or_else(|_| target.to_path_buf());
    loop {
        if let Ok(m) = std::fs::metadata(&cur)
            && m.dev() == p.dev()
            && m.ino() == p.ino()
        {
            return true;
        }
        if !cur.pop() {
            return false;
        }
    }
}
