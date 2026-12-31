//! The Nix state directory layout (`/nix/var/nix` by default).

use std::fmt;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

/// The default (system) Nix state directory, `settings.nixStateDir`.
pub const DEFAULT_STATE_DIR: &str = "/nix/var/nix";

/// Paths inside a Nix state directory that matter for coexistence.
///
/// Mirrors upstream's layout (`nix:src/libstore/local-store.cc`,
/// `nix:src/libstore/gc.cc`): the store lock `db/big-lock`, the GC lock
/// `gc.lock`, the temp-roots directory `temproots/`, and the daemon socket
/// `daemon-socket/socket` (overridable like `NIX_DAEMON_SOCKET_PATH`,
/// `nix:src/libstore/uds-remote-store.cc`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NixStateDir {
    root: PathBuf,
    daemon_socket: Option<PathBuf>,
}

impl Default for NixStateDir {
    fn default() -> Self {
        Self::system()
    }
}

impl NixStateDir {
    /// The system state directory, `/nix/var/nix`.
    pub fn system() -> Self {
        Self::new(DEFAULT_STATE_DIR)
    }

    /// A state directory rooted at `root` (for tests: a temp dir).
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self {
            root: root.into(),
            daemon_socket: None,
        }
    }

    /// Like upstream: `NIX_STATE_DIR` overrides the root and
    /// `NIX_DAEMON_SOCKET_PATH` the socket path.
    pub fn from_env() -> Self {
        let root = std::env::var_os("NIX_STATE_DIR")
            .filter(|v| !v.is_empty())
            .map_or_else(|| PathBuf::from(DEFAULT_STATE_DIR), PathBuf::from);
        let daemon_socket = std::env::var_os("NIX_DAEMON_SOCKET_PATH")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from);
        Self {
            root,
            daemon_socket,
        }
    }

    /// Overrides the daemon socket path.
    #[must_use]
    pub fn with_daemon_socket(mut self, path: impl Into<PathBuf>) -> Self {
        self.daemon_socket = Some(path.into());
        self
    }

    /// The state directory itself.
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// `db/`.
    pub fn db_dir(&self) -> PathBuf {
        self.root.join("db")
    }

    /// `db/big-lock`: shared by every C++ `LocalStore`, exclusive for schema
    /// migrations, and exclusive for ekabuild's fence.
    pub fn big_lock(&self) -> PathBuf {
        self.root.join("db/big-lock")
    }

    /// `db/db.sqlite`.
    pub fn db_sqlite(&self) -> PathBuf {
        self.root.join("db/db.sqlite")
    }

    /// `gc.lock`: exclusive while a GC runs, shared inside `addTempRoots`.
    pub fn gc_lock(&self) -> PathBuf {
        self.root.join("gc.lock")
    }

    /// `gc-socket/socket`: the GC's roots server.
    pub fn gc_socket(&self) -> PathBuf {
        self.root.join("gc-socket/socket")
    }

    /// `temproots/`.
    pub fn temproots(&self) -> PathBuf {
        self.root.join("temproots")
    }

    /// The daemon socket (`daemon-socket/socket` unless overridden).
    pub fn daemon_socket(&self) -> PathBuf {
        self.daemon_socket
            .clone()
            .unwrap_or_else(|| self.root.join("daemon-socket/socket"))
    }

    /// Whether this is the real system state directory (or a path aliasing
    /// it). Lock *probes* are refused there; see
    /// [`probe_temp_roots_lock`](crate::probe_temp_roots_lock).
    pub fn is_system(&self) -> bool {
        let sys = Path::new(DEFAULT_STATE_DIR);
        if self.root.starts_with(sys) {
            return true;
        }
        match (std::fs::metadata(&self.root), std::fs::metadata(sys)) {
            (Ok(a), Ok(b)) => a.dev() == b.dev() && a.ino() == b.ino(),
            _ => std::fs::canonicalize(&self.root).is_ok_and(|p| p.starts_with(sys)),
        }
    }
}

/// A device major and minor and an inode number: a file as `/proc/locks`
/// prints it (superblock device), or as `stat` reports it (`st_dev`, which
/// differs on btrfs subvolumes; match local files with
/// [`LocalFileId`](crate::LocalFileId)).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct FileId {
    /// Device major number.
    pub major: u32,
    /// Device minor number.
    pub minor: u32,
    /// Inode number.
    pub ino: u64,
}

impl FileId {
    /// From a `st_dev`/`st_ino` pair.
    pub fn from_dev_ino(dev: u64, ino: u64) -> Self {
        Self {
            major: rustix::fs::major(dev),
            minor: rustix::fs::minor(dev),
            ino,
        }
    }

    /// From `std` metadata.
    pub fn from_metadata(m: &std::fs::Metadata) -> Self {
        Self::from_dev_ino(m.dev(), m.ino())
    }

    /// From a `rustix` stat.
    pub fn from_stat(st: &rustix::fs::Stat) -> Self {
        // `st_dev`/`st_ino` are u64 on every Linux target rustix supports.
        #[allow(clippy::useless_conversion)]
        Self::from_dev_ino(u64::from(st.st_dev), u64::from(st.st_ino))
    }
}

impl fmt::Display for FileId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:02x}:{:02x}:{}", self.major, self.minor, self.ino)
    }
}
