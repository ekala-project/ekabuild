//! Private, locked temporary directories inside the real store dir
//! (upstream `LocalStore::createTempDirInStore`,
//! `nix:src/libstore/local-store.cc:1443-1462`).
//!
//! Materialisation stages trees here and registration restores copies
//! here, then `rename`s the result into place. The directory must be on
//! the store dir's own *mount*, not just its file system: NixOS bind-mounts
//! `/nix/store` onto itself, and `rename` across two mounts of one file
//! system fails with `EXDEV` (concern 57). A directory *inside* the store
//! dir is always on its mount.
//!
//! **Naming and locking, so that no GC deletes one in use.** Both GCs
//! delete every store-dir entry that is not a store path (only `.links`
//! is skipped, and dot-names are *not*), except a `tmp-*` directory that
//! another process holds an exclusive `flock` on
//! (`nix:src/libstore/gc.cc:579-586`, and `ekabuild-gc::fsutil`). So the
//! name is `tmp-ekabuild-<pid>-<n>`, mode 0700, and the `flock` is held
//! from creation until after the directory is removed. As upstream, a GC
//! that checked the lock in the instant between `mkdir` and `flock` may
//! still delete the new directory; creation retries until the locked
//! directory is still linked under its name, and a deletion after that is
//! impossible for a GC that honours the lock.
//!
//! **Coexistence.** In Owner mode the `big-lock` fence excludes every C++
//! `LocalStore`, so no C++ GC runs at all. In Guest mode ekabuild never
//! writes to the C++-owned store dir ([`crate::Store::check_writable_store_dir`]),
//! so no such directory exists there. In Isolated mode, or wherever a
//! C++ GC could still run against the store dir, the `tmp-*` lock rule
//! above protects it (upstream releases its probe lock before deleting,
//! DetNix keeps it; neither deletes a directory locked when it probes).
//! A crash leaves an unlocked directory that the next GC of either kind
//! removes; [`sweep_stale`] also removes ours before staging.

use std::io;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use rustix::fs::{
    AtFlags, Dir, FlockOperation, Mode, OFlags, flock, fstat, mkdirat, openat, statat,
};

use crate::fsutil;

/// The name prefix of ekabuild's temporary directories in the store dir.
pub const TMP_PREFIX: &str = "tmp-ekabuild-";

static SEQ: AtomicU64 = AtomicU64::new(0);

/// How often creation is retried when a GC removes the new directory.
const ATTEMPTS: usize = 100;

/// A locked temporary directory in the store dir. Dropping it removes the
/// directory (recursively, still under the lock).
#[derive(Debug)]
pub struct StoreTmpDir {
    store_fd: OwnedFd,
    store_dir: PathBuf,
    name: String,
    fd: OwnedFd,
    removed: bool,
}

impl StoreTmpDir {
    /// Creates a new locked directory `tmp-ekabuild-<pid>-<n>` in
    /// `store_dir`.
    pub fn new(store_dir: &Path) -> io::Result<Self> {
        let store_fd = fsutil::open_dir(store_dir)?;
        Self::new_at(store_fd, store_dir)
    }

    fn new_at(store_fd: OwnedFd, store_dir: &Path) -> io::Result<Self> {
        for _ in 0..ATTEMPTS {
            let name = format!(
                "{TMP_PREFIX}{}-{}",
                std::process::id(),
                SEQ.fetch_add(1, Ordering::Relaxed)
            );
            match mkdirat(&store_fd, name.as_str(), Mode::from_raw_mode(0o700)) {
                Ok(()) => {}
                Err(rustix::io::Errno::EXIST) => continue,
                Err(e) => return Err(e.into()),
            }
            let fd = match openat(
                &store_fd,
                name.as_str(),
                OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::empty(),
            ) {
                Ok(fd) => fd,
                // A GC removed it already.
                Err(rustix::io::Errno::NOENT) => continue,
                Err(e) => return Err(e.into()),
            };
            match flock(&fd, FlockOperation::NonBlockingLockExclusive) {
                Ok(()) => {}
                // A GC is probing it, and will delete it.
                Err(rustix::io::Errno::WOULDBLOCK) => continue,
                Err(e) => return Err(e.into()),
            }
            // Still linked under its name (no GC deleted it before we
            // locked it)?
            let ours = fstat(&fd)?;
            let linked = statat(&store_fd, name.as_str(), AtFlags::SYMLINK_NOFOLLOW)
                .is_ok_and(|st| st.st_ino == ours.st_ino && st.st_dev == ours.st_dev);
            if ours.st_nlink == 0 || !linked {
                continue;
            }
            return Ok(Self {
                store_fd,
                store_dir: store_dir.to_path_buf(),
                name,
                fd,
                removed: false,
            });
        }
        Err(io::Error::other(format!(
            "could not create a temporary directory in {}",
            store_dir.display()
        )))
    }

    /// The directory, as an fd.
    pub fn fd(&self) -> BorrowedFd<'_> {
        self.fd.as_fd()
    }

    /// The store dir, as an fd.
    pub fn store_fd(&self) -> BorrowedFd<'_> {
        self.store_fd.as_fd()
    }

    /// Its name in the store dir.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Its path.
    pub fn path(&self) -> PathBuf {
        self.store_dir.join(&self.name)
    }

    /// Removes the directory now, reporting failure.
    pub fn remove(mut self) -> io::Result<()> {
        self.removed = true;
        match fsutil::remove_tree_at(self.store_fd.as_fd(), self.name.as_bytes()) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
            r => r,
        }
    }
}

impl Drop for StoreTmpDir {
    fn drop(&mut self) {
        if !self.removed {
            let _ = fsutil::remove_tree_at(self.store_fd.as_fd(), self.name.as_bytes());
        }
    }
}

/// Removes ekabuild temporary directories in `store_dir` that nobody holds
/// locked (left by a crash). Returns how many were removed. Errors on
/// single entries are ignored (a GC may be removing them too).
pub fn sweep_stale(store_dir: &Path) -> io::Result<usize> {
    let store_fd = fsutil::open_dir(store_dir)?;
    let mut names = Vec::new();
    for entry in Dir::read_from(&store_fd)? {
        let entry = entry?;
        let name = entry.file_name().to_bytes();
        if name.starts_with(TMP_PREFIX.as_bytes()) {
            names.push(name.to_vec());
        }
    }
    let mut removed = 0;
    for name in names {
        let Ok(fd) = openat(
            &store_fd,
            name.as_slice(),
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        ) else {
            continue;
        };
        if flock(&fd, FlockOperation::NonBlockingLockExclusive).is_err() {
            continue;
        }
        if fsutil::remove_tree_at(store_fd.as_fd(), &name).is_ok() {
            removed += 1;
        }
    }
    Ok(removed)
}
