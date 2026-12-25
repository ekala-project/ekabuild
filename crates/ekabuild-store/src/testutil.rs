//! Test helpers shared by the workspace's tests (concern 116).
//!
//! Materialised store trees are read-only (directories `0555`), so a plain
//! `tempfile::TempDir` cannot delete them on drop and silently leaks them,
//! which once filled the disk. [`TestDir`] makes the whole tree writable
//! before removing it. [`KillOnDrop`] makes sure a test's child process
//! never outlives a failed assertion (a child that writes until killed
//! would otherwise keep filling its directory).

use std::io;
use std::path::{Path, PathBuf};
use std::process::Child;
use std::sync::atomic::{AtomicU64, Ordering};

use crate::fsutil::{make_tree_writable, remove_tree};

/// A temporary directory that is removed on drop even when it contains
/// read-only trees (store paths, `0555` directories, `0444` files).
#[derive(Debug)]
pub struct TestDir {
    path: PathBuf,
    keep: bool,
}

impl TestDir {
    /// A new empty directory under `$TMPDIR` (or `/tmp`).
    pub fn new() -> io::Result<Self> {
        Self::new_in(std::env::temp_dir())
    }

    /// A new empty directory under `parent`.
    pub fn new_in(parent: impl AsRef<Path>) -> io::Result<Self> {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let parent = parent.as_ref();
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.subsec_nanos())
            .unwrap_or(0);
        loop {
            let n = NEXT.fetch_add(1, Ordering::Relaxed);
            // Short, like `tempfile`'s names: socket paths under it must stay
            // below `SUN_LEN`.
            let mix = u64::from(std::process::id())
                .wrapping_mul(0x9e37_79b9)
                .wrapping_add(n.wrapping_mul(0x85eb_ca6b))
                .wrapping_add(u64::from(nanos));
            let path = parent.join(format!(".tmp{:06x}", mix & 0xff_ffff));
            match std::fs::create_dir(&path) {
                Ok(()) => return Ok(Self { path, keep: false }),
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(e),
            }
        }
    }

    /// The directory.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Keeps the directory (e.g. to inspect a failure).
    pub fn keep(mut self) -> PathBuf {
        self.keep = true;
        self.path.clone()
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        if self.keep {
            return;
        }
        if remove_tree(&self.path).is_err() {
            // E.g. a mount point below: make what we can writable and
            // remove the rest.
            let _ = make_tree_writable(&self.path);
            let _ = std::fs::remove_dir_all(&self.path);
        }
    }
}

/// A child process that is killed and reaped on drop, unless it was
/// already waited for.
#[derive(Debug)]
pub struct KillOnDrop(pub Child);

impl std::ops::Deref for KillOnDrop {
    type Target = Child;
    fn deref(&self) -> &Child {
        &self.0
    }
}

impl std::ops::DerefMut for KillOnDrop {
    fn deref_mut(&mut self) -> &mut Child {
        &mut self.0
    }
}

impl Drop for KillOnDrop {
    fn drop(&mut self) {
        if matches!(self.0.try_wait(), Ok(None)) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use std::os::unix::fs::PermissionsExt as _;

    use super::*;

    #[test]
    fn removes_read_only_trees() {
        let d = TestDir::new().unwrap();
        let p = d.path().to_path_buf();
        let sub = p.join("store/x-path/lib");
        std::fs::create_dir_all(&sub).unwrap();
        std::fs::write(sub.join("f"), b"x").unwrap();
        for dir in [&sub, &p.join("store/x-path"), &p.join("store")] {
            std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o555)).unwrap();
        }
        drop(d);
        assert!(!p.exists());
    }
}
