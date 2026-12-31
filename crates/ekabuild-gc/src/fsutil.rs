//! Filesystem pieces of upstream's GC that a store backend can reuse:
//! `gc.lock`, `deletePath` with its freed-bytes estimate, the `tmp-*` lock
//! check and `.links` cleanup.

use std::fs::{self, File};
use std::io;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};

use rustix::fs::{FlockOperation, flock};
use tracing::debug;

use crate::error::{Errno, GcError};
use crate::temproots::open_lock_file;

/// `<state>/gc.lock`, held `LOCK_EX` for a whole GC run. C++ store users
/// probe it with `LOCK_SH|LOCK_NB` in `addTempRoots`; failing, they use
/// `gc-socket` instead.
#[derive(Debug)]
pub struct GcLockFile {
    file: File,
}

impl GcLockFile {
    /// Take the lock exclusively, blocking (upstream: `waiting for the big
    /// garbage collector lock...`). Call from a blocking context.
    pub fn acquire_exclusive(path: &Path) -> Result<Self, GcError> {
        let file = open_lock_file(path).map_err(|e| GcError::io_path("opening", path, e))?;
        match flock(&file, FlockOperation::NonBlockingLockExclusive) {
            Ok(()) => {}
            Err(Errno::WOULDBLOCK) => {
                crate::print_info!("waiting for the big garbage collector lock...");
                flock(&file, FlockOperation::LockExclusive)
                    .map_err(|e| GcError::io_path("locking", path, e.into()))?;
            }
            Err(e) => return Err(GcError::io_path("locking", path, e.into())),
        }
        Ok(Self { file })
    }

    /// Try to take the lock shared without blocking (what `verifyStore` and
    /// clients do). `None` if a GC holds it.
    pub fn try_shared(path: &Path) -> Result<Option<Self>, GcError> {
        let file = open_lock_file(path).map_err(|e| GcError::io_path("opening", path, e))?;
        match flock(&file, FlockOperation::NonBlockingLockShared) {
            Ok(()) => Ok(Some(Self { file })),
            Err(Errno::WOULDBLOCK) => Ok(None),
            Err(e) => Err(GcError::io_path("locking", path, e.into())),
        }
    }
}

impl Drop for GcLockFile {
    fn drop(&mut self) {
        let _ = flock(&self.file, FlockOperation::Unlock);
    }
}

/// Upstream `deletePath(path, bytesFreed)` (`nix:src/libutil/unix/file-system.cc`):
/// recursive delete that makes directories `u+rwx` when needed. Returns the
/// freed-bytes estimate: `st_size` of every non-directory with a link count
/// of 1 or 2 (2 is assumed to be a `.links` entry). A missing path frees 0.
pub fn delete_path(path: &Path) -> io::Result<u64> {
    let mut freed = 0;
    delete_inner(path, &mut freed)?;
    Ok(freed)
}

fn delete_inner(path: &Path, freed: &mut u64) -> io::Result<()> {
    let st = match fs::symlink_metadata(path) {
        Ok(st) => st,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e),
    };
    if !st.is_dir() {
        if matches!(st.nlink(), 1 | 2) {
            *freed += st.size();
        }
        return match fs::remove_file(path) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
            r => r,
        };
    }
    let mode = st.mode();
    if mode & 0o700 != 0o700 {
        fs::set_permissions(path, fs::Permissions::from_mode((mode | 0o700) & 0o7777))?;
    }
    for entry in fs::read_dir(path)? {
        delete_inner(&entry?.path(), freed)?;
    }
    match fs::remove_dir(path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        r => r,
    }
}

/// Upstream `deleteFromStore` for a store-dir entry `name`: `tmp-*`
/// directories are deleted only if a non-blocking exclusive lock on them
/// succeeds (`None` = skipped, still in use). Returns the bytes freed.
///
/// Determinate keeps the `tmp-*` lock until deletion finishes (DetNix
/// `gc.cc:667-685`); so does this.
pub fn delete_store_entry(real_store_dir: &Path, name: &str) -> io::Result<Option<u64>> {
    let path = real_store_dir.join(name);
    let _lock = if name.starts_with("tmp-") {
        let Ok(dir) = File::open(&path) else {
            debug!("skipping locked tempdir '{}'", path.display());
            return Ok(None);
        };
        if flock(&dir, FlockOperation::NonBlockingLockExclusive).is_err() {
            debug!("skipping locked tempdir '{}'", path.display());
            return Ok(None);
        }
        Some(dir)
    } else {
        None
    };
    delete_path(&path).map(Some)
}

/// Statistics from [`clean_links_dir`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct LinksStats {
    /// Entries unlinked (link count 1).
    pub removed: u64,
    /// Bytes hard linking saves: `unshared - actual - dirBlocks*512`.
    pub saving: i64,
}

/// Upstream's `.links` cleanup after deleting actions: unlink every entry
/// with link count 1. Freed bytes are not counted (the deletions already
/// were). A missing directory is fine (upstream always has one).
pub fn clean_links_dir(links_dir: &Path) -> io::Result<LinksStats> {
    clean_links_dir_adjusted(links_dir, &crate::trash::MovedLinks::new())
}

/// [`clean_links_dir`] after a run that moved dead paths to the
/// [`crate::trash::Trash`] instead of unlinking them: each entry's link
/// count is taken less the links of it the run moved, which is what
/// upstream sees after unlinking the same paths. An entry left with one
/// link is used by the trash only and is unlinked.
pub fn clean_links_dir_adjusted(
    links_dir: &Path,
    moved: &crate::trash::MovedLinks,
) -> io::Result<LinksStats> {
    let entries = match fs::read_dir(links_dir) {
        Ok(e) => e,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(LinksStats::default()),
        Err(e) => return Err(e),
    };
    crate::print_info!("deleting unused links...");
    let (mut actual, mut unshared, mut removed) = (0i64, 0i64, 0u64);
    for entry in entries {
        let path: PathBuf = entry?.path();
        let st = fs::symlink_metadata(&path)?;
        let gone = moved.get(&(st.dev(), st.ino())).copied().unwrap_or(0);
        let nlink = st.nlink().saturating_sub(gone);
        if nlink != 1 {
            actual += st.size() as i64;
            unshared += (nlink as i64 - 1) * st.size() as i64;
            continue;
        }
        crate::client_log!(
            DEBUG,
            crate::clientlog::LVL_TALKATIVE,
            "deleting unused link \"{}\"",
            path.display()
        );
        fs::remove_file(&path)?;
        removed += 1;
    }
    let overhead = fs::metadata(links_dir)?.blocks() as i64 * 512;
    let saving = unshared - actual - overhead;
    crate::print_info!(
        "note: hard linking is currently saving {}",
        ekabuild_core::render_size(saving)
    );
    Ok(LinksStats { removed, saving })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn delete_path_counts_bytes_and_fixes_perms() {
        let t = tempfile::tempdir().expect("tempdir");
        let root = t.path().join("p");
        fs::create_dir_all(root.join("sub")).expect("mkdir");
        fs::write(root.join("a"), b"12345").expect("write");
        fs::write(root.join("sub/b"), b"123").expect("write");
        fs::hard_link(root.join("a"), t.path().join("a2")).expect("link");
        fs::write(root.join("c"), b"1234567").expect("write");
        fs::hard_link(root.join("c"), t.path().join("c2")).expect("link");
        fs::hard_link(root.join("c"), t.path().join("c3")).expect("link");
        std::os::unix::fs::symlink("/nonexistent", root.join("l")).expect("symlink");
        fs::set_permissions(root.join("sub"), fs::Permissions::from_mode(0o500)).expect("chmod");
        let freed = delete_path(&root).expect("delete");
        // a (nlink 2) + sub/b + the symlink's length; c has 3 links.
        assert_eq!(freed, 5 + 3 + "/nonexistent".len() as u64);
        assert!(!root.exists());
        assert_eq!(delete_path(&root).expect("missing ok"), 0);
    }

    #[test]
    fn locked_tmp_dir_is_skipped() {
        let t = tempfile::tempdir().expect("tempdir");
        let d = t.path().join("tmp-1-2");
        fs::create_dir(&d).expect("mkdir");
        let lock = File::open(&d).expect("open");
        flock(&lock, FlockOperation::LockExclusive).expect("flock");
        assert_eq!(delete_store_entry(t.path(), "tmp-1-2").expect("ok"), None);
        assert!(d.exists());
        drop(lock);
        assert_eq!(
            delete_store_entry(t.path(), "tmp-1-2").expect("ok"),
            Some(0)
        );
        assert!(!d.exists());
    }

    #[test]
    fn links_cleanup() {
        let t = tempfile::tempdir().expect("tempdir");
        let links = t.path().join(".links");
        fs::create_dir(&links).expect("mkdir");
        fs::write(links.join("x"), b"abc").expect("write");
        fs::write(links.join("y"), b"abc").expect("write");
        fs::hard_link(links.join("y"), t.path().join("y2")).expect("link");
        let s = clean_links_dir(&links).expect("clean");
        assert_eq!(s.removed, 1);
        assert!(!links.join("x").exists() && links.join("y").exists());
        assert_eq!(
            clean_links_dir(&t.path().join("none")).expect("ok"),
            LinksStats::default()
        );
    }

    #[test]
    fn gc_lock_excludes_shared() {
        let t = tempfile::tempdir().expect("tempdir");
        let p = t.path().join("gc.lock");
        let ex = GcLockFile::acquire_exclusive(&p).expect("lock");
        assert!(GcLockFile::try_shared(&p).expect("ok").is_none());
        drop(ex);
        assert!(GcLockFile::try_shared(&p).expect("ok").is_some());
    }
}
