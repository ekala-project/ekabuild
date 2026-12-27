//! Replacing a valid path's tree **without an invalid window**
//! (`--repair`, docs/concerns.md #64).
//!
//! Upstream's `replaceValidPath` (`nix:src/libstore/local-store.cc` and
//! `derivation-builder-impl.cc`) moves the old tree aside, then the new one
//! in: in between, a valid path is missing from the store dir. Here the
//! new tree is fully written, canonical and synced first, then exchanged
//! with the old one by one `renameat2(RENAME_EXCHANGE)`, so every reader of
//! `<store>/<name>` sees either the whole old tree or the whole new one,
//! and the path stays valid (materialised) throughout.
//!
//! **Directories.** Linux requires write permission on a directory to move
//! it to a new parent (its `..` entry), and a store directory is 0555. So
//! a directory root is first renamed (while still writable) into the store
//! dir itself, under a `tmp-ekabuild-*` name and `flock`ed before the
//! rename, which every GC and [`crate::tmpdir::sweep_stale`] skip
//! ([`crate::tmpdir`]); there it gets its canonical 0555 and mtime 1, and
//! is exchanged within one parent, which needs no permission on either
//! tree. The old tree ends under that `tmp-ekabuild-*` name, unlocked, and
//! is removed; after a crash, the next GC or sweep removes it.
//!
//! **Files and symlinks** are exchanged directly from wherever they were
//! staged (no permission on them is involved).
//!
//! File systems without `RENAME_EXCHANGE` (it is in ext4, xfs, btrfs,
//! tmpfs and overlayfs since Linux 4.x) report
//! [`io::ErrorKind::Unsupported`] with nothing changed; callers fall back
//! to moving the old tree aside.

use std::io;
use std::os::fd::{AsFd, BorrowedFd};
use std::sync::atomic::{AtomicU64, Ordering};

use rustix::fs::{
    AtFlags, FileType, FlockOperation, Mode, OFlags, RenameFlags, fchmod, flock, fstat, futimens,
    openat, renameat_with, statat, unlinkat,
};
use rustix::io::Errno;

use crate::fsutil::{self, canonical_times};
use crate::tmpdir::TMP_PREFIX;

static SEQ: AtomicU64 = AtomicU64::new(0);

/// What [`swap_into_place`] did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Swapped {
    /// An existing tree was atomically replaced (and removed).
    Replaced,
    /// Nothing was at the name: the new tree was renamed into place.
    Created,
}

fn unsupported(e: Errno) -> io::Error {
    io::Error::new(
        io::ErrorKind::Unsupported,
        format!("the store's file system cannot exchange two paths atomically: {e}"),
    )
}

/// Puts the canonical tree `from_name` (in directory `from_fd`, on the
/// store dir's mount) at `<store_fd>/<name>`, atomically replacing
/// whatever is there; see the [module docs](self). `sync` makes the store
/// dir's file system durable (the caller's shared `syncfs`); it runs before
/// the exchange (so the new tree's root metadata is durable before it is
/// visible) and after it. The new tree's contents must already be synced.
///
/// On an error before the exchange, the new tree is left at `from_name`
/// (or removed if it could not be moved back) and nothing at `name`
/// changed.
pub fn swap_into_place(
    store_fd: BorrowedFd<'_>,
    from_fd: BorrowedFd<'_>,
    from_name: &str,
    name: &str,
    sync: &dyn Fn(BorrowedFd<'_>) -> io::Result<()>,
) -> io::Result<Swapped> {
    let st = statat(from_fd, from_name, AtFlags::SYMLINK_NOFOLLOW)?;
    let swapped = if FileType::from_raw_mode(st.st_mode) == FileType::Directory {
        swap_dir(store_fd, from_fd, from_name, name, sync)?
    } else {
        sync(store_fd)?;
        match renameat_with(from_fd, from_name, store_fd, name, RenameFlags::EXCHANGE) {
            Ok(()) => {
                // The old file or symlink is now at `from_name`.
                let _ = unlinkat(from_fd, from_name, AtFlags::empty());
                Swapped::Replaced
            }
            Err(Errno::NOENT) if statat(from_fd, from_name, AtFlags::SYMLINK_NOFOLLOW).is_ok() => {
                renameat_with(from_fd, from_name, store_fd, name, RenameFlags::NOREPLACE)?;
                Swapped::Created
            }
            Err(e @ (Errno::INVAL | Errno::NOSYS | Errno::OPNOTSUPP)) => {
                return Err(unsupported(e));
            }
            Err(e) => return Err(e.into()),
        }
    };
    sync(store_fd)?;
    Ok(swapped)
}

fn swap_dir(
    store_fd: BorrowedFd<'_>,
    from_fd: BorrowedFd<'_>,
    from_name: &str,
    name: &str,
    sync: &dyn Fn(BorrowedFd<'_>) -> io::Result<()>,
) -> io::Result<Swapped> {
    let root = openat(
        from_fd,
        from_name,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )?;
    // Locked before it appears in the store dir: no GC deletes a locked
    // `tmp-*` directory.
    flock(&root, FlockOperation::NonBlockingLockExclusive)?;
    if fstat(&root)?.st_mode & 0o200 == 0 {
        fchmod(&root, Mode::from_raw_mode(0o700))?;
    }
    let sib = format!(
        "{TMP_PREFIX}{}-swap-{}",
        std::process::id(),
        SEQ.fetch_add(1, Ordering::Relaxed)
    );
    renameat_with(
        from_fd,
        from_name,
        store_fd,
        sib.as_str(),
        RenameFlags::NOREPLACE,
    )?;
    // Moves the new tree back (writable again, for the cross-parent move);
    // if that fails, removes it (it is ours and locked).
    let put_back = || {
        let back = fchmod(&root, Mode::from_raw_mode(0o700)).and_then(|()| {
            renameat_with(
                store_fd,
                sib.as_str(),
                from_fd,
                from_name,
                RenameFlags::NOREPLACE,
            )
        });
        if back.is_err() {
            let _ = fsutil::remove_tree_at(store_fd, sib.as_bytes());
        }
    };
    let prepared = fchmod(&root, Mode::from_raw_mode(0o555))
        .map_err(io::Error::from)
        .and_then(|()| futimens(&root, &canonical_times()).map_err(io::Error::from))
        .and_then(|()| sync(store_fd));
    if let Err(e) = prepared {
        put_back();
        return Err(e);
    }
    match renameat_with(
        store_fd,
        sib.as_str(),
        store_fd,
        name,
        RenameFlags::EXCHANGE,
    ) {
        Ok(()) => {
            // The old tree, unlocked: removed now, or (if that fails, or a
            // GC is removing it too) by the next GC or sweep.
            let _ = fsutil::remove_tree_at(store_fd, sib.as_bytes());
            Ok(Swapped::Replaced)
        }
        Err(Errno::NOENT) => {
            match renameat_with(
                store_fd,
                sib.as_str(),
                store_fd,
                name,
                RenameFlags::NOREPLACE,
            ) {
                Ok(()) => Ok(Swapped::Created),
                Err(e) => {
                    put_back();
                    Err(e.into())
                }
            }
        }
        Err(e @ (Errno::INVAL | Errno::NOSYS | Errno::OPNOTSUPP)) => {
            put_back();
            Err(unsupported(e))
        }
        Err(e) => {
            put_back();
            Err(e.into())
        }
    }
}

/// [`swap_into_place`] by paths: `from` must be on the store dir's mount
/// (a scratch output in the store dir, or a `tmp-ekabuild-*` directory).
pub fn swap_path_into_place(
    store_dir: &std::path::Path,
    from: &std::path::Path,
    name: &str,
) -> io::Result<Swapped> {
    let store_fd = fsutil::open_dir(store_dir)?;
    let parent = from
        .parent()
        .ok_or_else(|| io::Error::other(format!("'{}' has no parent", from.display())))?;
    let from_name = from
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| io::Error::other(format!("bad file name '{}'", from.display())))?;
    let from_fd = fsutil::open_dir(parent)?;
    swap_into_place(store_fd.as_fd(), from_fd.as_fd(), from_name, name, &|fd| {
        rustix::fs::syncfs(fd).map_err(io::Error::from)
    })
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn canonical_dir(p: &std::path::Path, content: &str) {
        std::fs::create_dir_all(p).unwrap();
        std::fs::write(p.join("f"), content).unwrap();
        std::fs::set_permissions(p.join("f"), std::fs::Permissions::from_mode(0o444)).unwrap();
        std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o555)).unwrap();
    }

    #[test]
    fn replaces_directories_files_and_creates() {
        let t = tempfile::tempdir().unwrap();
        let store = t.path().join("store");
        let stage = store.join("tmp-ekabuild-test");
        std::fs::create_dir_all(&stage).unwrap();
        canonical_dir(&store.join("aaa-x"), "old");
        canonical_dir(&stage.join("aaa-x"), "new");
        assert_eq!(
            swap_path_into_place(&store, &stage.join("aaa-x"), "aaa-x").unwrap(),
            Swapped::Replaced
        );
        assert_eq!(
            std::fs::read_to_string(store.join("aaa-x/f")).unwrap(),
            "new"
        );
        let mode = std::fs::metadata(store.join("aaa-x"))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o7777, 0o555);
        // Nothing left behind but the staging dir.
        let names: Vec<_> = std::fs::read_dir(&store)
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        assert_eq!(names.len(), 2, "{names:?}");

        std::fs::write(store.join("bbb-file"), "old").unwrap();
        std::fs::write(stage.join("bbb-file"), "new").unwrap();
        assert_eq!(
            swap_path_into_place(&store, &stage.join("bbb-file"), "bbb-file").unwrap(),
            Swapped::Replaced
        );
        assert_eq!(
            std::fs::read_to_string(store.join("bbb-file")).unwrap(),
            "new"
        );
        assert!(!stage.join("bbb-file").exists());

        canonical_dir(&stage.join("ccc-new"), "c");
        assert_eq!(
            swap_path_into_place(&store, &stage.join("ccc-new"), "ccc-new").unwrap(),
            Swapped::Created
        );
        assert_eq!(
            std::fs::read_to_string(store.join("ccc-new/f")).unwrap(),
            "c"
        );
        crate::fsutil::make_tree_writable(&store).unwrap();
    }
}
