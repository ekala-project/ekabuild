//! dirfd-relative filesystem helpers that never follow symlinks.

use std::io;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::path::Path;

use rustix::fs::{
    AtFlags, Dir, FileType, Mode, OFlags, ResolveFlags, Timespec, Timestamps, UTIME_OMIT, fchmod,
    openat, openat2, statat, unlinkat,
};

/// Nix's canonical mtime for store objects (`mtimeStore`).
pub(crate) const CANONICAL_MTIME: i64 = 1;

/// Timestamps setting mtime to [`CANONICAL_MTIME`] and leaving atime alone.
pub(crate) fn canonical_times() -> Timestamps {
    Timestamps {
        last_access: Timespec {
            tv_sec: 0,
            tv_nsec: UTIME_OMIT,
        },
        last_modification: Timespec {
            tv_sec: CANONICAL_MTIME,
            tv_nsec: 0,
        },
    }
}

/// Resolution for paths inside a tree we are building: stay beneath the
/// dirfd, and fail on any symlink or magic link along the way.
pub(crate) const RESOLVE_INSIDE: ResolveFlags = ResolveFlags::BENEATH
    .union(ResolveFlags::NO_SYMLINKS)
    .union(ResolveFlags::NO_MAGICLINKS);

/// Opens directory `path` (absolute or cwd-relative), not following a
/// symlink at its last component.
pub(crate) fn open_dir(path: &Path) -> io::Result<OwnedFd> {
    Ok(openat(
        rustix::fs::CWD,
        path,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )?)
}

/// Opens directory `rel` beneath `dirfd` without following any symlink.
/// An empty `rel` opens `dirfd` itself again.
pub(crate) fn open_dir_beneath(dirfd: BorrowedFd<'_>, rel: &[u8]) -> io::Result<OwnedFd> {
    let rel: &[u8] = if rel.is_empty() { b"." } else { rel };
    Ok(openat2(
        dirfd,
        rel,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
        RESOLVE_INSIDE,
    )?)
}

/// Removes `name` in `dirfd` recursively, never following symlinks, and
/// making directories writable as needed (store trees are read-only).
pub(crate) fn remove_tree_at(dirfd: BorrowedFd<'_>, name: &[u8]) -> io::Result<()> {
    let st = statat(dirfd, name, AtFlags::SYMLINK_NOFOLLOW)?;
    if FileType::from_raw_mode(st.st_mode) != FileType::Directory {
        unlinkat(dirfd, name, AtFlags::empty())?;
        return Ok(());
    }
    let fd = openat(
        dirfd,
        name,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )?;
    fchmod(&fd, Mode::from_raw_mode(0o700))?;
    clear_dir_fd(fd.as_fd())?;
    unlinkat(dirfd, name, AtFlags::REMOVEDIR)?;
    Ok(())
}

/// Removes everything inside the directory `fd`; returns how many top-level
/// entries were removed.
pub(crate) fn clear_dir_fd(fd: BorrowedFd<'_>) -> io::Result<usize> {
    let mut names = Vec::new();
    for entry in Dir::read_from(fd)? {
        let entry = entry?;
        let name = entry.file_name().to_bytes();
        if name != b"." && name != b".." {
            names.push(name.to_vec());
        }
    }
    for name in &names {
        remove_tree_at(fd, name)?;
    }
    Ok(names.len())
}

/// Lists the entry names of directory `path`.
pub(crate) fn list_dir(path: &Path) -> io::Result<Vec<Vec<u8>>> {
    let fd = open_dir(path)?;
    let mut names = Vec::new();
    for entry in Dir::read_from(&fd)? {
        let entry = entry?;
        let name = entry.file_name().to_bytes();
        if name != b"." && name != b".." {
            names.push(name.to_vec());
        }
    }
    Ok(names)
}

/// Makes every directory under `path` (inclusive) writable by its owner, so
/// that a read-only store tree can be deleted. Never follows symlinks. For
/// tests and the check tool.
pub fn make_tree_writable(path: &Path) -> io::Result<()> {
    let meta = std::fs::symlink_metadata(path)?;
    if !meta.is_dir() {
        return Ok(());
    }
    let fd = open_dir(path)?;
    make_writable_fd(fd.as_fd())
}

fn make_writable_fd(fd: BorrowedFd<'_>) -> io::Result<()> {
    fchmod(fd, Mode::from_raw_mode(0o755))?;
    for entry in Dir::read_from(fd)? {
        let entry = entry?;
        let name = entry.file_name().to_bytes();
        if name == b"." || name == b".." {
            continue;
        }
        let st = statat(fd, name, AtFlags::SYMLINK_NOFOLLOW)?;
        if FileType::from_raw_mode(st.st_mode) == FileType::Directory {
            let sub = openat(
                fd,
                name,
                OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::empty(),
            )?;
            make_writable_fd(sub.as_fd())?;
        }
    }
    Ok(())
}

/// Removes `path` recursively (never following symlinks) if it exists.
pub fn remove_tree(path: &Path) -> io::Result<()> {
    let (Some(parent), Some(name)) = (path.parent(), path.file_name()) else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("cannot remove {}", path.display()),
        ));
    };
    let parent = if parent.as_os_str().is_empty() {
        Path::new(".")
    } else {
        parent
    };
    let pfd = open_dir(parent)?;
    match remove_tree_at(pfd.as_fd(), std::os::unix::ffi::OsStrExt::as_bytes(name)) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        r => r,
    }
}
