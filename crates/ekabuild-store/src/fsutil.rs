//! dirfd-relative filesystem helpers that never follow symlinks.

use std::io;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};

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

/// Whether `openat2` is unusable here (seccomp filters such as systemd's
/// `RestrictSUIDSGID=` or container runtimes fail it with `ENOSYS` or
/// `EPERM`; kernels before 5.6 lack it). Learned on first failure.
static NO_OPENAT2: AtomicBool = AtomicBool::new(false);

/// Opens directory `rel` beneath `dirfd` without following any symlink.
/// An empty `rel` opens `dirfd` itself again.
///
/// Uses `openat2(RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS |
/// RESOLVE_NO_MAGICLINKS)` where available, else [`open_dir_walk`], which
/// enforces the same rules one component at a time (concern 58).
pub(crate) fn open_dir_beneath(dirfd: BorrowedFd<'_>, rel: &[u8]) -> io::Result<OwnedFd> {
    let rel: &[u8] = if rel.is_empty() { b"." } else { rel };
    if !NO_OPENAT2.load(Ordering::Relaxed) {
        match openat2(
            dirfd,
            rel,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
            RESOLVE_INSIDE,
        ) {
            Ok(fd) => return Ok(fd),
            Err(rustix::io::Errno::NOSYS | rustix::io::Errno::PERM) => {
                NO_OPENAT2.store(true, Ordering::Relaxed);
            }
            Err(e) => return Err(e.into()),
        }
    }
    open_dir_walk(dirfd, rel)
}

/// The `openat2`-free equivalent of [`open_dir_beneath`]: refuses an
/// absolute path or a `..` that would leave `dirfd` (`EXDEV`, as
/// `RESOLVE_BENEATH`; a `..` back down the walked components is fine), and
/// opens each component with `O_NOFOLLOW | O_DIRECTORY`, so any symlink
/// fails (`ELOOP`/`ENOTDIR`, as `RESOLVE_NO_SYMLINKS`). Magic links are
/// symlinks to `O_NOFOLLOW`, so they fail the same way.
pub(crate) fn open_dir_walk(dirfd: BorrowedFd<'_>, rel: &[u8]) -> io::Result<OwnedFd> {
    if rel.first() == Some(&b'/') {
        return Err(rustix::io::Errno::XDEV.into());
    }
    let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    // The directories walked so far: `..` goes back one, and may not leave
    // `dirfd`.
    let mut stack = vec![openat(dirfd, ".", flags, Mode::empty())?];
    for comp in rel.split(|b| *b == b'/') {
        match comp {
            b"" | b"." => {}
            b".." => {
                if stack.len() == 1 {
                    return Err(rustix::io::Errno::XDEV.into());
                }
                stack.pop();
            }
            _ => {
                let parent = stack.last().ok_or(rustix::io::Errno::XDEV)?;
                let next = openat(parent, comp, flags, Mode::empty())?;
                stack.push(next);
            }
        }
    }
    stack.pop().ok_or_else(|| rustix::io::Errno::XDEV.into())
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

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    /// The `openat2`-free walk refuses what `RESOLVE_BENEATH |
    /// RESOLVE_NO_SYMLINKS` refuses, and opens the same directories.
    #[test]
    fn walk_matches_openat2_rules() {
        let t = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(t.path().join("a/b/c/d")).unwrap();
        std::os::unix::fs::symlink("b", t.path().join("a/l")).unwrap();
        std::os::unix::fs::symlink("/proc/self/root", t.path().join("a/magic")).unwrap();
        let root = open_dir(t.path()).unwrap();
        let ino = |fd: &OwnedFd| rustix::fs::fstat(fd).unwrap().st_ino;
        let want = ino(&open_dir(&t.path().join("a/b/c")).unwrap());
        for rel in [
            &b"a/b/c"[..],
            b"a//b/./c/",
            b"./a/b/c",
            b"a/../a/b/c",
            b"a/b/c/d/..",
        ] {
            assert_eq!(ino(&open_dir_walk(root.as_fd(), rel).unwrap()), want);
            assert_eq!(ino(&open_dir_beneath(root.as_fd(), rel).unwrap()), want);
        }
        for rel in [
            &b"a/l/c"[..],
            b"a/l",
            b"a/magic",
            b"..",
            b"a/../..",
            b"/tmp",
        ] {
            assert!(open_dir_walk(root.as_fd(), rel).is_err(), "{rel:?}");
            assert!(open_dir_beneath(root.as_fd(), rel).is_err(), "{rel:?}");
        }
        assert_eq!(ino(&open_dir_walk(root.as_fd(), b".").unwrap()), ino(&root));
    }
}
