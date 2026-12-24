//! Bind mounts into the chroot: upstream's `doBind`
//! (`nix:src/libstore/linux/build/linux-derivation-builder.cc`). Every
//! target is reached through dirfds without following symlinks, and the
//! mount is made with `open_tree` + `move_mount` onto the opened fd.

use std::os::fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd};
use std::path::{Component, Path};

use rustix::fs::{AtFlags, FileType, Mode, OFlags, StatVfsMountFlags, Timestamps};
use rustix::io::Errno;
use rustix::mount::{MountFlags, MoveMountFlags, OpenTreeFlags};

/// Bind `source` (host path) at `target` (absolute, inside the chroot at
/// `root`, opened as `root_fd`). `read_only` also means `nosuid`.
pub(super) fn bind(
    source: &Path,
    root_fd: &OwnedFd,
    root: &Path,
    target: &Path,
    optional: bool,
    read_only: bool,
) -> Result<(), String> {
    let shown = || {
        root.join(target.strip_prefix("/").unwrap_or(target))
            .display()
            .to_string()
    };
    let rel = target.strip_prefix("/").unwrap_or(target);
    let Some(name) = rel.file_name() else {
        return Err(format!(
            "sandbox path to bind mount in the chroot has an invalid filename: {}",
            target.display()
        ));
    };

    let src = match rustix::fs::open(
        source,
        OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    ) {
        Ok(fd) => fd,
        Err(Errno::NOENT | Errno::NOTDIR) if optional => return Ok(()),
        Err(e) => {
            return Err(format!(
                "getting attributes of path {}: {e}",
                source.display()
            ));
        }
    };
    let st = rustix::fs::fstat(&src)
        .map_err(|e| format!("getting attributes of path {}: {e}", source.display()))?;
    let parent = open_dirs(
        root_fd.as_fd(),
        rel.parent().unwrap_or(Path::new("")),
        target,
    )?;

    match FileType::from_raw_mode(st.st_mode) {
        FileType::Directory => {
            let dest = match open_dir(parent.as_fd(), name) {
                Err(Errno::NOENT) => rustix::fs::mkdirat(&parent, name, Mode::from_raw_mode(0o777))
                    .and_then(|()| open_dir(parent.as_fd(), name)),
                r => r,
            }
            .map_err(|e| format!("creating directory {}: {e}", shown()))?;
            mount_tree(&src, &dest).map_err(|e| {
                format!(
                    "bind mount from {} to {} failed: {e}",
                    source.display(),
                    shown()
                )
            })?;
        }
        FileType::Symlink => {
            // Symlinks cannot be bind-mounted: copy them, with their times.
            let link = rustix::fs::readlinkat(&src, "", Vec::new())
                .map_err(|e| format!("reading symlink {}: {e}", source.display()))?;
            rustix::fs::symlinkat(link.as_c_str(), &parent, name)
                .map_err(|e| format!("creating symlink {}: {e}", shown()))?;
            let times = Timestamps {
                last_access: rustix::fs::Timespec {
                    tv_sec: st.st_atime,
                    tv_nsec: st.st_atime_nsec as _,
                },
                last_modification: rustix::fs::Timespec {
                    tv_sec: st.st_mtime,
                    tv_nsec: st.st_mtime_nsec as _,
                },
            };
            rustix::fs::utimensat(&parent, name, &times, AtFlags::SYMLINK_NOFOLLOW)
                .map_err(|e| format!("changing write time of {}: {e}", shown()))?;
            return Ok(());
        }
        _ => {
            let dest = rustix::fs::openat(
                &parent,
                name,
                OFlags::CREATE | OFlags::EXCL | OFlags::WRONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::from_raw_mode(0o666),
            )
            .map_err(|e| format!("creating regular file {}: {e}", shown()))?;
            mount_tree(&src, &dest).map_err(|e| {
                format!(
                    "bind mount from {} to {} failed: {e}",
                    source.display(),
                    shown()
                )
            })?;
        }
    }

    if read_only {
        remount_read_only(parent.as_fd(), name)
            .map_err(|e| format!("making {} read-only: {e}", shown()))?;
    }
    Ok(())
}

fn open_dir(parent: BorrowedFd<'_>, name: &std::ffi::OsStr) -> rustix::io::Result<OwnedFd> {
    rustix::fs::openat(
        parent,
        name,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
}

/// Open (creating as needed) the directory `rel` below `root_fd`, never
/// following a symlink.
fn open_dirs(root_fd: BorrowedFd<'_>, rel: &Path, target: &Path) -> Result<OwnedFd, String> {
    let mut cur = rustix::io::fcntl_dupfd_cloexec(root_fd, 0)
        .map_err(|e| format!("duplicating the chroot fd: {e}"))?;
    for c in rel.components() {
        let name = match c {
            Component::Normal(n) => n,
            Component::CurDir => continue,
            _ => {
                return Err(format!(
                    "sandbox path {} escapes the chroot",
                    target.display()
                ));
            }
        };
        let next = match open_dir(cur.as_fd(), name) {
            Err(Errno::NOENT) => rustix::fs::mkdirat(&cur, name, Mode::from_raw_mode(0o777))
                .and_then(|()| open_dir(cur.as_fd(), name)),
            r => r,
        }
        .map_err(|e| {
            format!(
                "creating directory component {} in the sandbox path {}: {e}",
                Path::new(name).display(),
                target.display()
            )
        })?;
        cur = next;
    }
    Ok(cur)
}

/// Recursively bind the tree at `src` onto `dest`.
fn mount_tree(src: &OwnedFd, dest: &OwnedFd) -> rustix::io::Result<()> {
    match rustix::mount::open_tree(
        src,
        "",
        OpenTreeFlags::OPEN_TREE_CLONE
            | OpenTreeFlags::OPEN_TREE_CLOEXEC
            | OpenTreeFlags::AT_RECURSIVE
            | OpenTreeFlags::AT_EMPTY_PATH,
    ) {
        Ok(tree) => rustix::mount::move_mount(
            &tree,
            "",
            dest,
            "",
            MoveMountFlags::MOVE_MOUNT_F_EMPTY_PATH | MoveMountFlags::MOVE_MOUNT_T_EMPTY_PATH,
        ),
        // Before Linux 5.2: through the fds' /proc magic links.
        Err(Errno::NOSYS) => rustix::mount::mount_bind_recursive(
            format!("/proc/self/fd/{}", src.as_raw_fd()),
            format!("/proc/self/fd/{}", dest.as_raw_fd()),
        ),
        Err(e) => Err(e),
    }
}

/// Remount the bind mount now at `parent/name` read-only and `nosuid`.
/// Upstream sets these on the detached tree with `mount_setattr`, which
/// rustix lacks; a bind remount does the same, but must repeat the flags a
/// user namespace may not clear (`nodev`, `noexec`; atime is kept).
fn remount_read_only(parent: BorrowedFd<'_>, name: &std::ffi::OsStr) -> rustix::io::Result<()> {
    // Crosses into the new mount: this is its root.
    let fd = rustix::fs::openat(
        parent,
        name,
        OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )?;
    let have = rustix::fs::fstatvfs(&fd)?.f_flag;
    let mut flags = MountFlags::BIND | MountFlags::RDONLY | MountFlags::NOSUID;
    if have.contains(StatVfsMountFlags::NODEV) {
        flags |= MountFlags::NODEV;
    }
    if have.contains(StatVfsMountFlags::NOEXEC) {
        flags |= MountFlags::NOEXEC;
    }
    rustix::mount::mount_remount(format!("/proc/self/fd/{}", fd.as_raw_fd()), flags, "")
}
