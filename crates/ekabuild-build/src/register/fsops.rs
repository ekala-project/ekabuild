//! Filesystem helpers for registration: a private temporary directory in
//! the store, NAR restore (upstream `RestoreSink`), moving and deleting
//! trees. All dirfd-relative; nothing follows a symlink.

use std::fs::File;
use std::io::{self, Read};
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use ekabuild_nar::{Event, NarReader};
use rustix::fs::{
    AtFlags, FileType, Mode, OFlags, RenameFlags, chmodat, mkdirat, openat, renameat_with, statat,
    symlinkat,
};

use super::error::RegisterError;

static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

/// A private directory inside the real store dir (upstream
/// `createTempDirInStore`), on the store's filesystem and inaccessible to
/// builders. Removed (recursively) on drop.
#[derive(Debug)]
pub(crate) struct StoreTempDir {
    path: PathBuf,
    fd: OwnedFd,
}

impl StoreTempDir {
    pub(crate) fn new(real_store_dir: &Path) -> Result<Self, RegisterError> {
        loop {
            let name = format!(
                ".ekabuild-tmp-{}-{}",
                std::process::id(),
                TMP_SEQ.fetch_add(1, Ordering::Relaxed)
            );
            let path = real_store_dir.join(&name);
            match mkdirat(rustix::fs::CWD, &path, Mode::from_raw_mode(0o700)) {
                Ok(()) => {}
                Err(rustix::io::Errno::EXIST) => continue,
                Err(e) => {
                    return Err(RegisterError::sys(
                        format!("creating directory {}", path.display()),
                        io::Error::from(e),
                    ));
                }
            }
            let fd = open_dir(&path)?;
            return Ok(Self { path, fd });
        }
    }

    pub(crate) fn path(&self) -> &Path {
        &self.path
    }

    pub(crate) fn fd(&self) -> BorrowedFd<'_> {
        self.fd.as_fd()
    }
}

impl Drop for StoreTempDir {
    fn drop(&mut self) {
        let _ = ekabuild_store::remove_tree(&self.path);
    }
}

pub(crate) fn open_dir(path: &Path) -> Result<OwnedFd, RegisterError> {
    openat(
        rustix::fs::CWD,
        path,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|e| RegisterError::sys(format!("opening {}", path.display()), io::Error::from(e)))
}

fn errno(what: &str, e: rustix::io::Errno) -> RegisterError {
    RegisterError::sys(what, io::Error::from(e))
}

/// Restores the NAR read from `r` as entry `name` of `parent` (upstream
/// `RestoreSink`). Files get 0644/0755 and directories 0755; the caller
/// canonicalises afterwards. Reads exactly the NAR.
pub(crate) fn restore_nar<R: Read>(
    r: R,
    parent: BorrowedFd<'_>,
    name: &[u8],
) -> Result<(), RegisterError> {
    let mut nar = NarReader::new(r);
    // Open directories; the root's parent is `parent`.
    let mut dirs: Vec<OwnedFd> = Vec::new();
    let mut next: Vec<u8> = name.to_vec();
    while let Some(ev) = nar.next_event()? {
        let at = match dirs.last() {
            Some(d) => d.as_fd(),
            None => parent,
        };
        match ev {
            Event::Directory => {
                mkdirat(at, &next[..], Mode::from_raw_mode(0o755))
                    .map_err(|e| errno("creating directory", e))?;
                let fd = openat(
                    at,
                    &next[..],
                    OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                    Mode::empty(),
                )
                .map_err(|e| errno("opening directory", e))?;
                dirs.push(fd);
            }
            Event::Entry { name } => next = name,
            Event::File { executable, .. } => {
                let fd = openat(
                    at,
                    &next[..],
                    OFlags::WRONLY
                        | OFlags::CREATE
                        | OFlags::EXCL
                        | OFlags::NOFOLLOW
                        | OFlags::CLOEXEC,
                    Mode::from_raw_mode(if executable { 0o755 } else { 0o644 }),
                )
                .map_err(|e| errno("creating file", e))?;
                let mut f = File::from(fd);
                io::copy(&mut nar.contents(), &mut f).map_err(|e| {
                    RegisterError::Other(ekabuild_nar::NarError::from_io(e).to_string())
                })?;
            }
            Event::Symlink { target } => {
                symlinkat(&target[..], at, &next[..]).map_err(|e| errno("creating symlink", e))?;
            }
            Event::EndDirectory => {
                dirs.pop();
            }
        }
    }
    Ok(())
}

/// `movePath`: renames `from` to `to` (which must not exist). Both must be
/// on the same filesystem. A directory can only be renamed to a new
/// parent if it is writable (for its `..` entry), so it is made writable
/// for the rename and gets its mode and mtime back afterwards.
pub(crate) fn move_path(from: &Path, to: &Path) -> Result<(), RegisterError> {
    let st = statat(rustix::fs::CWD, from, AtFlags::SYMLINK_NOFOLLOW)
        .map_err(|e| errno(&format!("getting status of {}", from.display()), e))?;
    let is_dir = FileType::from_raw_mode(st.st_mode) == FileType::Directory;
    let mode = st.st_mode & 0o7777;
    if is_dir && mode & 0o200 == 0 {
        chmodat(
            rustix::fs::CWD,
            from,
            Mode::from_raw_mode(mode | 0o700),
            AtFlags::empty(),
        )
        .map_err(|e| errno(&format!("making {} writable", from.display()), e))?;
    }
    renameat_with(
        rustix::fs::CWD,
        from,
        rustix::fs::CWD,
        to,
        RenameFlags::NOREPLACE,
    )
    .map_err(|e| errno(&format!("moving {} to {}", from.display(), to.display()), e))?;
    if is_dir {
        chmodat(
            rustix::fs::CWD,
            to,
            Mode::from_raw_mode(mode),
            AtFlags::empty(),
        )
        .map_err(|e| errno(&format!("changing mode of {}", to.display()), e))?;
        let times = rustix::fs::Timestamps {
            last_access: rustix::fs::Timespec {
                tv_sec: 0,
                tv_nsec: rustix::fs::UTIME_OMIT,
            },
            last_modification: rustix::fs::Timespec {
                tv_sec: st.st_mtime,
                tv_nsec: st.st_mtime_nsec as _,
            },
        };
        rustix::fs::utimensat(rustix::fs::CWD, to, &times, AtFlags::SYMLINK_NOFOLLOW).map_err(
            |e| {
                errno(
                    &format!("changing modification time of {}", to.display()),
                    e,
                )
            },
        )?;
    }
    Ok(())
}

/// `deletePath`: removes `path` recursively if it exists.
pub(crate) fn delete_path(path: &Path) -> Result<(), RegisterError> {
    ekabuild_store::remove_tree(path)
        .map_err(|e| RegisterError::sys(format!("deleting {}", path.display()), e))
}

/// Whether anything exists at `path` (not following a symlink).
pub(crate) fn exists(path: &Path) -> bool {
    std::fs::symlink_metadata(path).is_ok()
}

/// The entry name of `path` as bytes.
pub(crate) fn file_name(path: &Path) -> Result<&[u8], RegisterError> {
    path.file_name()
        .map(|n| n.as_bytes())
        .ok_or_else(|| RegisterError::Other(format!("{} has no file name", path.display())))
}

/// Opens the parent directory of `path`.
pub(crate) fn open_parent(path: &Path) -> Result<OwnedFd, RegisterError> {
    match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => open_dir(p),
        _ => open_dir(Path::new(".")),
    }
}
