//! `canonicalisePathMetaData` (`nix:src/libstore/posix-fs-canonicalise.cc`).
//!
//! In place, for every entry of an output tree:
//! - only regular files, directories and symlinks are allowed;
//! - extended attributes (and with them POSIX ACLs) are removed, except
//!   those named in `ignored-acls`;
//! - with a uid range (the build users; under Decision 26 the daemon's own
//!   uid), any entry owned by another uid is rejected, unless it is a
//!   non-directory already seen in this build (a hard link within the
//!   outputs);
//! - permissions become 0444, or 0555 for directories and files with the
//!   owner-execute bit (setuid, setgid, sticky and write bits go);
//! - mtime becomes 1 (symlinks included, `AT_SYMLINK_NOFOLLOW`);
//! - ownership becomes the daemon's (a no-op for a single-uid daemon).
//!
//! Every operation is relative to the parent's dirfd and never follows a
//! symlink. Directories are made 0555 before being read, as upstream, so a
//! builder-made 0000 directory is still walked.

use std::collections::{BTreeSet, HashSet};
use std::os::fd::{AsFd, AsRawFd, BorrowedFd};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

use rustix::fs::{
    AtFlags, Dir, FileType, Mode, OFlags, Timespec, Timestamps, UTIME_OMIT, chmodat, chownat,
    llistxattr, lremovexattr, openat, statat, utimensat,
};
use rustix::process::{getegid, geteuid};

use super::error::{BuildError, RegisterError, magenta, path_fmt};

/// Upstream `mtimeStore`.
pub const MTIME_STORE: i64 = 1;

/// Upstream `InodesSeen`: inodes canonicalised so far in this build,
/// shared between outputs so that hard links between them are allowed.
pub type InodesSeen = HashSet<(u64, u64)>;

/// Upstream `CanonicalizePathMetadataOptions`.
#[derive(Debug, Clone, Default)]
pub struct CanonOptions {
    /// Reject entries owned by a uid outside this closed range.
    pub uid_range: Option<(u32, u32)>,
    /// Extended attributes left in place (`ignored-acls`).
    pub ignored_acls: BTreeSet<String>,
}

/// Upstream's default `ignored-acls`.
pub fn default_ignored_acls() -> BTreeSet<String> {
    ["security.selinux", "system.nfs4_acl", "security.csm"]
        .into_iter()
        .map(str::to_owned)
        .collect()
}

/// Canonicalises the tree at `path` (its last component is not followed).
pub fn canonicalise_path_meta_data(
    path: &Path,
    opts: &CanonOptions,
    seen: &mut InodesSeen,
) -> Result<(), RegisterError> {
    let name = path
        .file_name()
        .ok_or_else(|| RegisterError::Other(format!("cannot canonicalise {}", path.display())))?;
    let parent = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    let pfd = openat(
        rustix::fs::CWD,
        parent,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|e| sys_path("opening", parent, e))?;
    canonicalise_at(pfd.as_fd(), name.as_bytes(), path, opts, seen)
}

fn sys_path(what: &str, path: &Path, e: rustix::io::Errno) -> RegisterError {
    RegisterError::sys(
        format!("{what} {}", magenta(path_fmt(path.display()))),
        std::io::Error::from(e),
    )
}

fn proc_path(parent: BorrowedFd<'_>, name: &[u8]) -> Vec<u8> {
    let mut p = format!("/proc/self/fd/{}/", parent.as_raw_fd()).into_bytes();
    p.extend_from_slice(name);
    p
}

/// `stripXAttrs`.
fn strip_xattrs(
    parent: BorrowedFd<'_>,
    name: &[u8],
    display: &Path,
    ignored: &BTreeSet<String>,
) -> Result<(), RegisterError> {
    let p = proc_path(parent, name);
    let mut buf: Vec<u8> = Vec::with_capacity(4096);
    let list = loop {
        buf.clear();
        match llistxattr(&p[..], &mut buf) {
            Ok(_) => break buf,
            Err(rustix::io::Errno::RANGE) => {
                let cap = buf.capacity().saturating_mul(4);
                buf = Vec::with_capacity(cap);
            }
            Err(rustix::io::Errno::NOTSUP | rustix::io::Errno::NODATA) => return Ok(()),
            Err(e) => return Err(sys_path("querying extended attributes of", display, e)),
        }
    };
    for attr in list.split(|&b| b == 0).filter(|a| !a.is_empty()) {
        if ignored.contains(&*String::from_utf8_lossy(attr)) {
            continue;
        }
        if let Err(e) = lremovexattr(&p[..], attr) {
            return Err(RegisterError::sys(
                format!(
                    "removing extended attribute {} from {}",
                    magenta(format!("'{}'", String::from_utf8_lossy(attr))),
                    magenta(path_fmt(display.display()))
                ),
                std::io::Error::from(e),
            ));
        }
    }
    Ok(())
}

fn canonicalise_at(
    parent: BorrowedFd<'_>,
    name: &[u8],
    display: &Path,
    opts: &CanonOptions,
    seen: &mut InodesSeen,
) -> Result<(), RegisterError> {
    let st = statat(parent, name, AtFlags::SYMLINK_NOFOLLOW)
        .map_err(|e| sys_path("getting status of", display, e))?;
    let ft = FileType::from_raw_mode(st.st_mode);
    if !matches!(
        ft,
        FileType::RegularFile | FileType::Directory | FileType::Symlink
    ) {
        return Err(RegisterError::Other(format!(
            "file {} has an unsupported type",
            magenta(path_fmt(display.display()))
        )));
    }

    strip_xattrs(parent, name, display, &opts.ignored_acls)?;

    let inode = (st.st_dev, st.st_ino);
    if let Some((lo, hi)) = opts.uid_range
        && (st.st_uid < lo || st.st_uid > hi)
    {
        if ft == FileType::Directory || !seen.contains(&inode) {
            return Err(BuildError::rejected(format!(
                "invalid ownership on file {}",
                magenta(path_fmt(display.display()))
            ))
            .into());
        }
        return Ok(());
    }
    seen.insert(inode);

    // `canonicaliseTimestampAndPermissions`.
    let is_dir = ft == FileType::Directory;
    if ft != FileType::Symlink {
        let mode = st.st_mode & 0o7777;
        if (mode != 0o444 || is_dir) && mode != 0o555 {
            let exec = st.st_mode & 0o100 != 0 || is_dir;
            let new = 0o444 | if exec { 0o111 } else { 0 };
            chmodat(parent, name, Mode::from_raw_mode(new), AtFlags::empty())
                .map_err(|e| sys_path("changing mode of", display, e))?;
        }
    }
    if st.st_mtime != MTIME_STORE {
        let times = Timestamps {
            last_access: Timespec {
                tv_sec: 0,
                tv_nsec: UTIME_OMIT,
            },
            last_modification: Timespec {
                tv_sec: MTIME_STORE,
                tv_nsec: 0,
            },
        };
        utimensat(parent, name, &times, AtFlags::SYMLINK_NOFOLLOW)
            .map_err(|e| sys_path("changing modification time of", display, e))?;
    }

    let euid = geteuid();
    if st.st_uid != euid.as_raw() {
        chownat(
            parent,
            name,
            Some(euid),
            Some(getegid()),
            AtFlags::SYMLINK_NOFOLLOW,
        )
        .map_err(|e| {
            RegisterError::sys(
                format!(
                    "changing owner of {} to {}",
                    magenta(path_fmt(display.display())),
                    magenta(euid.as_raw())
                ),
                std::io::Error::from(e),
            )
        })?;
    }

    if is_dir {
        let fd = openat(
            parent,
            name,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|e| sys_path("opening directory", display, e))?;
        let mut names = Vec::new();
        for entry in Dir::read_from(&fd).map_err(|e| sys_path("reading directory", display, e))? {
            let entry = entry.map_err(|e| sys_path("reading directory", display, e))?;
            let n = entry.file_name().to_bytes();
            if n != b"." && n != b".." {
                names.push(n.to_vec());
            }
        }
        for n in names {
            let child: PathBuf = display.join(std::ffi::OsStr::from_bytes(&n));
            canonicalise_at(fd.as_fd(), &n, &child, opts, seen)?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use super::*;
    use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};

    fn mode(p: &Path) -> u32 {
        std::fs::symlink_metadata(p).unwrap().mode() & 0o7777
    }

    fn mtime(p: &Path) -> i64 {
        std::fs::symlink_metadata(p).unwrap().mtime()
    }

    fn make_writable(p: &Path) {
        let _ = ekabuild_store::make_tree_writable(p);
    }

    #[test]
    fn canonicalises_a_tree() {
        let t = tempfile::tempdir().unwrap();
        let r = t.path().join("out");
        std::fs::create_dir_all(r.join("sub/locked")).unwrap();
        std::fs::write(r.join("plain"), b"x").unwrap();
        std::fs::write(r.join("exec"), b"x").unwrap();
        std::fs::write(r.join("setuid"), b"x").unwrap();
        std::fs::write(r.join("sub/locked/inner"), b"x").unwrap();
        std::fs::set_permissions(r.join("plain"), std::fs::Permissions::from_mode(0o666)).unwrap();
        std::fs::set_permissions(r.join("exec"), std::fs::Permissions::from_mode(0o700)).unwrap();
        std::fs::set_permissions(r.join("setuid"), std::fs::Permissions::from_mode(0o4755))
            .unwrap();
        symlink("plain", r.join("link")).unwrap();
        // A directory nobody may read: still walked (made 0555 first).
        std::fs::set_permissions(r.join("sub/locked"), std::fs::Permissions::from_mode(0o000))
            .unwrap();
        std::fs::set_permissions(r.join("sub"), std::fs::Permissions::from_mode(0o777)).unwrap();

        let opts = CanonOptions {
            uid_range: Some((geteuid().as_raw(), geteuid().as_raw())),
            ignored_acls: default_ignored_acls(),
        };
        let mut seen = InodesSeen::new();
        canonicalise_path_meta_data(&r, &opts, &mut seen).unwrap();

        assert_eq!(mode(&r), 0o555);
        assert_eq!(mode(&r.join("sub")), 0o555);
        assert_eq!(mode(&r.join("sub/locked")), 0o555);
        assert_eq!(mode(&r.join("sub/locked/inner")), 0o444);
        assert_eq!(mode(&r.join("plain")), 0o444);
        assert_eq!(mode(&r.join("exec")), 0o555);
        assert_eq!(mode(&r.join("setuid")), 0o555);
        for p in ["", "sub", "sub/locked", "sub/locked/inner", "plain", "link"] {
            assert_eq!(mtime(&r.join(p)), 1, "{p}");
        }
        // The symlink itself was not followed or changed.
        assert_eq!(
            std::fs::read_link(r.join("link")).unwrap(),
            Path::new("plain")
        );
        // Idempotent.
        canonicalise_path_meta_data(&r, &opts, &mut InodesSeen::new()).unwrap();
        make_writable(t.path());
    }

    #[test]
    fn removes_user_xattrs() {
        let t = tempfile::tempdir().unwrap();
        let f = t.path().join("f");
        std::fs::write(&f, b"x").unwrap();
        // tmpfs supports `user.*` xattrs since 6.6; skip if unsupported.
        if rustix::fs::lsetxattr(&f, "user.test", b"v", rustix::fs::XattrFlags::empty()).is_err() {
            eprintln!("user xattrs unsupported here; skipping");
            return;
        }
        canonicalise_path_meta_data(&f, &CanonOptions::default(), &mut InodesSeen::new()).unwrap();
        let mut buf: Vec<u8> = Vec::with_capacity(1024);
        let n = llistxattr(&f, &mut buf).unwrap();
        assert_eq!(n, 0, "{buf:?}");
    }

    #[test]
    fn rejects_foreign_owner_and_special_files() {
        let t = tempfile::tempdir().unwrap();
        // A range excluding our uid stands in for a foreign owner.
        let me = geteuid().as_raw();
        let other = if me == 0 { 1 } else { 0 };
        let f = t.path().join("f");
        std::fs::write(&f, b"x").unwrap();
        let opts = CanonOptions {
            uid_range: Some((other, other)),
            ..Default::default()
        };
        let e = canonicalise_path_meta_data(&f, &opts, &mut InodesSeen::new()).unwrap_err();
        match e {
            RegisterError::Build(b) => {
                assert_eq!(b.status, ekabuild_core::BuildFailureStatus::OutputRejected);
                assert!(b.msg.starts_with("invalid ownership on file "), "{}", b.msg);
            }
            other => panic!("{other:?}"),
        }
        // Already seen in this build (a hard link between outputs): fine.
        let st = std::fs::metadata(&f).unwrap();
        let mut seen: InodesSeen = [(st.dev(), st.ino())].into_iter().collect();
        canonicalise_path_meta_data(&f, &opts, &mut seen).unwrap();

        let fifo = t.path().join("fifo");
        rustix::fs::mknodat(
            rustix::fs::CWD,
            &fifo,
            FileType::Fifo,
            Mode::from_raw_mode(0o644),
            0,
        )
        .unwrap();
        let e =
            canonicalise_path_meta_data(&fifo, &CanonOptions::default(), &mut seen).unwrap_err();
        assert!(e.to_string().contains("has an unsupported type"), "{e}");
    }
}
