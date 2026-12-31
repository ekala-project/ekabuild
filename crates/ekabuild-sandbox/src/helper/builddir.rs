//! The build's top directory as stage 1 reaches it
//! ([`crate::NamespaceSpec::build_dir`], concern 290).
//!
//! The daemon creates `<build-dir>/nix-<pid>-<n>` and holds it open; the
//! spec carries its path, device and inode. Stage 1 opens the path once,
//! before anything else, with `O_NOFOLLOW | O_DIRECTORY`, and refuses any
//! other directory. Every spec path below it is then opened from that fd
//! one component at a time with `O_NOFOLLOW` (no `..`), so a build root
//! writable by another user cannot redirect the chown to the build's uid
//! ([`crate::IdMap::give`]) or the hand-back walk to anything else. The
//! bind mount's source must be opened by path in the new mount namespace
//! (`open_tree` clones only its mounts); [`BuildDir::check_same`] then
//! requires it to be the file reached through the fd.

use std::os::fd::OwnedFd;
use std::path::{Component, Path, PathBuf};

use rustix::fs::{AtFlags, Mode, OFlags};
use rustix::io::Errno;
use rustix::process::{Gid, Uid};

use crate::{Isolation, SandboxSpec};

const DIR_FLAGS: OFlags = OFlags::RDONLY
    .union(OFlags::DIRECTORY)
    .union(OFlags::NOFOLLOW)
    .union(OFlags::CLOEXEC);

/// The verified build directory.
pub(super) struct BuildDir {
    path: PathBuf,
    fd: OwnedFd,
}

impl BuildDir {
    /// Open and check [`crate::NamespaceSpec::build_dir`], if the spec has
    /// one.
    pub(super) fn open(spec: &SandboxSpec) -> Result<Option<Self>, String> {
        let Isolation::Namespaces(ns) = &spec.isolation else {
            return Ok(None);
        };
        let Some(id) = &ns.build_dir else {
            return Ok(None);
        };
        let shown = id.path.display();
        let fd = rustix::fs::open(&id.path, DIR_FLAGS, Mode::empty())
            .map_err(|e| format!("opening the build directory {shown}: {e}"))?;
        let st = rustix::fs::fstat(&fd)
            .map_err(|e| format!("getting attributes of the build directory {shown}: {e}"))?;
        if st.st_dev != id.dev || st.st_ino != id.ino {
            return Err(format!(
                "the build directory {shown} is not the one the daemon created; \
                 was it moved or replaced?"
            ));
        }
        Ok(Some(Self {
            path: id.path.clone(),
            fd,
        }))
    }

    /// `p` relative to the build directory, if it is in it.
    fn rel<'a>(&self, p: &'a Path) -> Option<&'a Path> {
        p.strip_prefix(&self.path).ok()
    }

    /// Open the directory `rel` below the build directory (itself if
    /// empty), following no symlink and refusing `..`.
    fn walk(&self, rel: &Path) -> rustix::io::Result<OwnedFd> {
        let mut cur = rustix::fs::openat(&self.fd, ".", DIR_FLAGS, Mode::empty())?;
        for c in rel.components() {
            match c {
                Component::CurDir => {}
                Component::Normal(name) => {
                    cur = rustix::fs::openat(&cur, name, DIR_FLAGS, Mode::empty())?;
                }
                Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                    return Err(Errno::XDEV);
                }
            }
        }
        Ok(cur)
    }

    /// The parent directory of `rel` (opened) and its last name.
    fn parent<'a>(
        &self,
        rel: &'a Path,
    ) -> rustix::io::Result<(OwnedFd, Option<&'a std::ffi::OsStr>)> {
        match rel.file_name() {
            None => Ok((self.walk(rel)?, None)),
            Some(name) => Ok((
                self.walk(rel.parent().unwrap_or(Path::new("")))?,
                Some(name),
            )),
        }
    }

    /// `O_PATH` fd of `p` if it is in the build directory (`None`: it is
    /// not, open it as usual). A symlink at the last component is opened
    /// itself.
    pub(super) fn open_path(&self, p: &Path) -> Option<rustix::io::Result<OwnedFd>> {
        let rel = self.rel(p)?;
        Some(self.parent(rel).and_then(|(dir, name)| match name {
            None => Ok(dir),
            Some(name) => rustix::fs::openat(
                &dir,
                name,
                OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::empty(),
            ),
        }))
    }

    /// For a `p` in the build directory: that `st` (of `p` as opened by
    /// path) is the file reached through the verified fd, following no
    /// symlink. Anything else is not in the build directory: `Ok`.
    pub(super) fn check_same(&self, p: &Path, st: &rustix::fs::Stat) -> Result<(), String> {
        let Some(r) = self.open_path(p) else {
            return Ok(());
        };
        let want = r
            .and_then(|fd| rustix::fs::fstat(&fd))
            .map_err(|e| format!("opening {} in the build directory: {e}", p.display()))?;
        if (want.st_dev, want.st_ino) == (st.st_dev, st.st_ino) {
            Ok(())
        } else {
            Err(format!(
                "{} is not in the build directory the daemon created; was it moved or replaced?",
                p.display()
            ))
        }
    }

    /// Open the directory `p` if it is in the build directory.
    pub(super) fn open_dir(&self, p: &Path) -> Option<rustix::io::Result<OwnedFd>> {
        let rel = self.rel(p)?;
        Some(self.walk(rel))
    }

    /// `lchown` `p` if it is in the build directory (`None`: it is not).
    pub(super) fn chown(
        &self,
        p: &Path,
        uid: Option<Uid>,
        gid: Option<Gid>,
    ) -> Option<rustix::io::Result<()>> {
        let rel = self.rel(p)?;
        Some(self.parent(rel).and_then(|(dir, name)| match name {
            None => rustix::fs::fchown(&dir, uid, gid),
            Some(name) => rustix::fs::chownat(&dir, name, uid, gid, AtFlags::SYMLINK_NOFOLLOW),
        }))
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]
    use std::os::unix::fs::MetadataExt;

    use super::*;
    use crate::{DirIdentity, NamespaceSpec};

    fn spec(id: DirIdentity) -> SandboxSpec {
        let mut ns = NamespaceSpec::new("/r".into(), "/nix/store".into(), true);
        ns.build_dir = Some(Box::new(id));
        SandboxSpec {
            version: crate::SPEC_VERSION,
            builder: "/bin/sh".into(),
            args: Vec::new(),
            env: Default::default(),
            cwd: "/build".into(),
            isolation: Isolation::Namespaces(ns),
            hardening: crate::Hardening {
                no_new_privs: true,
                filter_syscalls: false,
                landlock: false,
                landlock_filesystem: false,
                personality: Default::default(),
            },
            timeout_secs: None,
            lifeline: false,
            control: false,
            userns_fd: None,
            userns_fd_passed: false,
            id_map: None,
        }
    }

    fn id(p: &Path) -> DirIdentity {
        let m = std::fs::symlink_metadata(p).unwrap();
        DirIdentity {
            path: p.to_owned(),
            dev: m.dev(),
            ino: m.ino(),
        }
    }

    #[test]
    fn swapped_build_dir_is_refused_or_reached_through_the_fd() {
        let t = tempfile::tempdir().unwrap();
        let top = t.path().join("nix-1-1");
        let other = t.path().join("other");
        std::fs::create_dir_all(top.join("build")).unwrap();
        std::fs::create_dir_all(other.join("build")).unwrap();
        let ident = id(&top);

        // As created: opened, paths below resolve beneath it.
        let b = BuildDir::open(&spec(ident.clone())).unwrap().unwrap();
        let fd = b.open_path(&top.join("build")).unwrap().unwrap();
        let st = rustix::fs::fstat(&fd).unwrap();
        assert_eq!(
            st.st_ino,
            std::fs::metadata(top.join("build")).unwrap().ino()
        );
        assert!(b.open_path(Path::new("/etc")).is_none());
        let by_path = rustix::fs::stat(top.join("build")).unwrap();
        b.check_same(&top.join("build"), &by_path).unwrap();
        b.check_same(Path::new("/etc"), &by_path).unwrap();
        assert_eq!(
            b.open_path(&top.join("../other")).unwrap().unwrap_err(),
            Errno::XDEV
        );

        // Moved aside and replaced by a symlink: the opened one still
        // reaches the moved directory, never the symlink's target.
        std::fs::rename(&top, t.path().join("aside")).unwrap();
        std::os::unix::fs::symlink(&other, &top).unwrap();
        // The bind mount's source, opened by path, is the symlink's target.
        let by_path = rustix::fs::stat(top.join("build")).unwrap();
        let e = b.check_same(&top.join("build"), &by_path).unwrap_err();
        assert!(e.contains("not in the build directory"), "{e}");
        let fd = b.open_dir(&top.join("build")).unwrap().unwrap();
        assert_eq!(
            rustix::fs::fstat(&fd).unwrap().st_ino,
            std::fs::metadata(t.path().join("aside/build"))
                .unwrap()
                .ino()
        );
        assert!(rustix::fs::fstat(&b.fd).is_ok());
        // A fresh open refuses the symlink, and a directory in its place.
        assert!(BuildDir::open(&spec(ident.clone())).is_err());
        std::fs::remove_file(&top).unwrap();
        std::fs::create_dir(&top).unwrap();
        let e = BuildDir::open(&spec(ident)).err().unwrap();
        assert!(e.contains("not the one the daemon created"), "{e}");

        // A symlink below is opened itself (`O_PATH`), and not walked.
        std::os::unix::fs::symlink(&other, top.join("link")).unwrap();
        let b = BuildDir::open(&spec(id(&top))).unwrap().unwrap();
        let fd = b.open_path(&top.join("link")).unwrap().unwrap();
        assert!(
            rustix::fs::FileType::from_raw_mode(rustix::fs::fstat(&fd).unwrap().st_mode)
                == rustix::fs::FileType::Symlink
        );
        assert!(b.open_path(&top.join("link/build")).unwrap().is_err());
    }
}
