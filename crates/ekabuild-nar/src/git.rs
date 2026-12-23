//! Git object hashing of filesystem trees (upstream `git::dumpHash`,
//! `nix:src/libutil/git.cc:122-210`), for `outputHashMode = "git"`.
//!
//! A regular file or a symlink (its target) is a `blob`; a directory is a
//! `tree` whose entries are ordered as upstream's `std::map` orders names,
//! with a `/` appended to directory names; each entry is
//! `<octal mode> <name>\0<raw hash>`. Only the hash of the root object is
//! returned; nothing is written. The walk is dirfd-relative and never
//! follows symlinks, like [`crate::tap::DumpReader`].

use std::collections::BTreeMap;
use std::fs::File;
use std::io::{self, Read};
use std::os::fd::{AsFd, BorrowedFd};
use std::path::Path;

use ekabuild_core::hash::{Hash, HashAlgo};
use rustix::fs::{AtFlags, Dir, FileType, Mode, OFlags, fstat, openat, readlinkat, statat};

use crate::tap::AnyHasher;
use crate::{NAR_MAX_DEPTH, NarError};

/// The mode of a Git tree entry (`git::Mode`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GitMode {
    Directory,
    Executable,
    Regular,
    Symlink,
}

impl GitMode {
    /// The octal mode as written in a tree object.
    pub fn octal(self) -> &'static str {
        match self {
            Self::Directory => "40000",
            Self::Executable => "100755",
            Self::Regular => "100644",
            Self::Symlink => "120000",
        }
    }
}

/// A Git tree being built (`git::Tree`): entries keyed as upstream keys
/// them (directory names with a trailing `/`).
#[derive(Debug, Clone, Default)]
pub struct GitTree {
    entries: BTreeMap<Vec<u8>, (GitMode, Hash)>,
}

impl GitTree {
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds the entry `name` (`insert_or_assign`).
    pub fn insert(&mut self, name: &[u8], mode: GitMode, hash: Hash) {
        let mut key = name.to_vec();
        if mode == GitMode::Directory {
            key.push(b'/');
        }
        self.entries.insert(key, (mode, hash));
    }

    /// The tree object's body (`dumpTree` without the header).
    pub fn body(&self) -> Vec<u8> {
        let mut v = Vec::new();
        for (name, (mode, hash)) in &self.entries {
            let name = if *mode == GitMode::Directory {
                &name[..name.len() - 1]
            } else {
                &name[..]
            };
            v.extend_from_slice(mode.octal().as_bytes());
            v.push(b' ');
            v.extend_from_slice(name);
            v.push(0);
            v.extend_from_slice(hash.digest());
        }
        v
    }

    /// The hash of the tree object.
    pub fn hash(&self, algo: HashAlgo) -> Hash {
        let body = self.body();
        let mut h = AnyHasher::new(algo);
        h.update(format!("tree {}\0", body.len()).as_bytes());
        h.update(&body);
        h.finish()
    }
}

/// The hash of a blob of `size` bytes read from `r` (`dumpBlobPrefix`
/// plus contents). Fails if `r` yields a different number of bytes.
pub fn blob_hash<R: Read>(algo: HashAlgo, size: u64, mut r: R) -> io::Result<Hash> {
    let mut h = AnyHasher::new(algo);
    h.update(format!("blob {size}\0").as_bytes());
    let mut buf = vec![0u8; 256 * 1024];
    let mut total = 0u64;
    loop {
        let n = match r.read(&mut buf) {
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
        if n == 0 {
            break;
        }
        total += n as u64;
        h.update(&buf[..n]);
    }
    if total != size {
        return Err(io::Error::other(format!(
            "blob changed size while hashing: expected {size} bytes, got {total}"
        )));
    }
    Ok(h.finish())
}

/// The Git hash of the entry `name` of directory `parent`, with its mode
/// (`git::dumpHash`).
pub fn dump_hash_at(
    algo: HashAlgo,
    parent: BorrowedFd<'_>,
    name: &[u8],
) -> Result<(GitMode, Hash), NarError> {
    walk(algo, parent, name, 0, &String::from_utf8_lossy(name))
}

/// The Git hash of the filesystem object at `path` (not following a
/// symlink at its last component).
pub fn dump_hash(algo: HashAlgo, path: &Path) -> Result<(GitMode, Hash), NarError> {
    use std::os::unix::ffi::OsStrExt;
    let name = path
        .file_name()
        .ok_or_else(|| NarError::Io(io::Error::other("path has no file name")))?;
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
    .map_err(|e| NarError::Io(e.into()))?;
    walk(
        algo,
        pfd.as_fd(),
        name.as_bytes(),
        0,
        &path.display().to_string(),
    )
}

fn walk(
    algo: HashAlgo,
    parent: BorrowedFd<'_>,
    name: &[u8],
    depth: usize,
    display: &str,
) -> Result<(GitMode, Hash), NarError> {
    let ctx = |e: io::Error| NarError::Dump {
        path: display.into(),
        source: Box::new(NarError::Io(e)),
    };
    if depth >= NAR_MAX_DEPTH {
        return Err(NarError::DumpTooDeep(display.into()));
    }
    let st = statat(parent, name, AtFlags::SYMLINK_NOFOLLOW).map_err(|e| ctx(e.into()))?;
    match FileType::from_raw_mode(st.st_mode) {
        FileType::RegularFile => {
            let fd = openat(
                parent,
                name,
                OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NOCTTY,
                Mode::empty(),
            )
            .map_err(|e| ctx(e.into()))?;
            let st = fstat(&fd).map_err(|e| ctx(e.into()))?;
            let mode = if st.st_mode & 0o100 != 0 {
                GitMode::Executable
            } else {
                GitMode::Regular
            };
            let h = blob_hash(algo, st.st_size as u64, File::from(fd)).map_err(ctx)?;
            Ok((mode, h))
        }
        FileType::Symlink => {
            let target = readlinkat(parent, name, Vec::new()).map_err(|e| ctx(e.into()))?;
            let t = target.as_bytes();
            let h = blob_hash(algo, t.len() as u64, t).map_err(ctx)?;
            Ok((GitMode::Symlink, h))
        }
        FileType::Directory => {
            let fd = openat(
                parent,
                name,
                OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::empty(),
            )
            .map_err(|e| ctx(e.into()))?;
            let mut names = Vec::new();
            for entry in Dir::read_from(&fd).map_err(|e| ctx(e.into()))? {
                let entry = entry.map_err(|e| ctx(e.into()))?;
                let n = entry.file_name().to_bytes();
                if n != b"." && n != b".." {
                    names.push(n.to_vec());
                }
            }
            let mut tree = GitTree::new();
            for n in names {
                let child = format!("{display}/{}", String::from_utf8_lossy(&n));
                let (mode, h) = walk(algo, fd.as_fd(), &n, depth + 1, &child)?;
                tree.insert(&n, mode, h);
            }
            Ok((GitMode::Directory, tree.hash(algo)))
        }
        _ => Err(NarError::UnsupportedFileType(display.into())),
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use super::*;
    use ekabuild_core::hash::HashFormat;
    use std::os::unix::fs::PermissionsExt;

    fn hex(h: &Hash) -> String {
        h.to_string_as(HashFormat::Base16, false)
    }

    /// Known answers from `git hash-object` / `git mktree` (the same
    /// vectors as `ekabuildd`'s CAS-side Git hasher).
    #[test]
    fn matches_git() {
        let t = tempfile::tempdir().unwrap();
        let f = t.path().join("f");
        std::fs::write(&f, b"Hello World!\n").unwrap();
        let (m, h) = dump_hash(HashAlgo::Sha1, &f).unwrap();
        assert_eq!(m, GitMode::Regular);
        assert_eq!(hex(&h), "980a0d5f19a64b4b30a87d4206aade58726b60e3");

        let d = t.path().join("d");
        std::fs::create_dir(&d).unwrap();
        std::fs::write(d.join("a"), b"Hello World!\n").unwrap();
        let (m, h) = dump_hash(HashAlgo::Sha1, &d).unwrap();
        assert_eq!(m, GitMode::Directory);
        assert_eq!(hex(&h), "352ba23c5179cd4c17119a3ab7d0a95dc397b14d");

        let n = t.path().join("n");
        std::fs::create_dir_all(n.join("d")).unwrap();
        std::fs::write(n.join("d/a"), b"Hello World!\n").unwrap();
        std::fs::write(n.join("x"), b"Hello World!\n").unwrap();
        std::fs::set_permissions(n.join("x"), std::fs::Permissions::from_mode(0o755)).unwrap();
        let (_, h) = dump_hash(HashAlgo::Sha1, &n).unwrap();
        assert_eq!(hex(&h), "e0ef2f44d600263d3c8e95dee62c8fde22a5f1ee");
    }

    /// Directory names sort as if they ended in `/`: `a-b` (0x2d) sorts
    /// before the directory `a` (`a/`, 0x2f), unlike a plain byte sort.
    #[test]
    fn directory_sort_key() {
        let algo = HashAlgo::Sha1;
        let blob = Hash::compute(algo, b"x");
        let mut t = GitTree::new();
        t.insert(b"a", GitMode::Directory, blob.clone());
        t.insert(b"a-b", GitMode::Regular, blob.clone());
        let body = t.body();
        let first = body.split(|&b| b == 0).next().unwrap();
        assert_eq!(first, b"100644 a-b");
    }
}
