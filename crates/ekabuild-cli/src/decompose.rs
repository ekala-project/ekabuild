//! Decomposing a store path from the store directory (`docs/m4-design.md`
//! §4.2 step 3): one walk of the filesystem writes every object into an
//! [`ObjectStore`] (chunks, blob indexes, directories, with the store's
//! own chunker) and, in the same pass, the path's NAR into a SHA-256 and,
//! optionally, a zstd-compressed file for the cache.
//!
//! The walk follows `nix:src/libutil/archive.cc` `dumpPath`: regular files
//! (only the owner-executable bit kept), directories in byte order of their
//! names, symlinks; anything else is an error.

use std::fs::File;
use std::io::{self, Read, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use ekabuild_nar::NarWriter;
use ekabuild_store::objects::ObjectStore;
use ekacas::{Directory, Name, Node, SymlinkTarget};
use sha2::{Digest as _, Sha256};

use crate::error::{Error, Result};

/// zstd level of published NARs (`Compression: zstd`).
const NAR_ZSTD_LEVEL: i32 = 3;

/// A compressed NAR written for the cache.
#[derive(Debug)]
pub(crate) struct CompressedNar {
    /// The temporary file holding it.
    pub(crate) file: tempfile::NamedTempFile,
    /// SHA-256 of the compressed bytes (`FileHash`).
    pub(crate) file_hash: [u8; 32],
    /// Its size (`FileSize`).
    pub(crate) file_size: u64,
}

/// What [`decompose`] found.
#[derive(Debug)]
pub(crate) struct Decomposed {
    pub(crate) root: Node,
    pub(crate) nar_hash: [u8; 32],
    pub(crate) nar_size: u64,
    pub(crate) nar: Option<CompressedNar>,
}

/// A writer that hashes and counts what passes through it.
struct Hashing<W> {
    inner: W,
    sha: Sha256,
    size: u64,
}

impl<W: Write> Write for Hashing<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let n = self.inner.write(buf)?;
        self.sha.update(&buf[..n]);
        self.size += n as u64;
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

/// The NAR stream: hashed, and optionally compressed into a file.
struct NarOut {
    sha: Sha256,
    size: u64,
    zstd: Option<zstd::stream::write::Encoder<'static, Hashing<File>>>,
}

impl Write for NarOut {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if let Some(z) = &mut self.zstd {
            z.write_all(buf)?;
        }
        self.sha.update(buf);
        self.size += buf.len() as u64;
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Reads a file into the object store while copying it into the NAR.
struct Tee<'a, R, W: Write> {
    inner: R,
    nar: &'a mut NarWriter<W>,
}

impl<R: Read, W: Write> Read for Tee<'_, R, W> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read(buf)?;
        self.nar.write_all(&buf[..n])?;
        Ok(n)
    }
}

/// Decomposes the filesystem tree at `fs_path` into `objects` and its NAR.
/// With `nar_dir`, the NAR is also compressed into a temporary file there.
pub(crate) fn decompose(
    objects: &ObjectStore,
    fs_path: &Path,
    nar_dir: Option<&Path>,
) -> Result<Decomposed> {
    let (file, zstd) = match nar_dir {
        Some(dir) => {
            let tmp = tempfile::NamedTempFile::new_in(dir)?;
            let inner = Hashing {
                inner: tmp.reopen()?,
                sha: Sha256::new(),
                size: 0,
            };
            let enc = zstd::stream::write::Encoder::new(inner, NAR_ZSTD_LEVEL)?;
            (Some(tmp), Some(enc))
        }
        None => (None, None),
    };
    let out = NarOut {
        sha: Sha256::new(),
        size: 0,
        zstd,
    };
    let mut w = NarWriter::new(out)?;
    let root = walk(objects, fs_path, &mut w)?;
    let out = w.finish()?;
    let nar = match (file, out.zstd) {
        (Some(file), Some(z)) => {
            let mut h = z.finish()?;
            h.flush()?;
            h.inner.sync_all()?;
            Some(CompressedNar {
                file,
                file_hash: h.sha.finalize().into(),
                file_size: h.size,
            })
        }
        _ => None,
    };
    Ok(Decomposed {
        root,
        nar_hash: out.sha.finalize().into(),
        nar_size: out.size,
        nar,
    })
}

fn walk<W: Write>(objects: &ObjectStore, path: &Path, nar: &mut NarWriter<W>) -> Result<Node> {
    let ctx = |e: io::Error| Error::new(format!("reading '{}': {e}", path.display()));
    let meta = std::fs::symlink_metadata(path).map_err(ctx)?;
    let ft = meta.file_type();
    if ft.is_symlink() {
        let target = std::fs::read_link(path).map_err(ctx)?;
        let bytes = target.as_os_str().as_bytes();
        nar.symlink(bytes)?;
        Ok(Node::Symlink {
            target: SymlinkTarget::new(bytes.to_vec())?,
        })
    } else if ft.is_file() {
        let executable = meta.permissions().mode() & 0o100 != 0;
        let size = meta.len();
        nar.file(executable, size)?;
        let f = File::open(path).map_err(ctx)?;
        let stored = objects
            .put_file(Tee { inner: f, nar }, size)
            .map_err(|e| Error::new(format!("'{}': {e}", path.display())))?;
        Ok(stored.node(executable))
    } else if ft.is_dir() {
        let mut entries: Vec<(Vec<u8>, PathBuf)> = std::fs::read_dir(path)
            .map_err(ctx)?
            .map(|e| e.map(|e| (e.file_name().as_bytes().to_vec(), e.path())))
            .collect::<io::Result<_>>()
            .map_err(ctx)?;
        entries.sort();
        nar.directory()?;
        let mut dir = Directory::new();
        for (name, child) in entries {
            nar.entry(&name)?;
            let node = walk(objects, &child, nar)?;
            dir.insert(Name::new(name)?, node)?;
        }
        nar.end_directory()?;
        objects.put_directory(&dir)?;
        Ok(dir.as_node())
    } else {
        Err(Error::new(format!(
            "'{}' has an unsupported file type",
            path.display()
        )))
    }
}
