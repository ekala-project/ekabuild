//! Filesystem dumper (upstream `SourceAccessor::dumpPath` in
//! `nix:src/libutil/archive.cc`, over `PosixSourceAccessor`).

use std::fs::{self, File};
use std::io::{Read, Write};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

use crate::{NAR_MAX_DEPTH, NarError, NarWriter};

/// Serialise the filesystem object at `path` as a NAR into `out`, exactly
/// like `nix-store --dump`, and return `out`.
///
/// - Directory entries are sorted bytewise.
/// - A regular file is executable iff its owner-execute bit is set.
/// - Symlinks are never followed, including when `path` itself is one.
/// - Any other file type is an error.
///
/// Writes go straight to `out`; pass a `BufWriter` for unbuffered sinks.
pub fn dump_path<W: Write>(path: &Path, out: W) -> Result<W, NarError> {
    let mut w = NarWriter::new(out)?;
    let mut buf = vec![0u8; 64 * 1024];
    dump_node(path, &mut w, 0, &mut buf)?;
    w.finish()
}

fn ctx(path: &Path) -> impl FnOnce(std::io::Error) -> NarError + '_ {
    move |e| NarError::Dump {
        path: path.to_owned(),
        source: Box::new(NarError::Io(e)),
    }
}

fn dump_node<W: Write>(
    path: &Path,
    w: &mut NarWriter<W>,
    depth: usize,
    buf: &mut [u8],
) -> Result<(), NarError> {
    if depth >= NAR_MAX_DEPTH {
        return Err(NarError::DumpTooDeep(path.to_owned()));
    }
    let meta = fs::symlink_metadata(path).map_err(ctx(path))?;
    let ft = meta.file_type();
    if ft.is_file() {
        let executable = meta.permissions().mode() & 0o100 != 0;
        let mut f = File::open(path).map_err(ctx(path))?;
        // Like upstream `readFile`, the size comes from `fstat` on the open file.
        let size = f.metadata().map_err(ctx(path))?.len();
        w.file(executable, size)?;
        let mut left = size;
        while left > 0 {
            let want = buf.len().min(usize::try_from(left).unwrap_or(usize::MAX));
            let n = match f.read(&mut buf[..want]) {
                Ok(0) => {
                    return Err(NarError::Dump {
                        path: path.to_owned(),
                        source: Box::new(NarError::SizeMismatch { expected: size }),
                    });
                }
                Ok(n) => n,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(ctx(path)(e)),
            };
            w.write_all(&buf[..n]).map_err(NarError::from_io)?;
            left -= n as u64;
        }
        Ok(())
    } else if ft.is_dir() {
        let mut names = Vec::new();
        for entry in fs::read_dir(path).map_err(ctx(path))? {
            names.push(entry.map_err(ctx(path))?.file_name().into_vec());
        }
        names.sort_unstable();
        w.directory()?;
        for name in names {
            w.entry(&name)?;
            dump_node(
                &path.join(std::ffi::OsStr::from_bytes(&name)),
                w,
                depth + 1,
                buf,
            )?;
        }
        w.end_directory()
    } else if ft.is_symlink() {
        let target = fs::read_link(path).map_err(ctx(path))?;
        w.symlink(target.as_os_str().as_bytes())
    } else {
        Err(NarError::UnsupportedFileType(path.to_owned()))
    }
}
