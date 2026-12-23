//! Restore a NAR stream to a path (`RestoreSink::forPath` + `parseDump`,
//! `nix:src/libutil/fs-sink.cc`): directories, regular files (`0666` or
//! `0777` before the umask) and symlinks. Entry names are validated by
//! [`NarReader`], so nothing can be written outside `dst`.

use std::fs::{File, OpenOptions};
use std::io::{self, Read};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

use ekabuild_nar::{Event, NarError, NarReader};

use crate::error::{Error, hl_path};

pub(crate) fn restore(r: impl Read, dst: &Path) -> Result<(), Error> {
    let mut nar = NarReader::new(r);
    let mut path: PathBuf = dst.to_owned();
    // Whether `path` currently names an entry (to pop after its node).
    let mut stack: Vec<bool> = vec![false];
    let nar_err = |e: NarError| match &e {
        NarError::Io(io) => {
            crate::fetchurl::download_failure(io).unwrap_or_else(|| Error::new(e.to_string()))
        }
        _ => Error::new(e.to_string()),
    };
    while let Some(ev) = nar.next_event().map_err(nar_err)? {
        match ev {
            Event::Directory => {
                std::fs::create_dir(&path)
                    .map_err(|e| Error::io(format!("creating directory {}", hl_path(&path)), &e))?;
                stack.push(false);
            }
            Event::Entry { name } => {
                path.push(std::ffi::OsStr::from_bytes(&name));
                if let Some(top) = stack.last_mut() {
                    *top = true;
                }
            }
            Event::File { executable, .. } => {
                let mut f = OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .mode(if executable { 0o777 } else { 0o666 })
                    .open(&path)
                    .map_err(|e| Error::io(format!("creating file {}", hl_path(&path)), &e))?;
                copy_contents(&mut nar.contents(), &mut f).map_err(|e| {
                    crate::fetchurl::download_failure(&e).unwrap_or_else(|| {
                        Error::io(format!("writing file {}", hl_path(&path)), &e)
                    })
                })?;
                end_node(&mut stack, &mut path);
            }
            Event::Symlink { target } => {
                std::os::unix::fs::symlink(std::ffi::OsStr::from_bytes(&target), &path)
                    .map_err(|e| Error::io(format!("creating symlink {}", hl_path(&path)), &e))?;
                end_node(&mut stack, &mut path);
            }
            Event::EndDirectory => {
                stack.pop();
                end_node(&mut stack, &mut path);
            }
        }
    }
    Ok(())
}

/// After a node: if it was a directory entry, leave it.
fn end_node(stack: &mut [bool], path: &mut PathBuf) {
    if let Some(top) = stack.last_mut()
        && *top
    {
        path.pop();
        *top = false;
    }
}

fn copy_contents(r: &mut impl Read, f: &mut File) -> io::Result<()> {
    io::copy(r, f).map(|_| ())
}
