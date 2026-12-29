//! `<state>/temproots/*` files: the GC-side lock-and-read protocol and a
//! C++-compatible writer (client side).
//!
//! Format (`nix:src/libstore/gc.cc`, `addTempRoots`/`findTempRoots`): each
//! file is held `flock(LOCK_EX)` by its live owner and contains
//! `"<full store path>\0"` entries appended in order; a trailing entry without
//! its NUL is a partial write and is ignored. A GC that can take the lock
//! knows the owner is dead: it unlinks the file and writes `"d"` into it, so
//! an owner that raced to open it sees a non-empty file and retries.

use std::collections::hash_map::RandomState;
use std::fs::{self, File, OpenOptions};
use std::hash::{BuildHasher, Hasher};
use std::io::{self, BufRead, BufReader, Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::time::Duration;

use ekabuild_core::{StoreDir, StorePath};
use rustix::fs::{FlockOperation, flock};
use tracing::debug;

use crate::error::{Errno, GcError, errno_is};
use crate::paths::parse_store_path;
use crate::roots::{CENSORED, Roots};

/// What to do with a temp-roots file whose owner is dead.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StaleTempRoots {
    /// Ignore its roots but leave it (read-only scans, e.g. `FindRoots`
    /// without `gc.lock`).
    Keep,
    /// Unlink it and write `"d"`, as upstream's GC does. Only after
    /// Determinate's inode check (`fstat` == `lstat`, DetNix #696), so a
    /// file recreated under the same name is never deleted. Use only while
    /// holding `gc.lock` exclusively.
    Remove,
}

/// Iterate the complete (NUL-terminated) entries of a temp-roots file.
pub fn parse_temp_roots(contents: &[u8]) -> impl Iterator<Item = &[u8]> {
    let complete = match contents.iter().rposition(|&b| b == 0) {
        Some(last) => &contents[..last],
        None => &contents[..0],
    };
    let any = contents.contains(&0);
    complete.split(|&b| b == 0).filter(move |_| any)
}

/// Upstream `findTempRoots`: read every non-hidden file in `dir`. Live files
/// (locked by their owner) contribute their roots, labelled
/// `{temp:<file name>}` or [`CENSORED`]. A malformed entry is an error, as
/// upstream's `parseStorePath` throws. A missing `dir` yields no roots.
pub fn find_temp_roots(
    dir: &Path,
    store_dir: &StoreDir,
    stale: StaleTempRoots,
    censor: bool,
    roots: &mut Roots,
) -> Result<(), GcError> {
    let entries = match fs::read_dir(dir) {
        Ok(e) => e,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(GcError::io_path("reading directory", dir, e)),
    };
    for entry in entries {
        let entry = entry.map_err(|e| GcError::io_path("reading directory", dir, e))?;
        let name = entry.file_name();
        // Hidden files are ignored (portage keeps such files to keep the
        // directory alive).
        if name.as_encoded_bytes().starts_with(b".") {
            continue;
        }
        let name = name.to_string_lossy().into_owned();
        let path = entry.path();
        debug!("reading temporary root file '{}'", path.display());

        let mut file = match OpenOptions::new().read(true).write(true).open(&path) {
            Ok(f) => f,
            // It's okay if the file has disappeared.
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            Err(e) => return Err(GcError::io_path("opening temporary roots file", &path, e)),
        };

        // A non-blocking exclusive lock only succeeds if the owner died.
        match flock(&file, FlockOperation::NonBlockingLockExclusive) {
            Ok(()) => {
                if stale == StaleTempRoots::Remove && same_inode(&file, &path)? {
                    crate::print_info!(
                        "removing stale temporary roots file \"{}\"",
                        path.display()
                    );
                    let _ = fs::remove_file(&path);
                    file.write_all(b"d")
                        .map_err(|e| GcError::io_path("writing", &path, e))?;
                }
                continue;
            }
            Err(Errno::WOULDBLOCK) => {}
            Err(e) => {
                return Err(GcError::io_path(
                    "locking temporary roots file",
                    &path,
                    e.into(),
                ));
            }
        }

        let mut contents = Vec::new();
        file.read_to_end(&mut contents)
            .map_err(|e| GcError::io_path("reading temporary roots file", &path, e))?;
        let label = if censor {
            CENSORED.to_owned()
        } else {
            format!("{{temp:{name}}}")
        };
        for root in parse_temp_roots(&contents) {
            let root = String::from_utf8_lossy(root);
            debug!("got temporary root '{root}'");
            let p = parse_store_path(store_dir, &root)?;
            roots.entry(p).or_default().insert(label.clone());
        }
    }
    Ok(())
}

/// Determinate's stale-file check: the locked fd and the name still refer to
/// the same inode (`D:gc.cc:255-275`).
fn same_inode(file: &File, path: &Path) -> Result<bool, GcError> {
    let a = file
        .metadata()
        .map_err(|e| GcError::io_path("fstat", path, e))?;
    match fs::symlink_metadata(path) {
        Ok(b) => Ok(a.dev() == b.dev() && a.ino() == b.ino()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(GcError::io_path("lstat", path, e)),
    }
}

/// Bits of the temp-roots file name taken by the PID (DetNix
/// `tempRootsPidBits`, #696).
pub const TEMP_ROOTS_PID_BITS: u32 = 22;

/// Open (creating mode 0600) and return a lock file, as upstream
/// `openLockFile(path, true)`.
pub(crate) fn open_lock_file(path: &Path) -> io::Result<File> {
    OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .open(path)
}

/// The client side of the temp-roots protocol (upstream
/// `LocalStore::addTempRoots`), for ekabuild acting as a store *user* next to
/// a C++ GC (guest mode, or the "ownership file" of coexistence §4 option A).
///
/// The file is named `pid | rand << 22` and created `O_EXCL` (DetNix #696),
/// so it never collides across PID namespaces or with upstream's
/// `temproots/<pid>`.
#[derive(Debug)]
pub struct TempRootsClient {
    store_dir: StoreDir,
    file_path: PathBuf,
    file: File,
    gc_lock: File,
    gc_socket: PathBuf,
    socket: Option<UnixStream>,
}

impl TempRootsClient {
    /// Create and lock a new temp-roots file in `temproots_dir`.
    pub fn create(
        store_dir: StoreDir,
        temproots_dir: &Path,
        gc_lock_path: &Path,
        gc_socket_path: &Path,
    ) -> Result<Self, GcError> {
        fs::create_dir_all(temproots_dir)
            .map_err(|e| GcError::io_path("creating directory", temproots_dir, e))?;
        let pid = u64::from(std::process::id()) & ((1 << TEMP_ROOTS_PID_BITS) - 1);
        let (file_path, file) = loop {
            let rand = RandomState::new().build_hasher().finish() & 0xffff_ffff;
            let name = pid | (rand << TEMP_ROOTS_PID_BITS);
            let path = temproots_dir.join(name.to_string());
            let f = match OpenOptions::new()
                .read(true)
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&path)
            {
                Ok(f) => f,
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(GcError::io_path("creating", &path, e)),
            };
            flock(&f, FlockOperation::LockExclusive)
                .map_err(|e| GcError::io_path("locking", &path, e.into()))?;
            // A GC may have deleted it between create and lock.
            let len = f
                .metadata()
                .map_err(|e| GcError::io_path("fstat", &path, e))?
                .len();
            if len == 0 {
                break (path, f);
            }
        };
        let gc_lock = open_lock_file(gc_lock_path)
            .map_err(|e| GcError::io_path("opening", gc_lock_path, e))?;
        Ok(Self {
            store_dir,
            file_path,
            file,
            gc_lock,
            gc_socket: gc_socket_path.to_owned(),
            socket: None,
        })
    }

    /// The temp-roots file this client owns.
    pub fn path(&self) -> &Path {
        &self.file_path
    }

    /// Register `paths` as temp roots: if a GC holds `gc.lock`, tell it over
    /// `gc-socket` first (one `"<path>\n"` → `'1'` round trip each); then
    /// append them to the file.
    pub fn add(&mut self, paths: &[StorePath]) -> Result<(), GcError> {
        loop {
            match flock(&self.gc_lock, FlockOperation::NonBlockingLockShared) {
                Ok(()) => break,
                Err(Errno::WOULDBLOCK) => {}
                Err(e) => return Err(GcError::io("locking gc.lock", e.into())),
            }
            match self.send_to_gc(paths) {
                Ok(()) => {
                    // Without the shared lock; upstream does the same.
                    return self.append(paths);
                }
                Err(Retry::Sleep) => std::thread::sleep(Duration::from_millis(100)),
                Err(Retry::Now) => {}
                Err(Retry::Fail(e)) => return Err(e),
            }
        }
        let r = self.append(paths);
        let _ = flock(&self.gc_lock, FlockOperation::Unlock);
        r
    }

    fn send_to_gc(&mut self, paths: &[StorePath]) -> Result<(), Retry> {
        if self.socket.is_none() {
            debug!("connecting to '{}'", self.gc_socket.display());
            match UnixStream::connect(&self.gc_socket) {
                Ok(s) => self.socket = Some(s),
                Err(e) if errno_is(&e, &[Errno::CONNREFUSED, Errno::NOENT]) => {
                    return Err(Retry::Sleep);
                }
                Err(e) => return Err(Retry::Fail(GcError::io("connecting to GC socket", e))),
            }
        }
        let Some(sock) = self.socket.as_mut() else {
            return Err(Retry::Now);
        };
        for p in paths {
            let line = format!("{}/{}\n", self.store_dir.as_str(), p);
            let mut c = [0u8; 1];
            let r = sock
                .write_all(line.as_bytes())
                .and_then(|()| sock.read_exact(&mut c));
            match r {
                Ok(()) if c[0] == b'1' => {}
                Ok(()) => {
                    return Err(Retry::Fail(GcError::io(
                        "GC socket",
                        io::Error::other("unexpected reply"),
                    )));
                }
                Err(e)
                    if e.kind() == io::ErrorKind::UnexpectedEof
                        || errno_is(&e, &[Errno::PIPE, Errno::CONNRESET]) =>
                {
                    debug!("GC socket disconnected");
                    self.socket = None;
                    return Err(Retry::Now);
                }
                Err(e) => return Err(Retry::Fail(GcError::io("GC socket", e))),
            }
        }
        Ok(())
    }

    fn append(&mut self, paths: &[StorePath]) -> Result<(), GcError> {
        let mut s = Vec::new();
        for p in paths {
            s.extend_from_slice(self.store_dir.as_str().as_bytes());
            s.push(b'/');
            s.extend_from_slice(p.base_name().as_bytes());
            s.push(0);
        }
        self.file
            .write_all(&s)
            .map_err(|e| GcError::io_path("writing", &self.file_path, e))
    }
}

impl Drop for TempRootsClient {
    fn drop(&mut self) {
        // Upstream's LocalStore destructor removes its file.
        let _ = fs::remove_file(&self.file_path);
    }
}

enum Retry {
    Sleep,
    Now,
    Fail(GcError),
}

/// Read one `'\n'`-terminated line, without the newline. `None` at EOF,
/// including EOF in the middle of a line (upstream `readLine` throws
/// `EndOfFile` there).
pub(crate) fn read_line(r: &mut BufReader<UnixStream>) -> io::Result<Option<Vec<u8>>> {
    let mut buf = Vec::new();
    r.read_until(b'\n', &mut buf)?;
    if buf.last() != Some(&b'\n') {
        return Ok(None);
    }
    buf.pop();
    Ok(Some(buf))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_ignores_partial_trailing_entry() {
        let v: Vec<_> = parse_temp_roots(b"/a\0/b\0/par").collect();
        assert_eq!(v, vec![&b"/a"[..], &b"/b"[..]]);
        assert_eq!(parse_temp_roots(b"/partial").count(), 0);
        assert_eq!(parse_temp_roots(b"").count(), 0);
        let v: Vec<_> = parse_temp_roots(b"/a\0").collect();
        assert_eq!(v, vec![&b"/a"[..]]);
    }
}
