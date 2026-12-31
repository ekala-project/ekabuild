//! Read-only helpers for C++ Nix's temp-roots files.
//!
//! Protocol (`nix:src/libstore/gc.cc`, `addTempRoots`/`findTempRoots`;
//! `research/nix-daemon/protocol-and-store.md` §5.3): each store user holds
//! `temproots/<n>` with an exclusive `flock` for its lifetime and appends
//! `"<full store path>\0"` per root. A file that is not locked is stale. The
//! GC skips hidden files and ignores a trailing partial entry.

use std::fs;
use std::path::{Path, PathBuf};

use rustix::fs::FlockOperation;

use crate::mounts::Resolver;
use crate::procfs::LockEntry;
use crate::{Error, LocalFileId, NixStateDir, Result};

/// Whether a lock file is held, as far as we can tell.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LockState {
    /// Held; the holders' pids where visible (`None` for OFD locks or pids
    /// outside our pid namespace).
    Locked(Vec<Option<u32>>),
    /// Nobody holds it.
    Unlocked,
    /// `/proc/locks` was not available.
    Unknown,
}

impl LockState {
    /// From `/proc/locks` entries (`None` when unavailable). Blocked waiters
    /// are not holders.
    pub fn from_locks(file: LocalFileId, locks: Option<&[LockEntry]>) -> Self {
        let Some(locks) = locks else {
            return Self::Unknown;
        };
        let pids: Vec<Option<u32>> = locks
            .iter()
            .filter(|l| !l.blocked && file.matches(&l.file))
            .map(|l| l.pid)
            .collect();
        if pids.is_empty() {
            Self::Unlocked
        } else {
            Self::Locked(pids)
        }
    }

    /// Definitely held.
    pub fn is_locked(&self) -> bool {
        matches!(self, Self::Locked(_))
    }
}

/// One `temproots/*` file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TempRootsFile {
    /// Full path.
    pub path: PathBuf,
    /// File name (a pid, or `pid | rand << 22` with Determinate Nix).
    pub name: String,
    /// Identity, for matching `/proc/locks`.
    pub file: LocalFileId,
    /// Size in bytes.
    pub size: u64,
    /// Lock state from `/proc/locks`.
    pub lock: LockState,
}

/// Lists the non-hidden regular files in `temproots/` with their lock state.
/// A missing directory yields an empty list.
pub fn list_temp_roots(
    state: &NixStateDir,
    locks: Option<&[LockEntry]>,
) -> Result<Vec<TempRootsFile>> {
    let dir = state.temproots();
    let rd = match fs::read_dir(&dir) {
        Ok(rd) => rd,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(Error::io("read_dir", dir, e)),
    };
    let mut out = Vec::new();
    let mut resolver = Resolver::new();
    for entry in rd {
        let entry = entry.map_err(|e| Error::io("read_dir", &dir, e))?;
        let name = entry.file_name().to_string_lossy().into_owned();
        if name.starts_with('.') {
            continue;
        }
        let path = entry.path();
        // Files can vanish (a GC unlinking a stale file) between readdir and stat.
        let Ok(info) = resolver.path(&path, false) else {
            continue;
        };
        if info.file_type != rustix::fs::FileType::RegularFile {
            continue;
        }
        let file = info.id;
        out.push(TempRootsFile {
            lock: LockState::from_locks(file, locks),
            path,
            name,
            file,
            size: info.size,
        });
    }
    out.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(out)
}

/// Probes whether `file` is locked by trying `LOCK_EX | LOCK_NB` on a fresh
/// read-only open and releasing it at once.
///
/// This *is* a side effect (a concurrent `createTempRootsFile` between its
/// open and its lock would be delayed), so it is refused on the system state
/// directory: there, use [`LockState`] from `/proc/locks` instead. Returns
/// `Ok(None)` if the file disappeared or was replaced (different inode).
pub fn probe_temp_roots_lock(state: &NixStateDir, file: &TempRootsFile) -> Result<Option<bool>> {
    if state.is_system() {
        return Err(Error::SystemStateDir {
            path: state.root().to_owned(),
        });
    }
    let f = match fs::File::open(&file.path) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(Error::io("open", &file.path, e)),
    };
    let st = rustix::fs::fstat(&f).map_err(|e| Error::io("fstat", &file.path, e.into()))?;
    if crate::FileId::from_stat(&st) != file.file.stat {
        return Ok(None);
    }
    match rustix::fs::flock(&f, FlockOperation::NonBlockingLockExclusive) {
        Ok(()) => {
            // Release explicitly; closing would too.
            rustix::fs::flock(&f, FlockOperation::Unlock)
                .map_err(|e| Error::io("flock", &file.path, e.into()))?;
            Ok(Some(false))
        }
        Err(rustix::io::Errno::WOULDBLOCK) => Ok(Some(true)),
        Err(e) => Err(Error::io("flock", &file.path, e.into())),
    }
}

/// The parsed contents of a temp-roots file.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TempRoots {
    /// Complete (NUL-terminated) entries, in file order. Nix writes full
    /// store paths; validation is left to the caller.
    pub paths: Vec<String>,
    /// Complete entries that were not UTF-8 (C++ `parseStorePath` would
    /// reject these and abort its GC).
    pub invalid_utf8: usize,
    /// A trailing entry without its NUL (a write in progress); ignored, as
    /// upstream does.
    pub partial_tail: bool,
}

/// Parses NUL-terminated store paths.
pub fn parse_temp_roots(bytes: &[u8]) -> TempRoots {
    let mut out = TempRoots::default();
    let mut rest = bytes;
    while let Some(end) = rest.iter().position(|&b| b == 0) {
        match std::str::from_utf8(&rest[..end]) {
            Ok(s) => out.paths.push(s.to_owned()),
            Err(_) => out.invalid_utf8 += 1,
        }
        rest = &rest[end + 1..];
    }
    out.partial_tail = !rest.is_empty();
    out
}

/// Reads and parses one temp-roots file (read-only).
pub fn read_temp_roots(path: &Path) -> Result<TempRoots> {
    let bytes = fs::read(path).map_err(|e| Error::io("read", path, e))?;
    Ok(parse_temp_roots(&bytes))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::procfs::read_proc_locks;
    use std::io::Write;

    #[test]
    fn parse() {
        let t = parse_temp_roots(b"/nix/store/aaa-x\0/nix/store/bbb-y\0/nix/store/cc");
        assert_eq!(t.paths, ["/nix/store/aaa-x", "/nix/store/bbb-y"]);
        assert!(t.partial_tail);
        assert_eq!(t.invalid_utf8, 0);

        let t = parse_temp_roots(b"");
        assert!(t.paths.is_empty() && !t.partial_tail);

        // A GC that removed a stale file writes "d" into it.
        let t = parse_temp_roots(b"d");
        assert!(t.paths.is_empty() && t.partial_tail);

        let t = parse_temp_roots(b"\xff\xfe\0/nix/store/ok\0");
        assert_eq!(t.invalid_utf8, 1);
        assert_eq!(t.paths, ["/nix/store/ok"]);
    }

    #[test]
    fn list_and_lock_state() {
        let tmp = tempfile::tempdir().unwrap();
        let state = NixStateDir::new(tmp.path());
        assert!(list_temp_roots(&state, None).unwrap().is_empty());

        fs::create_dir_all(state.temproots()).unwrap();
        let live_path = state.temproots().join("4242");
        let mut live = fs::File::create(&live_path).unwrap();
        live.write_all(b"/nix/store/aaa-live\0").unwrap();
        rustix::fs::flock(&live, FlockOperation::LockExclusive).unwrap();
        fs::write(state.temproots().join("1717"), b"/nix/store/bbb-stale\0").unwrap();
        fs::write(state.temproots().join(".hidden"), b"").unwrap();

        let locks = read_proc_locks().unwrap();
        let files = list_temp_roots(&state, Some(&locks)).unwrap();
        assert_eq!(files.len(), 2);
        let (stale, live_f) = (&files[0], &files[1]);
        assert_eq!(stale.name, "1717");
        assert_eq!(stale.lock, LockState::Unlocked);
        assert_eq!(live_f.name, "4242");
        assert_eq!(
            live_f.lock,
            LockState::Locked(vec![Some(std::process::id())])
        );

        assert_eq!(probe_temp_roots_lock(&state, live_f).unwrap(), Some(true));
        assert_eq!(probe_temp_roots_lock(&state, stale).unwrap(), Some(false));
        // The probe released its lock: the stale file is still unlocked.
        let locks = read_proc_locks().unwrap();
        assert_eq!(
            LockState::from_locks(stale.file, Some(&locks)),
            LockState::Unlocked
        );

        assert_eq!(
            read_temp_roots(&live_f.path).unwrap().paths,
            ["/nix/store/aaa-live"]
        );

        // Replaced file: the probe notices the inode change. (Create the
        // replacement first so the old inode cannot be reused for it.)
        let tmp_new = state.temproots().join(".new");
        fs::write(&tmp_new, b"").unwrap();
        fs::rename(&tmp_new, &stale.path).unwrap();
        assert_eq!(probe_temp_roots_lock(&state, stale).unwrap(), None);

        drop(live);
        let locks = read_proc_locks().unwrap();
        assert_eq!(
            LockState::from_locks(live_f.file, Some(&locks)),
            LockState::Unlocked
        );
        assert_eq!(LockState::from_locks(live_f.file, None), LockState::Unknown);
    }

    #[test]
    fn probe_refused_on_system_dir() {
        let state = NixStateDir::system();
        let fake = TempRootsFile {
            path: state.temproots().join("1"),
            name: "1".into(),
            file: LocalFileId {
                stat: crate::FileId {
                    major: 0,
                    minor: 0,
                    ino: 0,
                },
                locks: None,
            },
            size: 0,
            lock: LockState::Unknown,
        };
        assert!(matches!(
            probe_temp_roots_lock(&state, &fake),
            Err(Error::SystemStateDir { .. })
        ));
        let aliased = NixStateDir::new("/nix/var/nix/../nix");
        assert!(aliased.is_system());
    }
}
