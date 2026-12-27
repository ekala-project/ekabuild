//! Side-effect-free readers for `/proc/locks`, `/proc/net/unix` and
//! `/proc/<pid>/{comm,exe,fd}`.
//!
//! Parsers are pure functions over the file contents so they can be tested
//! against captured text.

use std::fs;
use std::path::{Path, PathBuf};

use crate::{Error, FileId, Result};

/// The kind of a `/proc/locks` entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LockKind {
    /// `flock(2)` (what Nix uses for every lock file).
    Flock,
    /// `fcntl` POSIX record lock (SQLite).
    Posix,
    /// Open-file-description lock (`F_OFD_SETLK`); its pid is always `-1`.
    Ofd,
    /// File lease.
    Lease,
    /// Anything else the kernel prints.
    Other(String),
}

/// A parsed `/proc/locks` line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LockEntry {
    /// The lock's ordinal in the listing.
    pub id: u64,
    /// `->` entries are waiters blocked on the lock with the same id.
    pub blocked: bool,
    /// Lock kind.
    pub kind: LockKind,
    /// `WRITE` (exclusive, `LOCK_EX`) rather than `READ` (shared, `LOCK_SH`).
    pub exclusive: bool,
    /// Owning pid in the kernel's pid namespace view; `None` for `-1` (OFD)
    /// or when the pid is not visible from our namespace (`0`).
    pub pid: Option<u32>,
    /// The locked file.
    pub file: FileId,
}

/// Parses `/proc/locks`. Lines that do not parse are skipped.
///
/// Format (`fs/locks.c:lock_get_status`):
/// `1: FLOCK  ADVISORY  WRITE 1234 103:02:27000847 0 EOF`, with `->` after
/// the id for blocked waiters.
pub fn parse_proc_locks(text: &str) -> Vec<LockEntry> {
    text.lines().filter_map(parse_lock_line).collect()
}

fn parse_lock_line(line: &str) -> Option<LockEntry> {
    let mut it = line.split_whitespace().peekable();
    let id = it.next()?.strip_suffix(':')?.parse().ok()?;
    let blocked = it.next_if_eq(&"->").is_some();
    let kind = match it.next()? {
        "FLOCK" => LockKind::Flock,
        "POSIX" => LockKind::Posix,
        "OFDLCK" => LockKind::Ofd,
        "LEASE" => LockKind::Lease,
        other => LockKind::Other(other.to_owned()),
    };
    let _mode = it.next()?; // ADVISORY / MANDATORY / ACTIVE / BREAKING ...
    let exclusive = match it.next()? {
        "WRITE" => true,
        "READ" => false,
        _ => return None, // UNLCK and the like carry no ownership
    };
    let pid: i64 = it.next()?.parse().ok()?;
    let file = parse_dev_ino(it.next()?)?;
    Some(LockEntry {
        id,
        blocked,
        kind,
        exclusive,
        pid: u32::try_from(pid).ok().filter(|&p| p != 0),
        file,
    })
}

fn parse_dev_ino(s: &str) -> Option<FileId> {
    let mut parts = s.split(':');
    let major = u32::from_str_radix(parts.next()?, 16).ok()?;
    let minor = u32::from_str_radix(parts.next()?, 16).ok()?;
    let ino = parts.next()?.parse().ok()?;
    if parts.next().is_some() {
        return None;
    }
    Some(FileId { major, minor, ino })
}

/// Reads of `/proc/locks` before [`read_proc_locks`] settles for the last.
const PROC_LOCKS_READS: usize = 16;

/// Reads and parses `/proc/locks`: a consistent snapshot, as far as the
/// kernel allows.
///
/// The kernel (`fs/locks.c:locks_start`, a `seq_file`) holds the lock list
/// only for one `read(2)`, which returns at most a page, and the next read
/// resumes at the same *ordinal*: a lock taken or released meanwhile
/// shifts the list, so a line is repeated or skipped (seen under parallel
/// tests: our own lock listed twice). And `fs::read_to_string` starts
/// with a 32-byte probe read, so even a short file took several reads.
/// Each pass here reads in page-sized-or-larger chunks, and the listing is
/// read again until two passes agree (ignoring the ordinals), at most
/// [`PROC_LOCKS_READS`] times; under constant churn the last pass is
/// returned.
pub fn read_proc_locks() -> Result<Vec<LockEntry>> {
    let path = "/proc/locks";
    let read = || -> Result<Vec<LockEntry>> {
        use std::io::Read as _;
        let mut f = fs::File::open(path).map_err(|e| Error::io("open", path, e))?;
        let mut buf = Vec::with_capacity(64 << 10);
        f.read_to_end(&mut buf)
            .map_err(|e| Error::io("read", path, e))?;
        Ok(parse_proc_locks(&String::from_utf8_lossy(&buf)))
    };
    let same = |a: &[LockEntry], b: &[LockEntry]| {
        a.len() == b.len()
            && a.iter().zip(b).all(|(x, y)| {
                (x.blocked, &x.kind, x.exclusive, x.pid, x.file)
                    == (y.blocked, &y.kind, y.exclusive, y.pid, y.file)
            })
    };
    let mut prev = read()?;
    for _ in 1..PROC_LOCKS_READS {
        let next = read()?;
        if same(&prev, &next) {
            return Ok(next);
        }
        prev = next;
    }
    Ok(prev)
}

/// `__SO_ACCEPTCON` in the flags column: the socket is listening.
const SO_ACCEPTCON: u32 = 0x0001_0000;

/// A parsed `/proc/net/unix` line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnixSocketEntry {
    /// Socket inode (matches `socket:[<inode>]` in `/proc/<pid>/fd`).
    pub inode: u64,
    /// Whether the socket is listening.
    pub listening: bool,
    /// `SOCK_STREAM` = 1, `SOCK_DGRAM` = 2, `SOCK_SEQPACKET` = 5.
    pub socket_type: u16,
    /// Bound path (abstract names start with `@`), if any.
    pub path: Option<String>,
}

/// Parses `/proc/net/unix` (`net/unix/af_unix.c:unix_seq_show`). The header
/// and unparsable lines are skipped.
pub fn parse_proc_net_unix(text: &str) -> Vec<UnixSocketEntry> {
    text.lines().filter_map(parse_unix_line).collect()
}

fn parse_unix_line(line: &str) -> Option<UnixSocketEntry> {
    let mut it = line.split_whitespace();
    it.next()?.strip_suffix(':')?; // Num
    let _refcount = it.next()?;
    let _protocol = it.next()?;
    let flags = u32::from_str_radix(it.next()?, 16).ok()?;
    let socket_type = u16::from_str_radix(it.next()?, 16).ok()?;
    let _state = it.next()?;
    let inode = it.next()?.parse().ok()?;
    let rest: Vec<&str> = it.collect();
    let path = (!rest.is_empty()).then(|| rest.join(" "));
    Some(UnixSocketEntry {
        inode,
        listening: flags & SO_ACCEPTCON != 0,
        socket_type,
        path,
    })
}

/// Reads and parses `/proc/net/unix` (our network namespace only).
pub fn read_proc_net_unix() -> Result<Vec<UnixSocketEntry>> {
    let path = "/proc/net/unix";
    let text = fs::read_to_string(path).map_err(|e| Error::io("read", path, e))?;
    Ok(parse_proc_net_unix(&text))
}

/// What we can see about a process without privileges.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcessInfo {
    /// Process id.
    pub pid: u32,
    /// `/proc/<pid>/comm` (world-readable; truncated to 15 bytes).
    pub comm: Option<String>,
    /// `/proc/<pid>/exe` (needs ptrace access; `None` when denied).
    pub exe: Option<PathBuf>,
}

impl ProcessInfo {
    /// Reads `comm` and `exe` of `pid`, tolerating errors (the process may
    /// have exited, or belong to another user).
    pub fn read(pid: u32) -> Self {
        let dir = PathBuf::from(format!("/proc/{pid}"));
        let comm = fs::read_to_string(dir.join("comm"))
            .ok()
            .map(|s| s.trim_end_matches('\n').to_owned());
        let exe = fs::read_link(dir.join("exe")).ok();
        Self { pid, comm, exe }
    }

    /// A short label: the exe path if known, else `comm`.
    pub fn label(&self) -> String {
        match (&self.exe, &self.comm) {
            (Some(exe), _) => exe.display().to_string(),
            (None, Some(comm)) => format!("[{comm}]"),
            (None, None) => "?".to_owned(),
        }
    }
}

/// Executable names that indicate C++ Nix (coexistence.md §3.1, `/proc` scan).
pub const NIX_PROGRAMS: &[&str] = &[
    "nix",
    "nix-daemon",
    "nix-store",
    "nix-build",
    "nix-env",
    "nix-shell",
    "nix-instantiate",
    "nix-collect-garbage",
    "nix-copy-closure",
    "determinate-nixd",
];

/// `TASK_COMM_LEN - 1`.
const COMM_MAX: usize = 15;

/// Whether the process looks like a C++ Nix program, by `exe` basename (minus
/// a ` (deleted)` suffix) or, when `exe` is unreadable or names a multi-call
/// binary, by `comm` (on NixOS `nix-store` is a symlink to `nix`, and
/// `comm` keeps the invoked name).
pub fn is_nix_process(p: &ProcessInfo) -> bool {
    let exe_match = p.exe.as_ref().is_some_and(|exe| {
        let name = exe.file_name().map(|n| n.to_string_lossy().into_owned());
        name.is_some_and(|n| NIX_PROGRAMS.contains(&n.trim_end_matches(" (deleted)")))
    });
    let comm_match = p.comm.as_deref().is_some_and(|comm| {
        NIX_PROGRAMS
            .iter()
            .any(|prog| &prog[..prog.len().min(COMM_MAX)] == comm)
    });
    exe_match || comm_match
}

/// All numeric `/proc` entries.
pub fn list_pids() -> Result<Vec<u32>> {
    let dir = fs::read_dir("/proc").map_err(|e| Error::io("read_dir", "/proc", e))?;
    let mut pids: Vec<u32> = dir
        .filter_map(|e| e.ok()?.file_name().to_str()?.parse().ok())
        .collect();
    pids.sort_unstable();
    Ok(pids)
}

/// Running C++ Nix processes (diagnostic only).
pub fn scan_nix_processes() -> Result<Vec<ProcessInfo>> {
    Ok(list_pids()?
        .into_iter()
        .map(ProcessInfo::read)
        .filter(is_nix_process)
        .collect())
}

/// Pids that have `socket:[<inode>]` open, among the processes whose `fd/`
/// we may read (best effort; unprivileged callers see only their own).
pub fn socket_owner_pids(inode: u64) -> Vec<u32> {
    let needle = PathBuf::from(format!("socket:[{inode}]"));
    let Ok(pids) = list_pids() else {
        return Vec::new();
    };
    pids.into_iter()
        .filter(|pid| {
            let Ok(dir) = fs::read_dir(format!("/proc/{pid}/fd")) else {
                return false;
            };
            dir.filter_map(|e| e.ok())
                .any(|e| fs::read_link(e.path()).is_ok_and(|t| t == needle))
        })
        .collect()
}

/// Whether `entry` is a listener bound to exactly `path`.
pub fn is_listener_on(entry: &UnixSocketEntry, path: &Path) -> bool {
    entry.listening && entry.path.as_deref().is_some_and(|p| Path::new(p) == path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn proc_locks_lines() {
        let text = "\
1: FLOCK  ADVISORY  WRITE 3401 103:02:27000847 0 EOF
1: -> FLOCK  ADVISORY  READ 3500 103:02:27000847 0 EOF
2: POSIX  ADVISORY  READ 15797 103:02:20454359 1073741826 1073742335
3: OFDLCK ADVISORY  WRITE -1 00:2f:1234 0 EOF
4: LEASE  ACTIVE    READ 77 fd:01:99 0 EOF
garbage line
5: FLOCK  ADVISORY  WRITE 0 00:1e:5 0 EOF
";
        let v = parse_proc_locks(text);
        assert_eq!(v.len(), 6);
        assert_eq!(
            v[0],
            LockEntry {
                id: 1,
                blocked: false,
                kind: LockKind::Flock,
                exclusive: true,
                pid: Some(3401),
                file: FileId {
                    major: 0x103,
                    minor: 2,
                    ino: 27_000_847
                },
            }
        );
        assert!(v[1].blocked && !v[1].exclusive && v[1].pid == Some(3500));
        assert_eq!(v[2].kind, LockKind::Posix);
        assert_eq!(v[3].kind, LockKind::Ofd);
        assert_eq!(v[3].pid, None);
        assert_eq!(
            v[3].file,
            FileId {
                major: 0,
                minor: 0x2f,
                ino: 1234
            }
        );
        assert_eq!(v[4].kind, LockKind::Lease);
        assert_eq!(v[4].file.major, 0xfd);
        assert_eq!(v[5].pid, None);
    }

    #[test]
    fn proc_net_unix_lines() {
        let text = "\
Num       RefCount Protocol Flags    Type St Inode Path
0000000000000000: 00000002 00000000 00010000 0001 01  3633 /nix/var/nix/daemon-socket/socket
0000000000000000: 00000003 00000000 00000000 0001 03  9999 /nix/var/nix/daemon-socket/socket
0000000000000000: 00000002 00000000 00010000 0001 01  4000 @/tmp/.X11-unix/X0
0000000000000000: 00000002 00000000 00000000 0002 01  4001
0000000000000000: 00000002 00000000 00010000 0001 01  4002 /tmp/with space/sock
";
        let v = parse_proc_net_unix(text);
        assert_eq!(v.len(), 5);
        assert_eq!(v[0].inode, 3633);
        assert!(v[0].listening);
        assert!(is_listener_on(
            &v[0],
            Path::new("/nix/var/nix/daemon-socket/socket")
        ));
        assert!(!v[1].listening, "connected peer, not listener");
        assert!(!is_listener_on(
            &v[1],
            Path::new("/nix/var/nix/daemon-socket/socket")
        ));
        assert_eq!(v[2].path.as_deref(), Some("@/tmp/.X11-unix/X0"));
        assert_eq!(v[3].path, None);
        assert_eq!(v[3].socket_type, 2);
        assert_eq!(v[4].path.as_deref(), Some("/tmp/with space/sock"));
    }

    #[test]
    fn nix_process_matching() {
        let p = |comm: &str, exe: Option<&str>| ProcessInfo {
            pid: 1,
            comm: Some(comm.into()),
            exe: exe.map(PathBuf::from),
        };
        assert!(is_nix_process(&p("nix-daemon", None)));
        assert!(is_nix_process(&p("nix-collect-gar", None)));
        assert!(is_nix_process(&p(
            "x",
            Some("/nix/store/abc-nix-2.37.0/bin/nix (deleted)")
        )));
        assert!(is_nix_process(&p(
            "nix-store",
            Some("/nix/store/abc/bin/nix")
        )));
        assert!(!is_nix_process(&p("nixd", Some("/usr/bin/nixd"))));
        assert!(!is_nix_process(&p("bash", Some("/bin/bash"))));
    }

    #[test]
    fn own_process_info() {
        let me = ProcessInfo::read(std::process::id());
        assert!(me.comm.is_some());
        assert!(me.exe.is_some());
    }
}
