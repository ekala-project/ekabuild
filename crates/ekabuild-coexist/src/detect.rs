//! Passive detection of running C++ Nix (coexistence.md §3.2).
//!
//! Nothing here takes a lock, connects to a socket, or changes systemd state:
//! - lock holders come from `/proc/locks`, matched by the superblock device
//!   of the file's mount and its inode (see [`mounts`](crate::mounts));
//! - daemon-socket listeners from `/proc/net/unix` (never `connect()`: that
//!   would socket-activate `nix-daemon.service`, or make a running daemon
//!   fork a worker that takes `big-lock`);
//! - unit state from `systemctl show`;
//! - processes from `/proc/<pid>/{comm,exe}`.

use std::fmt;
use std::path::PathBuf;

use crate::mounts::Resolver;
use crate::procfs::{
    LockEntry, LockKind, ProcessInfo, is_listener_on, read_proc_locks, read_proc_net_unix,
    scan_nix_processes, socket_owner_pids,
};
use crate::systemd::{self, SystemdStatus};
use crate::temproots::{LockState, list_temp_roots};
use crate::{LocalFileId, NixStateDir};

/// What to probe.
#[derive(Debug, Clone)]
pub struct DetectOptions {
    /// Ask systemd (`systemctl show`) about [`systemd::NIX_UNITS`].
    pub systemd: bool,
    /// Scan `/proc` for Nix processes (diagnostic).
    pub scan_processes: bool,
    /// Socket inodes that are ekabuild's own (owner mode serving the daemon
    /// path); such listeners are not foreign.
    pub own_socket_inodes: Vec<u64>,
}

impl Default for DetectOptions {
    fn default() -> Self {
        Self {
            systemd: true,
            scan_processes: true,
            own_socket_inodes: Vec::new(),
        }
    }
}

/// A process holding (or waiting for) a lock.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LockHolder {
    /// Pid as printed by `/proc/locks` (`None`: OFD lock or other pid ns).
    /// For `flock` this is the pid that *took* the lock; after an fd handover
    /// it may be a dead process.
    pub pid: Option<u32>,
    /// `LOCK_EX` rather than `LOCK_SH`.
    pub exclusive: bool,
    /// Waiting, not holding.
    pub blocked: bool,
    /// Lock kind (Nix uses `flock`).
    pub kind: LockKind,
    /// The pid is this process.
    pub is_self: bool,
    /// What we know about the process.
    pub process: Option<ProcessInfo>,
}

/// Holders of one lock file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LockFileReport {
    /// The lock file.
    pub path: PathBuf,
    /// Its identity, if it could be `stat`ed.
    pub file: Option<LocalFileId>,
    /// Why it could not (missing, permission).
    pub error: Option<String>,
    /// Holders and waiters (empty when `/proc/locks` is unavailable).
    pub holders: Vec<LockHolder>,
}

impl LockFileReport {
    fn new(path: PathBuf, locks: Option<&[LockEntry]>, resolver: &mut Resolver) -> Self {
        let (file, error) = match resolver.path(&path, true) {
            Ok(i) => (Some(i.id), None),
            Err(e) => (None, Some(std::io::Error::from(e).to_string())),
        };
        let holders = match (file, locks) {
            (Some(id), Some(locks)) => holders_of(id, locks),
            _ => Vec::new(),
        };
        Self {
            path,
            file,
            error,
            holders,
        }
    }

    /// Holders (not waiters) other than this process.
    pub fn foreign_holders(&self) -> impl Iterator<Item = &LockHolder> {
        self.holders.iter().filter(|h| !h.blocked && !h.is_self)
    }

    /// Waiters.
    pub fn waiters(&self) -> impl Iterator<Item = &LockHolder> {
        self.holders.iter().filter(|h| h.blocked)
    }
}

fn holders_of(id: LocalFileId, locks: &[LockEntry]) -> Vec<LockHolder> {
    let me = std::process::id();
    locks
        .iter()
        .filter(|l| id.matches(&l.file))
        .map(|l| LockHolder {
            pid: l.pid,
            exclusive: l.exclusive,
            blocked: l.blocked,
            kind: l.kind.clone(),
            is_self: l.pid == Some(me),
            process: l.pid.map(ProcessInfo::read),
        })
        .collect()
}

/// Summary of `temproots/`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TempRootsReport {
    /// Directory listing error, if any.
    pub error: Option<String>,
    /// Number of temp-roots files.
    pub total: usize,
    /// Files locked by a live process (not this one).
    pub locked: Vec<(String, Vec<Option<u32>>)>,
    /// Files whose lock state is unknown (`/proc/locks` unavailable).
    pub unknown: usize,
}

/// A listener on the daemon socket path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SocketListener {
    /// Socket inode.
    pub inode: u64,
    /// Listed in [`DetectOptions::own_socket_inodes`].
    pub own: bool,
    /// Processes with the socket open that we could see (pid 1 = systemd
    /// socket activation). Often empty when unprivileged.
    pub owners: Vec<ProcessInfo>,
}

/// Listeners on the daemon socket path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SocketReport {
    /// The daemon socket path.
    pub path: PathBuf,
    /// Why `/proc/net/unix` could not be read.
    pub error: Option<String>,
    /// Listening sockets bound to `path`.
    pub listeners: Vec<SocketListener>,
}

impl SocketReport {
    /// Listeners not owned by ekabuild.
    pub fn foreign(&self) -> impl Iterator<Item = &SocketListener> {
        self.listeners.iter().filter(|l| !l.own)
    }
}

/// The detection report: raw evidence, no verdict (see
/// [`decide`](crate::decide)).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Detection {
    /// The state directory inspected.
    pub state_dir: PathBuf,
    /// Why `/proc/locks` could not be read (lock evidence is then missing).
    pub proc_locks_error: Option<String>,
    /// `db/big-lock`.
    pub big_lock: LockFileReport,
    /// `gc.lock`.
    pub gc_lock: LockFileReport,
    /// `temproots/`.
    pub temp_roots: TempRootsReport,
    /// The daemon socket.
    pub daemon_socket: SocketReport,
    /// systemd units.
    pub systemd: SystemdStatus,
    /// Nix processes (empty if not scanned).
    pub nix_processes: Vec<ProcessInfo>,
}

impl Detection {
    /// Whether lock evidence is available at all.
    pub fn locks_known(&self) -> bool {
        self.proc_locks_error.is_none()
    }
}

/// Runs passive detection. Never fails; per-signal errors are recorded.
pub fn detect(state: &NixStateDir, opts: &DetectOptions) -> Detection {
    let (locks, proc_locks_error) = match read_proc_locks() {
        Ok(l) => (Some(l), None),
        Err(e) => (None, Some(e.to_string())),
    };
    let locks = locks.as_deref();
    let mut resolver = Resolver::new();

    let mut temp_roots = TempRootsReport::default();
    match list_temp_roots(state, locks) {
        Ok(files) => {
            temp_roots.total = files.len();
            for f in files {
                match f.lock {
                    LockState::Locked(pids) => {
                        if !pids.iter().all(|&p| p == Some(std::process::id())) {
                            temp_roots.locked.push((f.name, pids));
                        }
                    }
                    LockState::Unknown => temp_roots.unknown += 1,
                    LockState::Unlocked => {}
                }
            }
        }
        Err(e) => temp_roots.error = Some(e.to_string()),
    }

    let socket_path = state.daemon_socket();
    let daemon_socket = match read_proc_net_unix() {
        Ok(entries) => SocketReport {
            listeners: entries
                .iter()
                .filter(|e| is_listener_on(e, &socket_path))
                .map(|e| SocketListener {
                    inode: e.inode,
                    own: opts.own_socket_inodes.contains(&e.inode),
                    owners: socket_owner_pids(e.inode)
                        .into_iter()
                        .map(ProcessInfo::read)
                        .collect(),
                })
                .collect(),
            path: socket_path,
            error: None,
        },
        Err(e) => SocketReport {
            path: socket_path,
            error: Some(e.to_string()),
            listeners: Vec::new(),
        },
    };

    let systemd = if opts.systemd {
        systemd::query_units(systemd::NIX_UNITS, systemd::NIX_UNIT_PATTERNS)
    } else {
        SystemdStatus::NotQueried
    };

    let nix_processes = if opts.scan_processes {
        scan_nix_processes().unwrap_or_default()
    } else {
        Vec::new()
    };

    Detection {
        state_dir: state.root().to_owned(),
        proc_locks_error,
        big_lock: LockFileReport::new(state.big_lock(), locks, &mut resolver),
        gc_lock: LockFileReport::new(state.gc_lock(), locks, &mut resolver),
        temp_roots,
        daemon_socket,
        systemd,
        nix_processes,
    }
}

fn fmt_holder(f: &mut fmt::Formatter<'_>, h: &LockHolder) -> fmt::Result {
    let pid = h.pid.map_or_else(|| "?".to_owned(), |p| p.to_string());
    write!(
        f,
        "{}{} pid {pid}{}",
        if h.blocked { "waiting " } else { "" },
        if h.exclusive { "LOCK_EX" } else { "LOCK_SH" },
        if h.is_self { " (self)" } else { "" },
    )?;
    if let Some(p) = &h.process {
        write!(f, " {}", p.label())?;
    }
    Ok(())
}

fn fmt_lock(f: &mut fmt::Formatter<'_>, name: &str, r: &LockFileReport) -> fmt::Result {
    write!(f, "{name}: ")?;
    match (&r.file, &r.error) {
        (_, Some(e)) => write!(f, "unavailable ({e})")?,
        (Some(id), None) if r.holders.is_empty() => write!(f, "{id}, no holders")?,
        (Some(id), None) => {
            write!(f, "{id}")?;
            for h in &r.holders {
                write!(f, "; ")?;
                fmt_holder(f, h)?;
            }
        }
        (None, None) => write!(f, "?")?,
    }
    writeln!(f)
}

impl fmt::Display for Detection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(f, "state dir: {}", self.state_dir.display())?;
        if let Some(e) = &self.proc_locks_error {
            writeln!(f, "/proc/locks: unavailable ({e})")?;
        }
        fmt_lock(f, "big-lock", &self.big_lock)?;
        fmt_lock(f, "gc.lock", &self.gc_lock)?;
        let t = &self.temp_roots;
        match &t.error {
            Some(e) => writeln!(f, "temproots: unavailable ({e})")?,
            None => writeln!(
                f,
                "temproots: {} files, {} locked by live processes, {} stale{}",
                t.total,
                t.locked.len(),
                t.total - t.locked.len() - t.unknown,
                if t.unknown > 0 {
                    format!(", {} unknown", t.unknown)
                } else {
                    String::new()
                }
            )?,
        }
        let s = &self.daemon_socket;
        write!(f, "daemon socket {}: ", s.path.display())?;
        match &s.error {
            Some(e) => writeln!(f, "unavailable ({e})")?,
            None if s.listeners.is_empty() => writeln!(f, "no listener")?,
            None => {
                let parts: Vec<String> = s
                    .listeners
                    .iter()
                    .map(|l| {
                        let owners: Vec<String> = l
                            .owners
                            .iter()
                            .map(|p| format!("{} {}", p.pid, p.label()))
                            .collect();
                        format!(
                            "listening inode {}{}{}",
                            l.inode,
                            if l.own { " (own)" } else { "" },
                            if owners.is_empty() {
                                String::new()
                            } else {
                                format!(" held by {}", owners.join(", "))
                            }
                        )
                    })
                    .collect();
                writeln!(f, "{}", parts.join("; "))?;
            }
        }
        match &self.systemd {
            SystemdStatus::NotQueried => writeln!(f, "systemd: not queried")?,
            SystemdStatus::Unavailable(e) => writeln!(f, "systemd: unavailable ({e})")?,
            SystemdStatus::Units(units) => {
                let parts: Vec<String> = units
                    .iter()
                    .filter(|u| u.exists())
                    .map(|u| {
                        let pid = u.main_pid.map_or_else(String::new, |p| format!(" pid {p}"));
                        format!("{}={}/{}{pid}", u.unit, u.active_state, u.unit_file_state)
                    })
                    .collect();
                writeln!(
                    f,
                    "systemd: {}",
                    if parts.is_empty() {
                        "no Nix units".to_owned()
                    } else {
                        parts.join(", ")
                    }
                )?;
            }
        }
        let procs: Vec<String> = self
            .nix_processes
            .iter()
            .map(|p| format!("{} {}", p.pid, p.label()))
            .collect();
        writeln!(
            f,
            "nix processes: {}",
            if procs.is_empty() {
                "none".to_owned()
            } else {
                procs.join(", ")
            }
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Fence;
    use std::fs::{self, File};

    fn fake_state() -> (tempfile::TempDir, NixStateDir) {
        let tmp = tempfile::tempdir().unwrap();
        let state = NixStateDir::new(tmp.path().join("nix/var/nix"));
        fs::create_dir_all(state.db_dir()).unwrap();
        fs::create_dir_all(state.temproots()).unwrap();
        fs::create_dir_all(state.daemon_socket().parent().unwrap()).unwrap();
        File::create(state.big_lock()).unwrap();
        File::create(state.gc_lock()).unwrap();
        (tmp, state)
    }

    fn quiet() -> DetectOptions {
        DetectOptions {
            systemd: false,
            scan_processes: false,
            own_socket_inodes: Vec::new(),
        }
    }

    #[test]
    fn idle_fake_store() {
        let (_tmp, state) = fake_state();
        let d = detect(&state, &quiet());
        assert!(d.locks_known());
        assert!(d.big_lock.file.is_some() && d.big_lock.holders.is_empty());
        assert!(d.gc_lock.holders.is_empty());
        assert!(d.daemon_socket.listeners.is_empty());
        assert_eq!(d.temp_roots.total, 0);
        assert_eq!(d.systemd, SystemdStatus::NotQueried);
        assert!(d.to_string().contains("no listener"));
    }

    #[test]
    fn sees_fence_gc_lock_and_listener() {
        let (_tmp, state) = fake_state();
        let fence = Fence::try_acquire(&state).unwrap();
        let gc = File::open(state.gc_lock()).unwrap();
        rustix::fs::flock(&gc, rustix::fs::FlockOperation::LockShared).unwrap();
        let listener = std::os::unix::net::UnixListener::bind(state.daemon_socket()).unwrap();

        let d = detect(&state, &quiet());
        let h = &d.big_lock.holders;
        assert_eq!(h.len(), 1);
        assert!(h[0].exclusive && h[0].is_self && !h[0].blocked);
        assert_eq!(h[0].pid, Some(std::process::id()));
        assert_eq!(d.gc_lock.holders.len(), 1);
        assert!(!d.gc_lock.holders[0].exclusive);

        assert_eq!(d.daemon_socket.listeners.len(), 1);
        let l = &d.daemon_socket.listeners[0];
        assert!(!l.own);
        assert!(l.owners.iter().any(|p| p.pid == std::process::id()));

        let own = DetectOptions {
            own_socket_inodes: vec![l.inode],
            ..quiet()
        };
        let d2 = detect(&state, &own);
        assert_eq!(d2.daemon_socket.foreign().count(), 0);

        drop((fence, gc, listener));
        let d3 = detect(&state, &quiet());
        assert!(d3.big_lock.holders.is_empty());
        // A stale socket file is not a listener.
        assert!(d3.daemon_socket.listeners.is_empty());
    }

    #[test]
    fn missing_state_dir_is_reported() {
        let tmp = tempfile::tempdir().unwrap();
        let state = NixStateDir::new(tmp.path().join("absent"));
        let d = detect(&state, &quiet());
        assert!(d.big_lock.error.is_some());
        assert!(d.big_lock.file.is_none());
        assert!(d.to_string().contains("big-lock: unavailable"));
    }
}
