//! The coexistence policy (coexistence.md §3.3 and §7.2): a pure function
//! from a [`Detection`] report and configuration to a [`Mode`].

use std::fmt;

use crate::Detection;

/// How ekabuild may operate on the shared `/nix/store`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    /// Do not serve the daemon socket or mutate `/nix/store`; print culprits.
    Refuse,
    /// C++ Nix owns the store, socket and GC. ekabuild reads `db.sqlite`
    /// read-only, ingests under temp roots, writes only via nix-daemon, and
    /// never collects `/nix/store`.
    Guest,
    /// ekabuild owns the store, after an explicit takeover, with the fence
    /// held.
    Owner,
}

/// What the operator configured.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Requested {
    /// Owner if the fence is held (takeover done), else guest of a running
    /// nix-daemon; never an automatic takeover.
    #[default]
    Auto,
    /// Guest mode.
    Guest,
    /// Owner mode.
    Owner,
}

/// Policy inputs besides the detection report.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct PolicyConfig {
    /// The requested mode.
    pub requested: Requested,
    /// This process holds the [`Fence`](crate::Fence). While it does, the
    /// kernel guarantees that every non-waiting exclusive `big-lock` entry in
    /// `/proc/locks` is ours, whatever pid it shows (after an fd-store
    /// handover it shows the pid of the process that took it).
    pub fence_held: bool,
}

/// One piece of evidence the decision rests on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Finding {
    /// `/proc/locks` unreadable: lock holders are unknown.
    LocksUnknown,
    /// `db/big-lock` could not be `stat`ed.
    BigLockMissing,
    /// Another process holds `big-lock` exclusively (a schema migration, or
    /// another owner).
    ForeignBigLockExclusive(Vec<Option<u32>>),
    /// C++ `LocalStore` instances hold `big-lock` shared.
    ForeignBigLockShared(Vec<Option<u32>>),
    /// Processes blocked on `big-lock` (on our fence, in owner mode).
    BigLockWaiters(Vec<Option<u32>>),
    /// A GC holds `gc.lock` exclusively.
    GcRunning(Vec<Option<u32>>),
    /// `temproots/*` files locked by other live processes.
    ForeignTempRoots(usize),
    /// A process other than ekabuild listens on the daemon socket.
    ForeignDaemonListener(Vec<u64>),
    /// ekabuild's own listener is on the daemon socket path.
    OwnDaemonListener,
    /// Nix daemon units are active.
    DaemonUnitsActive(Vec<String>),
    /// Nix GC or optimise units/timers are active.
    GcUnitsActive(Vec<String>),
    /// Daemon units are active but nothing listens on the socket path.
    UnitsWithoutListener,
    /// systemd state is unknown.
    SystemdUnknown,
    /// Owner mode without the fence.
    FenceNotHeld,
    /// Guest mode requested while holding the fence.
    FenceHeldInGuest,
    /// No C++ nix-daemon to be a guest of.
    NoNixDaemon,
}

impl fmt::Display for Finding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let pids = |v: &[Option<u32>]| {
            v.iter()
                .map(|p| p.map_or_else(|| "?".to_owned(), |p| p.to_string()))
                .collect::<Vec<_>>()
                .join(", ")
        };
        match self {
            Self::LocksUnknown => write!(f, "/proc/locks unavailable; lock holders unknown"),
            Self::BigLockMissing => write!(f, "db/big-lock missing or unreadable"),
            Self::ForeignBigLockExclusive(p) => {
                write!(
                    f,
                    "big-lock held exclusively by pid {} (migration or another owner)",
                    pids(p)
                )
            }
            Self::ForeignBigLockShared(p) => write!(f, "C++ LocalStore open in pid {}", pids(p)),
            Self::BigLockWaiters(p) => write!(f, "pid {} waiting for big-lock", pids(p)),
            Self::GcRunning(p) => write!(f, "garbage collection running in pid {}", pids(p)),
            Self::ForeignTempRoots(n) => {
                write!(f, "{n} temproots file(s) locked by live processes")
            }
            Self::ForeignDaemonListener(i) => {
                write!(f, "foreign listener on the daemon socket (inode {i:?})")
            }
            Self::OwnDaemonListener => write!(f, "ekabuild listens on the daemon socket"),
            Self::DaemonUnitsActive(u) => write!(f, "active: {}", u.join(", ")),
            Self::GcUnitsActive(u) => write!(f, "C++ GC units active: {}", u.join(", ")),
            Self::UnitsWithoutListener => {
                write!(
                    f,
                    "nix-daemon units are active but nothing listens on the socket path"
                )
            }
            Self::SystemdUnknown => write!(f, "systemd unit state unknown"),
            Self::FenceNotHeld => write!(f, "owner mode requires holding the big-lock fence"),
            Self::FenceHeldInGuest => write!(f, "guest mode requested while holding the fence"),
            Self::NoNixDaemon => write!(f, "no C++ nix-daemon found"),
        }
    }
}

/// The verdict and its grounds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Decision {
    /// The mode to run in.
    pub mode: Mode,
    /// Why this mode, or why not the requested one (blocking findings).
    pub conflicts: Vec<Finding>,
    /// Non-blocking findings worth reporting.
    pub warnings: Vec<Finding>,
}

/// Decides the mode. Pure: no I/O.
///
/// Rules (coexistence.md §7.2: refuse on any conflicting evidence, guest
/// whenever C++ nix-daemon owns the socket, owner only after explicit
/// takeover with the fence held):
/// - Always refuse if someone else holds `big-lock` exclusively.
/// - Owner (requested, or `Auto` with the fence held) needs the fence, lock
///   evidence, no foreign `big-lock` holders, no foreign listener on the
///   daemon socket, and no active nix-daemon units.
/// - Guest (requested, or `Auto` without the fence) needs not holding the
///   fence and consistent socket evidence: active daemon units with nobody
///   listening on the socket path is a conflict. Without any nix-daemon,
///   explicit guest proceeds with a warning; `Auto` refuses.
pub fn decide(d: &Detection, cfg: &PolicyConfig) -> Decision {
    let mut conflicts = Vec::new();
    let mut warnings = Vec::new();

    let locks_known = d.locks_known() && d.big_lock.file.is_some();
    if !d.locks_known() {
        warnings.push(Finding::LocksUnknown);
    }
    if d.big_lock.file.is_none() {
        warnings.push(Finding::BigLockMissing);
    }

    let held: Vec<_> = d.big_lock.holders.iter().filter(|h| !h.blocked).collect();
    let foreign_ex: Vec<Option<u32>> = held
        .iter()
        .filter(|h| h.exclusive && !cfg.fence_held && !h.is_self)
        .map(|h| h.pid)
        .collect();
    let foreign_sh: Vec<Option<u32>> = held
        .iter()
        .filter(|h| !h.exclusive && !h.is_self)
        .map(|h| h.pid)
        .collect();
    let waiters: Vec<Option<u32>> = d.big_lock.waiters().map(|h| h.pid).collect();
    if !foreign_ex.is_empty() {
        conflicts.push(Finding::ForeignBigLockExclusive(foreign_ex));
    }
    if !waiters.is_empty() {
        warnings.push(Finding::BigLockWaiters(waiters));
    }

    let gc: Vec<Option<u32>> = d
        .gc_lock
        .foreign_holders()
        .filter(|h| h.exclusive)
        .map(|h| h.pid)
        .collect();
    if !gc.is_empty() {
        warnings.push(Finding::GcRunning(gc));
    }
    if !d.temp_roots.locked.is_empty() {
        warnings.push(Finding::ForeignTempRoots(d.temp_roots.locked.len()));
    }

    let foreign_listeners: Vec<u64> = d.daemon_socket.foreign().map(|l| l.inode).collect();
    let own_listener = d.daemon_socket.listeners.iter().any(|l| l.own);
    let systemd_known = !d.systemd.units().is_empty();
    if !systemd_known {
        warnings.push(Finding::SystemdUnknown);
    }
    let daemon_units: Vec<String> = d
        .systemd
        .active_daemon_units()
        .iter()
        .map(|u| u.unit.clone())
        .collect();
    let gc_units: Vec<String> = d
        .systemd
        .active_gc_units()
        .iter()
        .map(|u| u.unit.clone())
        .collect();

    let owner = match cfg.requested {
        Requested::Owner => true,
        Requested::Guest => false,
        Requested::Auto => cfg.fence_held,
    };

    if owner {
        if !cfg.fence_held {
            conflicts.push(Finding::FenceNotHeld);
        }
        if !locks_known {
            // Name the actual gap: unreadable /proc/locks, or no big-lock
            // to look the holders of up.
            conflicts.push(if d.locks_known() {
                Finding::BigLockMissing
            } else {
                Finding::LocksUnknown
            });
        }
        if !foreign_sh.is_empty() {
            conflicts.push(Finding::ForeignBigLockShared(foreign_sh));
        }
        if !foreign_listeners.is_empty() {
            conflicts.push(Finding::ForeignDaemonListener(foreign_listeners));
        }
        if !daemon_units.is_empty() {
            conflicts.push(Finding::DaemonUnitsActive(daemon_units));
        }
        if !gc_units.is_empty() {
            warnings.push(Finding::GcUnitsActive(gc_units));
        }
    } else {
        if cfg.fence_held {
            conflicts.push(Finding::FenceHeldInGuest);
        }
        if own_listener {
            conflicts.push(Finding::OwnDaemonListener);
        }
        if !daemon_units.is_empty()
            && foreign_listeners.is_empty()
            && d.daemon_socket.error.is_none()
        {
            conflicts.push(Finding::UnitsWithoutListener);
        }
        if foreign_listeners.is_empty() && daemon_units.is_empty() {
            if cfg.requested == Requested::Guest {
                warnings.push(Finding::NoNixDaemon);
            } else {
                conflicts.push(Finding::NoNixDaemon);
            }
        }
        if !foreign_sh.is_empty() {
            warnings.push(Finding::ForeignBigLockShared(foreign_sh));
        }
    }

    let mode = if !conflicts.is_empty() {
        Mode::Refuse
    } else if owner {
        Mode::Owner
    } else {
        Mode::Guest
    };
    Decision {
        mode,
        conflicts,
        warnings,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::detect::{
        LockFileReport, LockHolder, SocketListener, SocketReport, TempRootsReport,
    };
    use crate::procfs::LockKind;
    use crate::systemd::{SystemdStatus, UnitState};
    use crate::{FileId, LocalFileId};
    use std::path::PathBuf;

    const STAT: FileId = FileId {
        major: 1,
        minor: 2,
        ino: 3,
    };
    const ID: LocalFileId = LocalFileId {
        stat: STAT,
        locks: Some(STAT),
    };

    fn lock(path: &str) -> LockFileReport {
        LockFileReport {
            path: PathBuf::from(path),
            file: Some(ID),
            error: None,
            holders: Vec::new(),
        }
    }

    fn holder(pid: u32, exclusive: bool, blocked: bool, is_self: bool) -> LockHolder {
        LockHolder {
            pid: Some(pid),
            exclusive,
            blocked,
            kind: LockKind::Flock,
            is_self,
            process: None,
        }
    }

    fn unit(name: &str, active: &str) -> UnitState {
        UnitState {
            unit: name.into(),
            load_state: "loaded".into(),
            active_state: active.into(),
            unit_file_state: "enabled".into(),
            main_pid: None,
        }
    }

    /// No Nix at all.
    fn quiet() -> Detection {
        Detection {
            state_dir: PathBuf::from("/x"),
            proc_locks_error: None,
            big_lock: lock("/x/db/big-lock"),
            gc_lock: lock("/x/gc.lock"),
            temp_roots: TempRootsReport::default(),
            daemon_socket: SocketReport {
                path: PathBuf::from("/x/daemon-socket/socket"),
                error: None,
                listeners: Vec::new(),
            },
            systemd: SystemdStatus::Units(vec![
                unit("nix-daemon.socket", "inactive"),
                unit("nix-daemon.service", "inactive"),
            ]),
            nix_processes: Vec::new(),
        }
    }

    /// A running socket-activated nix-daemon (this machine).
    fn nix_daemon() -> Detection {
        let mut d = quiet();
        d.daemon_socket.listeners.push(SocketListener {
            inode: 3633,
            own: false,
            owners: Vec::new(),
        });
        d.systemd = SystemdStatus::Units(vec![
            unit("nix-daemon.socket", "active"),
            unit("nix-daemon.service", "active"),
        ]);
        d
    }

    fn cfg(requested: Requested, fence_held: bool) -> PolicyConfig {
        PolicyConfig {
            requested,
            fence_held,
        }
    }

    #[test]
    fn auto_guest_of_running_daemon() {
        let mut d = nix_daemon();
        d.big_lock.holders.push(holder(10, false, false, false)); // a worker
        let r = decide(&d, &cfg(Requested::Auto, false));
        assert_eq!(r.mode, Mode::Guest);
        assert!(
            r.warnings
                .contains(&Finding::ForeignBigLockShared(vec![Some(10)]))
        );
    }

    #[test]
    fn auto_refuses_without_daemon_or_fence() {
        let r = decide(&quiet(), &cfg(Requested::Auto, false));
        assert_eq!(r.mode, Mode::Refuse);
        assert_eq!(r.conflicts, [Finding::NoNixDaemon]);
        // Explicit guest proceeds with a warning.
        let r = decide(&quiet(), &cfg(Requested::Guest, false));
        assert_eq!(r.mode, Mode::Guest);
        assert!(r.warnings.contains(&Finding::NoNixDaemon));
    }

    #[test]
    fn refuse_on_foreign_exclusive() {
        let mut d = nix_daemon();
        d.big_lock.holders.push(holder(42, true, false, false));
        for req in [Requested::Auto, Requested::Guest, Requested::Owner] {
            let r = decide(&d, &cfg(req, false));
            assert_eq!(r.mode, Mode::Refuse, "{req:?}");
            assert!(
                r.conflicts
                    .contains(&Finding::ForeignBigLockExclusive(vec![Some(42)]))
            );
        }
    }

    #[test]
    fn units_active_without_listener_conflicts() {
        let mut d = nix_daemon();
        d.daemon_socket.listeners.clear();
        let r = decide(&d, &cfg(Requested::Auto, false));
        assert_eq!(r.mode, Mode::Refuse);
        assert_eq!(r.conflicts, [Finding::UnitsWithoutListener]);
    }

    #[test]
    fn non_systemd_daemon_is_guest() {
        let mut d = nix_daemon();
        d.systemd = SystemdStatus::Unavailable("no systemd".into());
        let r = decide(&d, &cfg(Requested::Auto, false));
        assert_eq!(r.mode, Mode::Guest);
        assert!(r.warnings.contains(&Finding::SystemdUnknown));
    }

    #[test]
    fn owner_with_fence() {
        let mut d = quiet();
        // Our fence, taken by a previous incarnation (fd store): foreign pid.
        d.big_lock.holders.push(holder(777, true, false, false));
        d.big_lock.holders.push(holder(888, false, true, false)); // a fenced-out LocalStore
        d.daemon_socket.listeners.push(SocketListener {
            inode: 5,
            own: true,
            owners: Vec::new(),
        });
        for req in [Requested::Auto, Requested::Owner] {
            let r = decide(&d, &cfg(req, true));
            assert_eq!(r.mode, Mode::Owner, "{req:?}: {r:?}");
            assert!(
                r.warnings
                    .contains(&Finding::BigLockWaiters(vec![Some(888)]))
            );
        }
    }

    #[test]
    fn owner_refused_while_nix_daemon_runs() {
        let d = nix_daemon();
        let r = decide(&d, &cfg(Requested::Owner, true));
        assert_eq!(r.mode, Mode::Refuse);
        assert!(
            r.conflicts
                .contains(&Finding::ForeignDaemonListener(vec![3633]))
        );
        assert!(
            r.conflicts
                .iter()
                .any(|f| matches!(f, Finding::DaemonUnitsActive(_)))
        );
    }

    #[test]
    fn owner_requires_fence_and_lock_evidence() {
        let r = decide(&quiet(), &cfg(Requested::Owner, false));
        assert_eq!(r.mode, Mode::Refuse);
        assert!(r.conflicts.contains(&Finding::FenceNotHeld));

        let mut d = quiet();
        d.proc_locks_error = Some("EACCES".into());
        let r = decide(&d, &cfg(Requested::Owner, true));
        assert_eq!(r.mode, Mode::Refuse);
        assert!(r.conflicts.contains(&Finding::LocksUnknown));
    }

    #[test]
    fn owner_gc_units_are_warnings_masked_daemon_ok() {
        let mut d = quiet();
        let mut masked = unit("nix-daemon.socket", "inactive");
        masked.load_state = "masked".into();
        d.systemd = SystemdStatus::Units(vec![masked, unit("nix-gc.timer", "active")]);
        let r = decide(&d, &cfg(Requested::Owner, true));
        assert_eq!(r.mode, Mode::Owner);
        assert_eq!(
            r.warnings,
            [Finding::GcUnitsActive(vec!["nix-gc.timer".into()])]
        );
    }

    #[test]
    fn guest_conflicts_with_fence_or_own_listener() {
        let r = decide(&nix_daemon(), &cfg(Requested::Guest, true));
        assert_eq!(r.mode, Mode::Refuse);
        assert!(r.conflicts.contains(&Finding::FenceHeldInGuest));

        let mut d = nix_daemon();
        d.daemon_socket.listeners[0].own = true;
        d.daemon_socket.listeners.push(SocketListener {
            inode: 1,
            own: false,
            owners: Vec::new(),
        });
        let r = decide(&d, &cfg(Requested::Guest, false));
        assert!(r.conflicts.contains(&Finding::OwnDaemonListener));
    }

    #[test]
    fn findings_display() {
        let s = Finding::ForeignBigLockShared(vec![Some(1), None]).to_string();
        assert_eq!(s, "C++ LocalStore open in pid 1, ?");
    }
}
