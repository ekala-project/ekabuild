//! The only crate allowed `unsafe` (research/README.md Decision 24): adopting
//! inherited file descriptors (systemd `LISTEN_FDS`, the fence fd store),
//! sending fds with `SCM_RIGHTS` ([`notify`], safe through rustix), and, in
//! [`sandbox`], the sandbox-helper syscalls
//! (`unshare`, `personality`, seccomp install, `close_range`, and keeping
//! the anchor user namespace fd across the helper's `exec`; Decision 24 as
//! extended for M3 D2 and M7a). Every `unsafe` block carries a `SAFETY`
//! comment.
//!
//! # Preconditions
//!
//! Adopting an inherited descriptor claims ownership of a raw fd number, and
//! [`listen_fds`] also unsets environment variables. Both are only sound when
//! done **once, early in `main`, before any other thread is started** (in
//! particular before the tokio runtime is built) and before anything else in
//! the process has claimed the inherited fds.
#![allow(unsafe_code)]

pub mod notify;
pub mod sandbox;

use std::os::fd::{AsRawFd, BorrowedFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::net::UnixListener;

use rustix::io::{Errno, FdFlags};
use rustix::net::AddressFamily;

/// First inherited fd in the systemd socket-activation protocol
/// (`SD_LISTEN_FDS_START`, `sd_listen_fds(3)`).
pub const LISTEN_FDS_START: RawFd = 3;

/// Name systemd reports for an fd when `LISTEN_FDNAMES` is not set
/// (`sd_listen_fds_with_names(3)`).
pub const UNKNOWN_FD_NAME: &str = "unknown";

/// Environment variables consumed (and unset) by [`listen_fds`], as
/// `sd_listen_fds(1)` does. `LISTEN_PIDFDID` is set by newer systemd.
const LISTEN_ENV: [&str; 4] = [
    "LISTEN_PID",
    "LISTEN_FDS",
    "LISTEN_FDNAMES",
    "LISTEN_PIDFDID",
];

/// Errors from adopting inherited file descriptors.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// An activation environment variable could not be parsed.
    #[error("invalid {var}={value:?}")]
    InvalidEnv { var: &'static str, value: String },
    /// `LISTEN_FDNAMES` does not have exactly `LISTEN_FDS` entries.
    #[error("LISTEN_FDNAMES has {names} entries but LISTEN_FDS is {fds}")]
    NameCountMismatch { names: usize, fds: usize },
    /// The fd number is one of stdin, stdout or stderr, which `std` owns.
    #[error("refusing to adopt fd {0}: it is a standard stream")]
    StdStream(RawFd),
    /// The fd number is not open in this process.
    #[error("inherited fd {fd} is not open: {source}")]
    NotOpen { fd: RawFd, source: Errno },
    /// A syscall on the fd failed.
    #[error("{op} on fd {fd}: {source}")]
    Sys {
        op: &'static str,
        fd: RawFd,
        source: Errno,
    },
    /// The fd is not a listening `AF_UNIX` socket.
    #[error("fd {fd} is not a listening unix socket")]
    NotUnixListener { fd: RawFd },
}

/// One socket-activated fd and its name from `LISTEN_FDNAMES`
/// (or [`UNKNOWN_FD_NAME`]).
#[derive(Debug)]
pub struct ListenFd {
    /// The adopted descriptor, with `FD_CLOEXEC` set.
    pub fd: OwnedFd,
    /// The `FileDescriptorName=` of the socket unit, or `"unknown"`.
    pub name: String,
}

impl ListenFd {
    /// Convert into a [`UnixListener`], checking that the fd is an `AF_UNIX`
    /// socket in the listening state (`SO_ACCEPTCONN`).
    pub fn into_unix_listener(self) -> Result<UnixListener, Error> {
        into_unix_listener(self.fd)
    }
}

/// Check that `fd` is a listening `AF_UNIX` socket and convert it.
pub fn into_unix_listener(fd: OwnedFd) -> Result<UnixListener, Error> {
    let raw = fd.as_raw_fd();
    let not_listener = |_| Error::NotUnixListener { fd: raw };
    let domain = rustix::net::sockopt::socket_domain(&fd).map_err(not_listener)?;
    let listening = rustix::net::sockopt::socket_acceptconn(&fd).map_err(not_listener)?;
    if domain != AddressFamily::UNIX || !listening {
        return Err(Error::NotUnixListener { fd: raw });
    }
    Ok(UnixListener::from(fd))
}

/// The parsed, not yet adopted, socket-activation environment.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Activation {
    count: usize,
    names: Vec<String>,
}

/// Parse the activation variables for process `pid`, following
/// `sd_listen_fds_with_names(3)`: `Ok(None)` when they are absent or
/// addressed to another process.
fn parse_activation(
    listen_pid: Option<&str>,
    listen_fds: Option<&str>,
    listen_fdnames: Option<&str>,
    pid: i32,
) -> Result<Option<Activation>, Error> {
    let Some(listen_pid) = listen_pid else {
        return Ok(None);
    };
    let target: i32 =
        listen_pid
            .parse()
            .ok()
            .filter(|p| *p > 0)
            .ok_or_else(|| Error::InvalidEnv {
                var: "LISTEN_PID",
                value: listen_pid.to_owned(),
            })?;
    if target != pid {
        return Ok(None);
    }
    let Some(listen_fds) = listen_fds else {
        return Ok(None);
    };
    // systemd rejects n <= 0 and n > INT_MAX - SD_LISTEN_FDS_START with EINVAL.
    let count: usize = listen_fds
        .parse::<i32>()
        .ok()
        .filter(|n| *n > 0 && *n <= i32::MAX - LISTEN_FDS_START)
        .and_then(|n| usize::try_from(n).ok())
        .ok_or_else(|| Error::InvalidEnv {
            var: "LISTEN_FDS",
            value: listen_fds.to_owned(),
        })?;
    let names = match listen_fdnames {
        Some(s) => {
            let names: Vec<String> = s.split(':').map(str::to_owned).collect();
            if names.len() != count {
                return Err(Error::NameCountMismatch {
                    names: names.len(),
                    fds: count,
                });
            }
            names
        }
        None => vec![UNKNOWN_FD_NAME.to_owned(); count],
    };
    Ok(Some(Activation { count, names }))
}

/// Adopt the descriptors passed by systemd socket activation, as
/// `sd_listen_fds_with_names(1, …)`.
///
/// Returns an empty list when `LISTEN_PID` is unset or names another
/// process. Otherwise fds `3..3+LISTEN_FDS` are validated, marked
/// `FD_CLOEXEC` and returned as owned descriptors. In every case
/// `LISTEN_PID`, `LISTEN_FDS`, `LISTEN_FDNAMES` and `LISTEN_PIDFDID` are
/// removed from the environment so children do not inherit them.
///
/// See the crate-level preconditions: call once, before spawning threads.
pub fn listen_fds() -> Result<Vec<ListenFd>, Error> {
    let get = |k: &str| std::env::var(k).ok();
    let parsed = parse_activation(
        get("LISTEN_PID").as_deref(),
        get("LISTEN_FDS").as_deref(),
        get("LISTEN_FDNAMES").as_deref(),
        rustix::process::getpid().as_raw_nonzero().get(),
    );
    for var in LISTEN_ENV {
        // SAFETY: the documented precondition of this function is that it
        // runs before any other thread exists, so nothing reads or writes the
        // environment concurrently.
        unsafe { std::env::remove_var(var) };
    }
    let Some(activation) = parsed? else {
        return Ok(Vec::new());
    };
    let mut out = Vec::with_capacity(activation.count);
    for (fd, name) in (LISTEN_FDS_START..).zip(activation.names) {
        out.push(ListenFd {
            fd: adopt_fd(fd)?,
            name,
        });
    }
    Ok(out)
}

/// [`listen_fds`], converting every fd with [`into_unix_listener`].
pub fn listen_unix_listeners() -> Result<Vec<(String, UnixListener)>, Error> {
    listen_fds()?
        .into_iter()
        .map(|l| {
            let name = l.name.clone();
            l.into_unix_listener().map(|u| (name, u))
        })
        .collect()
}

/// Adopt an inherited fd number (e.g. the fence fd handed back by systemd's
/// fd store) as an [`OwnedFd`].
///
/// The fd is validated with `fcntl(F_GETFD)` and marked `FD_CLOEXEC`.
/// Standard streams (0, 1, 2) are refused: `std` already uses them.
///
/// The caller must not adopt the same inherited number twice, nor a number
/// that something else in the process owns; see the crate-level
/// preconditions.
pub fn adopt_fd(raw: RawFd) -> Result<OwnedFd, Error> {
    if raw < LISTEN_FDS_START {
        return Err(Error::StdStream(raw));
    }
    // SAFETY: `raw` is non-negative (checked above) so it is not -1, and the
    // borrow lives only for the two fcntl calls below. Per the crate
    // preconditions no other thread can close it meanwhile; if `raw` is not
    // open the kernel simply returns EBADF, which we report.
    let borrowed = unsafe { BorrowedFd::borrow_raw(raw) };
    let flags =
        rustix::io::fcntl_getfd(borrowed).map_err(|source| Error::NotOpen { fd: raw, source })?;
    if !flags.contains(FdFlags::CLOEXEC) {
        rustix::io::fcntl_setfd(borrowed, flags | FdFlags::CLOEXEC).map_err(|source| {
            Error::Sys {
                op: "fcntl(F_SETFD)",
                fd: raw,
                source,
            }
        })?;
    }
    // SAFETY: fcntl(F_GETFD) proved `raw` is an open descriptor, and the
    // caller guarantees (crate preconditions) that it was inherited and is
    // not owned by anything else in this process, so we may take ownership.
    Ok(unsafe { OwnedFd::from_raw_fd(raw) })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::os::fd::IntoRawFd;
    use std::os::unix::net::UnixStream;
    use std::os::unix::process::CommandExt;
    use std::process::{Command, Stdio};

    const CHILD_ENV: &str = "EKABUILD_SYS_TEST_CHILD";
    const CHILD_OK: &str = "EKABUILD-SYS-CHILD-OK";

    #[test]
    fn parse_absent_or_foreign() {
        assert_eq!(parse_activation(None, Some("1"), None, 42).unwrap(), None);
        assert_eq!(
            parse_activation(Some("41"), Some("1"), None, 42).unwrap(),
            None
        );
        assert_eq!(parse_activation(Some("42"), None, None, 42).unwrap(), None);
    }

    #[test]
    fn parse_names() {
        let a = parse_activation(Some("42"), Some("2"), None, 42)
            .unwrap()
            .unwrap();
        assert_eq!(a.count, 2);
        assert_eq!(a.names, ["unknown", "unknown"]);
        let a = parse_activation(Some("42"), Some("2"), Some("api:fence"), 42)
            .unwrap()
            .unwrap();
        assert_eq!(a.names, ["api", "fence"]);
        assert!(matches!(
            parse_activation(Some("42"), Some("2"), Some("api"), 42),
            Err(Error::NameCountMismatch { names: 1, fds: 2 })
        ));
    }

    #[test]
    fn parse_invalid() {
        for (pid, fds) in [("x", "1"), ("0", "1"), ("-3", "1")] {
            assert!(matches!(
                parse_activation(Some(pid), Some(fds), None, 42),
                Err(Error::InvalidEnv {
                    var: "LISTEN_PID",
                    ..
                })
            ));
        }
        for fds in ["0", "-1", "x", "", "2147483647"] {
            assert!(matches!(
                parse_activation(Some("42"), Some(fds), None, 42),
                Err(Error::InvalidEnv {
                    var: "LISTEN_FDS",
                    ..
                })
            ));
        }
    }

    #[test]
    fn adopt_fd_roundtrip() {
        let (a, mut b) = UnixStream::pair().unwrap();
        let raw = a.into_raw_fd();
        let owned = adopt_fd(raw).unwrap();
        assert!(
            rustix::io::fcntl_getfd(&owned)
                .unwrap()
                .contains(FdFlags::CLOEXEC)
        );
        let mut a = UnixStream::from(owned);
        a.write_all(b"ping").unwrap();
        let mut buf = [0u8; 4];
        b.read_exact(&mut buf).unwrap();
        assert_eq!(&buf, b"ping");
    }

    #[test]
    fn adopt_fd_rejects_closed_and_std() {
        // An fd number far above anything a test process opens.
        assert!(matches!(
            adopt_fd(1_000_000),
            Err(Error::NotOpen { fd: 1_000_000, .. })
        ));
        for fd in [-1, 0, 1, 2] {
            assert!(matches!(adopt_fd(fd), Err(Error::StdStream(_))));
        }
    }

    #[test]
    fn into_unix_listener_rejects_stream() {
        let (a, _b) = UnixStream::pair().unwrap();
        assert!(matches!(
            into_unix_listener(OwnedFd::from(a)),
            Err(Error::NotUnixListener { .. })
        ));
    }

    /// Spawn this test binary running only `child_entry` in `mode`, with
    /// `fds` placed at 3, 4, … and `LISTEN_PID` set by a shell to its own pid
    /// (kept across `exec`), as systemd does after `fork`.
    fn run_child(
        mode: &str,
        listen_pid: Option<&str>,
        extra_env: &[(&str, &str)],
        fds: Vec<OwnedFd>,
    ) -> String {
        let exe = std::env::current_exe().unwrap();
        let script = match listen_pid {
            None => r#"LISTEN_PID=$$ exec "$0" "$@""#.to_owned(),
            Some(p) => format!(r#"LISTEN_PID={p} exec "$0" "$@""#),
        };
        let mut cmd = Command::new("/bin/sh");
        cmd.arg("-c")
            .arg(script)
            .arg(exe)
            .args([
                "--exact",
                "tests::child_entry",
                "--nocapture",
                "--test-threads=1",
            ])
            .env(CHILD_ENV, mode)
            .env("LISTEN_FDS", fds.len().to_string())
            .env_remove("LISTEN_FDNAMES")
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit());
        for (k, v) in extra_env {
            cmd.env(k, v);
        }
        let raws: Vec<RawFd> = fds.iter().map(AsRawFd::as_raw_fd).collect();
        // SAFETY: the closure runs between fork and exec, and only performs
        // async-signal-safe syscalls (fcntl/dup3 via rustix); it allocates
        // nothing. Target fds 3.. are claimed with ManuallyDrop so they are
        // never closed by the closure. Sources are first moved above every
        // target so that placing fd i cannot clobber a later source.
        unsafe {
            cmd.pre_exec(move || {
                let top = LISTEN_FDS_START + 64;
                let mut moved = [0 as RawFd; 8];
                for (i, &src) in raws.iter().enumerate() {
                    let b = BorrowedFd::borrow_raw(src);
                    let dup = rustix::io::fcntl_dupfd_cloexec(b, top)?;
                    moved[i] = dup.into_raw_fd();
                }
                for (i, &src) in moved.iter().take(raws.len()).enumerate() {
                    let target = LISTEN_FDS_START + i as RawFd;
                    let mut t = std::mem::ManuallyDrop::new(OwnedFd::from_raw_fd(target));
                    rustix::io::dup2(BorrowedFd::borrow_raw(src), &mut t)?;
                }
                Ok(())
            });
        }
        let out = cmd.output().unwrap();
        drop(fds);
        let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
        assert!(out.status.success(), "child {mode} failed: {stdout}");
        assert!(
            stdout.contains(CHILD_OK),
            "child {mode} did not run: {stdout}"
        );
        stdout
    }

    #[test]
    fn socket_activation_adopts_fds() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("sock");
        let listener = UnixListener::bind(&path).unwrap();
        let (ours, theirs) = UnixStream::pair().unwrap();
        run_child(
            "adopt",
            None,
            &[
                ("LISTEN_FDNAMES", "api:fence"),
                ("EKABUILD_SYS_TEST_PATH", path.to_str().unwrap()),
            ],
            vec![listener.into(), theirs.into()],
        );
        let mut ours = ours;
        let mut buf = String::new();
        ours.read_to_string(&mut buf).unwrap();
        assert_eq!(buf, "hello from fd 4");
    }

    #[test]
    fn socket_activation_ignores_other_pid() {
        let (_ours, theirs) = UnixStream::pair().unwrap();
        // pid 1 is never the test child.
        run_child("mismatch", Some("1"), &[], vec![theirs.into()]);
    }

    /// Body run inside the spawned child; a no-op in the normal test run.
    #[test]
    fn child_entry() {
        let Ok(mode) = std::env::var(CHILD_ENV) else {
            return;
        };
        match mode.as_str() {
            "adopt" => {
                let mut fds = listen_fds().unwrap();
                assert_eq!(fds.len(), 2);
                for var in LISTEN_ENV {
                    assert!(std::env::var_os(var).is_none(), "{var} still set");
                }
                let second = fds.pop().unwrap();
                let first = fds.pop().unwrap();
                assert_eq!(first.name, "api");
                assert_eq!(second.name, "fence");
                assert_eq!(first.fd.as_raw_fd(), 3);
                assert_eq!(second.fd.as_raw_fd(), 4);
                for f in [&first.fd, &second.fd] {
                    assert!(
                        rustix::io::fcntl_getfd(f)
                            .unwrap()
                            .contains(FdFlags::CLOEXEC)
                    );
                }
                let listener = first.into_unix_listener().unwrap();
                let want = std::env::var("EKABUILD_SYS_TEST_PATH").unwrap();
                let addr = listener.local_addr().unwrap();
                assert_eq!(addr.as_pathname().unwrap().to_str().unwrap(), want);
                let mut s = UnixStream::from(second.fd);
                s.write_all(b"hello from fd 4").unwrap();
                // A second call finds nothing: the environment was consumed.
                assert!(listen_fds().unwrap().is_empty());
            }
            "mismatch" => {
                assert!(listen_fds().unwrap().is_empty());
                for var in LISTEN_ENV {
                    assert!(std::env::var_os(var).is_none(), "{var} still set");
                }
                // fd 3 was not adopted (and so not closed): still open.
                // SAFETY: probe only; fd 3 was placed by the parent.
                let b = unsafe { BorrowedFd::borrow_raw(3) };
                assert!(rustix::io::fcntl_getfd(b).is_ok());
            }
            other => panic!("unknown child mode {other}"),
        }
        println!("{CHILD_OK}");
    }
}
