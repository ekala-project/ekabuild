//! The anchor user namespace of M7a's per-build subuids
//! (`docs/m7-design.md` §2.2, Decision 36).
//!
//! The anchor is a user namespace, owned by the daemon's uid `D`, whose
//! maps are upstream nswrapper's (`research/privilege-model.md` §1.2):
//! `0 → D` (one id) and the subordinate range `[B, B + N) → [B, B + N)`,
//! for uids and gids alike. It is made **once**: the helper's
//! `--userns-anchor` child `unshare`s a user namespace, another process runs
//! the setuid `newuidmap`/`newgidmap` on it ([`create_anchor`]), and an
//! nsfs fd to it (`/proc/<pid>/ns/user`) keeps it alive after the child
//! exits. Per build, the helper `setns`es into it (no privilege needed: `D`
//! owns it) and is root over the range there, so it can map a nested
//! namespace onto one slot of the range and `chown` to and from the slot.
//!
//! Decision 36: `newuidmap` runs in a small sibling systemd unit without
//! `NoNewPrivileges` (the helper's `--userns-serve` mode, [`serve_anchor`]),
//! which hands the fd to ekabuildd over a unix socket ([`receive_anchor`]);
//! the daemon keeps `NoNewPrivileges` and puts the fd in systemd's fd store
//! under [`FD_NAME`], so restarts need neither. A rootless or test daemon
//! may run `newuidmap` itself ([`create_anchor`]) when it has no NNP.

use std::io::{BufRead, BufReader, IoSlice, IoSliceMut, Read, Write};
use std::mem::MaybeUninit;
use std::os::fd::{AsFd, OwnedFd};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

use rustix::net::{
    RecvAncillaryBuffer, RecvAncillaryMessage, RecvFlags, SendAncillaryBuffer,
    SendAncillaryMessage, SendFlags,
};
use serde::{Deserialize, Serialize};

/// The helper argument that creates an anchor namespace and waits for its
/// maps (`ekabuild-sandbox --userns-anchor`).
pub const ANCHOR_ARG: &str = "--userns-anchor";
/// `ekabuild-sandbox --userns-check <fd>`: `setns` into the inherited
/// namespace fd and print its maps as JSON ([`AnchorView`]).
pub const CHECK_ARG: &str = "--userns-check";
/// `ekabuild-sandbox --userns-serve <socket> <uid-base>:<count>
/// <gid-base>:<count>`: the sibling unit (Decision 36). Creates the anchor
/// with `newuidmap`/`newgidmap` and hands its fd to every connection from
/// the same uid on `<socket>`.
pub const SERVE_ARG: &str = "--userns-serve";
/// `ekabuild-sandbox --userns-chown <fd> <uid>:<gid>:<count> <path>...`:
/// `setns` into the inherited anchor and hand every entry of the trees
/// owned by ids in `[uid, uid + count)` (or `[gid, gid + count)`) back to
/// the daemon, as a build's own hand-back does ([`reclaim`]). For trees a
/// build left behind when its helper was killed (concern 182).
pub const CHOWN_ARG: &str = "--userns-chown";
/// The `FDNAME=` of the anchor fd in systemd's fd store.
pub const FD_NAME: &str = "ekabuild-userns";
/// What the anchor child writes once it is in its new namespace.
pub const ANCHOR_READY: &[u8] = b"ready\n";

/// One line of `/proc/<pid>/uid_map`: `inner outer count`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Extent {
    pub inner: u32,
    pub outer: u32,
    pub count: u32,
}

/// A subordinate id range `[base, base + count)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdRange {
    pub base: u32,
    pub count: u32,
}

impl IdRange {
    /// `BASE:COUNT`, as in `/etc/subuid`.
    pub fn parse(s: &str) -> Result<Self, String> {
        let (b, n) = s
            .split_once(':')
            .ok_or_else(|| format!("invalid id range {s:?}: expected BASE:COUNT"))?;
        let base = b
            .trim()
            .parse()
            .map_err(|_| format!("invalid id range base {b:?}"))?;
        let count = n
            .trim()
            .parse()
            .map_err(|_| format!("invalid id range count {n:?}"))?;
        Ok(Self { base, count })
    }

    /// One past the last id, if it does not wrap.
    pub fn end(&self) -> Option<u32> {
        self.base.checked_add(self.count)
    }

    pub fn contains(&self, id: u32) -> bool {
        id >= self.base && id - self.base < self.count
    }
}

impl std::fmt::Display for IdRange {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}:{}", self.base, self.count)
    }
}

/// The maps of an anchor namespace for the daemon ids `(uid, gid)` and the
/// subordinate ranges.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnchorMaps {
    pub uid: Vec<Extent>,
    pub gid: Vec<Extent>,
}

impl AnchorMaps {
    /// nswrapper's maps: `0 → own` and the range onto itself.
    pub fn new(uid: u32, gid: u32, uids: IdRange, gids: IdRange) -> Self {
        let map = |own: u32, r: IdRange| {
            vec![
                Extent {
                    inner: 0,
                    outer: own,
                    count: 1,
                },
                Extent {
                    inner: r.base,
                    outer: r.base,
                    count: r.count,
                },
            ]
        };
        Self {
            uid: map(uid, uids),
            gid: map(gid, gids),
        }
    }

    /// `newuidmap`'s arguments after the pid (`inner outer count …`).
    fn args(extents: &[Extent]) -> Vec<String> {
        extents
            .iter()
            .flat_map(|e| [e.inner, e.outer, e.count])
            .map(|n| n.to_string())
            .collect()
    }
}

/// Parse `/proc/<pid>/{uid,gid}_map`.
pub fn parse_map(text: &str) -> Result<Vec<Extent>, String> {
    let mut out = Vec::new();
    for line in text.lines().filter(|l| !l.trim().is_empty()) {
        let n: Vec<u32> = line
            .split_ascii_whitespace()
            .map(str::parse)
            .collect::<Result<_, _>>()
            .map_err(|_| format!("invalid id map line {line:?}"))?;
        let [inner, outer, count] = n[..] else {
            return Err(format!("invalid id map line {line:?}"));
        };
        out.push(Extent {
            inner,
            outer,
            count,
        });
    }
    out.sort();
    Ok(out)
}

/// What `--userns-check` sees inside a namespace.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnchorView {
    pub uid_map: Vec<Extent>,
    pub gid_map: Vec<Extent>,
    /// `/proc/self/setgroups`: must be `allow`, so builds can drop the
    /// daemon's supplementary groups.
    pub setgroups: String,
    /// Our uid there (0 in an anchor).
    pub uid: u32,
}

/// An executable named `name` on `PATH`, else in the usual setuid-wrapper
/// locations (`/run/wrappers/bin` on NixOS, `/usr/bin`, `/bin`).
pub fn find_tool(name: &str) -> Option<PathBuf> {
    let path = std::env::var_os("PATH").unwrap_or_default();
    std::env::split_paths(&path)
        .chain(["/run/wrappers/bin", "/usr/bin", "/bin", "/usr/sbin"].map(PathBuf::from))
        .map(|d| d.join(name))
        .find(|p| p.is_file())
}

/// Whether this process has `NoNewPrivs` set: a setuid `newuidmap` it
/// runs would not gain privilege.
pub fn no_new_privs() -> bool {
    rustix::thread::no_new_privs().unwrap_or(false)
}

/// Create an anchor namespace with `maps` by running `newuidmap` and
/// `newgidmap` (setuid; this process must not have `NoNewPrivs`) on a
/// `helper --userns-anchor` child, and return an fd to it.
pub fn create_anchor(
    helper: &Path,
    maps: &AnchorMaps,
    newuidmap: &Path,
    newgidmap: &Path,
) -> Result<OwnedFd, String> {
    if no_new_privs() {
        return Err(format!(
            "cannot run the setuid '{}' with NoNewPrivileges set; run the anchor in a \
             separate unit (build-userns-socket) instead",
            newuidmap.display()
        ));
    }
    let mut child = Command::new(helper)
        .arg(ANCHOR_ARG)
        .env_clear()
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("spawning '{} {ANCHOR_ARG}': {e}", helper.display()))?;
    let result = (|| {
        let mut ready = [0u8; ANCHOR_READY.len()];
        let stdout = child.stdout.as_mut().ok_or("no stdout")?;
        stdout
            .read_exact(&mut ready)
            .map_err(|e| format!("waiting for the anchor namespace: {e}"))?;
        if ready != ANCHOR_READY {
            return Err("the anchor helper did not start".to_owned());
        }
        let pid = child.id().to_string();
        for (tool, extents) in [(newuidmap, &maps.uid), (newgidmap, &maps.gid)] {
            let out = Command::new(tool)
                .arg(&pid)
                .args(AnchorMaps::args(extents))
                .stdin(Stdio::null())
                .output()
                .map_err(|e| format!("running '{}': {e}", tool.display()))?;
            if !out.status.success() {
                return Err(format!(
                    "'{} {pid} {}' failed ({}): {}",
                    tool.display(),
                    AnchorMaps::args(extents).join(" "),
                    out.status,
                    String::from_utf8_lossy(&out.stderr).trim()
                ));
            }
        }
        // The child is alive (blocked on stdin), so the pid is still its.
        std::fs::File::open(format!("/proc/{pid}/ns/user"))
            .map(OwnedFd::from)
            .map_err(|e| format!("opening /proc/{pid}/ns/user: {e}"))
    })();
    drop(child.stdin.take());
    let status = child.wait();
    match (result, status) {
        (Ok(fd), Ok(st)) if st.success() => Ok(fd),
        (Ok(_), st) => Err(format!("the anchor helper failed: {st:?}")),
        (Err(e), _) => {
            let mut err = String::new();
            if let Some(mut s) = child.stderr.take() {
                let _ = s.read_to_string(&mut err);
            }
            let err = err.trim().trim_start_matches('\u{1}');
            if err.is_empty() {
                Err(e)
            } else {
                Err(format!("{e} ({err})"))
            }
        }
    }
}

/// Look into the namespace `fd` with `helper --userns-check`.
pub fn inspect_anchor(helper: &Path, fd: &Arc<OwnedFd>) -> Result<AnchorView, String> {
    let mut cmd = Command::new(helper);
    let raw = ekabuild_sys::sandbox::keep_fd_on_exec(&mut cmd, Arc::clone(fd));
    let out = cmd
        .arg(CHECK_ARG)
        .arg(raw.to_string())
        .env_clear()
        .stdin(Stdio::null())
        .output()
        .map_err(|e| format!("spawning '{} {CHECK_ARG}': {e}", helper.display()))?;
    if !out.status.success() {
        return Err(format!(
            "cannot enter the build user namespace: {}",
            String::from_utf8_lossy(&out.stderr)
                .trim()
                .trim_start_matches('\u{1}')
        ));
    }
    serde_json::from_slice(&out.stdout).map_err(|e| format!("parsing the namespace check: {e}"))
}

/// Hand the trees `paths` back from the ids `[uid, uid + count)` and
/// `[gid, gid + count)` to the daemon (`helper --userns-chown`), so it can
/// delete or keep them. Missing paths are skipped.
pub fn reclaim(
    helper: &Path,
    fd: &Arc<OwnedFd>,
    uid: u32,
    gid: u32,
    count: u32,
    paths: &[&Path],
) -> Result<(), String> {
    let mut cmd = Command::new(helper);
    let raw = ekabuild_sys::sandbox::keep_fd_on_exec(&mut cmd, Arc::clone(fd));
    let out = cmd
        .arg(CHOWN_ARG)
        .arg(raw.to_string())
        .arg(format!("{uid}:{gid}:{count}"))
        .args(paths)
        .env_clear()
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .output()
        .map_err(|e| format!("spawning '{} {CHOWN_ARG}': {e}", helper.display()))?;
    if out.status.success() {
        Ok(())
    } else {
        Err(format!(
            "handing files back from the build uids: {}",
            String::from_utf8_lossy(&out.stderr)
                .trim()
                .trim_start_matches('\u{1}')
        ))
    }
}

/// Check that `fd` is an anchor with exactly `maps` that this uid can enter
/// as root, with `setgroups` allowed.
pub fn check_anchor(helper: &Path, fd: &Arc<OwnedFd>, maps: &AnchorMaps) -> Result<(), String> {
    let view = inspect_anchor(helper, fd)?;
    let mut want_uid = maps.uid.clone();
    let mut want_gid = maps.gid.clone();
    want_uid.sort();
    want_gid.sort();
    let show = |e: &[Extent]| {
        e.iter()
            .map(|e| format!("{} {} {}", e.inner, e.outer, e.count))
            .collect::<Vec<_>>()
            .join(", ")
    };
    if view.uid_map != want_uid || view.gid_map != want_gid {
        return Err(format!(
            "the build user namespace has uid map [{}] and gid map [{}], expected [{}] and [{}]",
            show(&view.uid_map),
            show(&view.gid_map),
            show(&want_uid),
            show(&want_gid)
        ));
    }
    if view.uid != 0 {
        return Err(format!(
            "this daemon is uid {} in the build user namespace, not 0",
            view.uid
        ));
    }
    if view.setgroups.trim() != "allow" {
        return Err("the build user namespace denies setgroups".to_owned());
    }
    Ok(())
}

/// Receive the anchor fd from the sibling unit listening on `socket`,
/// retrying for up to `wait` while it is not there yet.
pub fn receive_anchor(socket: &Path, wait: Duration) -> Result<OwnedFd, String> {
    let t0 = Instant::now();
    let stream = loop {
        match UnixStream::connect(socket) {
            Ok(s) => break s,
            Err(e) if t0.elapsed() < wait => {
                let _ = e;
                std::thread::sleep(Duration::from_millis(100));
            }
            Err(e) => return Err(format!("connecting to '{}': {e}", socket.display())),
        }
    };
    let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
    let mut space = [MaybeUninit::<u8>::uninit(); rustix::cmsg_space!(ScmRights(1))];
    let mut control = RecvAncillaryBuffer::new(&mut space);
    let mut buf = [0u8; 64];
    let msg = rustix::net::recvmsg(
        &stream,
        &mut [IoSliceMut::new(&mut buf)],
        &mut control,
        RecvFlags::CMSG_CLOEXEC,
    )
    .map_err(|e| format!("receiving from '{}': {e}", socket.display()))?;
    let mut fd = None;
    for m in control.drain() {
        if let RecvAncillaryMessage::ScmRights(fds) = m {
            for f in fds {
                fd.get_or_insert(f);
            }
        }
    }
    let _ = msg;
    fd.ok_or_else(|| format!("'{}' sent no namespace fd", socket.display()))
}

/// Serve `fd` on `listener` forever: each connection from this process's
/// own uid gets one message with the fd; others are closed. (Anyone else
/// could not `setns` into it anyway: that needs `CAP_SYS_ADMIN` over the
/// namespace, which only its owner has.)
pub fn serve_anchor(listener: &UnixListener, fd: &OwnedFd) -> std::io::Result<()> {
    let me = rustix::process::geteuid();
    for conn in listener.incoming() {
        let Ok(conn) = conn else { continue };
        match rustix::net::sockopt::socket_peercred(&conn) {
            Ok(c) if c.uid == me => {}
            _ => continue,
        }
        let fds = [fd.as_fd()];
        let mut space = [MaybeUninit::<u8>::uninit(); rustix::cmsg_space!(ScmRights(1))];
        let mut control = SendAncillaryBuffer::new(&mut space);
        if !control.push(SendAncillaryMessage::ScmRights(&fds)) {
            continue;
        }
        let _ = rustix::net::sendmsg(
            &conn,
            &[IoSlice::new(b"userns\n")],
            &mut control,
            SendFlags::NOSIGNAL,
        );
    }
    Ok(())
}

/// Read one line (for the helper's own protocols).
pub(crate) fn read_line(r: impl Read) -> std::io::Result<Vec<u8>> {
    let mut line = Vec::new();
    BufReader::new(r.take(4096)).read_until(b'\n', &mut line)?;
    Ok(line)
}

/// Write all of `data` and flush.
pub(crate) fn write_flush(mut w: impl Write, data: &[u8]) -> std::io::Result<()> {
    w.write_all(data)?;
    w.flush()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn maps_and_ranges() {
        let r = IdRange::parse("100000:65536").unwrap();
        assert_eq!(
            r,
            IdRange {
                base: 100_000,
                count: 65536
            }
        );
        assert_eq!(r.to_string(), "100000:65536");
        assert!(r.contains(100_000) && r.contains(165_535) && !r.contains(165_536));
        assert!(IdRange::parse("1").is_err());
        assert!(IdRange::parse("a:1").is_err());
        assert_eq!(
            IdRange {
                base: u32::MAX,
                count: 2
            }
            .end(),
            None
        );
        let m = AnchorMaps::new(1000, 100, r, r);
        assert_eq!(
            AnchorMaps::args(&m.uid),
            ["0", "1000", "1", "100000", "100000", "65536"]
        );
        let parsed =
            parse_map("    100000     100000      65536\n         0       1000          1\n")
                .unwrap();
        assert_eq!(parsed, m.uid);
        assert!(parse_map("1 2\n").is_err());
        assert!(parse_map("1 2 x\n").is_err());
    }
}
