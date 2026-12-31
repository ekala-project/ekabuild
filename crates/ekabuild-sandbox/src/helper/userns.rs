//! M7a per-build subuids, helper side (`docs/m7-design.md` §2.2): the
//! `--userns-anchor`, `--userns-hold`, `--userns-check` and
//! `--userns-serve` modes, and the
//! steps stage 1 and stage 2 take with [`SandboxSpec::userns_fd`].
//!
//! Per build:
//!
//! 1. stage 1 adopts the inherited anchor fd and, before anything else,
//!    opens the [`IdMap::hand_back`] trees (so their walk later sees the
//!    host's mount tree, not the sandbox's binds);
//! 2. it `setns`es into the anchor, where it is root over the subordinate
//!    range, drops the daemon's supplementary groups and gives the build
//!    its directories ([`IdMap::give`], [`IdMap::give_group`]) and the PTY;
//! 3. it creates the mount, PID, IPC, UTS (and network, cgroup)
//!    namespaces **without** a new user namespace (they belong to the
//!    anchor), sets up the mounts as root there and spawns stage 2;
//! 4. stage 2 pivots into the chroot, then `unshare(CLONE_NEWUSER)`s and
//!    waits; stage 1 writes the nested maps (`1000 → slot`, or `0..65536 →
//!    slot` for `uid-range`) from the anchor, which only a process with
//!    `CAP_SETUID` there can do ([`map_child`]); stage 2 then becomes the
//!    build user and continues as before. No setuid binary runs per build;
//! 5. after the builder and every process it left are gone, stage 1
//!    `lchown`s every slot-owned entry of the hand-back trees to 0 (the
//!    daemon) ([`hand_back`]).

use std::ffi::OsString;
use std::fs::File;
use std::io::Write;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::path::{Path, PathBuf};

use ekabuild_sys::sandbox::UnshareFlags;
use rustix::fs::{AtFlags, Dir, FileType, Mode, OFlags};
use rustix::process::{Gid, Uid};
use rustix::thread::LinkNameSpaceType;

use crate::userns::{
    ANCHOR_HOLD, ANCHOR_READY, AnchorMaps, AnchorView, HELD, IdRange, find_tool, parse_map,
    read_line, write_flush,
};
use crate::{IdMap, SandboxSpec};

/// What stage 2 writes on its status pipe after `unshare(CLONE_NEWUSER)`.
pub(super) const USERNS_REQUEST: &[u8] = b"userns\n";
/// What stage 1 answers on stage 2's stdin once the maps are written.
pub(super) const USERNS_MAPPED: &[u8] = b"mapped\n";

fn fail(msg: &str) -> ! {
    super::setup_failure_message(msg);
    std::process::exit(crate::EXIT_SETUP_FAILED)
}

/// `--userns-anchor [SOCKET IDLE-SECS]`: a new user namespace that waits
/// for its maps. Exits when stdin closes; with a socket, a [`ANCHOR_HOLD`]
/// line first starts a holder in the namespace (`--userns-hold`), whose
/// answer is relayed on stdout.
pub(super) fn run_anchor(args: &[OsString]) -> ! {
    let hold = match args {
        [] => None,
        [socket, idle] => Some((socket, idle)),
        _ => fail(&format!(
            "usage: ekabuild-sandbox {} [SOCKET IDLE-SECS]",
            crate::userns::ANCHOR_ARG
        )),
    };
    if let Err(e) = ekabuild_sys::sandbox::unshare(UnshareFlags::NEWUSER) {
        fail(&format!(
            "cannot create a user namespace: {e}{}",
            crate::probe::userns_hint()
        ));
    }
    if write_flush(std::io::stdout(), ANCHOR_READY).is_err() {
        std::process::exit(1)
    }
    if let Some((socket, idle)) = hold
        && read_line(std::io::stdin()).is_ok_and(|l| l == ANCHOR_HOLD)
    {
        let answer = spawn_holder(socket, idle).unwrap_or_else(|e| {
            let mut l = format!("error: {e}").into_bytes();
            l.retain(|&b| b != b'\n');
            l.push(b'\n');
            l
        });
        let _ = write_flush(std::io::stdout(), &answer);
    }
    let _ = std::io::copy(&mut std::io::stdin(), &mut std::io::sink());
    std::process::exit(0)
}

/// Start `--userns-hold` (inherits this namespace), detached into its own
/// process group with no stdio of ours; its first line.
fn spawn_holder(socket: &OsString, idle: &OsString) -> Result<Vec<u8>, String> {
    use std::os::unix::process::CommandExt;
    let me = std::env::current_exe().map_err(|e| format!("finding this binary: {e}"))?;
    let mut child = std::process::Command::new(me)
        .arg(crate::userns::HOLD_ARG)
        .arg(socket)
        .arg(idle)
        .env_clear()
        .current_dir("/")
        .process_group(0)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .spawn()
        .map_err(|e| format!("spawning the holder: {e}"))?;
    let out = child.stdout.take().ok_or("no stdout")?;
    let line = read_line(out).map_err(|e| format!("waiting for the holder: {e}"))?;
    if line.is_empty() {
        // It exited (its stderr is closed): reap it.
        let _ = child.wait();
        return Err("the holder exited".into());
    }
    Ok(line)
}

/// `--userns-hold <socket> <idle-secs>`, run inside the anchor namespace:
/// serve the namespace's fd on `<socket>` to the same uid
/// (`crate::userns::adopt_held`) until `<idle-secs>` pass without a
/// connection, then remove the socket (if still ours) and exit. Writes
/// [`HELD`] on stdout once it listens, or exits with an error message.
pub(super) fn run_hold(args: &[OsString]) -> ! {
    use std::os::unix::fs::MetadataExt;
    use std::os::unix::net::{UnixListener, UnixStream};
    let r = (|| {
        let [socket, idle] = args else {
            return Err(format!(
                "usage: ekabuild-sandbox {} SOCKET IDLE-SECS",
                crate::userns::HOLD_ARG
            ));
        };
        let socket = PathBuf::from(socket);
        let idle: u64 = idle
            .to_str()
            .and_then(|s| s.parse().ok())
            .filter(|&n| n > 0)
            .ok_or_else(|| format!("invalid idle time {idle:?}"))?;
        let fd: OwnedFd = File::open("/proc/self/ns/user")
            .map_err(|e| format!("opening /proc/self/ns/user: {e}"))?
            .into();
        let listener = match UnixListener::bind(&socket) {
            Ok(l) => l,
            Err(e) if e.kind() == std::io::ErrorKind::AddrInUse => {
                if UnixStream::connect(&socket).is_ok() {
                    return Err(format!("'{}' is served already", socket.display()));
                }
                // A holder that died without removing it.
                let _ = std::fs::remove_file(&socket);
                UnixListener::bind(&socket)
                    .map_err(|e| format!("binding '{}': {e}", socket.display()))?
            }
            Err(e) => return Err(format!("binding '{}': {e}", socket.display())),
        };
        std::fs::set_permissions(&socket, std::os::unix::fs::PermissionsExt::from_mode(0o600))
            .map_err(|e| format!("chmod '{}': {e}", socket.display()))?;
        let ours = std::fs::symlink_metadata(&socket)
            .map(|m| (m.dev(), m.ino()))
            .map_err(|e| format!("'{}': {e}", socket.display()))?;
        if write_flush(std::io::stdout(), HELD).is_err() {
            return Err("the anchor helper is gone".into());
        }
        let timeout = rustix::event::Timespec {
            tv_sec: i64::try_from(idle).unwrap_or(i64::MAX),
            tv_nsec: 0,
        };
        loop {
            let mut fds = [rustix::event::PollFd::new(
                &listener,
                rustix::event::PollFlags::IN,
            )];
            match rustix::event::poll(&mut fds, Some(&timeout)) {
                Ok(0) => break,
                Ok(_) => {
                    if let Ok((conn, _)) = listener.accept() {
                        crate::userns::serve_one(&conn, &fd);
                    }
                }
                Err(rustix::io::Errno::INTR) => {}
                Err(e) => return Err(format!("waiting on '{}': {e}", socket.display())),
            }
        }
        // Idle: leave, removing the socket unless another holder took it.
        if std::fs::symlink_metadata(&socket).is_ok_and(|m| (m.dev(), m.ino()) == ours) {
            let _ = std::fs::remove_file(&socket);
        }
        Ok(())
    })();
    match r {
        Ok(()) => std::process::exit(0),
        Err(e) => {
            // The anchor helper relays this line (stderr is closed).
            let _ = write_flush(std::io::stdout(), format!("error: {e}\n").as_bytes());
            fail(&e)
        }
    }
}

/// The first message on stdin if it is a socket, with the fds it carries
/// (`SCM_RIGHTS`): the anchor ([`SandboxSpec::userns_fd_passed`]), then the
/// build slot's lock (concern 239), which the caller keeps open until the
/// helper exits; nothing on a pipe.
pub(super) fn recv_first(stdin: BorrowedFd<'_>) -> Result<(Vec<u8>, Vec<OwnedFd>), String> {
    use rustix::net::{RecvAncillaryBuffer, RecvAncillaryMessage, RecvFlags};
    let mut buf = vec![0u8; 64 * 1024];
    let mut space = [std::mem::MaybeUninit::<u8>::uninit(); rustix::cmsg_space!(ScmRights(2))];
    let mut control = RecvAncillaryBuffer::new(&mut space);
    let msg = loop {
        match rustix::net::recvmsg(
            stdin,
            &mut [std::io::IoSliceMut::new(&mut buf)],
            &mut control,
            RecvFlags::CMSG_CLOEXEC,
        ) {
            Ok(msg) => break msg,
            Err(rustix::io::Errno::INTR) => {}
            Err(rustix::io::Errno::NOTSOCK) => return Ok((Vec::new(), Vec::new())),
            Err(e) => return Err(format!("reading the sandbox spec: {e}")),
        }
    };
    buf.truncate(msg.bytes);
    let mut fds = Vec::new();
    for m in control.drain() {
        if let RecvAncillaryMessage::ScmRights(got) = m {
            fds.extend(got);
        }
    }
    Ok((buf, fds))
}

/// Adopt the inherited namespace fd `arg` (a number).
fn adopt(arg: &std::ffi::OsStr) -> Result<OwnedFd, String> {
    let fd: i32 = arg
        .to_str()
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| format!("invalid fd {arg:?}"))?;
    ekabuild_sys::adopt_fd(fd).map_err(|e| format!("the build user namespace fd: {e}"))
}

/// `setns` into the user namespace `fd`.
fn enter(fd: &OwnedFd) -> Result<(), String> {
    rustix::thread::move_into_link_name_space(fd.as_fd(), Some(LinkNameSpaceType::User))
        .map_err(|e| format!("cannot enter the build user namespace (setns): {e}"))
}

/// `--userns-check <fd>`: print what the namespace looks like from inside.
pub(super) fn run_check(arg: &std::ffi::OsStr) -> ! {
    let r = (|| {
        let fd = adopt(arg)?;
        enter(&fd)?;
        let read = |f: &str| {
            std::fs::read_to_string(format!("/proc/self/{f}"))
                .map_err(|e| format!("reading /proc/self/{f}: {e}"))
        };
        Ok::<_, String>(AnchorView {
            uid_map: parse_map(&read("uid_map")?)?,
            gid_map: parse_map(&read("gid_map")?)?,
            setgroups: read("setgroups")?.trim().to_owned(),
            uid: rustix::process::getuid().as_raw(),
        })
    })();
    match r {
        Ok(view) => {
            let mut json = serde_json::to_vec(&view).unwrap_or_default();
            json.push(b'\n');
            let _ = write_flush(std::io::stdout(), &json);
            std::process::exit(0)
        }
        Err(e) => fail(&e),
    }
}

/// `--userns-serve <socket> <uid-base>:<count> <gid-base>:<count>`: the
/// sibling unit of Decision 36.
pub(super) fn run_serve(args: &[OsString]) -> ! {
    let r = (|| {
        let [socket, uids, gids] = args else {
            return Err(format!(
                "usage: ekabuild-sandbox {} SOCKET UIDBASE:COUNT GIDBASE:COUNT",
                crate::userns::SERVE_ARG
            ));
        };
        let socket = PathBuf::from(socket);
        let range = |s: &OsString| IdRange::parse(&s.to_string_lossy());
        let maps = AnchorMaps::new(
            rustix::process::getuid().as_raw(),
            rustix::process::getgid().as_raw(),
            range(uids)?,
            range(gids)?,
        );
        let tool = |n: &str| find_tool(n).ok_or_else(|| format!("'{n}' not found"));
        let me = std::env::current_exe().map_err(|e| format!("finding this binary: {e}"))?;
        let fd =
            crate::userns::create_anchor(&me, &maps, &tool("newuidmap")?, &tool("newgidmap")?)?;
        let _ = std::fs::remove_file(&socket);
        let listener = std::os::unix::net::UnixListener::bind(&socket)
            .map_err(|e| format!("binding '{}': {e}", socket.display()))?;
        std::fs::set_permissions(&socket, std::os::unix::fs::PermissionsExt::from_mode(0o600))
            .map_err(|e| format!("chmod '{}': {e}", socket.display()))?;
        let _ = ekabuild_sys::notify::notify_with_fds("READY=1\n", &[]);
        // Serve from inside the namespace, so a daemon can check what it
        // receives by reading this process's maps
        // (`crate::userns::verify_in`) instead of entering it.
        enter(&fd)?;
        eprintln!(
            "serving the build user namespace ({}) on {}",
            maps.uid
                .iter()
                .map(|e| format!("{} {} {}", e.inner, e.outer, e.count))
                .collect::<Vec<_>>()
                .join(", "),
            socket.display()
        );
        crate::userns::serve_anchor(&listener, &fd)
            .map_err(|e| format!("serving '{}': {e}", socket.display()))
    })();
    match r {
        Ok(()) => std::process::exit(0),
        Err(e) => fail(&e),
    }
}

/// `--userns-chown <fd> <uid>:<gid>:<count> <path>...`: hand trees a
/// killed build left behind back to the daemon (concern 182).
pub(super) fn run_chown(args: &[OsString]) -> ! {
    let r = (|| {
        let [fd, ids, paths @ ..] = args else {
            return Err(format!(
                "usage: ekabuild-sandbox {} FD UID:GID:COUNT PATH...",
                crate::userns::CHOWN_ARG
            ));
        };
        let ids: Vec<u32> = ids
            .to_str()
            .unwrap_or_default()
            .split(':')
            .map(str::parse)
            .collect::<Result<_, _>>()
            .map_err(|_| format!("invalid ids {ids:?}"))?;
        let [uid, gid, count] = ids[..] else {
            return Err(format!("invalid ids {ids:?}"));
        };
        if uid == 0 || gid == 0 {
            return Err("refusing to hand back ids from 0".into());
        }
        let anchor = adopt(fd)?;
        let map = IdMap {
            uid,
            gid,
            count,
            give: Vec::new(),
            give_group: Vec::new(),
            hand_back: paths.iter().map(PathBuf::from).collect(),
        };
        // Entered first: the slot may have made the trees unreadable to
        // the daemon. The mount namespace stays the host's.
        enter(&anchor)?;
        if !rustix::process::getuid().is_root() {
            return Err("this daemon is not root in the build user namespace".into());
        }
        let mut trees = Vec::new();
        for p in &map.hand_back {
            match open_dir(rustix::fs::CWD, p) {
                Ok(fd) => trees.push((p.clone(), fd)),
                Err(rustix::io::Errno::NOENT) => {}
                Err(e) => return Err(format!("opening {}: {e}", p.display())),
            }
        }
        let slot = Slot { anchor, map, trees };
        slot.hand_back()
    })();
    match r {
        Ok(()) => std::process::exit(0),
        Err(e) => fail(&e),
    }
}

/// Stage 1's userns state for one build.
pub(super) struct Slot {
    anchor: OwnedFd,
    pub(super) map: IdMap,
    /// The hand-back trees, opened in the host's mount namespace.
    trees: Vec<(PathBuf, OwnedFd)>,
}

impl Slot {
    /// Step 1: adopt the anchor fd and open the hand-back trees. Must run
    /// before the mount namespace is unshared.
    /// `passed`: an fd that came with the spec over stdin
    /// ([`SandboxSpec::userns_fd_passed`]).
    /// `build_dir`: hand-back trees in it are opened through it
    /// (concern 290).
    pub(super) fn open(
        spec: &SandboxSpec,
        passed: Option<OwnedFd>,
        build_dir: Option<&super::builddir::BuildDir>,
    ) -> Result<Option<Self>, String> {
        let Some(map) = &spec.id_map else {
            return Ok(None);
        };
        let anchor = match (spec.userns_fd, spec.userns_fd_passed, passed) {
            (Some(fd), false, _) => ekabuild_sys::adopt_fd(fd)
                .map_err(|e| format!("the build user namespace fd: {e}"))?,
            (None, true, Some(fd)) => fd,
            (None, true, None) => {
                return Err("the build user namespace fd did not come with the spec".into());
            }
            _ => return Ok(None),
        };
        let mut trees = Vec::new();
        for p in &map.hand_back {
            let opened = build_dir
                .and_then(|b| b.open_dir(p))
                .unwrap_or_else(|| open_dir(rustix::fs::CWD, p));
            match opened {
                Ok(fd) => trees.push((p.clone(), fd)),
                // Created later (by the builder) or never: nothing to hand back.
                Err(rustix::io::Errno::NOENT) => {}
                Err(e) => return Err(format!("opening {}: {e}", p.display())),
            }
        }
        Ok(Some(Self {
            anchor,
            map: map.clone(),
            trees,
        }))
    }

    /// Step 2: enter the anchor as root, drop supplementary groups, give
    /// the build its directories and the PTY on stderr. Paths in
    /// `build_dir` are reached through it, without following symlinks
    /// (concern 290); the others (the chroot's, in the store) by path.
    pub(super) fn enter(
        &self,
        build_dir: Option<&super::builddir::BuildDir>,
    ) -> Result<(), String> {
        enter(&self.anchor)?;
        if !rustix::process::getuid().is_root() {
            return Err("this daemon is not root in the build user namespace".into());
        }
        // The builder must not keep the daemon's groups (`setgroups` is
        // allowed in the anchor, which `newgidmap` mapped).
        rustix::thread::set_thread_groups(&[])
            .map_err(|e| format!("dropping supplementary groups: {e}"))?;
        let m = &self.map;
        let (uid, gid) = (Uid::from_raw(m.uid), Gid::from_raw(m.gid));
        let chown = |p: &Path, uid: Option<Uid>, gid: Option<Gid>| {
            build_dir
                .and_then(|b| b.chown(p, uid, gid))
                .unwrap_or_else(|| rustix::fs::chown(p, uid, gid))
        };
        for p in &m.give {
            chown(p, Some(uid), Some(gid))
                .map_err(|e| format!("changing ownership of {}: {e}", p.display()))?;
        }
        for p in &m.give_group {
            chown(p, None, Some(gid))
                .map_err(|e| format!("changing the group of {}: {e}", p.display()))?;
        }
        // The log PTY's slave (or pipe), so the builder can reopen
        // `/dev/stderr` (upstream chowns the slave to the build user). Never
        // a regular file or directory of the daemon's.
        let stderr = std::io::stderr();
        let is_stream = rustix::fs::fstat(stderr.as_fd()).is_ok_and(|st| {
            matches!(
                FileType::from_raw_mode(st.st_mode),
                FileType::CharacterDevice | FileType::Fifo
            )
        });
        if is_stream {
            let _ = rustix::fs::fchown(stderr.as_fd(), Some(uid), None);
        }
        Ok(())
    }

    /// Step 5: hand every slot-owned entry of the trees back to the daemon.
    pub(super) fn hand_back(&self) -> Result<(), String> {
        let mut errors = Vec::new();
        for (path, fd) in &self.trees {
            if let Err(e) = hand_back(fd.as_fd(), path, &self.map, 0) {
                errors.push(e);
            }
        }
        if errors.is_empty() {
            Ok(())
        } else {
            Err(errors.join("; "))
        }
    }
}

fn open_dir<P: rustix::path::Arg>(at: impl AsFd, p: P) -> rustix::io::Result<OwnedFd> {
    rustix::fs::openat(
        at,
        p,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
}

/// Deeper than any sane output; a guard against fd exhaustion.
const MAX_DEPTH: usize = 512;

/// `lchown` the directory `dir` and everything below it that belongs to
/// the slot to 0:0 (the daemon in the anchor namespace). Never follows
/// symlinks: directories are opened `O_NOFOLLOW` relative to their parent.
fn hand_back(dir: BorrowedFd<'_>, shown: &Path, map: &IdMap, depth: usize) -> Result<(), String> {
    if depth > MAX_DEPTH {
        return Err(format!("{} is nested too deeply", shown.display()));
    }
    let err = |what: &str, p: &Path, e: rustix::io::Errno| format!("{what} {}: {e}", p.display());
    if depth == 0 {
        let st = rustix::fs::fstat(dir).map_err(|e| err("stat", shown, e))?;
        chown_back(dir, None, &st, map).map_err(|e| err("chown", shown, e))?;
    }
    let entries = Dir::read_from(dir).map_err(|e| err("reading", shown, e))?;
    let mut names = Vec::new();
    for e in entries {
        let e = e.map_err(|e| err("reading", shown, e))?;
        let name = e.file_name().to_bytes();
        if name != b"." && name != b".." {
            names.push(e.file_name().to_owned());
        }
    }
    for name in names {
        let p = shown
            .join(<std::ffi::OsStr as std::os::unix::ffi::OsStrExt>::from_bytes(name.to_bytes()));
        let st = match rustix::fs::statat(dir, &name, AtFlags::SYMLINK_NOFOLLOW) {
            Ok(st) => st,
            Err(rustix::io::Errno::NOENT) => continue,
            Err(e) => return Err(err("stat", &p, e)),
        };
        chown_back(dir, Some(&name), &st, map).map_err(|e| err("chown", &p, e))?;
        if FileType::from_raw_mode(st.st_mode) == FileType::Directory {
            let sub = open_dir(dir, &name).map_err(|e| err("opening", &p, e))?;
            hand_back(sub.as_fd(), &p, map, depth + 1)?;
        }
    }
    Ok(())
}

fn chown_back(
    dir: BorrowedFd<'_>,
    name: Option<&std::ffi::CStr>,
    st: &rustix::fs::Stat,
    map: &IdMap,
) -> rustix::io::Result<()> {
    let uid = map.owns_uid(st.st_uid).then(|| Uid::from_raw(0));
    let gid = map.owns_gid(st.st_gid).then(|| Gid::from_raw(0));
    if uid.is_none() && gid.is_none() {
        return Ok(());
    }
    match name {
        Some(n) => rustix::fs::chownat(dir, n, uid, gid, AtFlags::SYMLINK_NOFOLLOW),
        None => rustix::fs::fchown(dir, uid, gid),
    }
}

/// Stage 1, step 4: write the nested maps of stage 2 (`pid`), which has
/// just unshared its user namespace.
pub(super) fn map_child(pid: u32, map: &IdMap) -> Result<(), String> {
    let (inner_uid, inner_gid) = map.sandbox_ids();
    let write = |file: &str, data: String| {
        let path = format!("/proc/{pid}/{file}");
        File::options()
            .write(true)
            .open(&path)
            .and_then(|mut f| f.write_all(data.as_bytes()))
            .map_err(|e| format!("writing {data:?} to {path}: {e}"))
    };
    // As upstream: a single-uid build may not call setgroups.
    if map.count == 1 {
        write("setgroups", "deny".into())?;
    }
    write(
        "uid_map",
        format!("{inner_uid} {} {}\n", map.uid, map.count),
    )?;
    write(
        "gid_map",
        format!("{inner_gid} {} {}\n", map.gid, map.count),
    )
}

/// Stage 2, step 4: a nested user namespace for the builder, mapped by
/// stage 1, then become the build user in it. `status` is the pipe to
/// stage 1, `stdin` the rest of the spec pipe.
pub(super) fn become_build_user(
    map: &IdMap,
    status: &mut File,
    stdin: &mut impl std::io::Read,
) -> Result<(), String> {
    ekabuild_sys::sandbox::unshare(UnshareFlags::NEWUSER)
        .map_err(|e| format!("cannot create the build user namespace: {e}"))?;
    write_flush(&mut *status, USERNS_REQUEST)
        .map_err(|e| format!("asking stage 1 for the id maps: {e}"))?;
    let answer = read_line(stdin).map_err(|e| format!("waiting for the id maps: {e}"))?;
    if answer != USERNS_MAPPED {
        return Err("stage 1 did not map the build user namespace".into());
    }
    let (uid, gid) = map.sandbox_ids();
    let (uid, gid) = (Uid::from_raw(uid), Gid::from_raw(gid));
    if map.count != 1 {
        rustix::thread::set_thread_groups(&[])
            .map_err(|e| format!("dropping supplementary groups: {e}"))?;
    }
    rustix::thread::set_thread_res_gid(gid, gid, gid)
        .map_err(|e| format!("setgid({}): {e}", gid.as_raw()))?;
    rustix::thread::set_thread_res_uid(uid, uid, uid)
        .map_err(|e| format!("setuid({}): {e}", uid.as_raw()))?;
    Ok(())
}
