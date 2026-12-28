//! M7a per-build subuids (`docs/m7-design.md` §2.2) at the helper level:
//! an anchor user namespace made with this host's `newuidmap` and the
//! current user's `/etc/subuid` range, and builds in two slots of it.
//!
//! Skipped, with a message, where `newuidmap`/`newgidmap` or a subordinate
//! range for this user are missing (the `uid-isolation` VM test of WP5
//! covers those hosts). Never edits `/etc/subuid`.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::collections::{BTreeMap, BTreeSet};
use std::os::fd::OwnedFd;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

use common::{HELPER, Outcome};
use ekabuild_sandbox::chroot::{ChrootParams, prepare_chroot, remove_chroot};
use ekabuild_sandbox::userns::{AnchorMaps, IdRange, check_anchor, create_anchor, find_tool};
use ekabuild_sandbox::{
    BuilderStatus, Hardening, IdMap, Isolation, NamespaceSpec, Report, SPEC_VERSION, SandboxSpec,
};

/// The first `/etc/sub{u,g}id` range of the current user (by name or uid).
fn sub_range(file: &str, name: &str, id: u32) -> Option<IdRange> {
    let text = std::fs::read_to_string(file).ok()?;
    text.lines().find_map(|l| {
        let mut f = l.split(':');
        let owner = f.next()?;
        if owner != name && owner.parse::<u32>().ok() != Some(id) {
            return None;
        }
        let r = IdRange {
            base: f.next()?.parse().ok()?,
            count: f.next()?.parse().ok()?,
        };
        (r.count >= 16).then_some(r)
    })
}

fn user_name(uid: u32) -> Option<String> {
    let passwd = std::fs::read_to_string("/etc/passwd").ok()?;
    passwd.lines().find_map(|l| {
        let f: Vec<&str> = l.split(':').collect();
        (f.len() > 2 && f[2].parse::<u32>().ok() == Some(uid)).then(|| f[0].to_owned())
    })
}

struct Anchor {
    fd: Arc<OwnedFd>,
    uids: IdRange,
    gids: IdRange,
}

/// The anchor namespace, or `None` (with a SKIPPED line).
fn anchor() -> Option<Anchor> {
    let uid = rustix::process::getuid().as_raw();
    let gid = rustix::process::getgid().as_raw();
    let skip = |why: String| {
        eprintln!("SKIPPED: {why}; the WP5 `uid-isolation` VM test covers per-build subuids");
        None
    };
    let (Some(newuidmap), Some(newgidmap)) = (find_tool("newuidmap"), find_tool("newgidmap"))
    else {
        return skip("newuidmap/newgidmap not found".into());
    };
    let name = user_name(uid).unwrap_or_default();
    let (Some(uids), Some(gids)) = (
        sub_range("/etc/subuid", &name, uid),
        sub_range("/etc/subgid", &name, gid),
    ) else {
        return skip(format!(
            "no /etc/subuid and /etc/subgid range for {name} ({uid})"
        ));
    };
    let maps = AnchorMaps::new(uid, gid, uids, gids);
    let fd = match create_anchor(Path::new(HELPER), &maps, &newuidmap, &newgidmap) {
        Ok(fd) => Arc::new(fd),
        Err(e) => return skip(format!("cannot create the anchor namespace: {e}")),
    };
    check_anchor(Path::new(HELPER), &fd, &maps).unwrap();
    Some(Anchor { fd, uids, gids })
}

impl Anchor {
    fn slot(&self, s: u32) -> IdMap {
        IdMap {
            uid: self.uids.base + s,
            gid: self.gids.base + s,
            count: 1,
            give: Vec::new(),
            give_group: Vec::new(),
            hand_back: Vec::new(),
        }
    }

    /// Spawn the helper on `spec` with the anchor fd; returns the child.
    fn spawn(&self, spec: &SandboxSpec) -> std::process::Child {
        let mut cmd = Command::new(HELPER);
        let raw = ekabuild_sys::sandbox::keep_fd_on_exec(&mut cmd, Arc::clone(&self.fd));
        assert_eq!(spec.userns_fd, Some(raw));
        let mut child = cmd
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        use std::io::Write;
        child
            .stdin
            .take()
            .unwrap()
            .write_all(&spec.to_line())
            .unwrap();
        child
    }

    fn maps(&self) -> AnchorMaps {
        AnchorMaps::new(
            rustix::process::getuid().as_raw(),
            rustix::process::getgid().as_raw(),
            self.uids,
            self.gids,
        )
    }

    fn raw(&self) -> i32 {
        use std::os::fd::AsRawFd;
        self.fd.as_raw_fd()
    }
}

fn finish(child: std::process::Child) -> Outcome {
    let out = child.wait_with_output().unwrap();
    let report = Report::parse(&out.stdout).unwrap_or_else(|e| {
        panic!(
            "bad report {:?} ({e}); log {:?}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        )
    });
    Outcome {
        report,
        status: out.status,
        log: out.stderr,
    }
}

fn ok(out: &Outcome) -> String {
    assert_eq!(
        out.report.status,
        Some(BuilderStatus::Exited { code: 0 }),
        "report {:?}, log {:?}",
        out.report,
        String::from_utf8_lossy(&out.log)
    );
    assert_eq!(out.report.hand_back_error, None);
    out.builder_output()
}

/// `Uid:` and `Groups:` of `/proc/<pid>/status`, seen from outside.
fn proc_ids(pid: u32) -> (Vec<u32>, String) {
    let status = std::fs::read_to_string(format!("/proc/{pid}/status")).unwrap();
    let field = |k: &str| {
        status
            .lines()
            .find_map(|l| l.strip_prefix(k))
            .unwrap()
            .trim()
            .to_owned()
    };
    let uids = field("Uid:")
        .split_whitespace()
        .map(|u| u.parse().unwrap())
        .collect();
    (uids, field("Groups:"))
}

fn wait_for(p: &Path) -> String {
    let t0 = Instant::now();
    loop {
        if let Ok(s) = std::fs::read_to_string(p)
            && s.ends_with('\n')
        {
            return s.trim().to_owned();
        }
        assert!(
            t0.elapsed() < Duration::from_secs(30),
            "{p:?} never appeared"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn owner(p: &Path) -> (u32, u32) {
    let m = std::fs::symlink_metadata(p).unwrap();
    (m.uid(), m.gid())
}

#[test]
fn anchor_maps_are_checked() {
    let Some(a) = anchor() else { return };
    // A namespace with other maps is refused.
    let me = rustix::process::getuid().as_raw();
    let wrong = AnchorMaps::new(
        me,
        rustix::process::getgid().as_raw(),
        IdRange {
            base: a.uids.base + 1,
            count: a.uids.count - 1,
        },
        a.gids,
    );
    let err = check_anchor(Path::new(HELPER), &a.fd, &wrong).unwrap_err();
    assert!(err.contains("uid map"), "{err}");
}

/// Two builds in two slots, on the host's mount and PID namespaces (the
/// "probe as its slot uid on the host" of §2.4): distinct host uids, no
/// supplementary groups, and neither can read, write or signal the other.
#[test]
fn two_slots_are_isolated_from_each_other() {
    let Some(a) = anchor() else { return };
    let me = rustix::process::getuid().as_raw();
    let my_gid = rustix::process::getgid().as_raw();
    let dir = tempfile::tempdir().unwrap();
    let t = dir.path().to_owned();
    // Traversable by the slots (tempdirs are 0700).
    std::fs::set_permissions(&t, std::fs::Permissions::from_mode(0o755)).unwrap();
    let (s1, s2) = (t.join("s1"), t.join("s2"));
    for d in [&s1, &s2] {
        std::fs::create_dir(d).unwrap();
        std::fs::set_permissions(d, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    std::fs::write(t.join("daemon-secret"), "daemon\n").unwrap();
    std::fs::set_permissions(
        t.join("daemon-secret"),
        std::fs::Permissions::from_mode(0o640),
    )
    .unwrap();

    let spec = |slot: u32, own: &Path, script: &str| SandboxSpec {
        userns_fd: Some(a.raw()),
        id_map: Some(IdMap {
            give: vec![own.to_owned()],
            hand_back: vec![own.to_owned()],
            ..a.slot(slot)
        }),
        timeout_secs: Some(60),
        ..common::sh_spec(script, own)
    };
    let first = spec(
        0,
        &s1,
        r#"
        echo secret > secret; chmod 600 secret
        mkdir sub; echo x > sub/file
        cat ../daemon-secret >/dev/null 2>&1 && echo daemon_read=yes || echo daemon_read=no
        echo $$ > pid.tmp; mv pid.tmp pid
        i=0; while [ ! -e ../s2/done ] && [ $i -lt 300 ]; do sleep 0.1; i=$((i+1)); done
        "#,
    );
    let second = spec(
        1,
        &s2,
        r#"
        i=0; while [ ! -e ../s1/pid ] && [ $i -lt 300 ]; do sleep 0.1; i=$((i+1)); done
        pid=$(cat ../s1/pid)
        echo $$ > pid.tmp; mv pid.tmp pid
        cat ../s1/secret >/dev/null 2>&1 && echo read=yes || echo read=no
        touch ../s1/intruder 2>/dev/null && echo write=yes || echo write=no
        kill -0 $pid 2>/dev/null && echo signal=yes || echo signal=no
        sleep 1
        echo > done
        "#,
    );
    let c1 = a.spawn(&first);
    let c2 = a.spawn(&second);
    // Seen from outside: each builder runs as its own slot uid, with no
    // supplementary groups.
    let p1: u32 = wait_for(&s1.join("pid")).parse().unwrap();
    let p2: u32 = wait_for(&s2.join("pid")).parse().unwrap();
    let (u1, g1) = proc_ids(p1);
    let (u2, g2) = proc_ids(p2);
    assert_eq!(u1, vec![a.uids.base; 4]);
    assert_eq!(u2, vec![a.uids.base + 1; 4]);
    assert!(!u1.contains(&me) && !u2.contains(&me));
    assert_eq!((g1.as_str(), g2.as_str()), ("", ""));
    let out1 = ok(&finish(c1));
    let out2 = ok(&finish(c2));
    assert!(out1.contains("daemon_read=no"), "{out1}");
    for want in ["read=no", "write=no", "signal=no"] {
        assert!(out2.contains(want), "{want}: {out2}");
    }
    // Everything the slots made is the daemon's again.
    for p in [
        &s1,
        &s1.join("secret"),
        &s1.join("sub"),
        &s1.join("sub/file"),
        &s2,
        &s2.join("done"),
    ] {
        assert_eq!(owner(p), (me, my_gid), "{}", p.display());
    }
    assert!(!s1.join("intruder").exists());
}

// ---------------------------------------------------------------------------
// The namespace sandbox in a slot
// ---------------------------------------------------------------------------

const STORE: &str = "/nix/store";
const OUT: &str = "/nix/store/00000000000000000000000000000000-test-out";

fn resolve(tool: &str) -> Option<PathBuf> {
    std::fs::canonicalize(common::try_tool(tool)?).ok()
}

fn store_root(p: &Path) -> Option<PathBuf> {
    let rel = p.strip_prefix(STORE).ok()?;
    Some(Path::new(STORE).join(rel.components().next()?))
}

/// bash, coreutils and their closure, from the real `/nix/store`.
fn closure() -> Option<(PathBuf, PathBuf, BTreeSet<PathBuf>)> {
    let bash = resolve("bash").filter(|p| p.starts_with(STORE));
    let ls = resolve("ls").filter(|p| p.starts_with(STORE));
    let (Some(bash), Some(ls)) = (bash, ls) else {
        eprintln!("SKIPPED: bash and coreutils are not in {STORE}");
        return None;
    };
    let out = Command::new("nix-store")
        .arg("-qR")
        .args([store_root(&bash)?, store_root(&ls)?])
        .output()
        .ok()
        .filter(|o| o.status.success());
    let Some(out) = out else {
        eprintln!("SKIPPED: `nix-store -qR` is unavailable");
        return None;
    };
    let closure = String::from_utf8_lossy(&out.stdout)
        .lines()
        .map(PathBuf::from)
        .collect();
    Some((bash, ls.parent().unwrap().to_owned(), closure))
}

/// A chrooted build in slot 2: the builder is 1000 inside and the slot uid
/// outside, store inputs show as the overflow uid, the output is handed
/// back to the daemon, and the build dir can be deleted by the daemon.
#[test]
fn namespace_build_in_a_slot() {
    let Some(a) = anchor() else { return };
    let Some((bash, coreutils, closure)) = closure() else {
        return;
    };
    let me = rustix::process::getuid().as_raw();
    let dir = tempfile::tempdir().unwrap();
    let parent = dir.path().join("x.drv.chroot");
    let root = prepare_chroot(&ChrootParams {
        chroot_parent: &parent,
        store_dir: Path::new(STORE),
        sandboxed: true,
        sandbox_build_dir: Path::new("/build"),
    })
    .unwrap();
    let top = dir.path().join("top");
    let build = top.join("build");
    std::fs::create_dir_all(&build).unwrap();
    std::fs::set_permissions(&build, std::fs::Permissions::from_mode(0o700)).unwrap();
    std::fs::write(build.join("from-daemon"), "x\n").unwrap();
    let mut ns = NamespaceSpec::new(root.clone(), STORE.into(), true);
    ns.bind("/build", &build);
    ns.bind("/bin/sh", &bash);
    for p in &closure {
        ns.bind(p, p);
    }
    let input = closure.iter().next().unwrap().display().to_string();
    let script = format!(
        r#"
        echo "uid=$(id -u) gid=$(id -g)"
        echo "map=$(cat /proc/self/uid_map)"
        echo "input_owner=$(stat -c %u {input})"
        echo "groups=$(id -G)"
        mkdir -p $out/bin && echo hello > $out/bin/greeting && chmod 500 $out/bin
        mkdir /build/deep && echo y > /build/deep/file && chmod 500 /build/deep
        echo log > /dev/stderr
        echo "pid=$$"
        "#
    );
    let spec = SandboxSpec {
        version: SPEC_VERSION,
        builder: bash.clone(),
        args: vec!["-c".into(), script.into()],
        env: BTreeMap::from([
            ("PATH".into(), coreutils.display().to_string().into()),
            ("HOME".into(), "/homeless-shelter".into()),
            ("out".into(), OUT.into()),
        ]),
        cwd: "/build".into(),
        isolation: Isolation::Namespaces(ns),
        hardening: Hardening::available(),
        timeout_secs: Some(60),
        lifeline: false,
        control: false,
        userns_fd: Some(a.raw()),
        userns_fd_passed: false,
        id_map: Some(IdMap {
            give: vec![build.clone()],
            give_group: vec![root.clone(), root.join("nix/store")],
            hand_back: vec![parent.clone(), top.clone()],
            ..a.slot(2)
        }),
    };
    let out = ok(&finish(a.spawn(&spec)));
    let f: BTreeMap<&str, &str> = out
        .lines()
        .flat_map(|l| l.split(' '))
        .filter_map(|w| w.split_once('='))
        .collect();
    assert_eq!(f["uid"], "1000", "{out}");
    assert_eq!(f["gid"], "100", "{out}");
    let map: Vec<&str> = out
        .lines()
        .find_map(|l| l.strip_prefix("map="))
        .unwrap()
        .split_whitespace()
        .collect();
    let slot_uid = (a.uids.base + 2).to_string();
    assert_eq!(map, ["1000", slot_uid.as_str(), "1"], "{out}");
    assert_eq!(
        f["input_owner"], "65534",
        "store inputs are unmapped: {out}"
    );
    assert!(out.contains("log"), "{out}");
    // Handed back: the output and the build dir are the daemon's.
    let built = root.join(OUT.trim_start_matches('/'));
    for p in [
        built.clone(),
        built.join("bin"),
        built.join("bin/greeting"),
        build.clone(),
        build.join("deep/file"),
        root.join("nix/store"),
        root.clone(),
    ] {
        assert_eq!(owner(&p).0, me, "{}", p.display());
    }
    assert_eq!(
        std::fs::read_to_string(built.join("bin/greeting")).unwrap(),
        "hello\n"
    );
    // The daemon can delete everything again.
    remove_chroot(&parent).unwrap();
    remove_chroot(&top).unwrap();
    assert!(!top.exists());
}

/// Decision 36's sibling unit: `--userns-serve` makes the anchor with
/// `newuidmap` and hands it to a connecting process of the same uid.
#[test]
fn sibling_serves_the_anchor() {
    let Some(a) = anchor() else { return };
    let dir = tempfile::tempdir().unwrap();
    let sock = dir.path().join("userns.sock");
    let mut sibling = Command::new(HELPER)
        .arg(ekabuild_sandbox::userns::SERVE_ARG)
        .arg(&sock)
        .arg(a.uids.to_string())
        .arg(a.gids.to_string())
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let got = ekabuild_sandbox::userns::receive_anchor_with_peer(&sock, Duration::from_secs(10));
    let mode = std::fs::metadata(&sock).map(|m| m.permissions().mode() & 0o777);
    let maps = a.maps();
    // The sibling serves from inside the namespace, so its maps can be
    // read instead of entering it (concern 200).
    let verified = got
        .as_ref()
        .map(|(fd, pid)| ekabuild_sandbox::userns::verify_in(*pid, fd, &maps))
        .map_err(Clone::clone);
    let _ = sibling.kill();
    let _ = sibling.wait();
    let (fd, _) = got.unwrap();
    verified.unwrap().unwrap();
    let fd = Arc::new(fd);
    assert_eq!(mode.unwrap(), 0o600);
    check_anchor(Path::new(HELPER), &fd, &maps).unwrap();
}

/// Concern 200: an anchor made with a holder is served to later daemons
/// of this uid (checked through the holder's `/proc` entries), refused
/// for other maps, and the holder leaves (removing its socket) when idle.
#[test]
fn holder_serves_the_anchor_until_idle() {
    use ekabuild_sandbox::userns::{Hold, adopt_held, create_anchor_held, verify_in};
    let Some(a) = anchor() else { return };
    let maps = a.maps();
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("userns.sock");
    let hold = Hold {
        socket: socket.clone(),
        idle: Duration::from_secs(2),
    };
    let (u, g) = (
        find_tool("newuidmap").unwrap(),
        find_tool("newgidmap").unwrap(),
    );
    let (made, held) = create_anchor_held(Path::new(HELPER), &maps, &u, &g, Some(&hold)).unwrap();
    assert_eq!(held, None);
    let ino = |fd: &OwnedFd| rustix::fs::fstat(fd).unwrap().st_ino;
    let got = adopt_held(&socket, &maps).unwrap();
    assert_eq!(ino(&got), ino(&made));
    let got = Arc::new(got);
    check_anchor(Path::new(HELPER), &got, &maps).unwrap();
    // A second holder for the same socket is refused; the first stays.
    let (_, second) = create_anchor_held(Path::new(HELPER), &maps, &u, &g, Some(&hold)).unwrap();
    assert!(second.unwrap().contains("served already"));
    // Other maps: refused without entering.
    let wrong = AnchorMaps::new(
        rustix::process::getuid().as_raw(),
        rustix::process::getgid().as_raw(),
        IdRange {
            base: a.uids.base + 1,
            count: a.uids.count - 1,
        },
        a.gids,
    );
    assert!(adopt_held(&socket, &wrong).unwrap_err().contains("uid map"));
    // Not the namespace of that process.
    let me = std::process::id();
    assert!(
        verify_in(me, &made, &maps)
            .unwrap_err()
            .contains("not in that")
    );
    // Idle: the holder leaves and removes its socket.
    let t0 = Instant::now();
    while socket.exists() {
        assert!(t0.elapsed() < Duration::from_secs(20), "the holder stayed");
        std::thread::sleep(Duration::from_millis(100));
    }
    assert!(adopt_held(&socket, &maps).is_err());
}

/// Concern 200: the anchor fd may come with the spec over a socket on
/// stdin (`userns_fd_passed`), so the daemon can `posix_spawn` the helper.
#[test]
fn anchor_fd_passed_with_the_spec() {
    use std::io::{IoSlice, Read};
    use std::os::fd::AsFd;
    let Some(a) = anchor() else { return };
    let dir = tempfile::tempdir().unwrap();
    let own = dir.path().join("own");
    std::fs::create_dir(&own).unwrap();
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o755)).unwrap();
    let spec = SandboxSpec {
        userns_fd: None,
        userns_fd_passed: true,
        id_map: Some(IdMap {
            give: vec![own.clone()],
            hand_back: vec![own.clone()],
            ..a.slot(3)
        }),
        timeout_secs: Some(60),
        lifeline: true,
        ..common::sh_spec("echo map $(cat /proc/self/uid_map); touch made", &own)
    };
    let (ours, theirs) = std::os::unix::net::UnixStream::pair().unwrap();
    let mut child = Command::new(HELPER)
        .stdin(Stdio::from(OwnedFd::from(theirs)))
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let line = spec.to_line();
    let fds = [a.fd.as_fd()];
    let mut space = [std::mem::MaybeUninit::<u8>::uninit(); rustix::cmsg_space!(ScmRights(1))];
    let mut control = rustix::net::SendAncillaryBuffer::new(&mut space);
    assert!(control.push(rustix::net::SendAncillaryMessage::ScmRights(&fds)));
    // Only part of the line with the fd: the helper reads the rest.
    let n = rustix::net::sendmsg(
        &ours,
        &[IoSlice::new(&line[..10])],
        &mut control,
        rustix::net::SendFlags::NOSIGNAL,
    )
    .unwrap();
    assert_eq!(n, 10);
    use std::io::Write;
    (&ours).write_all(&line[10..]).unwrap();
    // The lifeline stays open until the report is there.
    let mut stdout = child.stdout.take().unwrap();
    let mut report = Vec::new();
    stdout.read_to_end(&mut report).unwrap();
    drop(ours);
    let out = child.wait_with_output().unwrap();
    let out = Outcome {
        report: Report::parse(&report).unwrap(),
        status: out.status,
        log: out.stderr,
    };
    let text = ok(&out);
    let map: Vec<String> = text
        .split_whitespace()
        .skip_while(|w| *w != "map")
        .skip(1)
        .take(3)
        .map(str::to_owned)
        .collect();
    assert_eq!(map, ["1000", &(a.uids.base + 3).to_string(), "1"], "{text}");
    // Handed back to the daemon.
    assert_eq!(
        owner(&own.join("made")).0,
        rustix::process::getuid().as_raw()
    );

    // Without the fd: refused before anything runs.
    let (ours, theirs) = std::os::unix::net::UnixStream::pair().unwrap();
    let child = Command::new(HELPER)
        .stdin(Stdio::from(OwnedFd::from(theirs)))
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    (&ours).write_all(&line).unwrap();
    drop(ours);
    let out = finish(child);
    assert_eq!(out.report.status, None);
    assert!(
        out.report
            .setup_error
            .as_deref()
            .unwrap_or_default()
            .contains("did not come with the spec"),
        "{:?}",
        out.report
    );
}

/// Concern 182: a tree a build left owned by its slot (here: no
/// hand-back, as when the helper is killed) cannot be deleted by the
/// daemon until `--userns-chown` hands it back, which also clears what a
/// whole-range reclaim covers.
#[test]
fn orphaned_slot_trees_are_reclaimed() {
    let Some(a) = anchor() else { return };
    let me = rustix::process::getuid().as_raw();
    let my_gid = rustix::process::getgid().as_raw();
    let dir = tempfile::tempdir().unwrap();
    let t = dir.path().to_owned();
    std::fs::set_permissions(&t, std::fs::Permissions::from_mode(0o755)).unwrap();
    let own = t.join("own");
    std::fs::create_dir(&own).unwrap();
    let spec = SandboxSpec {
        userns_fd: Some(a.raw()),
        id_map: Some(IdMap {
            give: vec![own.clone()],
            ..a.slot(2)
        }),
        timeout_secs: Some(60),
        ..common::sh_spec(
            "mkdir -p sub/deeper; echo x > sub/deeper/f; chmod 500 sub; chmod 700 .",
            &own,
        )
    };
    ok(&finish(a.spawn(&spec)));
    assert_eq!(owner(&own).0, a.uids.base + 2);
    assert!(remove_chroot(&own).is_err());
    // A slot's own range, then everything left by any slot.
    let helper = Path::new(HELPER);
    let slot = a.slot(2);
    ekabuild_sandbox::userns::reclaim(helper, &a.fd, slot.uid, slot.gid, 1, &[&own]).unwrap();
    for p in [&own, &own.join("sub"), &own.join("sub/deeper/f")] {
        assert_eq!(owner(p), (me, my_gid), "{}", p.display());
    }
    // Ids outside the range are left alone; missing paths are skipped.
    ekabuild_sandbox::userns::reclaim(
        helper,
        &a.fd,
        a.uids.base,
        a.gids.base,
        a.uids.count.min(a.gids.count),
        &[&own, &t.join("missing")],
    )
    .unwrap();
    remove_chroot(&own).unwrap();
    assert!(!own.exists());
    // Id 0 (the daemon in the anchor) is never a source.
    assert!(
        ekabuild_sandbox::userns::reclaim(helper, &a.fd, 0, 0, 10, &[&t])
            .unwrap_err()
            .contains("refusing")
    );
}
