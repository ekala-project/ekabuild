//! The helper binary in no-namespace mode, on hand-written specs. Builders
//! are `/bin/sh` and coreutils from `$PATH` (in `/nix/store`), used read-only.

#![allow(clippy::unwrap_used)]

mod common;

use std::collections::BTreeMap;
use std::fs::File;
use std::io::{Read, Write};
use std::os::unix::process::ExitStatusExt;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use common::{Outcome, run, run_line, sh_spec, tool, tool_dir};
use ekabuild_sandbox::{
    BuilderStatus, EXIT_SETUP_FAILED, Isolation, NamespaceSpec, Report, SandboxSpec,
};

fn exited(out: &Outcome, code: i32) {
    assert_eq!(
        out.report.status,
        Some(BuilderStatus::Exited { code }),
        "report {:?}, log {:?}",
        out.report,
        String::from_utf8_lossy(&out.log)
    );
    assert_eq!(out.status.code(), Some(code));
}

/// Pids written by the builder to `pids` in its cwd must all be gone.
fn assert_all_dead(dir: &std::path::Path) -> usize {
    let pids = std::fs::read_to_string(dir.join("pids")).unwrap();
    let pids: Vec<i32> = pids
        .split_whitespace()
        .map(|p| p.parse().unwrap())
        .collect();
    assert!(!pids.is_empty());
    for pid in &pids {
        // Reaped by the helper (subreaper), so not even a zombie is left.
        // A reused pid would not be running `sleep 1000`.
        let cmdline = std::fs::read(format!("/proc/{pid}/cmdline")).unwrap_or_default();
        assert!(
            !cmdline.windows(4).any(|w| w == b"1000"),
            "pid {pid} survived"
        );
    }
    pids.len()
}

#[test]
fn env_is_exactly_the_spec() {
    let dir = tempfile::tempdir().unwrap();
    let env = BTreeMap::from([
        ("PATH".to_owned(), "/path-not-set".to_owned()),
        ("NIX_BUILD_TOP".to_owned(), "/build".to_owned()),
        ("A".to_owned(), "spaces and = signs".to_owned()),
        ("EMPTY".to_owned(), String::new()),
        ("z".to_owned(), "lower".to_owned()),
    ]);
    let spec = SandboxSpec {
        builder: tool("env"),
        args: vec![],
        env: env.iter().map(|(k, v)| (k.into(), v.into())).collect(),
        ..sh_spec("", dir.path())
    };
    // The test process has plenty of its own env (PATH, HOME…); none of it
    // may leak.
    assert!(std::env::var_os("PATH").is_some());
    let out = run(&spec);
    exited(&out, 0);
    let expected: String = env.iter().map(|(k, v)| format!("{k}={v}\n")).collect();
    assert_eq!(out.builder_output(), expected);
}

#[test]
fn argv_is_basename_plus_args() {
    let dir = tempfile::tempdir().unwrap();
    // `sh -c script`: without operands, $0 is the shell's own argv[0].
    let out = run(&sh_spec(r#"echo "$0|$1|$2""#, dir.path()));
    exited(&out, 0);
    assert_eq!(out.builder_output(), "sh||\n");
    let mut spec = sh_spec(r#"echo "$0|$1|$2""#, dir.path());
    spec.args.extend(["name".into(), "a b".into(), "c".into()]);
    let out = run(&spec);
    exited(&out, 0);
    assert_eq!(out.builder_output(), "name|a b|c\n");
}

#[test]
fn cwd_is_the_build_dir() {
    let dir = tempfile::tempdir().unwrap();
    let out = run(&sh_spec("pwd -P; echo hi > relative", dir.path()));
    exited(&out, 0);
    let real = dir.path().canonicalize().unwrap();
    assert_eq!(out.builder_output(), format!("{}\n", real.display()));
    assert_eq!(
        std::fs::read_to_string(dir.path().join("relative")).unwrap(),
        "hi\n"
    );
}

#[test]
fn stdin_is_dev_null_and_stdout_is_stderr() {
    let dir = tempfile::tempdir().unwrap();
    let out = run(&sh_spec(
        r#"readlink /proc/self/fd/0; a=$(readlink /proc/$$/fd/1); b=$(readlink /proc/$$/fd/2); [ "$a" = "$b" ] && echo same"#,
        dir.path(),
    ));
    exited(&out, 0);
    assert_eq!(out.builder_output(), "/dev/null\nsame\n");
}

#[test]
fn only_stdio_fds_are_open() {
    let dir = tempfile::tempdir().unwrap();
    // Some extra (close-on-exec) fds in the "daemon".
    let _extra: Vec<File> = (0..4).map(|_| tempfile::tempfile().unwrap()).collect();
    let spec = SandboxSpec {
        builder: tool("ls"),
        args: vec!["/proc/self/fd".into()],
        ..sh_spec("", dir.path())
    };
    let out = run(&spec);
    exited(&out, 0);
    // 3 is `ls`'s own handle on /proc/self/fd.
    assert_eq!(out.builder_output(), "0\n1\n2\n3\n");
}

#[test]
fn builder_leads_its_own_session() {
    let dir = tempfile::tempdir().unwrap();
    let out = run(&sh_spec(
        r#"read -r s < /proc/$$/stat; rest=${s##*)}; set -- $rest; echo "$$ $3 $4""#,
        dir.path(),
    ));
    exited(&out, 0);
    let output = out.builder_output();
    let ids: Vec<&str> = output.split_whitespace().collect();
    assert_eq!(ids.len(), 3, "{output:?}");
    assert_eq!(ids[0], ids[1], "pgid");
    assert_eq!(ids[0], ids[2], "sid");
    assert_eq!(
        out.report.builder_pid.map(|p| p.to_string()).as_deref(),
        Some(ids[0])
    );
}

#[test]
fn hardening_and_limits() {
    let dir = tempfile::tempdir().unwrap();
    let script = r#"
        while read -r k v; do [ "$k" = NoNewPrivs: ] && echo "nnp $v"; done < /proc/self/status
        echo "umask $(umask)"
        echo "core $(ulimit -c)"
    "#;
    let out = run(&sh_spec(script, dir.path()));
    exited(&out, 0);
    assert_eq!(out.builder_output(), "nnp 1\numask 0022\ncore 0\n");

    // allow-new-privileges: only observable if the test runner itself is
    // not already NO_NEW_PRIVS (it is inside a Nix build sandbox).
    let own = std::fs::read_to_string("/proc/self/status").unwrap();
    if own.contains("NoNewPrivs:\t0") {
        let mut spec = sh_spec(script, dir.path());
        spec.hardening.no_new_privs = false;
        // Installing the filter would need NNP or CAP_SYS_ADMIN.
        spec.hardening.filter_syscalls = false;
        let out = run(&spec);
        exited(&out, 0);
        assert!(out.builder_output().starts_with("nnp 0\n"));
    }

    // Landlock (concern 52) is best effort and silent: the log starts with
    // the builder's output whatever the kernel supports.
    let mut spec = sh_spec("echo ran", dir.path());
    spec.hardening.landlock = true;
    let out = run(&spec);
    exited(&out, 0);
    assert!(out.log.starts_with(b"\x02\n"), "{:?}", out.log);
    assert_eq!(out.builder_output(), "ran\n");
}

/// Landlock's abstract unix socket scope (ABI 6), as upstream: the builder
/// cannot connect to an abstract socket made outside its domain (the
/// CVE-2024-27297 channel of a build sharing the host's network).
#[test]
fn landlock_scopes_abstract_sockets() {
    use std::os::linux::net::SocketAddrExt;
    use std::os::unix::net::{SocketAddr, UnixListener};
    let abi = ekabuild_sys::sandbox::landlock_abi().unwrap_or(0);
    let Some(socat) = common::try_tool("socat") else {
        eprintln!("SKIPPED: no socat on PATH");
        return;
    };
    if abi < 6 {
        eprintln!("SKIPPED: Landlock ABI {abi} has no abstract socket scope");
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let name = format!("ekabuild-landlock-test-{}", std::process::id());
    let addr = SocketAddr::from_abstract_name(name.as_bytes()).unwrap();
    let _listener = UnixListener::bind_addr(&addr).unwrap();
    let script = format!(
        "{} -u OPEN:/dev/null ABSTRACT-CONNECT:{name} 2>/dev/null; echo \"connect $?\"",
        socat.display()
    );
    let mut spec = sh_spec(&script, dir.path());
    spec.hardening.landlock = false;
    let out = run(&spec);
    exited(&out, 0);
    assert_eq!(out.builder_output(), "connect 0\n");
    spec.hardening.landlock = true;
    let out = run(&spec);
    exited(&out, 0);
    assert_ne!(out.builder_output(), "connect 0\n");
}

#[test]
fn seccomp_and_personality_without_namespaces() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("f"), "").unwrap();
    // `chmod` prints the error; the setuid bit must not stick.
    let script = r#"
        chmod u+s f 2>/dev/null; echo "suid $?"
        chmod g+s f 2>/dev/null; echo "sgid $?"
        chmod 1755 f; echo "sticky $?"
        while read -r k v; do [ "$k" = Seccomp: ] && echo "seccomp $v"; done < /proc/self/status
        cat /proc/self/personality
    "#;
    let out = run(&sh_spec(script, dir.path()));
    exited(&out, 0);
    assert_eq!(
        out.builder_output(),
        "suid 1\nsgid 1\nsticky 0\nseccomp 2\n00040000\n"
    );
    let mode = std::os::unix::fs::PermissionsExt::mode(
        &std::fs::metadata(dir.path().join("f"))
            .unwrap()
            .permissions(),
    );
    assert_eq!(mode & 0o7777, 0o1755);

    // filter-syscalls = false, ASLR left alone.
    let mut spec = sh_spec(script, dir.path());
    spec.hardening.filter_syscalls = false;
    spec.hardening.personality.addr_no_randomize = false;
    let out = run(&spec);
    exited(&out, 0);
    let own = std::fs::read_to_string("/proc/self/status").unwrap();
    let parent_seccomp = own
        .lines()
        .find_map(|l| l.strip_prefix("Seccomp:"))
        .unwrap()
        .trim()
        .to_owned();
    let output = out.builder_output();
    if parent_seccomp == "0" {
        assert!(
            output.starts_with("suid 0\nsgid 0\nsticky 0\nseccomp 0\n"),
            "{output:?}"
        );
    }
    // Inherited unchanged (`nix develop` itself runs with ASLR off).
    let own = std::fs::read_to_string("/proc/self/personality").unwrap();
    assert!(output.ends_with(&own), "{output:?}");
}

#[test]
fn exit_code_is_reported_and_relayed() {
    let dir = tempfile::tempdir().unwrap();
    for code in [0, 1, 7, 100, 255] {
        let out = run(&sh_spec(&format!("exit {code}"), dir.path()));
        exited(&out, code);
        assert!(!out.report.timed_out && !out.report.cancelled);
        assert_eq!(out.report.setup_error, None);
        assert_eq!(out.report.stragglers_killed, 0);
    }
}

#[test]
fn signal_is_reported_and_reraised() {
    let dir = tempfile::tempdir().unwrap();
    let out = run(&sh_spec("kill -TERM $$", dir.path()));
    assert_eq!(
        out.report.status,
        Some(BuilderStatus::Signaled {
            signal: 15,
            core_dumped: false
        })
    );
    assert_eq!(out.status.signal(), Some(15));
    // Rust ignores SIGPIPE in the helper, so it is relayed as 128 + 13.
    let out = run(&sh_spec("kill -PIPE $$", dir.path()));
    assert_eq!(
        out.report.status,
        Some(BuilderStatus::Signaled {
            signal: 13,
            core_dumped: false
        })
    );
    assert_eq!(out.status.code(), Some(128 + 13));
}

#[test]
fn output_is_captured_in_order() {
    let dir = tempfile::tempdir().unwrap();
    let out = run(&sh_spec(
        "echo out; echo err >&2; echo out2; printf 'no newline'",
        dir.path(),
    ));
    exited(&out, 0);
    assert_eq!(out.builder_output(), "out\nerr\nout2\nno newline");
    // Nothing but the handshake precedes the builder's output.
    assert!(out.log.starts_with(b"\x02\n"));
}

#[test]
fn large_output_and_spec() {
    let dir = tempfile::tempdir().unwrap();
    // Below MAX_ARG_STRLEN (128 KiB per string).
    let big = "x".repeat(100_000);
    let mut spec = sh_spec(
        r#"printf %s "$BIG" | wc -c; i=0; while [ $i -lt 2000 ]; do echo line $i; i=$((i+1)); done"#,
        dir.path(),
    );
    spec.env.insert("BIG".into(), big.into());
    let out = run(&spec);
    exited(&out, 0);
    let output = out.builder_output();
    let mut lines = output.lines();
    assert_eq!(lines.next().map(str::trim), Some("100000"));
    assert_eq!(lines.count(), 2000);
}

#[test]
fn timeout_kills_the_whole_tree() {
    let dir = tempfile::tempdir().unwrap();
    // A background child, a double-forked orphan (reparented to the helper),
    // one with all its stdio detached, a `setsid` escape out of the builder's
    // process group (when util-linux is on PATH), and the builder itself, all
    // sleeping.
    let setsid = common::try_tool("setsid");
    let script = format!(
        r#"
        sleep 1000 & echo $! >> pids
        ( /bin/sh -c 'echo $$ >> pids; exec sleep 1000' & )
        /bin/sh -c 'echo $$ >> pids; exec sleep 1000' </dev/null >/dev/null 2>&1 &
        {}
        sleep 1000
    "#,
        setsid.as_ref().map_or(String::new(), |s| format!(
            "( {} /bin/sh -c 'echo $$ >> pids; exec sleep 1000' </dev/null >/dev/null 2>&1 & )",
            s.display()
        ))
    );
    let mut spec = sh_spec(&script, dir.path());
    spec.timeout_secs = Some(1);
    let start = Instant::now();
    let out = run(&spec);
    let elapsed = start.elapsed();
    assert!(elapsed < Duration::from_secs(30), "{elapsed:?}");
    assert!(elapsed >= Duration::from_secs(1), "{elapsed:?}");
    assert!(out.report.timed_out);
    assert!(!out.report.cancelled);
    assert_eq!(
        out.report.status,
        Some(BuilderStatus::Signaled {
            signal: 9,
            core_dumped: false
        })
    );
    assert_eq!(out.status.signal(), Some(9));
    assert_eq!(
        assert_all_dead(dir.path()),
        3 + usize::from(setsid.is_some())
    );
}

#[test]
fn stragglers_are_killed_when_the_builder_exits() {
    let dir = tempfile::tempdir().unwrap();
    let script = r#"
        sleep 1000 & echo $! >> pids
        ( /bin/sh -c 'echo $$ >> pids; exec sleep 1000' & )
        exit 3
    "#;
    let start = Instant::now();
    let out = run(&sh_spec(script, dir.path()));
    assert!(start.elapsed() < Duration::from_secs(30));
    exited(&out, 3);
    assert!(out.report.stragglers_killed >= 2, "{:?}", out.report);
    assert_eq!(assert_all_dead(dir.path()), 2);
}

#[test]
fn closing_the_lifeline_cancels() {
    let dir = tempfile::tempdir().unwrap();
    let mut spec = sh_spec(
        "sleep 1000 & echo $! >> pids; echo started; sleep 1000",
        dir.path(),
    );
    spec.lifeline = true;
    let mut child = Command::new(common::HELPER)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    stdin.write_all(&spec.to_line()).unwrap();
    // Wait until the builder runs, then close the lifeline.
    let mut stderr = child.stderr.take().unwrap();
    let mut log = Vec::new();
    let mut byte = [0u8];
    while !log.ends_with(b"started\n") {
        assert_eq!(stderr.read(&mut byte).unwrap(), 1, "{log:?}");
        log.push(byte[0]);
    }
    drop(stdin);
    let report = Report::parse(&common::read_all(child.stdout.take().unwrap())).unwrap();
    let status = child.wait().unwrap();
    assert!(report.cancelled && !report.timed_out, "{report:?}");
    assert_eq!(
        report.status,
        Some(BuilderStatus::Signaled {
            signal: 9,
            core_dumped: false
        })
    );
    assert_eq!(status.signal(), Some(9));
    assert_eq!(assert_all_dead(dir.path()), 1);
}

#[test]
fn lifeline_input_after_the_spec_cancels() {
    let dir = tempfile::tempdir().unwrap();
    let mut spec = sh_spec("sleep 1000", dir.path());
    spec.lifeline = true;
    let mut line = spec.to_line();
    line.extend_from_slice(b"cancel\n");
    let start = Instant::now();
    let out = run_line(&line);
    assert!(start.elapsed() < Duration::from_secs(30));
    assert!(out.report.cancelled);
    // Without the lifeline, closing stdin is normal.
    let out = run(&sh_spec("sleep 0.1; exit 4", dir.path()));
    exited(&out, 4);
    assert!(!out.report.cancelled);
}

#[test]
fn setup_errors() {
    let dir = tempfile::tempdir().unwrap();
    let setup_failed = |out: &Outcome, needle: &str| {
        assert_eq!(out.status.code(), Some(EXIT_SETUP_FAILED));
        assert_eq!(out.report.status, None);
        let err = out.report.setup_error.as_deref().unwrap_or_default();
        assert!(err.contains(needle), "{err:?} lacks {needle:?}");
        let log = String::from_utf8_lossy(&out.log);
        assert!(log.starts_with('\x01') && log.ends_with('\n'), "{log:?}");
        assert!(!log.contains('\x02'), "{log:?}");
    };
    setup_failed(&run_line(b"{not json\n"), "parsing the sandbox spec");
    setup_failed(&run_line(b""), "no complete line");

    let mut spec = sh_spec("echo no", dir.path());
    spec.isolation = Isolation::Namespaces(NamespaceSpec::new(
        "relative".into(),
        "/nix/store".into(),
        true,
    ));
    setup_failed(&run(&spec), "must be an absolute path");

    // allow-new-privileges without CAP_SYS_ADMIN: the filter cannot be
    // installed (as upstream). Only if the runner itself is not NNP.
    let own = std::fs::read_to_string("/proc/self/status").unwrap();
    if own.contains("NoNewPrivs:\t0") {
        let mut spec = sh_spec("echo no", dir.path());
        spec.hardening.no_new_privs = false;
        setup_failed(&run(&spec), "seccomp");
    }

    // Detected in stage 2 (after the spawn), still a setup error.
    let spec = sh_spec("echo no", &dir.path().join("missing"));
    setup_failed(&run(&spec), "changing into");
}

#[test]
fn exec_failure_is_a_builder_failure() {
    let dir = tempfile::tempdir().unwrap();
    let spec = SandboxSpec {
        builder: dir.path().join("no-such-builder"),
        ..sh_spec("", dir.path())
    };
    let out = run(&spec);
    // As upstream: "\2" was sent, then the error in the log and exit 1.
    exited(&out, 1);
    let err = out.report.exec_error.as_deref().unwrap();
    assert!(
        err.contains("executing") && err.contains("no-such-builder"),
        "{err}"
    );
    assert!(out.builder_output().contains("executing"));
}

#[test]
fn pty_output() {
    use std::os::unix::ffi::OsStrExt;

    use rustix::pty::{OpenptFlags, grantpt, openpt, ptsname, unlockpt};

    let dir = tempfile::tempdir().unwrap();
    let master = openpt(OpenptFlags::RDWR | OpenptFlags::NOCTTY | OpenptFlags::CLOEXEC).unwrap();
    grantpt(&master).unwrap();
    unlockpt(&master).unwrap();
    let name = ptsname(&master, Vec::new()).unwrap();
    let slave = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(std::ffi::OsStr::from_bytes(name.as_bytes()))
        .unwrap();
    let mut child = Command::new(common::HELPER)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::from(slave))
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(
            &sh_spec(
                "[ -t 1 ] && [ -t 2 ] && echo tty; [ -t 0 ] || echo no-tty-stdin",
                dir.path(),
            )
            .to_line(),
        )
        .unwrap();
    let report = Report::parse(&common::read_all(child.stdout.take().unwrap())).unwrap();
    assert_eq!(child.wait().unwrap().code(), Some(0));
    assert_eq!(report.status, Some(BuilderStatus::Exited { code: 0 }));
    // The last slave is gone: the master reads the rest, then EIO.
    let mut master = File::from(master);
    let mut log = Vec::new();
    let mut buf = [0u8; 4096];
    while let Ok(n @ 1..) = master.read(&mut buf) {
        log.extend_from_slice(&buf[..n]);
    }
    let log = String::from_utf8_lossy(&log).replace("\r\n", "\n");
    assert_eq!(log, "\x02\ntty\nno-tty-stdin\n");
}

#[test]
fn tools_are_in_the_store_or_host() {
    // Sanity for the other tests: the builder PATH is a real directory.
    assert!(tool_dir().is_dir());
}

#[test]
fn killing_the_helper_kills_the_builder() {
    let dir = tempfile::tempdir().unwrap();
    // The builder itself becomes `sleep` (PR_SET_PDEATHSIG survives exec).
    let spec = sh_spec("echo $$ >> pids; echo started; exec sleep 1000", dir.path());
    let mut child = Command::new(common::HELPER)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(&spec.to_line())
        .unwrap();
    let mut stderr = child.stderr.take().unwrap();
    let mut log = Vec::new();
    let mut byte = [0u8];
    while !log.ends_with(b"started\n") {
        assert_eq!(stderr.read(&mut byte).unwrap(), 1, "{log:?}");
        log.push(byte[0]);
    }
    child.kill().unwrap();
    child.wait().unwrap();
    // EOF on the log once the builder is gone.
    let rest = common::read_all(stderr);
    assert!(rest.is_empty(), "{rest:?}");
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let pid = std::fs::read_to_string(dir.path().join("pids")).unwrap();
        let stat =
            std::fs::read_to_string(format!("/proc/{}/stat", pid.trim())).unwrap_or_default();
        let alive = stat.contains("(sleep)") && !stat.contains(") Z ");
        if !alive {
            break;
        }
        assert!(Instant::now() < deadline, "builder survived: {stat}");
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// Concern 34: a daemon `SIGKILL` closes the lifeline (the kernel closes
/// its end of the pipe), and the helper kills the whole tree, including a
/// double-forked orphan and a `setsid` escape.
#[test]
fn daemon_sigkill_cancels_the_whole_tree() {
    let dir = tempfile::tempdir().unwrap();
    let setsid = common::try_tool("setsid");
    let script = format!(
        r#"
        sleep 1000 & echo $! >> pids
        ( /bin/sh -c 'echo $$ >> pids; exec sleep 1000' & )
        {}
        echo started; sleep 1000
    "#,
        setsid.as_ref().map_or(String::new(), |s| format!(
            "( {} /bin/sh -c 'echo $$ >> pids; exec sleep 1000' </dev/null >/dev/null 2>&1 & )",
            s.display()
        ))
    );
    let mut spec = sh_spec(&script, dir.path());
    spec.lifeline = true;
    let (read, mut write) = std::io::pipe().unwrap();
    write.write_all(&spec.to_line()).unwrap();
    let mut helper = Command::new(common::HELPER)
        .stdin(Stdio::from(read))
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    // The stand-in daemon holds the only other copy of the lifeline.
    let mut daemon = Command::new(tool("sleep"))
        .arg("1000")
        .stdin(Stdio::null())
        .stdout(Stdio::from(write))
        .spawn()
        .unwrap();
    let mut stderr = helper.stderr.take().unwrap();
    let mut log = Vec::new();
    let mut byte = [0u8];
    while !log.ends_with(b"started\n") {
        assert_eq!(stderr.read(&mut byte).unwrap(), 1, "{log:?}");
        log.push(byte[0]);
    }
    // Every process has written its pid.
    let want = 2 + usize::from(setsid.is_some());
    let deadline = Instant::now() + Duration::from_secs(10);
    while std::fs::read_to_string(dir.path().join("pids"))
        .unwrap_or_default()
        .lines()
        .count()
        < want
    {
        assert!(Instant::now() < deadline);
        std::thread::sleep(Duration::from_millis(10));
    }
    daemon.kill().unwrap();
    daemon.wait().unwrap();
    let out = common::read_all(helper.stdout.take().unwrap());
    helper.wait().unwrap();
    let report = Report::parse(&out).unwrap();
    assert!(report.cancelled, "{report:?}");
    assert_eq!(assert_all_dead(dir.path()), want);
}

/// Concern 34: when the helper itself is killed, its [`Started`] line gave
/// the builder's pid, and [`kill_build_session`] kills what the builder's
/// `PR_SET_PDEATHSIG` does not reach (its children in the session).
///
/// [`Started`]: ekabuild_sandbox::Started
/// [`kill_build_session`]: ekabuild_sandbox::kill_build_session
#[test]
fn helper_sigkill_then_session_kill() {
    use ekabuild_sandbox::HelperLine;
    let dir = tempfile::tempdir().unwrap();
    let script = r#"
        sleep 1000 & echo $! >> pids
        ( /bin/sh -c 'echo $$ >> pids; exec sleep 1000' & )
        echo started; sleep 1000
    "#;
    let mut spec = sh_spec(script, dir.path());
    spec.lifeline = true;
    let mut helper = Command::new(common::HELPER)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = helper.stdin.take().unwrap();
    stdin.write_all(&spec.to_line()).unwrap();
    let mut stdout = std::io::BufReader::new(helper.stdout.take().unwrap());
    let mut line = Vec::new();
    std::io::BufRead::read_until(&mut stdout, b'\n', &mut line).unwrap();
    let Ok(HelperLine::Started(started)) = HelperLine::parse(line.trim_ascii_end()) else {
        panic!("expected the started line first: {line:?}");
    };
    let mut stderr = helper.stderr.take().unwrap();
    let mut log = Vec::new();
    let mut byte = [0u8];
    while !log.ends_with(b"started\n") {
        assert_eq!(stderr.read(&mut byte).unwrap(), 1, "{log:?}");
        log.push(byte[0]);
    }
    let deadline = Instant::now() + Duration::from_secs(10);
    while std::fs::read_to_string(dir.path().join("pids"))
        .unwrap_or_default()
        .lines()
        .count()
        < 2
    {
        assert!(Instant::now() < deadline);
        std::thread::sleep(Duration::from_millis(10));
    }
    helper.kill().unwrap();
    helper.wait().unwrap();
    // The process group (one signal) and the session's members.
    assert!(ekabuild_sandbox::kill_build_session(started.started.builder_pid) >= 1);
    let deadline = Instant::now() + Duration::from_secs(10);
    while std::panic::catch_unwind(|| assert_all_dead(dir.path())).is_err() {
        assert!(Instant::now() < deadline, "the build's processes survived");
        std::thread::sleep(Duration::from_millis(20));
    }
    drop(stdin);
}

/// Concern 34: builder, arguments and environment are bytes, not UTF-8.
#[test]
fn non_utf8_arguments_and_environment() {
    use std::ffi::OsString;
    use std::os::unix::ffi::OsStringExt;
    let dir = tempfile::tempdir().unwrap();
    let bytes = |b: &[u8]| OsString::from_vec(b.to_vec());
    let mut spec = sh_spec(
        r#"printf '%s|%s' "$1" "$V" | od -An -tx1 | tr -d ' \n'"#,
        dir.path(),
    );
    spec.args.extend([bytes(b"name"), bytes(b"a\xffb")]);
    spec.env.insert("V".into(), bytes(b"\x80\xfe"));
    spec.env.insert(bytes(b"N\xff"), "x".into());
    let line = spec.to_line();
    assert_eq!(serde_json::from_slice::<SandboxSpec>(&line).unwrap(), spec);
    let out = run_line(&line);
    exited(&out, 0);
    assert_eq!(out.builder_output(), "61ff627c80fe");
}
