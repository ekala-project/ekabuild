//! Stage 1: read the spec, spawn stage 2, supervise, tear down, report.

use std::fs::File;
use std::io::{BufRead, BufReader, Read, Write};
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::time::{Duration, Instant};

use rustix::event::{PollFd, PollFlags, Timespec};
use rustix::io::Errno;
use rustix::process::{Pid, PidfdFlags, Resource, Rlimit, Signal};

use super::{STAGE2_ARG, isolation, procs, setup_failure_message};
use crate::{BuilderStatus, EXIT_SETUP_FAILED, MAX_SPEC_BYTES, Report, SandboxSpec};

/// What stage 2 writes on its status pipe right before `exec`. On a
/// successful `exec` the pipe then reaches EOF; on failure stage 2 writes
/// [`EXEC_FAILED`] and the error.
pub(super) const READY: &[u8] = b"ready\n";
pub(super) const EXEC_FAILED: &[u8] = b"exec-failed ";

pub(super) fn run() -> ! {
    let report = match supervise() {
        Ok(report) => report,
        Err(message) => {
            setup_failure_message(&message);
            Report::setup_failed(message)
        }
    };
    if let Ok(mut json) = serde_json::to_vec(&report) {
        json.push(b'\n');
        let _ = std::io::stdout().write_all(&json);
    }
    let _ = std::io::stdout().flush();
    relay(report.status)
}

/// Exit like the builder did.
fn relay(status: Option<BuilderStatus>) -> ! {
    match status {
        None => std::process::exit(EXIT_SETUP_FAILED),
        Some(BuilderStatus::Exited { code }) => std::process::exit(code),
        Some(BuilderStatus::Signaled { signal, .. }) => {
            // No core dump of our own (set in `supervise`, repeated in case
            // we failed before that).
            no_core_dumps();
            if let Some(sig) = Signal::from_named_raw(signal) {
                let _ = rustix::process::kill_process(rustix::process::getpid(), sig);
            }
            // Ignored by this process (Rust ignores SIGPIPE) or not fatal.
            std::process::exit(128 + signal)
        }
    }
}

fn no_core_dumps() {
    let old = rustix::process::getrlimit(Resource::Core);
    let _ = rustix::process::setrlimit(
        Resource::Core,
        Rlimit {
            current: Some(0),
            maximum: old.maximum,
        },
    );
}

fn supervise() -> Result<Report, String> {
    // Our own stdin is the spec followed by the optional lifeline.
    let stdin_fd = std::io::stdin()
        .as_fd()
        .try_clone_to_owned()
        .map_err(|e| format!("duplicating stdin: {e}"))?;
    let mut reader = BufReader::new(File::from(stdin_fd)).take(MAX_SPEC_BYTES);
    let mut line = Vec::new();
    reader
        .read_until(b'\n', &mut line)
        .map_err(|e| format!("reading the sandbox spec: {e}"))?;
    if line.last() != Some(&b'\n') {
        return Err("reading the sandbox spec: no complete line on stdin".into());
    }
    // Input after the spec line already counts as a cancellation.
    let lifeline_input = !reader.get_ref().buffer().is_empty();
    let lifeline = reader.into_inner().into_inner();

    let spec: SandboxSpec =
        serde_json::from_slice(&line).map_err(|e| format!("parsing the sandbox spec: {e}"))?;
    spec.validate().map_err(|e| e.to_string())?;

    let leaked = procs::inheritable_fds().map_err(|e| format!("listing open fds: {e}"))?;
    if !leaked.is_empty() {
        return Err(format!(
            "refusing to run: inherited fds {leaked:?} are not close-on-exec and would leak \
             into the builder"
        ));
    }

    // Orphaned descendants are reparented to us, so we can reap all of them.
    rustix::process::set_child_subreaper(Some(rustix::process::getpid()))
        .map_err(|e| format!("PR_SET_CHILD_SUBREAPER: {e}"))?;
    no_core_dumps();
    isolation::enter(&spec.isolation)?;

    let mut child = spawn_stage2(&spec)?;
    let pid = Pid::from_child(&child);
    let builder_pid = Some(child.id());

    let mut report = Report {
        status: None,
        setup_error: None,
        exec_error: None,
        builder_pid,
        timed_out: false,
        cancelled: false,
        stragglers_killed: 0,
    };

    // The pidfd must be opened before the child can be reaped: it is our
    // unreaped child, so the pid cannot have been reused.
    let pidfd = rustix::process::pidfd_open(pid, PidfdFlags::empty())
        .map_err(|e| format!("pidfd_open: {e}"));
    let start = Instant::now();
    let deadline = spec.timeout_secs.map(|s| start + Duration::from_secs(s));

    // Stage 2's setup result. Read before waiting on the builder: stage 2
    // writes at most one short line, and EOF comes at `exec` or exit.
    let mut status_line = Vec::new();
    if let Some(mut out) = child.stdout.take() {
        let _ = out.read_to_end(&mut status_line);
    }

    let event = match &pidfd {
        _ if lifeline_input && spec.lifeline => Event::Cancelled,
        Ok(pidfd) => wait_for(pidfd, spec.lifeline.then(|| lifeline.as_fd()), deadline),
        Err(_) => Event::Exited,
    };
    match event {
        Event::Exited => {}
        Event::TimedOut | Event::Cancelled => {
            report.timed_out = event == Event::TimedOut;
            report.cancelled = event == Event::Cancelled;
            // Builder's group first (it is the group leader after setsid),
            // then the builder itself in case it has not called setsid yet.
            let _ = rustix::process::kill_process_group(pid, Signal::KILL);
            let _ = rustix::process::kill_process(pid, Signal::KILL);
        }
    }
    let status = wait_child(&mut child)?;
    drop(pidfd);
    report.stragglers_killed = procs::kill_and_reap_all();

    if status_line == READY {
        report.status = Some(builder_status(status));
    } else if let Some(msg) = status_line
        .strip_prefix(READY)
        .and_then(|r| r.strip_prefix(EXEC_FAILED))
    {
        report.status = Some(builder_status(status));
        report.exec_error = Some(String::from_utf8_lossy(msg).trim_end().to_owned());
    } else {
        // Stage 2 failed during setup: it sends its error here, and stage 1
        // owns the "\1" message on the log.
        let msg = String::from_utf8_lossy(&status_line).trim_end().to_owned();
        let msg = if msg.is_empty() {
            format!("sandbox stage 2 failed during setup ({})", describe(status))
        } else {
            msg
        };
        setup_failure_message(&msg);
        report.setup_error = Some(msg);
    }
    Ok(report)
}

fn spawn_stage2(spec: &SandboxSpec) -> Result<Child, String> {
    let mut cmd = Command::new("/proc/self/exe");
    cmd.arg0("ekabuild-sandbox")
        .arg(STAGE2_ARG)
        .arg(rustix::process::getpid().as_raw_nonzero().get().to_string())
        .env_clear()
        .current_dir("/")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit());
    let mut child = cmd
        .spawn()
        .map_err(|e| format!("spawning sandbox stage 2: {e}"))?;
    let line = spec.to_line();
    if let Some(mut stdin) = child.stdin.take() {
        // A write error means stage 2 died; its status says why.
        let _ = stdin.write_all(&line);
    }
    Ok(child)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Event {
    Exited,
    TimedOut,
    Cancelled,
}

/// Wait until the child exits, the deadline passes or the lifeline fires.
fn wait_for(pidfd: &OwnedFd, lifeline: Option<BorrowedFd<'_>>, deadline: Option<Instant>) -> Event {
    loop {
        let timeout = match deadline {
            None => None,
            Some(d) => {
                let left = d.saturating_duration_since(Instant::now());
                if left.is_zero() {
                    return Event::TimedOut;
                }
                Some(Timespec {
                    tv_sec: i64::try_from(left.as_secs()).unwrap_or(i64::MAX),
                    tv_nsec: i64::from(left.subsec_nanos()),
                })
            }
        };
        let mut fds = vec![PollFd::new(pidfd, PollFlags::IN)];
        if let Some(l) = &lifeline {
            fds.push(PollFd::new(l, PollFlags::IN));
        }
        match rustix::event::poll(&mut fds, timeout.as_ref()) {
            Ok(_) => {
                if !fds[0].revents().is_empty() {
                    return Event::Exited;
                }
                // Readable, HUP or ERR: data or EOF, both cancel.
                if fds.get(1).is_some_and(|l| !l.revents().is_empty()) {
                    return Event::Cancelled;
                }
            }
            Err(Errno::INTR) => {}
            // Cannot poll: fall back to a plain wait for the child.
            Err(_) => return Event::Exited,
        }
    }
}

fn wait_child(child: &mut Child) -> Result<ExitStatus, String> {
    loop {
        match child.wait() {
            Ok(status) => return Ok(status),
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => return Err(format!("waiting for the builder: {e}")),
        }
    }
}

fn builder_status(status: ExitStatus) -> BuilderStatus {
    match (status.code(), status.signal()) {
        (Some(code), _) => BuilderStatus::Exited { code },
        (None, Some(signal)) => BuilderStatus::Signaled {
            signal,
            core_dumped: status.core_dumped(),
        },
        // Neither exited nor signalled cannot be reported by `wait`.
        (None, None) => BuilderStatus::Exited {
            code: EXIT_SETUP_FAILED,
        },
    }
}

fn describe(status: ExitStatus) -> String {
    match builder_status(status) {
        BuilderStatus::Exited { code } => format!("exit code {code}"),
        BuilderStatus::Signaled { signal, .. } => format!("signal {signal}"),
    }
}
