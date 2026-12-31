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

use super::{STAGE2_ARG, builddir, isolation, pasta, procs, setup_failure_message, userns};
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
    // On a socket, the first message may carry the anchor fd (M7a,
    // `userns_fd_passed`) and the build slot's lock; on a pipe nothing is
    // read here. The lock stays open until this process exits (after the
    // build's processes are gone and its files handed back), so no other
    // daemon of the user takes the slot before (concern 239).
    let (first, mut passed) = userns::recv_first(stdin_fd.as_fd())?;
    let passed_fd = (!passed.is_empty()).then(|| passed.remove(0));
    let _slot_lock = passed;
    let mut reader = BufReader::new(std::io::Cursor::new(first).chain(File::from(stdin_fd)))
        .take(MAX_SPEC_BYTES);
    let mut line = Vec::new();
    reader
        .read_until(b'\n', &mut line)
        .map_err(|e| format!("reading the sandbox spec: {e}"))?;
    if line.last() != Some(&b'\n') {
        return Err("reading the sandbox spec: no complete line on stdin".into());
    }
    // Input after the spec line already counts as a cancellation, or as
    // control requests: what is buffered, then what is left of the first
    // message.
    let mut early_input = reader.get_ref().buffer().to_vec();
    let (rest, lifeline) = reader.into_inner().into_inner().into_inner();
    let pos = usize::try_from(rest.position()).unwrap_or(usize::MAX);
    early_input.extend_from_slice(rest.get_ref().get(pos..).unwrap_or_default());

    let spec: SandboxSpec =
        serde_json::from_slice(&line).map_err(|e| format!("parsing the sandbox spec: {e}"))?;
    spec.validate().map_err(|e| e.to_string())?;
    let control = (spec.lifeline && spec.control).then(|| Control {
        isolation: spec.isolation.clone(),
        pending: Vec::new(),
    });
    let lifeline_input = !early_input.is_empty() && control.is_none();

    // Concern 290: the build directory the daemon created, opened and
    // checked first; spec paths below it are reached through it.
    let build_dir = builddir::BuildDir::open(&spec)?;
    // M7a: adopt the anchor namespace fd (marking it close-on-exec) and
    // open the hand-back trees while still in the host's mount namespace.
    let slot = userns::Slot::open(&spec, passed_fd, build_dir.as_ref())?;

    // No inherited fd may reach the builder. Mark every fd above 2
    // close-on-exec (upstream's `closeExtraFDs`, concern 31); on a kernel
    // without `close_range` (before 5.11), refuse leaked ones instead.
    if ekabuild_sys::sandbox::cloexec_from(3).is_err() {
        let leaked = procs::inheritable_fds().map_err(|e| format!("listing open fds: {e}"))?;
        if !leaked.is_empty() {
            return Err(format!(
                "refusing to run: inherited fds {leaked:?} are not close-on-exec and would leak \
                 into the builder"
            ));
        }
    }

    let result = supervise_spec(
        &spec,
        slot.as_ref(),
        build_dir.as_ref(),
        control,
        &early_input,
        lifeline_input,
        &lifeline,
    );
    let Some(slot) = slot else {
        return result;
    };
    // Whatever happened, no process of the build is left (reaped by
    // `supervise_spec`, or never started): hand its files back.
    procs::kill_and_reap_all();
    match (result, slot.hand_back()) {
        (r, Ok(())) => r,
        (Ok(mut report), Err(e)) => {
            report.hand_back_error = Some(e);
            Ok(report)
        }
        (Err(m), Err(e)) => Err(format!(
            "{m}; handing the build's files back to the daemon also failed: {e}"
        )),
    }
}

fn supervise_spec(
    spec: &SandboxSpec,
    slot: Option<&userns::Slot>,
    build_dir: Option<&builddir::BuildDir>,
    control: Option<Control>,
    early_input: &[u8],
    lifeline_input: bool,
    lifeline: &File,
) -> Result<Report, String> {
    // Orphaned descendants are reparented to us, so we can reap all of them.
    rustix::process::set_child_subreaper(Some(rustix::process::getpid()))
        .map_err(|e| format!("PR_SET_CHILD_SUBREAPER: {e}"))?;
    no_core_dumps();
    // `fod-network = pasta`: the launcher must start in the host's
    // namespaces, `pasta` itself once ours exist.
    let launcher = match &spec.isolation {
        crate::Isolation::Namespaces(ns) => ns.pasta.as_ref().map(pasta::Launcher::spawn),
        crate::Isolation::None => None,
    }
    .transpose()?;
    // Peers' and leases' builds: what the host is reachable at, read
    // before we leave its network namespace (concern 201).
    let host_prefixes = match &spec.isolation {
        crate::Isolation::Namespaces(ns) if ns.pasta.as_ref().is_some_and(|p| p.block_private) => {
            pasta::host_prefixes()?
        }
        _ => Vec::new(),
    };
    if let Some(slot) = slot {
        slot.enter(build_dir)?;
    }
    isolation::enter(&spec.isolation, slot.is_some(), build_dir)?;
    let pasta_pids = match launcher {
        Some(l) => l.start()?,
        None => Vec::new(),
    };
    if let crate::Isolation::Namespaces(ns) = &spec.isolation
        && ns.pasta.as_ref().is_some_and(|p| p.block_private)
        && let Err(e) = pasta::block_private(&host_prefixes)
    {
        pasta::stop(&pasta_pids);
        return Err(e);
    }
    let result = run_builder(spec, slot, control, early_input, lifeline_input, lifeline);
    pasta::stop(&pasta_pids);
    let mut report = result?;
    report.stragglers_killed = report
        .stragglers_killed
        .saturating_add(procs::kill_and_reap_all());
    Ok(report)
}

/// Spawn stage 2, supervise it and kill its tree (but not `pasta`).
fn run_builder(
    spec: &SandboxSpec,
    slot: Option<&userns::Slot>,
    mut control: Option<Control>,
    early_input: &[u8],
    lifeline_input: bool,
    lifeline: &File,
) -> Result<Report, String> {
    let (mut child, stage2_stdin) = spawn_stage2(spec, slot.is_some())?;
    let pid = Pid::from_child(&child);
    let builder_pid = Some(child.id());
    announce(child.id());

    let mut report = Report {
        status: None,
        setup_error: None,
        exec_error: None,
        builder_pid,
        timed_out: false,
        cancelled: false,
        stragglers_killed: 0,
        hand_back_error: None,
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
    let mut map_error = None;
    if let Some(mut out) = child.stdout.take() {
        if let (Some(slot), Some(mut stdin)) = (slot, stage2_stdin) {
            // Stage 2 asks for its nested maps first (M7a).
            let mut buf = [0u8; userns::USERNS_REQUEST.len()];
            let n = read_up_to(&mut out, &mut buf);
            if buf[..n] == *userns::USERNS_REQUEST {
                match userns::map_child(child.id(), &slot.map) {
                    Ok(()) => {
                        let _ = stdin.write_all(userns::USERNS_MAPPED);
                    }
                    Err(e) => map_error = Some(e),
                }
            } else {
                status_line.extend_from_slice(&buf[..n]);
            }
            drop(stdin);
        }
        let _ = out.read_to_end(&mut status_line);
    }
    if let Some(e) = map_error {
        status_line = e.into_bytes();
    }

    let early_ok = match control.as_mut() {
        Some(c) => c.feed(early_input),
        None => true,
    };
    let event = match &pidfd {
        _ if lifeline_input && spec.lifeline => Event::Cancelled,
        _ if !early_ok => Event::Cancelled,
        Ok(pidfd) => wait_for(
            pidfd,
            spec.lifeline.then(|| lifeline.as_fd()),
            deadline,
            control.as_mut(),
        ),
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
    // With namespaces, the builder's PID namespace died with it; what is
    // left is `pasta`, which the caller stops before the final sweep.
    if !matches!(&spec.isolation, crate::Isolation::Namespaces(ns) if ns.pasta.is_some()) {
        report.stragglers_killed = procs::kill_and_reap_all();
    }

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

/// Tell the daemon the builder's pid ([`crate::Started`]) before it runs.
fn announce(builder_pid: u32) {
    let line = crate::Started {
        started: crate::StartedBuilder { builder_pid },
    };
    if let Ok(mut json) = serde_json::to_vec(&line) {
        json.push(b'\n');
        let mut out = std::io::stdout();
        let _ = out.write_all(&json);
        let _ = out.flush();
    }
}

/// Read until `buf` is full or EOF; the number of bytes read.
fn read_up_to(r: &mut impl Read, buf: &mut [u8]) -> usize {
    let mut n = 0;
    while n < buf.len() {
        match r.read(&mut buf[n..]) {
            Ok(0) => break,
            Ok(k) => n += k,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(_) => break,
        }
    }
    n
}

/// Spawn stage 2 and send it the spec. With `keep_stdin` (M7a), stage 2's
/// stdin is returned for the "maps written" answer; otherwise it is closed.
fn spawn_stage2(
    spec: &SandboxSpec,
    keep_stdin: bool,
) -> Result<(Child, Option<std::process::ChildStdin>), String> {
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
    let mut stdin = child.stdin.take();
    if let Some(stdin) = stdin.as_mut() {
        // A write error means stage 2 died; its status says why.
        let _ = stdin.write_all(&line);
    }
    Ok((child, stdin.filter(|_| keep_stdin)))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Event {
    Exited,
    TimedOut,
    Cancelled,
}

/// The control channel ([`SandboxSpec::control`]).
struct Control {
    isolation: crate::Isolation,
    /// Bytes of an incomplete request line.
    pending: Vec<u8>,
}

impl Control {
    /// Handle the complete request lines in `data`; `false` if a line is
    /// not a request (which cancels the build, as any lifeline input
    /// without the control channel).
    fn feed(&mut self, data: &[u8]) -> bool {
        self.pending.extend_from_slice(data);
        while let Some(i) = self.pending.iter().position(|&b| b == b'\n') {
            let line: Vec<u8> = self.pending.drain(..=i).collect();
            let Ok(req) = serde_json::from_slice::<crate::ControlRequest>(&line) else {
                return false;
            };
            let result = self.handle(&req);
            let mut out =
                serde_json::to_vec(&crate::ControlReply { control: result }).unwrap_or_default();
            out.push(b'\n');
            let mut stdout = std::io::stdout();
            let _ = stdout.write_all(&out);
            let _ = stdout.flush();
        }
        true
    }

    fn handle(&self, req: &crate::ControlRequest) -> Result<(), String> {
        match (req, &self.isolation) {
            (crate::ControlRequest::AddPath { .. }, crate::Isolation::None) => Ok(()),
            (
                crate::ControlRequest::AddPath { source, target },
                crate::Isolation::Namespaces(ns),
            ) => isolation::add_path(ns, source, target),
        }
    }
}

/// Wait until the child exits, the deadline passes or the lifeline fires
/// (EOF, or input that is not a control request).
fn wait_for(
    pidfd: &OwnedFd,
    lifeline: Option<BorrowedFd<'_>>,
    deadline: Option<Instant>,
    mut control: Option<&mut Control>,
) -> Event {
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
                // Readable, HUP or ERR: data or EOF, both cancel, unless
                // the data are control requests.
                if fds.get(1).is_some_and(|l| !l.revents().is_empty()) {
                    let (Some(c), Some(l)) = (control.as_deref_mut(), lifeline) else {
                        return Event::Cancelled;
                    };
                    let mut buf = [0u8; 4096];
                    match rustix::io::read(l, &mut buf) {
                        Ok(0) => return Event::Cancelled,
                        Ok(n) => {
                            if !c.feed(&buf[..n]) {
                                return Event::Cancelled;
                            }
                        }
                        Err(Errno::INTR | Errno::AGAIN) => {}
                        Err(_) => return Event::Cancelled,
                    }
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
