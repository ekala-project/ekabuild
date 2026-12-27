//! Stage 2: become the builder.
//!
//! stdin is the spec (from stage 1), stdout the status pipe back to stage 1,
//! stderr the build log. Mirrors upstream's `runChild`
//! (`nix:src/libstore/unix/build/unix-derivation-builder.cc`) and
//! `commonChildInit` (`nix:src/libstore/unix/build/child.cc`).

use std::ffi::OsStr;
use std::fs::File;
use std::io::{BufRead, BufReader, Read, Write};
use std::os::fd::AsFd;
use std::os::unix::process::CommandExt;
use std::process::{Command, Stdio};

use rustix::fs::Mode;
use rustix::process::{Resource, Rlimit, Signal};

use super::isolation;
use super::stage1::{EXEC_FAILED, READY};
use crate::{EXIT_SETUP_FAILED, MAX_SPEC_BYTES, SandboxSpec};

pub(super) fn run(parent: &OsStr) -> ! {
    // A close-on-exec copy of the status pipe survives until `exec`: it
    // reports an `exec` failure after fd 1 has been replaced.
    let status = std::io::stdout()
        .as_fd()
        .try_clone_to_owned()
        .map(File::from);
    let Ok(mut status) = status else {
        std::process::exit(EXIT_SETUP_FAILED)
    };
    match setup(parent, &mut status) {
        Ok(mut cmd) => {
            // Fails (EPIPE) if stage 1 died before our PR_SET_PDEATHSIG: the
            // builder must not run unsupervised.
            if status.write_all(READY).is_err() {
                std::process::exit(EXIT_SETUP_FAILED)
            }
            // Upstream writes this right before `execve`, too.
            let _ = std::io::stderr().write_all(b"\x02\n");
            let err = cmd.exec();
            let builder = cmd.get_program().to_string_lossy().into_owned();
            let msg = format!("executing '{builder}': {err}");
            let mut line = EXEC_FAILED.to_vec();
            line.extend(msg.bytes().map(|b| if b == b'\n' { b' ' } else { b }));
            line.push(b'\n');
            let _ = status.write_all(&line);
            // As upstream after `sendException = false`: a plain message in
            // the log, exit code 1.
            let _ = std::io::stderr().write_all(format!("{msg}\n").as_bytes());
            std::process::exit(1)
        }
        Err(msg) => {
            let _ = status.write_all(msg.as_bytes());
            std::process::exit(EXIT_SETUP_FAILED)
        }
    }
}

/// Upstream's `setPersonality` (`nix:src/libstore/linux/personality.cc`).
fn set_personality(p: &crate::Personality) -> Result<(), String> {
    const PER_LINUX32: u32 = 0x0008;
    const ADDR_NO_RANDOMIZE: u32 = 0x0004_0000;
    const UNAME26: u32 = 0x0002_0000;
    const QUERY: u32 = 0xffff_ffff;
    use ekabuild_sys::sandbox::personality;
    if p.linux32 {
        personality(PER_LINUX32).map_err(|e| format!("cannot set 32-bit personality: {e}"))?;
    }
    if p.uname26 {
        let cur = personality(QUERY).map_err(|e| format!("cannot get personality: {e}"))?;
        personality(cur | UNAME26).map_err(|e| format!("cannot set UNAME26 personality: {e}"))?;
    }
    // Best effort, as upstream.
    if p.addr_no_randomize
        && let Ok(cur) = personality(QUERY)
    {
        let _ = personality(cur | ADDR_NO_RANDOMIZE);
    }
    Ok(())
}

/// Die with stage 1. Checked against the pid stage 1 passed, for the race
/// where it died before the prctl. As PID 1 of a new PID namespace our
/// parent is outside it and `getppid` is 0; the `READY` write to stage 1
/// then catches that race.
fn die_with_parent(parent: &OsStr) -> Result<(), String> {
    rustix::process::set_parent_process_death_signal(Some(Signal::KILL))
        .map_err(|e| format!("PR_SET_PDEATHSIG: {e}"))?;
    let expected = parent.to_str().and_then(|s| s.parse::<i32>().ok());
    let actual = rustix::process::getppid().map(|p| p.as_raw_nonzero().get());
    let own_pid_ns = rustix::process::getpid().as_raw_nonzero().get() == 1;
    if expected.is_none() || (expected != actual && !(own_pid_ns && actual.is_none())) {
        return Err("sandbox stage 1 exited before stage 2 started".into());
    }
    Ok(())
}

/// Everything up to the `exec`; returns the builder's command.
fn setup(parent: &OsStr, status: &mut File) -> Result<Command, String> {
    die_with_parent(parent)?;

    // The spec is one line; with M7a's id map, stage 1 answers on the same
    // pipe later ([`super::userns::become_build_user`]).
    let mut input = BufReader::new(std::io::stdin().lock());
    let mut buf = Vec::new();
    (&mut input)
        .take(MAX_SPEC_BYTES)
        .read_until(b'\n', &mut buf)
        .map_err(|e| format!("reading the sandbox spec: {e}"))?;
    let spec: SandboxSpec =
        serde_json::from_slice(&buf).map_err(|e| format!("parsing the sandbox spec: {e}"))?;
    spec.validate().map_err(|e| e.to_string())?;

    // Own session and process group: no controlling terminal, no terminal
    // signals, and stage 1 can kill the group (`commonChildInit`).
    rustix::process::setsid().map_err(|e| format!("creating a new session: {e}"))?;

    isolation::prepare_root(&spec.isolation)?;

    if let Some(map) = &spec.id_map {
        super::userns::become_build_user(map, status, &mut input)?;
        // Changing credentials cleared the parent-death signal.
        die_with_parent(parent)?;
    }

    std::env::set_current_dir(&spec.cwd)
        .map_err(|e| format!("changing into {}: {e}", spec.cwd.display()))?;

    // Hardening, in upstream's order: NO_NEW_PRIVS, seccomp, Landlock,
    // personality (`enterChroot`), then RLIMIT_CORE and umask (`runChild`).
    if spec.hardening.no_new_privs {
        rustix::thread::set_no_new_privs(true)
            .map_err(|e| format!("failed to set PR_SET_NO_NEW_PRIVS: {e}"))?;
    }
    if spec.hardening.filter_syscalls {
        let prog = crate::seccomp::native_filter().map_err(|e| e.to_string())?;
        ekabuild_sys::sandbox::install_seccomp_filter(&prog)
            .map_err(|e| format!("unable to load seccomp BPF program: {e}"))?;
    }
    if spec.hardening.landlock {
        // A setup debug line, as upstream's warning on a kernel without it.
        let _ = std::io::stderr()
            .write_all(b"landlock: not supported by this ekabuild-sandbox build, skipped\n");
    }
    set_personality(&spec.hardening.personality)?;
    // Disable core dumps. Upstream sets {0, RLIM_INFINITY}, which an
    // unprivileged process cannot do with a lower hard limit; keep the hard
    // limit instead.
    let old = rustix::process::getrlimit(Resource::Core);
    rustix::process::setrlimit(
        Resource::Core,
        Rlimit {
            current: Some(0),
            maximum: old.maximum,
        },
    )
    .map_err(|e| format!("setting RLIMIT_CORE: {e}"))?;
    // Not group-writable: output registration rejects such files.
    rustix::process::umask(Mode::from_raw_mode(0o022));

    // stdout is a copy of stderr (the log), as upstream's
    // `dup2(STDERR_FILENO, STDOUT_FILENO)`; this also replaces fd 1, the
    // status pipe, at `exec`.
    let log = std::io::stderr()
        .as_fd()
        .try_clone_to_owned()
        .map_err(|e| format!("cannot dup stderr into stdout: {e}"))?;

    let arg0 = spec
        .builder
        .file_name()
        .unwrap_or(spec.builder.as_os_str())
        .to_owned();
    let mut cmd = Command::new(&spec.builder);
    cmd.arg0(arg0)
        .args(&spec.args)
        .env_clear()
        .envs(&spec.env)
        .stdin(Stdio::null())
        .stdout(Stdio::from(log))
        .stderr(Stdio::inherit());
    Ok(cmd)
}
