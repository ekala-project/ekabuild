//! The helper binary's two stages. Not a stable API: only `main.rs` calls
//! [`main`]. Everything here runs in a single-threaded process (required by
//! `unshare(CLONE_NEWUSER)` in M3b, and by `PR_SET_PDEATHSIG`, which tracks
//! the parent *thread*).

use std::io::Write;

mod builddir;
mod isolation;
mod landlock;
mod mounts;
mod netlink;
mod pasta;
mod probe;
mod procs;
mod stage1;
mod stage2;
mod userns;

/// The argument that selects stage 2; followed by stage 1's pid.
const STAGE2_ARG: &str = "--stage2";

/// Dispatch on argv: no arguments is stage 1, `--stage2 <pid>` stage 2,
/// `--probe` the kernel probe ([`crate::probe`]).
pub fn main() -> ! {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    match args.as_slice() {
        [] => stage1::run(),
        [flag, parent] if flag == STAGE2_ARG => stage2::run(parent),
        [flag] if flag == crate::probe::PROBE_ARG => probe::run(),
        [flag] if flag == probe::PROBE_CHILD_ARG => probe::run_child(),
        [flag, rest @ ..] if flag == crate::userns::ANCHOR_ARG => userns::run_anchor(rest),
        [flag, rest @ ..] if flag == crate::userns::HOLD_ARG => userns::run_hold(rest),
        [flag, fd] if flag == crate::userns::CHECK_ARG => userns::run_check(fd),
        [flag, rest @ ..] if flag == crate::userns::SERVE_ARG => userns::run_serve(rest),
        [flag, rest @ ..] if flag == pasta::LAUNCH_ARG => pasta::run_launcher(rest),
        [flag, rest @ ..] if flag == crate::userns::CHOWN_ARG => userns::run_chown(rest),
        _ => {
            setup_failure_message(
                "ekabuild-sandbox takes no arguments; it reads its spec from stdin",
            );
            std::process::exit(crate::EXIT_SETUP_FAILED)
        }
    }
}

/// Write upstream's setup-failure marker plus the message to stderr (the
/// build log).
fn setup_failure_message(msg: &str) {
    let mut line = Vec::with_capacity(msg.len() + 2);
    line.push(1);
    line.extend(msg.bytes().map(|b| if b == b'\n' { b' ' } else { b }));
    line.push(b'\n');
    let _ = std::io::stderr().write_all(&line);
}
