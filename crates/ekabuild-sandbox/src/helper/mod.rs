//! The helper binary's two stages. Not a stable API: only `main.rs` calls
//! [`main`]. Everything here runs in a single-threaded process (required by
//! `unshare(CLONE_NEWUSER)` in M3b, and by `PR_SET_PDEATHSIG`, which tracks
//! the parent *thread*).

use std::io::Write;

mod isolation;
mod procs;
mod stage1;
mod stage2;

/// The argument that selects stage 2; followed by stage 1's pid.
const STAGE2_ARG: &str = "--stage2";

/// Dispatch on argv: no arguments is stage 1, `--stage2 <pid>` stage 2.
pub fn main() -> ! {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    match args.as_slice() {
        [] => stage1::run(),
        [flag, parent] if flag == STAGE2_ARG => stage2::run(parent),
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
