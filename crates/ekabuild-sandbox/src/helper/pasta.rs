//! Stage 1's side of `fod-network = pasta` ([`crate::pasta`]): a launcher
//! spawned in the host's namespaces that `exec`s `pasta` once stage 1 has
//! made its network namespace.

use std::ffi::OsString;
use std::io::{Read, Write};
use std::process::{Child, Command, Stdio};

use rustix::process::{Pid, Signal, WaitOptions};

use super::procs;
use crate::pasta::PastaSpec;

/// `ekabuild-sandbox --pasta-launch PROGRAM ARGS…`: wait for [`GO`] on
/// stdin, then `exec` the program; anything else (stage 1 died) exits.
pub(super) const LAUNCH_ARG: &str = "--pasta-launch";
const GO: &[u8] = b"go\n";

/// The launcher's `main`.
pub(super) fn run_launcher(args: &[OsString]) -> ! {
    use std::os::unix::process::CommandExt;
    let mut buf = [0u8; GO.len()];
    let ok = std::io::stdin().read_exact(&mut buf).is_ok() && buf == GO;
    let Some((program, rest)) = args.split_first().filter(|_| ok) else {
        std::process::exit(crate::EXIT_SETUP_FAILED)
    };
    let err = Command::new(program).args(rest).exec();
    eprintln!("executing '{}': {err}", program.to_string_lossy());
    std::process::exit(crate::EXIT_SETUP_FAILED)
}

/// A launcher waiting for [`Launcher::start`].
pub(super) struct Launcher {
    child: Child,
}

impl Launcher {
    /// Spawn the launcher for `pasta` attaching to this process's
    /// namespaces; call before entering them.
    pub(super) fn spawn(spec: &PastaSpec) -> Result<Self, String> {
        let me = rustix::process::getpid().as_raw_nonzero().get();
        let child = Command::new("/proc/self/exe")
            .arg(LAUNCH_ARG)
            .arg(&spec.path)
            .args(crate::pasta::args(me.unsigned_abs(), &spec.tcp_ns))
            .env_clear()
            .current_dir("/")
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| format!("spawning the pasta launcher: {e}"))?;
        Ok(Self { child })
    }

    /// Run `pasta` now that our network namespace exists, and wait until it
    /// has configured the namespace and gone to the background. Returns
    /// the pids of the background `pasta` (our children now), to kill when
    /// the build is over.
    pub(super) fn start(mut self) -> Result<Vec<i32>, String> {
        if let Some(mut stdin) = self.child.stdin.take() {
            let _ = stdin.write_all(GO);
        }
        let mut err = Vec::new();
        if let Some(mut e) = self.child.stderr.take() {
            let _ = e.read_to_end(&mut err);
        }
        let status = self
            .child
            .wait()
            .map_err(|e| format!("waiting for pasta: {e}"))?;
        if !status.success() {
            let msg = String::from_utf8_lossy(&err);
            let msg = msg.trim();
            return Err(format!(
                "setting up the network namespace with pasta failed ({status}){}{msg}",
                if msg.is_empty() { "" } else { ": " }
            ));
        }
        Ok(procs::live_children())
    }
}

/// Kill and reap the background `pasta`.
pub(super) fn stop(pids: &[i32]) {
    for &pid in pids {
        if let Some(p) = Pid::from_raw(pid) {
            let _ = rustix::process::kill_process(p, Signal::KILL);
            let _ = rustix::process::waitpid(Some(p), WaitOptions::empty());
        }
    }
}

/// The host's own addresses and connected prefixes, read while stage 1
/// is still in the host's network namespace (for [`block_private`]).
pub(super) fn host_prefixes() -> Result<Vec<super::netlink::Prefix>, String> {
    super::netlink::host_prefixes()
        .map_err(|e| format!("reading the host's addresses for the build's egress rules: {e}"))
}

/// [`PastaSpec::block_private`]: the egress rules, in our network
/// namespace after `pasta` configured it.
pub(super) fn block_private(host: &[super::netlink::Prefix]) -> Result<(), String> {
    let dns: std::net::Ipv4Addr = crate::pasta::DNS_FORWARD
        .parse()
        .map_err(|e| format!("DNS_FORWARD: {e}"))?;
    super::netlink::block_private(dns, host)
        .map(drop)
        .map_err(|e| format!("adding the egress rules of the build's network namespace: {e}"))
}
