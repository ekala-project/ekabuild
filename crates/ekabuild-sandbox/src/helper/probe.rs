//! `--probe`: try every step of the namespace sandbox in a throw-away
//! sandbox and print a [`NamespaceProbe`] as JSON on stdout.

use std::io::Write;
use std::path::Path;
use std::process::{Command, Stdio};

use ekabuild_sys::sandbox::UnshareFlags;
use rustix::fs::Mode;
use rustix::mount::{MountFlags, MountPropagationFlags};

use super::{isolation, netlink};
use crate::probe::{Check, NamespaceProbe};

/// The argument of the probe's PID 1.
pub(super) const PROBE_CHILD_ARG: &str = "--probe-child";

fn print(p: &NamespaceProbe) -> ! {
    if let Ok(mut json) = serde_json::to_vec(p) {
        json.push(b'\n');
        let _ = std::io::stdout().write_all(&json);
    }
    std::process::exit(0)
}

/// Stage-1 side: namespaces, then spawn the PID-1 side.
pub(super) fn run() -> ! {
    let mut p = NamespaceProbe {
        user_namespace: Check::from_result(isolation::unshare_and_map(UnshareFlags::NEWUSER)),
        ..NamespaceProbe::default()
    };
    if !p.user_namespace.ok {
        print(&p);
    }
    p.namespaces = Check::from_result(ekabuild_sys::sandbox::unshare(
        UnshareFlags::NEWPID | UnshareFlags::NEWIPC | UnshareFlags::NEWUTS | UnshareFlags::NEWNET,
    ));
    if !p.namespaces.ok {
        print(&p);
    }
    p.capabilities = Check::from_result(isolation::raise_ambient_capabilities());
    if !p.capabilities.ok {
        print(&p);
    }
    let out = Command::new("/proc/self/exe")
        .arg(PROBE_CHILD_ARG)
        .env_clear()
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .output();
    match out {
        Err(e) => p.pid_namespace = Check::failed(format!("spawning the probe child: {e}")),
        Ok(out) => match serde_json::from_slice::<NamespaceProbe>(&out.stdout) {
            Ok(c) => {
                p.pid_namespace = c.pid_namespace;
                p.mount_namespace = c.mount_namespace;
                p.mount_proc = c.mount_proc;
                p.mount_tmpfs = c.mount_tmpfs;
                p.hostname = c.hostname;
                p.loopback = c.loopback;
                p.seccomp = c.seccomp;
            }
            Err(e) => {
                p.pid_namespace = Check::failed(format!("probe child failed ({}): {e}", out.status))
            }
        },
    }
    print(&p)
}

/// PID-1 side.
pub(super) fn run_child() -> ! {
    let pid = rustix::process::getpid().as_raw_nonzero().get();
    let mut p = NamespaceProbe {
        pid_namespace: if pid == 1 {
            Check::ok()
        } else {
            Check::failed(format!("the first child has pid {pid}, not 1"))
        },
        ..NamespaceProbe::default()
    };
    p.mount_namespace = Check::from_result(
        ekabuild_sys::sandbox::unshare(UnshareFlags::NEWNS)
            .map_err(|e| format!("unshare: {e}"))
            .and_then(|()| {
                rustix::mount::mount_change(
                    "/",
                    MountPropagationFlags::PRIVATE | MountPropagationFlags::REC,
                )
                .map_err(|e| format!("making / private: {e}"))
            }),
    );
    if p.mount_namespace.ok {
        p.mount_proc = Check::from_result(rustix::mount::mount(
            "none",
            "/proc",
            "proc",
            MountFlags::empty(),
            None,
        ));
        let target = ["/dev/shm", "/tmp"]
            .into_iter()
            .find(|d| Path::new(d).is_dir());
        p.mount_tmpfs = match target {
            Some(t) => Check::from_result(rustix::mount::mount(
                "none",
                t,
                "tmpfs",
                MountFlags::empty(),
                c"size=1M",
            )),
            None => Check::failed("no /dev/shm or /tmp to mount on"),
        };
    }
    p.hostname = Check::from_result(rustix::system::sethostname(b"localhost"));
    p.loopback = Check::from_result(netlink::loopback_up());
    p.seccomp = Check::from_result(seccomp_works());
    print(&p)
}

fn seccomp_works() -> Result<(), String> {
    let prog = crate::seccomp::native_filter().map_err(|e| e.to_string())?;
    rustix::thread::set_no_new_privs(true).map_err(|e| format!("PR_SET_NO_NEW_PRIVS: {e}"))?;
    ekabuild_sys::sandbox::install_seccomp_filter(&prog).map_err(|e| format!("install: {e}"))?;
    // Without the filter: ENOENT.
    match rustix::fs::chmod("/nonexistent-ekabuild-probe", Mode::from_raw_mode(0o4755)) {
        Err(rustix::io::Errno::PERM) => Ok(()),
        r => Err(format!("filter not effective: setuid chmod returned {r:?}")),
    }
}
