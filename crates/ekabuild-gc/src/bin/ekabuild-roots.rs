//! `ekabuild-roots`: a roots daemon that also serves permanent roots.
//!
//! ```text
//! ekabuild-roots [--store-dir DIR] [--real-store-dir DIR] [--state-dir DIR] [--proc DIR]
//!                [--socket PATH] [--once]
//! ```
//!
//! Upstream's `nix store roots-daemon` (`nix:src/nix/unix/store-roots-daemon.cc`)
//! answers each connection on `<state>/gc-roots-socket/socket` with the
//! store paths of the runtime roots it finds in `/proc`, NUL-terminated,
//! then closes. An unprivileged daemon also cannot resolve *indirect*
//! roots whose links sit in directories it cannot search (`/root/result`,
//! 0700 homes; concern 221), and the upstream protocol does not cover them.
//! This program, run as root (or with `CAP_DAC_READ_SEARCH` and
//! `CAP_SYS_PTRACE`), answers with the same protocol, adding the store path
//! named by every permanent root (`gcroots/`, `profiles/`, one hop through
//! indirect roots), and ends a complete reply with
//! [`ekabuild_gc::roots::COMPLETE_SENTINEL`], a never-valid store path that
//! upstream clients ignore. ekabuildd with `roots-daemon-permanent-roots`
//! requires the sentinel, so a reply cut short is an error, not a smaller
//! root set. A potential root that cannot be read even here (a link in a
//! user's FUSE mount without `allow_root`) is logged and skipped, as
//! upstream's daemon (root) skips it (concern 223,
//! [`ekabuild_gc::roots::UnreadableRoot`]), as long as this process does
//! bypass read and search permission checks
//! ([`ekabuild_gc::roots::reader_bypasses_dac`]). Without that privilege
//! (a misconfigured unit), or on any other error, the reply is a single
//! non-store-path line naming the problem, which every client (upstream's
//! `parseStorePath` included) rejects: the GC fails instead of deleting.
//!
//! It only reads: `lstat`/`readlink` of root links and the `/proc` scan,
//! no file contents besides `/proc/<pid>/{maps,environ}`; it never removes
//! stale links (the daemon does). Socket-activated (`LISTEN_FDS`), or
//! binds `--socket` (default `<state>/gc-roots-socket/socket`).
//!
//! Status: on by default in the NixOS module (Decision 37 (a), a narrow
//! exception to Decision 23): `rootsDaemon.permanentRoots`, run as a
//! dynamic user with only `CAP_DAC_READ_SEARCH` and `CAP_SYS_PTRACE`, a
//! read-only file system and no network. `--store-dir` is the daemon's
//! logical store dir (`/nix/store` for a relocated store), under which
//! roots are reported; `--real-store-dir` is a relocated store's physical
//! dir, which the `/proc` scan matches as well (concern 36).

use std::collections::BTreeSet;
use std::io::Write;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::PathBuf;
use std::process::ExitCode;

use ekabuild_core::StoreDir;
use ekabuild_gc::GcLayout;
use ekabuild_gc::roots::{COMPLETE_SENTINEL, RuntimeRoots, reader_bypasses_dac};

struct Args {
    store_dir: String,
    real_store_dir: Option<PathBuf>,
    state_dir: PathBuf,
    proc_dir: PathBuf,
    socket: Option<PathBuf>,
    once: bool,
}

fn parse_args() -> Result<Args, String> {
    let env = |k: &str, d: &str| std::env::var(k).unwrap_or_else(|_| d.to_owned());
    let mut a = Args {
        store_dir: env("NIX_STORE_DIR", "/nix/store"),
        real_store_dir: None,
        state_dir: env("NIX_STATE_DIR", "/nix/var/nix").into(),
        proc_dir: "/proc".into(),
        socket: None,
        once: false,
    };
    let mut it = std::env::args().skip(1);
    while let Some(arg) = it.next() {
        let mut val = || it.next().ok_or_else(|| format!("{arg} needs a value"));
        match arg.as_str() {
            "--store-dir" => a.store_dir = val()?,
            "--real-store-dir" => a.real_store_dir = Some(val()?.into()),
            "--state-dir" => a.state_dir = val()?.into(),
            "--proc" => a.proc_dir = val()?.into(),
            "--socket" => a.socket = Some(val()?.into()),
            "--once" => a.once = true,
            "--help" | "-h" => {
                return Err(
                    "usage: ekabuild-roots [--store-dir DIR] [--real-store-dir DIR] \
                            [--state-dir DIR] [--proc DIR] [--socket PATH] [--once]"
                        .into(),
                );
            }
            other => return Err(format!("unknown argument '{other}'")),
        }
    }
    Ok(a)
}

/// The reply for one connection: every root's store path, then the
/// sentinel; or one error line that no client parses as a store path.
fn reply(layout: &GcLayout, proc_dir: &std::path::Path) -> Vec<u8> {
    let sd = &layout.store_dir;
    let paths = layout
        .find_runtime_roots_unchecked(proc_dir)
        .and_then(|runtime| {
            let (permanent, skipped) = layout.find_permanent_roots_reporting()?;
            for u in skipped {
                eprintln!(
                    "warning: ignoring potential root {u}: unreadable even with permission \
                 checks bypassed (as upstream's root daemon)"
                );
            }
            Ok(runtime
                .into_keys()
                .chain(permanent.into_keys())
                .map(|p| sd.display(&p))
                .collect::<BTreeSet<String>>())
        });
    let mut out = Vec::new();
    match paths {
        Ok(paths) => {
            for p in paths {
                out.extend_from_slice(p.as_bytes());
                out.push(0);
            }
            out.extend_from_slice(format!("{}/{COMPLETE_SENTINEL}", sd.as_str()).as_bytes());
            out.push(0);
        }
        Err(e) => {
            eprintln!("error: {e}");
            out.extend_from_slice(format!("error: ekabuild-roots: {e}").as_bytes());
            out.push(0);
        }
    }
    out
}

fn serve(layout: &GcLayout, proc_dir: &std::path::Path, mut s: UnixStream) {
    let r = reply(layout, proc_dir);
    if let Err(e) = s.write_all(&r) {
        eprintln!("warning: writing the reply: {e}");
    }
}

fn main() -> ExitCode {
    // Before any thread exists (ekabuild-sys precondition).
    let activated = match ekabuild_sys::listen_unix_listeners() {
        Ok(l) => l,
        Err(e) => {
            eprintln!("error: socket activation: {e}");
            return ExitCode::FAILURE;
        }
    };
    let a = match parse_args() {
        Ok(a) => a,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::from(2);
        }
    };
    let mut layout = GcLayout::new(StoreDir::new(&a.store_dir), &a.state_dir);
    layout.runtime_roots = RuntimeRoots::Proc(a.proc_dir.clone());
    layout.real_store_dir = a.real_store_dir.clone();
    // Decided once: whether roots even this process cannot read are
    // skipped (privileged, as upstream) or fail the reply.
    let privileged = reader_bypasses_dac();
    layout.privileged_reader = Some(privileged);
    if !privileged {
        eprintln!(
            "warning: ekabuild-roots does not bypass read and search permission checks \
             (no CAP_DAC_READ_SEARCH); any unreadable potential root fails the reply"
        );
    }
    let listener = match activated.into_iter().next() {
        Some((_, l)) => l,
        None => {
            let path = a
                .socket
                .clone()
                .unwrap_or_else(|| layout.roots_daemon_socket_path());
            if let Some(dir) = path.parent() {
                let _ = std::fs::create_dir_all(dir);
            }
            let _ = std::fs::remove_file(&path);
            match UnixListener::bind(&path) {
                Ok(l) => l,
                Err(e) => {
                    eprintln!("error: binding '{}': {e}", path.display());
                    return ExitCode::FAILURE;
                }
            }
        }
    };
    let layout = std::sync::Arc::new(layout);
    let proc_dir = std::sync::Arc::new(a.proc_dir);
    for conn in listener.incoming() {
        match conn {
            Ok(s) if a.once => {
                serve(&layout, &proc_dir, s);
                return ExitCode::SUCCESS;
            }
            Ok(s) => {
                let (layout, proc_dir) = (layout.clone(), proc_dir.clone());
                std::thread::spawn(move || serve(&layout, &proc_dir, s));
            }
            Err(e) => eprintln!("warning: accept: {e}"),
        }
    }
    ExitCode::SUCCESS
}
