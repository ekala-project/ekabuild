//! Process-tree and fd inspection through `/proc`.

use std::collections::{HashMap, HashSet};
use std::fs;

use rustix::io::Errno;
use rustix::process::{Pid, Signal, WaitOptions};

/// Fds above 2 that are *not* close-on-exec, i.e. that would leak into the
/// builder. Read from `/proc/self/fdinfo/<n>` (`flags` includes `O_CLOEXEC`
/// iff the fd is close-on-exec).
///
/// Upstream closes them (`unix::closeExtraFDs`); stage 1 marks them
/// close-on-exec with `close_range` ([`ekabuild_sys::sandbox::cloexec_from`])
/// and uses this only as the fallback where that fails (Linux < 5.11), to
/// refuse to run.
pub(super) fn inheritable_fds() -> std::io::Result<Vec<i32>> {
    const O_CLOEXEC: u32 = 0o2_000_000;
    let mut leaked = Vec::new();
    for entry in fs::read_dir("/proc/self/fd")? {
        let name = entry?.file_name();
        let Some(fd) = name.to_str().and_then(|s| s.parse::<i32>().ok()) else {
            continue;
        };
        if fd <= 2 {
            continue;
        }
        let info = match fs::read_to_string(format!("/proc/self/fdinfo/{fd}")) {
            Ok(info) => info,
            // The read_dir fd itself may be gone by now.
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => return Err(e),
        };
        let flags = info
            .lines()
            .find_map(|l| l.strip_prefix("flags:"))
            .and_then(|v| u32::from_str_radix(v.trim(), 8).ok());
        match flags {
            Some(flags) if flags & O_CLOEXEC != 0 => {}
            _ => leaked.push(fd),
        }
    }
    leaked.sort_unstable();
    Ok(leaked)
}

/// `(pid, ppid, is_zombie)` for every process in `/proc`.
fn process_table() -> Vec<(i32, i32, bool)> {
    let Ok(dir) = fs::read_dir("/proc") else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for entry in dir.flatten() {
        let Some(pid) = entry
            .file_name()
            .to_str()
            .and_then(|s| s.parse::<i32>().ok())
        else {
            continue;
        };
        // Vanishing processes are fine: they are not ours to kill any more.
        let Ok(stat) = fs::read_to_string(format!("/proc/{pid}/stat")) else {
            continue;
        };
        // `pid (comm) state ppid …`; comm may contain spaces and parens.
        let Some(rest) = stat.rfind(')').map(|i| &stat[i + 1..]) else {
            continue;
        };
        let mut fields = rest.split_ascii_whitespace();
        let state = fields.next();
        let Some(ppid) = fields.next().and_then(|s| s.parse().ok()) else {
            continue;
        };
        out.push((pid, ppid, state == Some("Z")));
    }
    out
}

/// Our live (non-zombie) children.
pub(super) fn live_children() -> Vec<i32> {
    let me = rustix::process::getpid().as_raw_nonzero().get();
    process_table()
        .into_iter()
        .filter(|&(_, ppid, zombie)| ppid == me && !zombie)
        .map(|(pid, _, _)| pid)
        .collect()
}

/// Live (non-zombie) descendants of `root`.
fn live_descendants(root: i32) -> Vec<i32> {
    let table = process_table();
    let mut children: HashMap<i32, Vec<(i32, bool)>> = HashMap::new();
    for &(pid, ppid, zombie) in &table {
        children.entry(ppid).or_default().push((pid, zombie));
    }
    let mut out = Vec::new();
    let mut stack = vec![root];
    let mut seen = HashSet::from([root]);
    while let Some(p) = stack.pop() {
        for &(c, zombie) in children.get(&p).map(Vec::as_slice).unwrap_or_default() {
            if seen.insert(c) {
                if !zombie {
                    out.push(c);
                }
                stack.push(c);
            }
        }
    }
    out
}

/// Kill every descendant of this process with `SIGKILL` and reap every
/// child, until none is left. Requires `PR_SET_CHILD_SUBREAPER`, so that
/// orphans (daemonised grandchildren, `setsid` escapes) are reparented to us
/// and the loop terminates: each round reaps at least one child, and a
/// process can only fork while alive. Returns the number of distinct
/// processes killed.
pub(super) fn kill_and_reap_all() -> u32 {
    // No child at all means no descendant either (with the subreaper bit
    // an orphan becomes our child), so the common case skips the /proc
    // scan, which costs milliseconds per build on a busy host (M7a
    // `bench-uid`, concern 192).
    if matches!(
        rustix::process::wait(WaitOptions::NOHANG),
        Err(Errno::CHILD)
    ) {
        return 0;
    }
    let me = rustix::process::getpid().as_raw_nonzero().get();
    let mut killed = HashSet::new();
    loop {
        for pid in live_descendants(me) {
            if let Some(p) = Pid::from_raw(pid)
                && rustix::process::kill_process(p, Signal::KILL).is_ok()
            {
                killed.insert(pid);
            }
        }
        match rustix::process::wait(WaitOptions::empty()) {
            Ok(_) | Err(Errno::INTR) => continue,
            // ECHILD: nothing left. Anything else cannot be handled better.
            Err(_) => break,
        }
    }
    u32::try_from(killed.len()).unwrap_or(u32::MAX)
}
