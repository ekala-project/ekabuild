//! Per-build cgroups (docs/m3-design.md §4.4).
//!
//! With `use-cgroups = true` and a delegated cgroup (systemd `Delegate=yes`,
//! which the NixOS module sets), every build runs in a cgroup of its own:
//!
//! - **Where.** Under the daemon's *builds root*: with systemd's
//!   `DelegateSubgroup=` the daemon sits in a leaf of the delegated service
//!   cgroup and that service cgroup (empty, owned by us) is the root;
//!   otherwise the daemon moves itself into a new `ekabuildd` child of its
//!   own (delegated) cgroup, which becomes the root, as upstream's daemon
//!   moves into `nix-daemon` (`nix:src/nix/unix/daemon.cc:292-330`). The
//!   root's `cgroup.subtree_control` gets the `cpu`, `memory`, `io` and
//!   `pids` controllers that are available, so builds get their stats.
//! - **Placement.** The daemon writes the sandbox helper's pid to the
//!   build's `cgroup.procs` before it sends the spec, so the helper and
//!   everything it starts are inside before the builder exists (equivalent
//!   to upstream's write after `clone`, `linux-derivation-builder.cc:741`);
//!   the helper then unshares the cgroup namespace, as upstream does for a
//!   build with a cgroup.
//! - **Teardown.** `cgroup.kill`, then wait until `cgroup.events` says it
//!   is empty, read the stats and remove it (`destroyCgroup`,
//!   `nix:src/libutil/linux/cgroup.cc:82-153`; upstream kills member by
//!   member only without `cgroup.kill`, as here).
//! - **Stats.** `cpu.stat`'s `user_usec`/`system_usec` become the
//!   `BuildResult`'s `cpuUser`/`cpuSystem` (`getCgroupStats`), and
//!   `QueryActiveBuilds` shows a running build's cgroup, CPU time and
//!   `memory.peak`.
//! - **Memory limit.** `build-memory-max` (ekabuild; bytes with an optional
//!   `K`/`M`/`G`/`T` suffix, default none) becomes each build's
//!   `memory.max`, with `memory.oom.group` so an OOM kills the whole build.
//!
//! Without a delegated cgroup, builds run as before (PID-namespace
//! teardown, process-group kill when unsandboxed) and the daemon warns
//! once at startup.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

/// Where cgroup v2 is mounted.
pub const CGROUP_FS: &str = "/sys/fs/cgroup";

/// The child of the daemon's own cgroup it moves into when it has to make
/// that cgroup the builds root (upstream: `nix-daemon`).
pub const DAEMON_SUBGROUP: &str = "ekabuildd";

/// Controllers enabled for the builds, when available.
const CONTROLLERS: [&str; 4] = ["cpu", "memory", "io", "pids"];

/// How long a teardown waits for a killed cgroup to empty.
const EMPTY_TIMEOUT: Duration = Duration::from_secs(10);

/// What a cgroup reports.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CgroupStats {
    /// `cpu.stat` `user_usec`.
    pub cpu_user_usec: Option<u64>,
    /// `cpu.stat` `system_usec`.
    pub cpu_system_usec: Option<u64>,
    /// `memory.peak` (bytes; needs the memory controller).
    pub memory_peak: Option<u64>,
}

/// The daemon's own cgroup from `/proc/self/cgroup` (the cgroup v2 `0::`
/// line), relative to the cgroup file system.
pub fn own_cgroup(proc_self_cgroup: &str) -> Option<PathBuf> {
    let rel = proc_self_cgroup
        .lines()
        .find_map(|l| l.strip_prefix("0::"))?;
    // A cgroup namespace root shows as "/"; a deleted one ends in
    // " (deleted)".
    if rel.ends_with(" (deleted)") {
        return None;
    }
    Some(PathBuf::from(rel.trim_start_matches('/')))
}

/// `user_usec` and `system_usec` of a `cpu.stat`.
pub fn parse_cpu_stat(text: &str) -> (Option<u64>, Option<u64>) {
    let mut user = None;
    let mut system = None;
    for line in text.lines() {
        let mut it = line.split_ascii_whitespace();
        match (it.next(), it.next().and_then(|v| v.parse::<u64>().ok())) {
            (Some("user_usec"), Some(v)) => user = Some(v),
            (Some("system_usec"), Some(v)) => system = Some(v),
            _ => {}
        }
    }
    (user, system)
}

/// Whether `cgroup.events` says the cgroup has no processes.
fn unpopulated(events: &str) -> bool {
    events
        .lines()
        .any(|l| l.split_ascii_whitespace().eq(["populated", "0"]))
}

/// `build-memory-max`: bytes, with an optional `K`, `M`, `G` or `T` suffix
/// (powers of 1024); `none`, `max` or `0` for no limit.
pub fn parse_memory_max(s: &str) -> Result<Option<u64>, String> {
    let s = s.trim();
    if s.is_empty() || s == "none" || s == "max" || s == "0" {
        return Ok(None);
    }
    let (num, shift) = match s.as_bytes()[s.len() - 1] {
        b'K' | b'k' => (&s[..s.len() - 1], 10),
        b'M' | b'm' => (&s[..s.len() - 1], 20),
        b'G' | b'g' => (&s[..s.len() - 1], 30),
        b'T' | b't' => (&s[..s.len() - 1], 40),
        _ => (s, 0),
    };
    num.parse::<u64>()
        .ok()
        .and_then(|n| n.checked_mul(1u64 << shift))
        .map(Some)
        .ok_or_else(|| format!("invalid build-memory-max '{s}'"))
}

/// Whether we own `dir` and may write `file` in it (delegation).
fn owned_writable(dir: &Path, file: &str) -> bool {
    let owned = rustix::fs::stat(dir)
        .map(|st| st.st_uid == rustix::process::geteuid().as_raw())
        .unwrap_or(false);
    let w = |p: &Path| rustix::fs::access(p, rustix::fs::Access::WRITE_OK).is_ok();
    owned && w(dir) && w(&dir.join(file))
}

/// How the builds root relates to the daemon's own cgroup.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Layout {
    /// The daemon is in a delegated subgroup (systemd `DelegateSubgroup=`):
    /// its parent, delegated and without processes, is the root.
    Parent(PathBuf),
    /// The daemon's own cgroup is delegated: it moves into
    /// [`DAEMON_SUBGROUP`] and its cgroup becomes the root.
    MoveSelf(PathBuf),
}

/// Picks the builds root for the daemon in cgroup `own` (an absolute path
/// under the cgroup file system), or says why there is none.
pub fn choose_layout(own: &Path) -> Result<Layout, String> {
    if !owned_writable(own, "cgroup.procs") {
        return Err(format!(
            "{} is not delegated to us (not owned and writable)",
            own.display()
        ));
    }
    if let Some(parent) = own.parent()
        && parent != Path::new(CGROUP_FS)
        && owned_writable(parent, "cgroup.subtree_control")
        && owned_writable(parent, "cgroup.procs")
        && fs::read_to_string(parent.join("cgroup.procs")).is_ok_and(|s| s.trim().is_empty())
    {
        return Ok(Layout::Parent(parent.to_owned()));
    }
    if own.file_name().is_some_and(|n| n == DAEMON_SUBGROUP) {
        // Moved there by an earlier start, but the parent is not ours.
        return Err(format!(
            "{} is not delegated to us",
            own.parent().unwrap_or(own).display()
        ));
    }
    Ok(Layout::MoveSelf(own.to_owned()))
}

/// The daemon's builds root: where build cgroups are created.
#[derive(Debug)]
pub struct CgroupRoot {
    dir: PathBuf,
    /// The memory controller is on for the builds.
    memory: bool,
    memory_max: Option<u64>,
    seq: AtomicU64,
}

impl CgroupRoot {
    /// Sets up the builds root for a daemon whose own cgroup is `own`
    /// (absolute): moves the daemon if the layout needs it and enables the
    /// controllers. Returns warnings that do not prevent per-build cgroups
    /// (e.g. no memory controller).
    pub fn setup(own: &Path, memory_max: Option<u64>) -> Result<(Self, Vec<String>), String> {
        let mut warnings = Vec::new();
        let dir = match choose_layout(own)? {
            Layout::Parent(p) => p,
            Layout::MoveSelf(own) => {
                let sub = own.join(DAEMON_SUBGROUP);
                match fs::create_dir(&sub) {
                    Ok(()) => {}
                    Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
                    Err(e) => return Err(format!("creating {}: {e}", sub.display())),
                }
                fs::write(sub.join("cgroup.procs"), std::process::id().to_string())
                    .map_err(|e| format!("moving the daemon into {}: {e}", sub.display()))?;
                own
            }
        };
        let available = fs::read_to_string(dir.join("cgroup.controllers")).unwrap_or_default();
        let available: Vec<&str> = available.split_ascii_whitespace().collect();
        let want: Vec<String> = CONTROLLERS
            .iter()
            .filter(|c| available.contains(c))
            .map(|c| format!("+{c}"))
            .collect();
        if !want.is_empty()
            && let Err(e) = fs::write(dir.join("cgroup.subtree_control"), want.join(" "))
        {
            warnings.push(format!(
                "could not enable cgroup controllers for builds in {}: {e}",
                dir.display()
            ));
        }
        let enabled = fs::read_to_string(dir.join("cgroup.subtree_control")).unwrap_or_default();
        let memory = enabled.split_ascii_whitespace().any(|c| c == "memory");
        if memory_max.is_some() && !memory {
            warnings.push(
                "'build-memory-max' is ignored: the memory controller is not available for builds"
                    .to_owned(),
            );
        }
        Ok((
            Self {
                dir,
                memory,
                memory_max,
                seq: AtomicU64::new(0),
            },
            warnings,
        ))
    }

    /// The root directory.
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// Creates the cgroup of a build named after `hash_part`.
    pub fn create(&self, hash_part: &str) -> io::Result<BuildCgroup> {
        let n = self.seq.fetch_add(1, Ordering::Relaxed);
        let dir = self
            .dir
            .join(format!("build-{hash_part}-{}-{n}", std::process::id()));
        fs::create_dir(&dir)?;
        let cg = BuildCgroup { dir };
        if self.memory
            && let Some(max) = self.memory_max
        {
            fs::write(cg.dir.join("memory.max"), max.to_string())?;
            fs::write(cg.dir.join("memory.oom.group"), "1")?;
        }
        Ok(cg)
    }
}

/// One build's cgroup. [`BuildCgroup::destroy`] it when the build is over.
#[derive(Debug)]
pub struct BuildCgroup {
    dir: PathBuf,
}

impl BuildCgroup {
    /// Its directory.
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// Moves process `pid` (and its threads) into the cgroup.
    pub fn add_pid(&self, pid: u32) -> io::Result<()> {
        fs::write(self.dir.join("cgroup.procs"), pid.to_string())
    }

    /// The stats so far.
    pub fn stats(&self) -> CgroupStats {
        read_stats(&self.dir)
    }

    /// Kills everything in it, waits until it is empty, and removes it;
    /// returns its final stats. Blocking.
    pub fn destroy(self) -> io::Result<CgroupStats> {
        kill_all(&self.dir)?;
        let stats = read_stats(&self.dir);
        fs::remove_dir(&self.dir)?;
        Ok(stats)
    }
}

/// Stats of the cgroup at `dir` (missing files: `None`).
pub fn read_stats(dir: &Path) -> CgroupStats {
    let (cpu_user_usec, cpu_system_usec) = fs::read_to_string(dir.join("cpu.stat"))
        .map(|t| parse_cpu_stat(&t))
        .unwrap_or_default();
    let memory_peak = fs::read_to_string(dir.join("memory.peak"))
        .ok()
        .and_then(|s| s.trim().parse().ok());
    CgroupStats {
        cpu_user_usec,
        cpu_system_usec,
        memory_peak,
    }
}

/// `cgroup.kill` (else SIGKILL to every member, repeatedly), then wait
/// until the cgroup is empty.
fn kill_all(dir: &Path) -> io::Result<()> {
    // Never created: a missing `cgroup.kill` (before Linux 5.14) is
    // `NotFound`.
    let write_kill = || {
        use std::io::Write as _;
        fs::OpenOptions::new()
            .write(true)
            .open(dir.join("cgroup.kill"))
            .and_then(|mut f| f.write_all(b"1"))
    };
    let has_kill = match write_kill() {
        Ok(()) => true,
        Err(e) if e.kind() == io::ErrorKind::NotFound => false,
        Err(e) => return Err(e),
    };
    let start = Instant::now();
    let mut pause = Duration::from_millis(1);
    loop {
        let events = fs::read_to_string(dir.join("cgroup.events"))?;
        if unpopulated(&events) {
            return Ok(());
        }
        if !has_kill {
            for pid in fs::read_to_string(dir.join("cgroup.procs"))?
                .lines()
                .filter_map(|l| l.trim().parse::<i32>().ok())
            {
                if let Some(p) = rustix::process::Pid::from_raw(pid) {
                    let _ = rustix::process::kill_process(p, rustix::process::Signal::KILL);
                }
            }
        }
        if start.elapsed() > EMPTY_TIMEOUT {
            return Err(io::Error::other(format!(
                "cgroup {} did not become empty within {} s",
                dir.display(),
                EMPTY_TIMEOUT.as_secs()
            )));
        }
        std::thread::sleep(pause);
        pause = (pause * 2).min(Duration::from_millis(50));
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    #[test]
    fn own_cgroup_from_proc() {
        let t = "0::/system.slice/ekabuild.service/supervisor\n";
        assert_eq!(
            own_cgroup(t),
            Some(PathBuf::from("system.slice/ekabuild.service/supervisor"))
        );
        // cgroup v1 lines are ignored; a namespace root is the empty path.
        assert_eq!(
            own_cgroup("1:name=systemd:/x\n0::/\n"),
            Some(PathBuf::new())
        );
        assert_eq!(own_cgroup("1:cpu:/x\n"), None);
        assert_eq!(own_cgroup("0::/gone (deleted)\n"), None);
    }

    #[test]
    fn cpu_stat() {
        let t = "usage_usec 1500\nuser_usec 1000\nsystem_usec 500\nnr_periods 0\n";
        assert_eq!(parse_cpu_stat(t), (Some(1000), Some(500)));
        assert_eq!(parse_cpu_stat("usage_usec 3\n"), (None, None));
        assert_eq!(parse_cpu_stat("user_usec x\n"), (None, None));
    }

    #[test]
    fn events() {
        assert!(unpopulated("populated 0\nfrozen 0\n"));
        assert!(!unpopulated("populated 1\nfrozen 0\n"));
        assert!(!unpopulated(""));
    }

    #[test]
    fn memory_max() {
        assert_eq!(parse_memory_max("").unwrap(), None);
        assert_eq!(parse_memory_max("max").unwrap(), None);
        assert_eq!(parse_memory_max("0").unwrap(), None);
        assert_eq!(parse_memory_max("4096").unwrap(), Some(4096));
        assert_eq!(parse_memory_max("2G").unwrap(), Some(2 << 30));
        assert_eq!(parse_memory_max("512m").unwrap(), Some(512 << 20));
        assert!(parse_memory_max("1X").is_err());
        assert!(parse_memory_max("G").is_err());
        assert!(parse_memory_max("99999999999T").is_err());
    }

    /// A fake cgroup tree on a normal file system, owned by us.
    fn fake(dir: &Path, procs: &str) {
        fs::create_dir_all(dir).unwrap();
        for f in [
            "cgroup.subtree_control",
            "cgroup.controllers",
            "cgroup.events",
        ] {
            fs::write(dir.join(f), "").unwrap();
        }
        fs::write(dir.join("cgroup.procs"), procs).unwrap();
    }

    #[test]
    fn layouts() {
        let t = tempfile::tempdir().unwrap();
        let svc = t.path().join("ekabuild.service");
        let sup = svc.join("supervisor");
        fake(&svc, "");
        fake(&sup, "42\n");
        // DelegateSubgroup: the empty, delegated parent is the root.
        assert_eq!(choose_layout(&sup).unwrap(), Layout::Parent(svc.clone()));
        // A parent with processes (e.g. a login session's scope): move.
        fs::write(svc.join("cgroup.procs"), "7\n").unwrap();
        assert_eq!(choose_layout(&sup).unwrap(), Layout::MoveSelf(sup.clone()));
        // Already moved, but the parent is not usable.
        let moved = sup.join(DAEMON_SUBGROUP);
        fake(&moved, "42\n");
        fs::write(sup.join("cgroup.procs"), "1\n").unwrap();
        assert!(choose_layout(&moved).is_err());
        // Not writable: not delegated.
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(sup.join("cgroup.procs"), fs::Permissions::from_mode(0o444)).unwrap();
        if rustix::fs::access(sup.join("cgroup.procs"), rustix::fs::Access::WRITE_OK).is_err() {
            assert!(choose_layout(&sup).is_err());
        }
    }

    #[test]
    fn create_and_destroy_on_a_fake_tree() {
        let t = tempfile::tempdir().unwrap();
        let svc = t.path().join("svc");
        let sup = svc.join("supervisor");
        fake(&svc, "");
        fake(&sup, "1\n");
        fs::write(svc.join("cgroup.controllers"), "cpu memory pids").unwrap();
        let (root, warnings) = CgroupRoot::setup(&sup, Some(1 << 30)).unwrap();
        assert_eq!(root.dir(), svc);
        assert_eq!(
            fs::read_to_string(svc.join("cgroup.subtree_control")).unwrap(),
            "+cpu +memory +pids"
        );
        // A plain file system does not turn "+memory" into "memory".
        assert_eq!(warnings.len(), 1, "{warnings:?}");
        let cg = root.create("abc").unwrap();
        assert!(cg.dir().starts_with(&svc));
        // The kernel's files, as a finished build leaves them.
        fs::write(cg.dir().join("cgroup.events"), "populated 0\n").unwrap();
        fs::write(cg.dir().join("cpu.stat"), "user_usec 7\nsystem_usec 3\n").unwrap();
        fs::write(cg.dir().join("memory.peak"), "4096\n").unwrap();
        fs::write(cg.dir().join("cgroup.kill"), "").unwrap();
        let dir = cg.dir().to_owned();
        assert_eq!(
            cg.stats(),
            CgroupStats {
                cpu_user_usec: Some(7),
                cpu_system_usec: Some(3),
                memory_peak: Some(4096)
            }
        );
        // A real cgroup directory is removed with its files; on a plain
        // file system rmdir fails because they are real files.
        let r = cg.destroy();
        assert!(r.is_err());
        assert_eq!(fs::read_to_string(dir.join("cgroup.kill")).unwrap(), "1");
    }
}
