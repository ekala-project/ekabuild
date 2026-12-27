//! Kernel capability probe (§4.4): can this host run the namespace
//! sandbox? The daemon calls [`KernelProbe::run`] at startup (it spawns the
//! helper, because `unshare(CLONE_NEWUSER)` fails in a multithreaded
//! process), shows [`KernelProbe::problems`] in its status, and applies
//! `sandbox-fallback` when [`KernelProbe::sandbox_available`] is false.

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use serde::{Deserialize, Serialize};

/// The helper argument that runs the namespace probe.
pub const PROBE_ARG: &str = "--probe";

/// One probed capability.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Check {
    pub ok: bool,
    /// Why it failed or was not tried.
    pub detail: Option<String>,
}

impl Check {
    pub fn ok() -> Self {
        Self {
            ok: true,
            detail: None,
        }
    }

    pub fn failed(detail: impl Into<String>) -> Self {
        Self {
            ok: false,
            detail: Some(detail.into()),
        }
    }

    /// Not tried because an earlier step failed.
    pub fn skipped() -> Self {
        Self::failed("not tried: an earlier step failed")
    }

    pub(crate) fn from_result<E: std::fmt::Display>(r: Result<(), E>) -> Self {
        match r {
            Ok(()) => Self::ok(),
            Err(e) => Self::failed(e.to_string()),
        }
    }
}

impl Default for Check {
    fn default() -> Self {
        Self::skipped()
    }
}

/// What the helper finds out in a throw-away sandbox (`--probe`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct NamespaceProbe {
    /// An unprivileged user namespace with uid 1000 → us, gid 100 → our gid.
    pub user_namespace: Check,
    /// PID, IPC, UTS and network namespaces inside it.
    pub namespaces: Check,
    /// Capabilities kept across `execve` (ambient set).
    pub capabilities: Check,
    /// The next child is PID 1.
    pub pid_namespace: Check,
    /// A private mount namespace (unshare + make `/` private).
    pub mount_namespace: Check,
    /// A fresh `proc` mount; fails in containers with a masked `/proc`.
    pub mount_proc: Check,
    /// A `tmpfs` mount (`/dev/shm`).
    pub mount_tmpfs: Check,
    /// `sethostname`.
    pub hostname: Check,
    /// `lo` up over rtnetlink.
    pub loopback: Check,
    /// The `filter-syscalls` seccomp filter installs and works.
    pub seccomp: Check,
}

impl NamespaceProbe {
    fn checks(&self) -> [(&'static str, &Check); 10] {
        [
            ("user namespace", &self.user_namespace),
            ("PID/IPC/UTS/network namespaces", &self.namespaces),
            ("ambient capabilities", &self.capabilities),
            ("PID namespace", &self.pid_namespace),
            ("mount namespace", &self.mount_namespace),
            ("mounting proc", &self.mount_proc),
            ("mounting tmpfs", &self.mount_tmpfs),
            ("setting the hostname", &self.hostname),
            ("loopback interface", &self.loopback),
            ("seccomp filter", &self.seccomp),
        ]
    }
}

/// The build's cgroup options (§4.4).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CgroupProbe {
    /// Our cgroup v2 directory, if any.
    pub path: Option<PathBuf>,
    /// We own it and may create sub-cgroups and move processes (systemd
    /// `Delegate=yes`).
    pub delegated: bool,
    pub detail: Option<String>,
}

/// Everything the daemon needs to decide on sandboxing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KernelProbe {
    pub namespaces: NamespaceProbe,
    /// Landlock is an active LSM (`/sys/kernel/security/lsm`); `None` if
    /// that cannot be read.
    pub landlock: Option<bool>,
    /// The kernel's Landlock ABI version, `None` without Landlock
    /// (concern 52). The helper applies the abstract unix socket scope
    /// from 6 and its filesystem rules from 2 (`Hardening::landlock`).
    #[serde(default)]
    pub landlock_abi: Option<u32>,
    pub cgroup: CgroupProbe,
}

impl KernelProbe {
    /// Probe with the helper binary at `helper`.
    pub fn run(helper: &Path) -> Self {
        Self {
            namespaces: probe_namespaces(helper),
            landlock: probe_landlock(),
            landlock_abi: ekabuild_sys::sandbox::landlock_abi(),
            cgroup: probe_cgroup(),
        }
    }

    /// Whether [`crate::Isolation::Namespaces`] with the seccomp filter can
    /// work here.
    pub fn sandbox_available(&self) -> bool {
        self.namespaces.checks().iter().all(|(_, c)| c.ok)
    }

    /// One line per failed check, for logs and status output.
    pub fn problems(&self) -> Vec<String> {
        let mut out: Vec<String> = self
            .namespaces
            .checks()
            .iter()
            .filter(|(_, c)| !c.ok)
            .map(|(what, c)| format!("{what}: {}", c.detail.as_deref().unwrap_or("failed")))
            .collect();
        if !self.cgroup.delegated {
            out.push(format!(
                "cgroups: not delegated{}",
                self.cgroup
                    .detail
                    .as_deref()
                    .map(|d| format!(" ({d})"))
                    .unwrap_or_default()
            ));
        }
        out
    }
}

fn probe_namespaces(helper: &Path) -> NamespaceProbe {
    let out = Command::new(helper)
        .arg(PROBE_ARG)
        .env_clear()
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output();
    let failed = |msg: String| NamespaceProbe {
        user_namespace: Check::failed(msg),
        ..NamespaceProbe::default()
    };
    match out {
        Err(e) => failed(format!("running {}: {e}", helper.display())),
        Ok(out) => match serde_json::from_slice(&out.stdout) {
            Ok(p) => p,
            Err(e) => failed(format!(
                "bad probe output ({e}, {}): {}",
                out.status,
                String::from_utf8_lossy(&out.stderr).trim()
            )),
        },
    }
}

fn probe_landlock() -> Option<bool> {
    let lsms = std::fs::read_to_string("/sys/kernel/security/lsm").ok()?;
    Some(lsms.trim().split(',').any(|l| l == "landlock"))
}

fn probe_cgroup() -> CgroupProbe {
    let Ok(own) = std::fs::read_to_string("/proc/self/cgroup") else {
        return CgroupProbe {
            detail: Some("cannot read /proc/self/cgroup".into()),
            ..CgroupProbe::default()
        };
    };
    let Some(rel) = own.lines().find_map(|l| l.strip_prefix("0::")) else {
        return CgroupProbe {
            detail: Some("no cgroup v2 hierarchy".into()),
            ..CgroupProbe::default()
        };
    };
    let path = Path::new("/sys/fs/cgroup").join(rel.trim_start_matches('/'));
    let owned = rustix::fs::stat(&path)
        .map(|st| st.st_uid == rustix::process::getuid().as_raw())
        .unwrap_or(false);
    let writable = |p: &Path| rustix::fs::access(p, rustix::fs::Access::WRITE_OK).is_ok();
    let delegated = owned && writable(&path) && writable(&path.join("cgroup.subtree_control"));
    CgroupProbe {
        detail: (!delegated).then(|| format!("{} is not owned and writable by us", path.display())),
        path: Some(path),
        delegated,
    }
}

/// Whether a build running as a subordinate uid (M7a, `build-uid-broker =
/// subuid`) can use `path` (`/dev/kvm`): only the "other" permission bits
/// apply to it, since `newgidmap` cannot map the host's `kvm` group into
/// the build's namespace and ACLs name host users (`docs/m7-design.md`
/// §2.2 item 4). `None`: no such device.
pub fn device_usable_by_any_uid(path: &Path) -> Option<bool> {
    let st = rustix::fs::stat(path).ok()?;
    let is_char =
        rustix::fs::FileType::from_raw_mode(st.st_mode) == rustix::fs::FileType::CharacterDevice;
    Some(is_char && st.st_mode & 0o006 == 0o006)
}

/// Why unprivileged user namespaces may be unavailable, for error messages.
pub fn userns_hint() -> String {
    let read = |p: &str| std::fs::read_to_string(p).ok().map(|s| s.trim().to_owned());
    let mut hints = Vec::new();
    if read("/proc/sys/user/max_user_namespaces").as_deref() == Some("0") {
        hints.push("user.max_user_namespaces is 0");
    }
    if read("/proc/sys/kernel/unprivileged_userns_clone").as_deref() == Some("0") {
        hints.push("kernel.unprivileged_userns_clone is 0");
    }
    if read("/proc/sys/kernel/apparmor_restrict_unprivileged_userns").as_deref() == Some("1") {
        hints.push("AppArmor restricts unprivileged user namespaces");
    }
    if hints.is_empty() {
        String::new()
    } else {
        format!(" ({})", hints.join("; "))
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    #[test]
    fn devices_for_any_uid() {
        // /dev/null is a 0666 character device everywhere.
        assert_eq!(device_usable_by_any_uid(Path::new("/dev/null")), Some(true));
        let dir = tempfile::tempdir().unwrap();
        let f = dir.path().join("kvm");
        std::fs::write(&f, "").unwrap();
        std::fs::set_permissions(&f, std::os::unix::fs::PermissionsExt::from_mode(0o666)).unwrap();
        // Not a device.
        assert_eq!(device_usable_by_any_uid(&f), Some(false));
        assert_eq!(device_usable_by_any_uid(&dir.path().join("none")), None);
    }
}
