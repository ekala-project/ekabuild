//! Landlock for the builder (concern 52; `docs/m7-design.md` M7b WP6).
//!
//! Upstream (`nix:src/libstore/linux/build/linux-derivation-builder.cc`,
//! `setupLandlock`) applies only `LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET`, and
//! only on ABI 6 or newer, logging a debug line otherwise; an `EPERM` (no
//! `NO_NEW_PRIVS` and no `CAP_SYS_ADMIN`, i.e. `allow-new-privileges`
//! without a user namespace) is a warning. This does the same by default.
//!
//! With `sandbox-landlock-filesystem` (ekabuild's own, off by default;
//! [`crate::Hardening::landlock_filesystem`]) it adds the filesystem rules
//! upstream's TODO asks for, in the namespace sandbox (ABI 2 or newer, so
//! cross-directory renames keep working):
//!
//! | Where (inside the chroot) | Access |
//! |---|---|
//! | `/` | list directories |
//! | `/etc` | read and execute |
//! | the store dir, the build dir (cwd), `/tmp`, `/dev`, `/proc`, every other `sandbox-paths` target | everything the ABI handles |
//! | the build log (stdout/stderr, a tty or file) | reopen it (`/dev/stderr`) |
//!
//! Everything already visible in the chroot is covered, so a builder reads
//! and writes as before; what it loses is any file it reaches some other
//! way (an fd to a host directory smuggled in over a socket, a path a
//! kernel bug lets it escape to) and, since the kernel denies `mount`,
//! `pivot_root` and `umount` to any task in a Landlock filesystem domain,
//! mounting in a nested user namespace (bubblewrap, `unshare -rm`, a nested
//! sandboxed Nix). Upstream's builders can mount there, so the rules are
//! off by default (concern 237). `uid-range` builds never get them: they
//! are root in their namespace and mount by design.

use std::os::fd::{AsFd, BorrowedFd};
use std::path::Path;

use landlock::{
    ABI, Access, AccessFs, PathBeneath, PathFd, Ruleset, RulesetAttr, RulesetCreatedAttr,
    RulesetStatus, Scope,
};

use crate::{Isolation, SandboxSpec, UID_RANGE_COUNT};

/// Apply the rules (stage 2, after `pivot_root` and `NO_NEW_PRIVS`).
/// Returns a warning for the log, if any; `Err` aborts the build. Where
/// upstream only logs at debug verbosity (no Landlock, an old ABI, success)
/// nothing is written, so the log starts with the builder's output.
pub(super) fn apply(spec: &SandboxSpec) -> Result<Option<String>, String> {
    let Some(version) = ekabuild_sys::sandbox::landlock_abi() else {
        return Ok(None);
    };
    let abi = ABI::from(i32::try_from(version).unwrap_or(i32::MAX));
    let scope = version >= 6;
    let fs = match &spec.isolation {
        Isolation::Namespaces(ns)
            if spec.hardening.landlock_filesystem && version >= 2 && !uid_range(spec) =>
        {
            Some(ns)
        }
        _ => None,
    };
    if !scope && fs.is_none() {
        return Ok(None);
    }

    let mut ruleset = Ruleset::default();
    if fs.is_some() {
        ruleset = ruleset
            .handle_access(AccessFs::from_all(abi))
            .map_err(|e| format!("failed to create a landlock ruleset: {e}"))?;
    }
    if scope {
        ruleset = ruleset
            .scope(Scope::AbstractUnixSocket)
            .map_err(|e| format!("failed to create a landlock ruleset: {e}"))?;
    }
    let mut created = ruleset
        .create()
        .map_err(|e| format!("failed to create a landlock ruleset: {e}"))?;
    let mut rules = 0;
    if let Some(ns) = fs {
        let all = AccessFs::from_all(abi);
        let mut allow = |path: &Path, access| -> Result<(), String> {
            // Missing optional paths are simply not there to protect.
            let Ok(fd) = PathFd::new(path) else {
                return Ok(());
            };
            let file = std::fs::metadata(path).is_ok_and(|m| !m.is_dir());
            let access = if file {
                access & AccessFs::from_file(abi)
            } else {
                access
            };
            (&mut created)
                .add_rule(PathBeneath::new(fd, access))
                .map(|_| rules += 1)
                .map_err(|e| format!("adding a landlock rule for {}: {e}", path.display()))
        };
        allow(Path::new("/"), AccessFs::ReadDir.into())?;
        allow(Path::new("/etc"), AccessFs::from_read(abi))?;
        for p in [
            ns.store_dir.as_path(),
            spec.cwd.as_path(),
            Path::new("/tmp"),
            Path::new("/dev"),
            Path::new("/proc"),
        ] {
            allow(p, all)?;
        }
        for p in &ns.paths {
            // Store paths are below the store dir's rule already.
            if !p.target.starts_with(&ns.store_dir) {
                allow(&p.target, all)?;
            }
        }
        // The build log, which lives outside the chroot: `/dev/stderr` is
        // a reopen through `/proc/self/fd`.
        for fd in [std::io::stdout().as_fd(), std::io::stderr().as_fd()] {
            if reopenable(fd) {
                let dup = fd
                    .try_clone_to_owned()
                    .map_err(|e| format!("duplicating the log fd: {e}"))?;
                (&mut created)
                    .add_rule(PathBeneath::new(dup, AccessFs::from_file(abi)))
                    .map(|_| rules += 1)
                    .map_err(|e| format!("adding a landlock rule for the build log: {e}"))?;
            }
        }
    }
    // NO_NEW_PRIVS is the hardening's own decision (`allow-new-privileges`).
    match created.no_new_privs(false).restrict_self() {
        Ok(status) => {
            // The kernel said it supports these; anything less is a bug.
            if fs.is_some() && status.ruleset != RulesetStatus::FullyEnforced {
                return Err(format!(
                    "landlock: only {:?} of {rules} filesystem rules (ABI {version})",
                    status.ruleset
                ));
            }
            Ok(None)
        }
        // As upstream: without NO_NEW_PRIVS or CAP_SYS_ADMIN.
        Err(e) if is_eperm(&e) => Ok(Some(format!("warning: setting up landlock: {e}"))),
        Err(e) => Err(format!("failed to apply landlock: {e}")),
    }
}

fn uid_range(spec: &SandboxSpec) -> bool {
    spec.id_map
        .as_ref()
        .is_some_and(|m| m.count == UID_RANGE_COUNT)
}

/// A tty or regular file can carry a Landlock rule and be reopened by
/// path; pipes and sockets need neither.
fn reopenable(fd: BorrowedFd<'_>) -> bool {
    rustix::fs::fstat(fd).is_ok_and(|st| {
        let t = rustix::fs::FileType::from_raw_mode(st.st_mode);
        matches!(
            t,
            rustix::fs::FileType::CharacterDevice | rustix::fs::FileType::RegularFile
        )
    })
}

fn is_eperm(e: &(dyn std::error::Error + 'static)) -> bool {
    let mut cur = Some(e);
    while let Some(err) = cur {
        if let Some(io) = err.downcast_ref::<std::io::Error>()
            && io.raw_os_error() == Some(rustix::io::Errno::PERM.raw_os_error())
        {
            return true;
        }
        cur = err.source();
    }
    false
}
