//! The isolation seam: the namespace sandbox (§4.2).
//!
//! Each stage calls one hook. For [`Isolation::None`] both are no-ops. For
//! [`Isolation::Namespaces`], [`enter`] (stage 1) creates the user, PID,
//! IPC, UTS and (optionally) network and cgroup namespaces and maps the
//! daemon's uid/gid to 1000/100, and [`prepare_root`] (stage 2, PID 1) does
//! upstream's `enterChroot` (`nix:src/libstore/linux/build/linux-derivation-builder.cc`)
//! in its own mount namespace.

use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use ekabuild_sys::sandbox::UnshareFlags;
use rustix::fs::{CWD, Mode, OFlags};
use rustix::mount::{MountFlags, MountPropagationFlags, UnmountFlags};
use rustix::thread::{CapabilitySet, CapabilitySets};

use super::{mounts, netlink};
use crate::{Isolation, NamespaceSpec, SANDBOX_GID, SANDBOX_UID};

/// Stage 1, before stage 2 is spawned (§4.2 stage 1 steps 3–5). Stage 2
/// then starts as PID 1 of the new PID namespace, with every capability of
/// the new user namespace in its ambient set.
pub(super) fn enter(isolation: &Isolation) -> Result<(), String> {
    match isolation {
        Isolation::None => Ok(()),
        Isolation::Namespaces(ns) => {
            let mut flags = UnshareFlags::NEWUSER
                | UnshareFlags::NEWPID
                | UnshareFlags::NEWIPC
                | UnshareFlags::NEWUTS;
            if ns.private_network {
                flags |= UnshareFlags::NEWNET;
            }
            if ns.cgroup_namespace {
                flags |= UnshareFlags::NEWCGROUP;
            }
            enter_user_namespace(flags)
        }
    }
}

/// `unshare(flags)` (which must include `NEWUSER`), map uid 1000/gid 100
/// onto our own uid/gid, and make the new namespace's capabilities survive
/// the `exec` of the next stage.
pub(super) fn enter_user_namespace(flags: UnshareFlags) -> Result<(), String> {
    unshare_and_map(flags)?;
    raise_ambient_capabilities()
}

/// `unshare(flags)` (which must include `NEWUSER`) and write the id maps.
pub(super) fn unshare_and_map(flags: UnshareFlags) -> Result<(), String> {
    let uid = rustix::process::getuid().as_raw();
    let gid = rustix::process::getgid().as_raw();
    ekabuild_sys::sandbox::unshare(flags).map_err(|e| {
        format!(
            "cannot create the sandbox namespaces: {e}{}",
            crate::probe::userns_hint()
        )
    })?;
    // `setgroups` must be denied before an unprivileged `gid_map` write.
    let write = |file: &str, data: String| {
        fs::write(format!("/proc/self/{file}"), &data)
            .map_err(|e| format!("writing {data:?} to /proc/self/{file}: {e}"))
    };
    write("setgroups", "deny".into())?;
    write("uid_map", format!("{SANDBOX_UID} {uid} 1"))?;
    write("gid_map", format!("{SANDBOX_GID} {gid} 1"))
}

/// We are uid 1000, not 0, in the new user namespace, so `execve` would drop
/// every capability. Make them inheritable and ambient: stage 2 keeps them
/// across its `exec` (and clears the ambient set before the builder's).
pub(super) fn raise_ambient_capabilities() -> Result<(), String> {
    let caps = rustix::thread::capabilities(None).map_err(|e| format!("capget: {e}"))?;
    let mut keep = CapabilitySet::empty();
    for bit in 0..64 {
        let cap = CapabilitySet::from_bits_retain(1 << bit);
        if caps.permitted.contains(cap)
            && rustix::thread::capability_is_in_bounding_set(cap).unwrap_or(false)
        {
            keep |= cap;
        }
    }
    rustix::thread::set_capabilities(
        None,
        CapabilitySets {
            effective: caps.permitted,
            permitted: caps.permitted,
            inheritable: keep,
        },
    )
    .map_err(|e| format!("capset: {e}"))?;
    for bit in 0..64 {
        let cap = CapabilitySet::from_bits_retain(1 << bit);
        if keep.contains(cap) {
            rustix::thread::configure_capability_in_ambient_set(cap, true)
                .map_err(|e| format!("raising ambient capability {bit}: {e}"))?;
        }
    }
    Ok(())
}

/// Stage 2, after `setsid` and before the hardening (§4.2 stage 2 steps
/// 1–3).
pub(super) fn prepare_root(isolation: &Isolation) -> Result<(), String> {
    match isolation {
        Isolation::None => Ok(()),
        Isolation::Namespaces(ns) => {
            enter_chroot(ns)?;
            // The builder's `execve` (as uid 1000) then drops everything.
            rustix::thread::clear_ambient_capability_set()
                .map_err(|e| format!("clearing the ambient capabilities: {e}"))
        }
    }
}

fn sys(what: impl FnOnce() -> String) -> impl FnOnce(rustix::io::Errno) -> String {
    move |e| format!("{}: {e}", what())
}

/// A setup debug line in the build log (before `"\2\n"`).
fn log(msg: &str) {
    let _ = std::io::stderr().write_all(format!("{msg}\n").as_bytes());
}

fn enter_chroot(ns: &NamespaceSpec) -> Result<(), String> {
    // Our own mount namespace: stage 1 shares the one it was in, and the
    // `pivot_root` below would move its root too.
    ekabuild_sys::sandbox::unshare(UnshareFlags::NEWNS)
        .map_err(|e| format!("unsharing mount namespace: {e}"))?;

    if ns.private_network {
        netlink::loopback_up().map_err(|e| format!("cannot set loopback interface flags: {e}"))?;
    }
    rustix::system::sethostname(b"localhost").map_err(sys(|| "cannot set host name".into()))?;
    rustix::system::setdomainname(b"(none)").map_err(sys(|| "cannot set domain name".into()))?;

    // Mount propagation must not reach the host.
    rustix::mount::mount_change(
        "/",
        MountPropagationFlags::PRIVATE | MountPropagationFlags::REC,
    )
    .map_err(sys(|| "unable to make '/' private".into()))?;

    let root = &ns.root;
    // A mount point of its own, as `pivot_root` needs.
    rustix::mount::mount_bind(root, root)
        .map_err(sys(|| format!("unable to bind mount {}", root.display())))?;
    // Shared, so later bind mounts in this namespace could propagate into
    // the builder's (upstream's `addDependency`, recursive Nix).
    let chroot_store = root.join(ns.store_dir.strip_prefix("/").unwrap_or(&ns.store_dir));
    rustix::mount::mount_bind(&chroot_store, &chroot_store).map_err(sys(|| {
        format!(
            "unable to bind mount the Nix store at {}",
            chroot_store.display()
        )
    }))?;
    rustix::mount::mount_change(&chroot_store, MountPropagationFlags::SHARED).map_err(sys(
        || format!("unable to make {} shared", chroot_store.display()),
    ))?;

    // `pathsInChroot`, keyed by target (upstream's `std::map` order puts
    // parents before children).
    let mut paths: BTreeMap<PathBuf, (PathBuf, bool)> = BTreeMap::new();
    for p in &ns.paths {
        paths.insert(p.target.clone(), (p.source.clone(), p.optional));
    }

    // A nearly empty /dev, unless the host's is bound.
    let mut extra: Vec<&str> = Vec::new();
    if !paths.contains_key(Path::new("/dev")) {
        for d in ["dev/shm", "dev/pts"] {
            fs::create_dir_all(root.join(d))
                .map_err(|e| format!("creating {}: {e}", root.join(d).display()))?;
        }
        extra.push("/dev/full");
        if ns.kvm {
            if Path::new("/dev/kvm").exists() {
                extra.push("/dev/kvm");
            } else {
                log(
                    "warning: KVM is enabled in system-features but /dev/kvm is not available. \
                     QEMU builds may fall back to slow emulation. Consider removing 'kvm' from \
                     system-features in nix.conf if KVM is not supported on this system.",
                );
            }
        }
        extra.extend([
            "/dev/null",
            "/dev/random",
            "/dev/tty",
            "/dev/urandom",
            "/dev/zero",
        ]);
        for (target, link) in [
            ("/proc/self/fd", "dev/fd"),
            ("/proc/self/fd/0", "dev/stdin"),
            ("/proc/self/fd/1", "dev/stdout"),
            ("/proc/self/fd/2", "dev/stderr"),
        ] {
            std::os::unix::fs::symlink(target, root.join(link))
                .map_err(|e| format!("creating symlink {}: {e}", root.join(link).display()))?;
        }
    }

    // Fixed-output derivations need the network configuration.
    if !ns.private_network {
        fs::write(
            root.join("etc/nsswitch.conf"),
            "hosts: files dns\nservices: files\n",
        )
        .map_err(|e| format!("writing /etc/nsswitch.conf: {e}"))?;
        for path in ["/etc/resolv.conf", "/etc/services", "/etc/hosts"] {
            if Path::new(path).exists() {
                extra.push(path);
            }
        }
        if let Some(ca) = &ns.ca_file
            && ca.exists()
        {
            paths
                .entry("/etc/ssl/certs/ca-certificates.crt".into())
                .or_insert_with(|| (canon(ca), true));
        }
    }
    // Like upstream, resolve the symlinks of these host paths.
    for p in extra {
        paths
            .entry(p.into())
            .or_insert_with(|| (canon(Path::new(p)), false));
    }

    let root_fd = rustix::fs::open(
        root,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(sys(|| format!("opening directory {}", root.display())))?;
    for (target, (source, optional)) in &paths {
        if source == Path::new("/proc") {
            continue; // backwards compatibility, as upstream
        }
        // Anything at the logical store location is read-only and nosuid.
        let in_store = target.starts_with(&ns.store_dir) && *target != ns.store_dir;
        mounts::bind(source, &root_fd, root, target, *optional, in_store)?;
    }

    // A fresh procfs for the new PID namespace.
    let proc = root.join("proc");
    fs::create_dir_all(&proc).map_err(|e| format!("creating {}: {e}", proc.display()))?;
    rustix::mount::mount("none", &proc, "proc", MountFlags::empty(), None)
        .map_err(sys(|| "mounting /proc".into()))?;

    // A private /dev/shm, cleaned up with the namespace.
    if Path::new("/dev/shm").exists() {
        let opts = std::ffi::CString::new(format!("size={}", ns.dev_shm_size))
            .map_err(|_| "invalid sandbox-dev-shm-size".to_owned())?;
        rustix::mount::mount(
            "none",
            root.join("dev/shm"),
            "tmpfs",
            MountFlags::empty(),
            opts.as_c_str(),
        )
        .map_err(sys(|| "mounting /dev/shm".into()))?;
    }

    // A new devpts instance.
    if Path::new("/dev/pts/ptmx").exists()
        && !root.join("dev/ptmx").exists()
        && !paths.contains_key(Path::new("/dev/pts"))
    {
        match rustix::mount::mount(
            "none",
            root.join("dev/pts"),
            "devpts",
            MountFlags::empty(),
            c"newinstance,mode=0620",
        ) {
            Ok(()) => {
                std::os::unix::fs::symlink("/dev/pts/ptmx", root.join("dev/ptmx"))
                    .map_err(|e| format!("creating /dev/ptmx: {e}"))?;
                // Make sure /dev/pts/ptmx is world-writable: with some
                // kernels it is created with mode 0.
                fs::set_permissions(root.join("dev/pts/ptmx"), fs::Permissions::from_mode(0o666))
                    .map_err(|e| format!("changing the mode of /dev/pts/ptmx: {e}"))?;
            }
            Err(rustix::io::Errno::INVAL) => {
                mounts::bind(
                    Path::new("/dev/pts"),
                    &root_fd,
                    root,
                    Path::new("/dev/pts"),
                    false,
                    false,
                )?;
                mounts::bind(
                    Path::new("/dev/ptmx"),
                    &root_fd,
                    root,
                    Path::new("/dev/ptmx"),
                    false,
                    false,
                )?;
            }
            Err(e) => return Err(format!("mounting /dev/pts: {e}")),
        }
    }
    drop(root_fd);

    // Make /etc unwritable.
    fs::set_permissions(root.join("etc"), fs::Permissions::from_mode(0o555))
        .map_err(|e| format!("making /etc read-only: {e}"))?;

    // As upstream: a second mount namespace whose root is pivoted, keeping
    // the pre-pivot one (with the shared store) for adding paths later.
    ekabuild_sys::sandbox::unshare(UnshareFlags::NEWNS)
        .map_err(|e| format!("unsharing mount namespace: {e}"))?;

    rustix::process::chdir(root).map_err(sys(|| {
        format!("cannot change directory to {}", root.display())
    }))?;
    rustix::fs::mkdirat(CWD, "real-root", Mode::from_raw_mode(0o500))
        .map_err(sys(|| "cannot create real-root directory".into()))?;
    rustix::process::pivot_root(".", "real-root").map_err(sys(|| {
        format!(
            "cannot pivot old root directory onto {}/real-root",
            root.display()
        )
    }))?;
    rustix::process::chroot(".").map_err(sys(|| {
        format!("cannot change root directory to {}", root.display())
    }))?;
    rustix::mount::unmount("real-root", UnmountFlags::DETACH)
        .map_err(sys(|| "cannot unmount real root filesystem".into()))?;
    rustix::fs::unlinkat(CWD, "real-root", rustix::fs::AtFlags::REMOVEDIR)
        .map_err(sys(|| "cannot remove real-root directory".into()))?;
    Ok(())
}

/// `canonPath(p, true)`: resolve symlinks, keeping `p` if that fails (the
/// bind then reports the missing source).
fn canon(p: &Path) -> PathBuf {
    fs::canonicalize(p).unwrap_or_else(|_| p.to_owned())
}
