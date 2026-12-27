//! Sandbox-helper syscalls (Decision 24, extended for M3 D2): `unshare`
//! without `CLONE_FILES`/`CLONE_VM`, `personality(2)`, installing a
//! seccomp filter, marking stray fds close-on-exec ([`cloexec_from`],
//! concern 31) and querying the Landlock ABI ([`landlock_abi`], concern
//! 52). Used only by the single-threaded, exec'd `ekabuild-sandbox`
//! helper, never by the daemon process, except the side-effect-free
//! [`landlock_abi`] query of the kernel probe.
//!
//! One fd-inheritance case (M7a, `docs/m7-design.md` §2.2 item 6) lives
//! here too because it exists only for the helper: [`keep_fd_on_exec`]
//! leaves the anchor user namespace's fd open across the helper's `exec`.
//! `setns` needs no `unsafe` (rustix's `move_into_link_name_space`).

use std::io;
use std::os::fd::{AsRawFd, BorrowedFd, OwnedFd, RawFd};
use std::os::unix::process::CommandExt;
use std::sync::Arc;

pub use rustix::thread::UnshareFlags;

/// `unshare(2)`. Refuses `CLONE_FILES` (the only flag that makes rustix's
/// wrapper `unsafe`: it would invalidate fds owned by other code) and
/// `CLONE_VM` (not an `unshare` flag; rejected for clarity).
pub fn unshare(flags: UnshareFlags) -> io::Result<()> {
    const CLONE_VM: u32 = 0x100;
    if flags.contains(UnshareFlags::FILES) || flags.bits() & CLONE_VM != 0 {
        return Err(io::Error::from_raw_os_error(libc::EINVAL));
    }
    // SAFETY: without CLONE_FILES the fd table is not unshared, so no fd
    // owned by an `OwnedFd`/`File` can change meaning or be closed behind
    // its owner's back; the other flags only change namespaces and the
    // fs struct, which carry no Rust ownership.
    unsafe { rustix::thread::unshare_unsafe(flags) }.map_err(io::Error::from)
}

/// `personality(2)`: sets the execution domain and returns the previous one.
/// `0xffffffff` only queries.
pub fn personality(persona: u32) -> io::Result<u32> {
    // SAFETY: `personality` takes an integer and touches no memory of ours.
    let old = unsafe { libc::personality(libc::c_ulong::from(persona)) };
    u32::try_from(old).map_err(|_| io::Error::last_os_error())
}

/// `close_range(first, ~0, CLOSE_RANGE_CLOEXEC)`: mark every fd from
/// `first` up close-on-exec, so none of them reaches an `exec`ed program
/// (upstream's `unix::closeExtraFDs` closes them; concern 31). Setting a
/// flag does not close anything, so no owned fd changes meaning. Linux
/// 5.11 or newer; `first` must be at least 3.
pub fn cloexec_from(first: RawFd) -> io::Result<()> {
    let first = u32::try_from(first)
        .ok()
        .filter(|f| *f >= 3)
        .ok_or_else(|| io::Error::from_raw_os_error(libc::EINVAL))?;
    // SAFETY: `close_range` with `CLOSE_RANGE_CLOEXEC` only sets the
    // close-on-exec flag of the fds in the range; it neither closes nor
    // replaces any of them, so every `OwnedFd`/`BorrowedFd` in this process
    // stays valid. It takes no pointers.
    let rc = unsafe {
        libc::syscall(
            libc::SYS_close_range,
            first,
            u32::MAX,
            libc::CLOSE_RANGE_CLOEXEC,
        )
    };
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

/// Keep `fd` open across the `exec` of `cmd`, at its current number: the
/// child clears `FD_CLOEXEC` on its copy between `fork` and `exec`. The
/// parent's fd stays close-on-exec, so no other child inherits it. `cmd`
/// holds a reference to `fd` until it is dropped, so the number stays
/// valid for every spawn.
///
/// Used to hand the anchor user namespace to the sandbox helper
/// (`SandboxSpec::userns_fd`). Returns the number the child will see.
pub fn keep_fd_on_exec(cmd: &mut std::process::Command, fd: Arc<OwnedFd>) -> RawFd {
    let raw = fd.as_raw_fd();
    let hook = move || {
        // SAFETY: `fd` is kept alive by this closure (an `Arc` clone), so
        // `raw` is open in the parent at `fork` and therefore in the child.
        // The borrow lasts for one `fcntl`.
        let b = unsafe { BorrowedFd::borrow_raw(fd.as_raw_fd()) };
        rustix::io::fcntl_setfd(b, rustix::io::FdFlags::empty()).map_err(io::Error::from)
    };
    // SAFETY: the hook runs between `fork` and `exec` in the child. It only
    // calls `fcntl(F_SETFD)` (async-signal-safe), allocates nothing and
    // takes no locks; dropping the `Arc` does not happen in the child.
    unsafe { cmd.pre_exec(hook) };
    raw
}

/// One classic-BPF instruction (`struct sock_filter`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SockFilter {
    pub code: u16,
    pub jt: u8,
    pub jf: u8,
    pub k: u32,
}

/// `seccomp(SECCOMP_SET_MODE_FILTER, 0, prog)`: install a seccomp filter on
/// the calling thread (the helper has only one). Needs `NO_NEW_PRIVS` or
/// `CAP_SYS_ADMIN` in the current user namespace. The kernel verifies the
/// program (bounds, jumps, terminating `ret`), so any `prog` is memory-safe.
pub fn install_seccomp_filter(prog: &[SockFilter]) -> io::Result<()> {
    let mut filter: Vec<libc::sock_filter> = prog
        .iter()
        .map(|i| libc::sock_filter {
            code: i.code,
            jt: i.jt,
            jf: i.jf,
            k: i.k,
        })
        .collect();
    let len =
        u16::try_from(filter.len()).map_err(|_| io::Error::from_raw_os_error(libc::EINVAL))?;
    let fprog = libc::sock_fprog {
        len,
        filter: filter.as_mut_ptr(),
    };
    // SAFETY: `fprog` points at `len` initialised `sock_filter`s in `filter`,
    // both alive for the duration of the call; the kernel copies the program
    // and keeps no pointer to it.
    let rc = unsafe {
        libc::syscall(
            libc::SYS_seccomp,
            libc::SECCOMP_SET_MODE_FILTER,
            0_u32,
            &raw const fprog,
        )
    };
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

/// The kernel's Landlock ABI version (`landlock_create_ruleset(NULL, 0,
/// LANDLOCK_CREATE_RULESET_VERSION)`), or `None` without Landlock (not
/// built in, or not an active LSM). For the kernel probe and the helper's
/// "which rules can this kernel enforce" decision; the `landlock` crate
/// keeps its own query private (concern 52).
pub fn landlock_abi() -> Option<u32> {
    const LANDLOCK_CREATE_RULESET_VERSION: libc::c_uint = 1;
    // SAFETY: with the VERSION flag the kernel reads neither the (null)
    // attribute pointer nor a size, and returns an integer; no memory or
    // fd of ours is involved.
    let v = unsafe {
        libc::syscall(
            libc::SYS_landlock_create_ruleset,
            std::ptr::null::<libc::c_void>(),
            0usize,
            LANDLOCK_CREATE_RULESET_VERSION,
        )
    };
    u32::try_from(v).ok().filter(|&v| v > 0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unshare_refuses_clone_files() {
        let err = unshare(UnshareFlags::FILES | UnshareFlags::NEWUTS).unwrap_err();
        assert_eq!(err.raw_os_error(), Some(libc::EINVAL));
        let err = unshare(UnshareFlags::from_bits_retain(0x100)).unwrap_err();
        assert_eq!(err.raw_os_error(), Some(libc::EINVAL));
    }

    #[test]
    fn personality_query() {
        // Querying never fails and changes nothing.
        let a = personality(0xffff_ffff).unwrap();
        assert_eq!(personality(0xffff_ffff).unwrap(), a);
    }

    #[test]
    fn cloexec_from_rejects_std_streams() {
        assert!(cloexec_from(2).is_err());
        assert!(cloexec_from(-1).is_err());
    }

    #[test]
    fn keep_fd_on_exec_reaches_the_child_only() {
        use std::process::{Command, Stdio};
        let file = Arc::new(OwnedFd::from(tempfile::tempfile().unwrap()));
        let mut cmd = Command::new("/bin/sh");
        let raw = keep_fd_on_exec(&mut cmd, Arc::clone(&file));
        cmd.arg("-c")
            .arg(format!("[ -e /proc/self/fd/{raw} ] && echo open"))
            .stdout(Stdio::piped());
        let out = cmd.output().unwrap();
        assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), "open");
        // Still close-on-exec in the parent.
        assert!(
            rustix::io::fcntl_getfd(&*file)
                .unwrap()
                .contains(rustix::io::FdFlags::CLOEXEC)
        );
    }

    #[test]
    fn empty_filter_is_rejected_by_the_kernel() {
        assert!(install_seccomp_filter(&[]).is_err());
    }
}
