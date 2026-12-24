//! Sandbox-helper syscalls (Decision 24, extended for M3 D2): `unshare`
//! without `CLONE_FILES`/`CLONE_VM`, `personality(2)` and installing a
//! seccomp filter. Used only by the single-threaded, exec'd
//! `ekabuild-sandbox` helper, never by the daemon process.

use std::io;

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
    fn empty_filter_is_rejected_by_the_kernel() {
        assert!(install_seccomp_filter(&[]).is_err());
    }
}
