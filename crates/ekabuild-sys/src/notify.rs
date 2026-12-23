//! `sd_notify(3)` with file descriptors (`sd_pid_notify_with_fds`): the
//! systemd fd store for the coexistence fence (Decision 18,
//! research/coexistence.md §7.1 step 4).
//!
//! The message is one datagram on the `AF_UNIX` socket named by
//! `$NOTIFY_SOCKET` (a path, or an abstract name when it starts with `@`),
//! with the fds attached as `SCM_RIGHTS`. rustix wraps `sendmsg` and the
//! ancillary buffer safely, so this module needs no `unsafe`.

use std::ffi::OsStr;
use std::io::IoSlice;
use std::mem::MaybeUninit;
use std::os::fd::BorrowedFd;
use std::os::unix::ffi::OsStrExt;

use rustix::io::Errno;
use rustix::net::{
    AddressFamily, SendAncillaryBuffer, SendAncillaryMessage, SendFlags, SocketAddrUnix,
    SocketFlags, SocketType, sendmsg_addr, socket_with,
};

/// The most fds one notification carries (systemd accepts up to 768 per
/// message; the fence needs one).
const MAX_FDS: usize = 4;

/// `FDSTORE=1` message for `fds` under `name` (`FDNAME=`), not polled for
/// `POLLHUP` (`FDPOLL=0`: a lock file never hangs up, and epoll refuses
/// regular files).
pub fn fd_store_message(name: &str) -> String {
    format!("FDSTORE=1\nFDNAME={name}\nFDPOLL=0\n")
}

/// `FDSTOREREMOVE=1` message: systemd closes every stored fd named `name`.
pub fn fd_store_remove_message(name: &str) -> String {
    format!("FDSTOREREMOVE=1\nFDNAME={name}\n")
}

/// Sends `state` (newline-separated `KEY=VALUE` assignments) with `fds` to
/// `$NOTIFY_SOCKET`. Returns `Ok(false)` without doing anything when the
/// variable is unset or empty (not started by systemd, or notifications not
/// enabled for the unit).
pub fn notify_with_fds(state: &str, fds: &[BorrowedFd<'_>]) -> Result<bool, Errno> {
    let Some(sock) = std::env::var_os("NOTIFY_SOCKET").filter(|s| !s.is_empty()) else {
        return Ok(false);
    };
    notify_at(&sock, state, fds)?;
    Ok(true)
}

/// Like [`notify_with_fds`], to the socket `addr` (a path, or `@name` for
/// an abstract socket).
pub fn notify_at(addr: &OsStr, state: &str, fds: &[BorrowedFd<'_>]) -> Result<(), Errno> {
    if fds.len() > MAX_FDS {
        return Err(Errno::INVAL);
    }
    let bytes = addr.as_bytes();
    let addr = match bytes.strip_prefix(b"@") {
        Some(name) => SocketAddrUnix::new_abstract_name(name)?,
        None if bytes.first() == Some(&b'/') => SocketAddrUnix::new(addr)?,
        None => return Err(Errno::AFNOSUPPORT),
    };
    let sock = socket_with(
        AddressFamily::UNIX,
        SocketType::DGRAM,
        SocketFlags::CLOEXEC,
        None,
    )?;
    let mut space = [MaybeUninit::<u8>::uninit(); rustix::cmsg_space!(ScmRights(MAX_FDS))];
    let mut control = SendAncillaryBuffer::new(&mut space);
    if !fds.is_empty() && !control.push(SendAncillaryMessage::ScmRights(fds)) {
        return Err(Errno::NOBUFS);
    }
    let iov = [IoSlice::new(state.as_bytes())];
    let n = sendmsg_addr(&sock, &addr, &iov, &mut control, SendFlags::NOSIGNAL)?;
    if n != state.len() {
        return Err(Errno::MSGSIZE);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use std::os::fd::AsFd;
    use std::os::unix::net::UnixDatagram;

    use rustix::net::{RecvAncillaryBuffer, RecvAncillaryMessage, RecvFlags, recvmsg};

    #[test]
    fn sends_state_and_fds() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("notify");
        let rx = UnixDatagram::bind(&path).unwrap();
        let file = tempfile::tempfile().unwrap();
        let msg = fd_store_message("ekabuild-fence");
        notify_at(path.as_os_str(), &msg, &[file.as_fd()]).unwrap();

        let mut buf = [0u8; 256];
        let mut space = [MaybeUninit::<u8>::uninit(); rustix::cmsg_space!(ScmRights(1))];
        let mut control = RecvAncillaryBuffer::new(&mut space);
        let r = recvmsg(
            &rx,
            &mut [std::io::IoSliceMut::new(&mut buf)],
            &mut control,
            RecvFlags::CMSG_CLOEXEC,
        )
        .unwrap();
        assert_eq!(&buf[..r.bytes], msg.as_bytes());
        let mut got = Vec::new();
        for m in control.drain() {
            if let RecvAncillaryMessage::ScmRights(fds) = m {
                got.extend(fds);
            }
        }
        assert_eq!(got.len(), 1);
        // The same open file description.
        let a = rustix::fs::fstat(&file).unwrap();
        let b = rustix::fs::fstat(&got[0]).unwrap();
        assert_eq!((a.st_dev, a.st_ino), (b.st_dev, b.st_ino));

        // No fds: a plain notification.
        notify_at(path.as_os_str(), "READY=1\n", &[]).unwrap();
        let n = rx.recv(&mut buf).unwrap();
        assert_eq!(&buf[..n], b"READY=1\n");
    }

    #[test]
    fn rejects_relative_addresses() {
        assert_eq!(
            notify_at(OsStr::new("relative"), "X=1", &[]),
            Err(Errno::AFNOSUPPORT)
        );
    }
}
