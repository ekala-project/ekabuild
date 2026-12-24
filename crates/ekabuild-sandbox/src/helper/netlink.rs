//! Bring up `lo` in a fresh network namespace with one `RTM_NEWLINK`
//! rtnetlink request. Replaces upstream's `SIOCSIFFLAGS` ioctl
//! (`nix:src/libstore/linux/build/linux-derivation-builder.cc`,
//! `enterChroot`), which rustix offers only as `unsafe`.

use rustix::io::Errno;
use rustix::net::netlink::SocketAddrNetlink;
use rustix::net::{AddressFamily, RecvFlags, SendFlags, SocketFlags, SocketType};

const RTM_NEWLINK: u16 = 16;
const NLMSG_ERROR: u16 = 2;
const NLM_F_REQUEST: u16 = 1;
const NLM_F_ACK: u16 = 4;
const IFF_UP: u32 = 1;
/// The loopback device is always the first one of a network namespace
/// (`LOOPBACK_IFINDEX`).
const LOOPBACK_IFINDEX: i32 = 1;

/// `struct nlmsghdr` + `struct ifinfomsg` setting `IFF_UP` on `index`.
pub(super) fn set_link_up_request(index: i32, seq: u32) -> [u8; 32] {
    let mut m = [0u8; 32];
    m[0..4].copy_from_slice(&32u32.to_ne_bytes()); // nlmsg_len
    m[4..6].copy_from_slice(&RTM_NEWLINK.to_ne_bytes()); // nlmsg_type
    m[6..8].copy_from_slice(&(NLM_F_REQUEST | NLM_F_ACK).to_ne_bytes());
    m[8..12].copy_from_slice(&seq.to_ne_bytes());
    // nlmsg_pid 0; ifi_family AF_UNSPEC, pad, ifi_type 0.
    m[20..24].copy_from_slice(&index.to_ne_bytes()); // ifi_index
    m[24..28].copy_from_slice(&IFF_UP.to_ne_bytes()); // ifi_flags
    m[28..32].copy_from_slice(&IFF_UP.to_ne_bytes()); // ifi_change
    m
}

/// The errno of an `NLMSG_ERROR` acknowledgement (0 for success).
pub(super) fn parse_ack(reply: &[u8]) -> Result<i32, Errno> {
    if reply.len() < 20 {
        return Err(Errno::PROTO);
    }
    let ty = u16::from_ne_bytes([reply[4], reply[5]]);
    if ty != NLMSG_ERROR {
        return Err(Errno::PROTO);
    }
    Ok(-i32::from_ne_bytes([
        reply[16], reply[17], reply[18], reply[19],
    ]))
}

pub(super) fn loopback_up() -> Result<(), Errno> {
    let fd = rustix::net::socket_with(
        AddressFamily::NETLINK,
        SocketType::RAW,
        SocketFlags::CLOEXEC,
        None, // NETLINK_ROUTE
    )?;
    let req = set_link_up_request(LOOPBACK_IFINDEX, 1);
    rustix::net::sendto(&fd, &req, SendFlags::empty(), &SocketAddrNetlink::new(0, 0))?;
    let mut buf = [0u8; 1024];
    let (n, _) = rustix::net::recv(&fd, &mut buf[..], RecvFlags::empty())?;
    match parse_ack(&buf[..n])? {
        0 => Ok(()),
        e => Err(Errno::from_raw_os_error(e)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_bytes() {
        let m = set_link_up_request(1, 7);
        assert_eq!(&m[0..4], &32u32.to_ne_bytes());
        assert_eq!(&m[4..6], &16u16.to_ne_bytes());
        assert_eq!(&m[6..8], &5u16.to_ne_bytes());
        assert_eq!(&m[8..12], &7u32.to_ne_bytes());
        assert_eq!(&m[12..20], &[0; 8]);
        assert_eq!(&m[20..24], &1i32.to_ne_bytes());
        assert_eq!(
            &m[24..32],
            &[1u32.to_ne_bytes(), 1u32.to_ne_bytes()].concat()[..]
        );
    }

    #[test]
    fn acks() {
        let mut ack = [0u8; 36];
        ack[4..6].copy_from_slice(&2u16.to_ne_bytes());
        assert_eq!(parse_ack(&ack), Ok(0));
        ack[16..20].copy_from_slice(&(-1i32).to_ne_bytes());
        assert_eq!(parse_ack(&ack), Ok(1));
        assert_eq!(parse_ack(&ack[..10]), Err(Errno::PROTO));
        ack[4..6].copy_from_slice(&16u16.to_ne_bytes());
        assert_eq!(parse_ack(&ack), Err(Errno::PROTO));
    }
}
