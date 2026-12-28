//! Bring up `lo` in a fresh network namespace with one `RTM_NEWLINK`
//! rtnetlink request. Replaces upstream's `SIOCSIFFLAGS` ioctl
//! (`nix:src/libstore/linux/build/linux-derivation-builder.cc`,
//! `enterChroot`), which rustix offers only as `unsafe`.
//!
//! Also the egress policy of peers' and leases' fixed-output builds under
//! `pasta` ([`block_private`]): policy-routing rules, no nftables.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use rustix::io::Errno;
use rustix::net::netlink::SocketAddrNetlink;
use rustix::net::{AddressFamily, RecvFlags, SendFlags, SocketFlags, SocketType};

const RTM_NEWLINK: u16 = 16;
const RTM_NEWROUTE: u16 = 24;
const RTM_GETROUTE: u16 = 26;
const RTM_NEWRULE: u16 = 32;
const RTM_NEWADDR: u16 = 20;
const RTM_GETADDR: u16 = 22;
const IFA_ADDRESS: u16 = 1;
const IFA_LOCAL: u16 = 2;
const NLMSG_ERROR: u16 = 2;
const NLMSG_DONE: u16 = 3;
const NLM_F_REQUEST: u16 = 1;
const NLM_F_ACK: u16 = 4;
const NLM_F_EXCL: u16 = 0x200;
const NLM_F_CREATE: u16 = 0x400;
const NLM_F_DUMP: u16 = 0x300;
const AF_INET: u8 = 2;
const AF_INET6: u8 = 10;
const RT_TABLE_MAIN: u8 = 254;
const RTN_UNICAST: u8 = 1;
const RTA_DST: u16 = 1;
const RTA_GATEWAY: u16 = 5;
const RTA_MULTIPATH: u16 = 9;
const RTA_TABLE: u16 = 15;
const FRA_DST: u16 = 1;
const FRA_PRIORITY: u16 = 6;
const FR_ACT_TO_TBL: u8 = 1;
const FR_ACT_PROHIBIT: u8 = 8;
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
    let fd = netlink_socket()?;
    request(&fd, &set_link_up_request(LOOPBACK_IFINDEX, 1))
}

/// A destination prefix.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct Prefix {
    pub addr: IpAddr,
    pub len: u8,
}

impl Prefix {
    const fn v4(a: [u8; 4], len: u8) -> Self {
        Self {
            addr: IpAddr::V4(Ipv4Addr::new(a[0], a[1], a[2], a[3])),
            len,
        }
    }
    const fn v6(first: u16, len: u8) -> Self {
        Self::v6s([first, 0, 0], len)
    }
    const fn v6s(s: [u16; 3], len: u8) -> Self {
        Self {
            addr: IpAddr::V6(Ipv6Addr::new(s[0], s[1], s[2], 0, 0, 0, 0, 0)),
            len,
        }
    }
    /// One address.
    const fn host(addr: IpAddr) -> Self {
        let len = match addr {
            IpAddr::V4(_) => 32,
            IpAddr::V6(_) => 128,
        };
        Self { addr, len }
    }
}

/// Destinations a peer's or lease's fixed-output build may not reach
/// (concern 196, `docs/m6-design.md` §8.4): loopback, RFC 1918 private,
/// RFC 6598 shared (CGNAT, e.g. tailnets), link-local (cloud metadata),
/// IETF protocol assignments, benchmarking, multicast and reserved IPv4;
/// IPv6 unique-local, site-local, link-local and multicast, and the NAT64
/// prefixes (the well-known `64:ff9b::/96`, RFC 6052, and the local-use
/// `64:ff9b:1::/48`, RFC 8215), through which a NAT64 gateway would reach
/// any IPv4 address, private ones included (concern 201). IPv4-mapped
/// IPv6 destinations are routed as IPv4.
pub(super) const PRIVATE: &[Prefix] = &[
    Prefix::v4([0, 0, 0, 0], 8),
    Prefix::v4([10, 0, 0, 0], 8),
    Prefix::v4([100, 64, 0, 0], 10),
    Prefix::v4([127, 0, 0, 0], 8),
    Prefix::v4([169, 254, 0, 0], 16),
    Prefix::v4([172, 16, 0, 0], 12),
    Prefix::v4([192, 0, 0, 0], 24),
    Prefix::v4([192, 168, 0, 0], 16),
    Prefix::v4([198, 18, 0, 0], 15),
    Prefix::v4([224, 0, 0, 0], 4),
    Prefix::v4([240, 0, 0, 0], 4),
    Prefix::v6(0xfc00, 7),
    Prefix::v6(0xfe80, 10),
    Prefix::v6(0xfec0, 10),
    Prefix::v6(0xff00, 8),
    Prefix::v6s([0x64, 0xff9b, 0], 96),
    Prefix::v6s([0x64, 0xff9b, 1], 48),
];

/// The priority of the DNS forwarder's exception, and of the prohibit
/// rules after it; both before the main table's rule (32766). The local
/// table (priority 0) still comes first, so the namespace's own addresses
/// and loopback keep working.
const DNS_RULE_PRIORITY: u32 = 1000;
const PROHIBIT_PRIORITY: u32 = 1001;

fn put_header(m: &mut Vec<u8>, ty: u16, flags: u16, seq: u32) {
    m.extend_from_slice(&0u32.to_ne_bytes()); // nlmsg_len, set by `finish`
    m.extend_from_slice(&ty.to_ne_bytes());
    m.extend_from_slice(&flags.to_ne_bytes());
    m.extend_from_slice(&seq.to_ne_bytes());
    m.extend_from_slice(&0u32.to_ne_bytes()); // nlmsg_pid
}

fn put_attr(m: &mut Vec<u8>, ty: u16, payload: &[u8]) {
    let len = 4 + payload.len();
    m.extend_from_slice(&u16::try_from(len).unwrap_or(u16::MAX).to_ne_bytes());
    m.extend_from_slice(&ty.to_ne_bytes());
    m.extend_from_slice(payload);
    m.resize(m.len().next_multiple_of(4), 0);
}

fn finish(mut m: Vec<u8>) -> Vec<u8> {
    let len = u32::try_from(m.len()).unwrap_or(u32::MAX);
    m[0..4].copy_from_slice(&len.to_ne_bytes());
    m
}

fn family_and_bytes(addr: IpAddr) -> (u8, Vec<u8>) {
    match addr {
        IpAddr::V4(a) => (AF_INET, a.octets().to_vec()),
        IpAddr::V6(a) => (AF_INET6, a.octets().to_vec()),
    }
}

/// `RTM_NEWRULE`: `to PREFIX` with `action` (`FR_ACT_TO_TBL` looks up the
/// main table) at `priority` (`ip rule add to PREFIX prohibit pref N`).
pub(super) fn rule_request(prefix: Prefix, action: u8, priority: u32, seq: u32) -> Vec<u8> {
    let (family, addr) = family_and_bytes(prefix.addr);
    let mut m = Vec::with_capacity(64);
    put_header(
        &mut m,
        RTM_NEWRULE,
        NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL,
        seq,
    );
    // struct fib_rule_hdr: family, dst_len, src_len, tos, table, res1,
    // res2, action, flags.
    let table = if action == FR_ACT_TO_TBL {
        RT_TABLE_MAIN
    } else {
        0
    };
    m.extend_from_slice(&[family, prefix.len, 0, 0, table, 0, 0, action]);
    m.extend_from_slice(&0u32.to_ne_bytes());
    put_attr(&mut m, FRA_DST, &addr);
    put_attr(&mut m, FRA_PRIORITY, &priority.to_ne_bytes());
    finish(m)
}

/// `RTM_GETROUTE` dump of every family.
pub(super) fn route_dump_request(seq: u32) -> Vec<u8> {
    let mut m = Vec::with_capacity(28);
    put_header(&mut m, RTM_GETROUTE, NLM_F_REQUEST | NLM_F_DUMP, seq);
    m.extend_from_slice(&[0u8; 12]); // struct rtmsg, AF_UNSPEC
    finish(m)
}

/// The directly connected (no gateway) unicast prefixes of the main table
/// in a dump's messages, and whether the dump is done.
pub(super) fn parse_onlink_routes(buf: &[u8], out: &mut Vec<Prefix>) -> Result<bool, Errno> {
    let mut rest = buf;
    while rest.len() >= 16 {
        let len = u32::from_ne_bytes([rest[0], rest[1], rest[2], rest[3]]) as usize;
        if len < 16 || len > rest.len() {
            return Err(Errno::PROTO);
        }
        let ty = u16::from_ne_bytes([rest[4], rest[5]]);
        let whole = &rest[..len];
        let msg = &rest[16..len];
        rest = &rest[len.next_multiple_of(4).min(rest.len())..];
        match ty {
            NLMSG_DONE => return Ok(true),
            NLMSG_ERROR => {
                return match parse_ack(whole)? {
                    0 => Ok(true),
                    e => Err(Errno::from_raw_os_error(e)),
                };
            }
            RTM_NEWROUTE if msg.len() >= 12 => {}
            _ => continue,
        }
        let (family, dst_len, mut table, rtype) = (msg[0], msg[1], msg[4], msg[7]);
        let (mut dst, mut via) = (None, false);
        let mut attrs = &msg[12..];
        while attrs.len() >= 4 {
            let alen = usize::from(u16::from_ne_bytes([attrs[0], attrs[1]]));
            if alen < 4 || alen > attrs.len() {
                break;
            }
            let aty = u16::from_ne_bytes([attrs[2], attrs[3]]);
            let payload = &attrs[4..alen];
            match aty {
                RTA_DST => dst = Some(payload.to_vec()),
                RTA_GATEWAY | RTA_MULTIPATH => via = true,
                RTA_TABLE if payload.len() == 4 => {
                    let t = u32::from_ne_bytes([payload[0], payload[1], payload[2], payload[3]]);
                    table = u8::try_from(t).unwrap_or(0);
                }
                _ => {}
            }
            attrs = &attrs[alen.next_multiple_of(4).min(attrs.len())..];
        }
        if table != RT_TABLE_MAIN || rtype != RTN_UNICAST || via || dst_len == 0 {
            continue;
        }
        let addr = match (family, dst.as_deref()) {
            (AF_INET, Some(&[a, b, c, d])) => IpAddr::V4(Ipv4Addr::new(a, b, c, d)),
            (AF_INET6, Some(d)) if d.len() == 16 => {
                let mut o = [0u8; 16];
                o.copy_from_slice(d);
                IpAddr::V6(Ipv6Addr::from(o))
            }
            _ => continue,
        };
        out.push(Prefix { addr, len: dst_len });
    }
    Ok(false)
}

fn netlink_socket() -> Result<rustix::fd::OwnedFd, Errno> {
    rustix::net::socket_with(
        AddressFamily::NETLINK,
        SocketType::RAW,
        SocketFlags::CLOEXEC,
        None, // NETLINK_ROUTE
    )
}

fn request(fd: &rustix::fd::OwnedFd, req: &[u8]) -> Result<(), Errno> {
    rustix::net::sendto(fd, req, SendFlags::empty(), &SocketAddrNetlink::new(0, 0))?;
    let mut buf = [0u8; 1024];
    let (n, _) = rustix::net::recv(fd, &mut buf[..], RecvFlags::empty())?;
    match parse_ack(&buf[..n])? {
        0 => Ok(()),
        e => Err(Errno::from_raw_os_error(e)),
    }
}

/// `RTM_GETADDR` dump of every family.
pub(super) fn addr_dump_request(seq: u32) -> Vec<u8> {
    let mut m = Vec::with_capacity(24);
    put_header(&mut m, RTM_GETADDR, NLM_F_REQUEST | NLM_F_DUMP, seq);
    m.extend_from_slice(&[0u8; 8]); // struct ifaddrmsg, AF_UNSPEC
    finish(m)
}

/// The interface addresses in a dump's messages (`IFA_LOCAL` if present,
/// else `IFA_ADDRESS`), and whether the dump is done.
pub(super) fn parse_addrs(buf: &[u8], out: &mut Vec<IpAddr>) -> Result<bool, Errno> {
    let mut rest = buf;
    while rest.len() >= 16 {
        let len = u32::from_ne_bytes([rest[0], rest[1], rest[2], rest[3]]) as usize;
        if len < 16 || len > rest.len() {
            return Err(Errno::PROTO);
        }
        let ty = u16::from_ne_bytes([rest[4], rest[5]]);
        let whole = &rest[..len];
        let msg = &rest[16..len];
        rest = &rest[len.next_multiple_of(4).min(rest.len())..];
        match ty {
            NLMSG_DONE => return Ok(true),
            NLMSG_ERROR => {
                return match parse_ack(whole)? {
                    0 => Ok(true),
                    e => Err(Errno::from_raw_os_error(e)),
                };
            }
            RTM_NEWADDR if msg.len() >= 8 => {}
            _ => continue,
        }
        let family = msg[0];
        let (mut local, mut address) = (None, None);
        let mut attrs = &msg[8..];
        while attrs.len() >= 4 {
            let alen = usize::from(u16::from_ne_bytes([attrs[0], attrs[1]]));
            if alen < 4 || alen > attrs.len() {
                break;
            }
            let aty = u16::from_ne_bytes([attrs[2], attrs[3]]);
            let payload = &attrs[4..alen];
            match aty {
                IFA_LOCAL => local = Some(payload),
                IFA_ADDRESS => address = Some(payload),
                _ => {}
            }
            attrs = &attrs[alen.next_multiple_of(4).min(attrs.len())..];
        }
        let addr = match (family, local.or(address)) {
            (AF_INET, Some(&[a, b, c, d])) => IpAddr::V4(Ipv4Addr::new(a, b, c, d)),
            (AF_INET6, Some(d)) if d.len() == 16 => {
                let mut o = [0u8; 16];
                o.copy_from_slice(d);
                IpAddr::V6(Ipv6Addr::from(o))
            }
            _ => continue,
        };
        out.push(addr);
    }
    Ok(false)
}

/// The addresses of this network namespace's interfaces.
fn addresses(fd: &rustix::fd::OwnedFd) -> Result<Vec<IpAddr>, Errno> {
    rustix::net::sendto(
        fd,
        &addr_dump_request(1),
        SendFlags::empty(),
        &SocketAddrNetlink::new(0, 0),
    )?;
    let mut out = Vec::new();
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        let (n, _) = rustix::net::recv(fd, &mut buf[..], RecvFlags::empty())?;
        if n == 0 || parse_addrs(&buf[..n], &mut out)? {
            return Ok(out);
        }
    }
}

/// What the host itself is reachable at, read in the host's network
/// namespace before the build's exists (concern 201): every address of
/// every interface (as a /32 or /128) and every directly connected prefix
/// of its main table, on any interface, not only the one `pasta` copies.
/// Without them a peer's build could reach the lender's services on its
/// other public addresses, and networks on its other interfaces, through
/// `pasta`'s default route. Prefixes already in [`PRIVATE`] are left out.
pub(super) fn host_prefixes() -> Result<Vec<Prefix>, Errno> {
    let fd = netlink_socket()?;
    let mut out: Vec<Prefix> = addresses(&fd)?.into_iter().map(Prefix::host).collect();
    out.extend(onlink_prefixes(&fd)?);
    out.retain(|p| !PRIVATE.iter().any(|q| q.contains(p)));
    out.sort();
    out.dedup();
    Ok(out)
}

/// The on-link prefixes of this network namespace's main table: after
/// `pasta --config-net`, the host's LAN subnets as `pasta` copied them.
fn onlink_prefixes(fd: &rustix::fd::OwnedFd) -> Result<Vec<Prefix>, Errno> {
    rustix::net::sendto(
        fd,
        &route_dump_request(1),
        SendFlags::empty(),
        &SocketAddrNetlink::new(0, 0),
    )?;
    let mut out = Vec::new();
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        let (n, _) = rustix::net::recv(fd, &mut buf[..], RecvFlags::empty())?;
        if n == 0 || parse_onlink_routes(&buf[..n], &mut out)? {
            return Ok(out);
        }
    }
}

/// The egress policy of a peer's or lease's fixed-output build under
/// `pasta` (concern 196), in its network namespace once `pasta` has
/// configured it: `prohibit` rules (`EACCES` on `connect`) for
/// [`PRIVATE`], every on-link prefix (the lender's LAN, whatever its
/// addresses) and `host` (the host's own addresses and connected prefixes,
/// [`host_prefixes`]), after an exception for `dns_forward`, `pasta`'s DNS
/// forwarder. Stage 1 holds `CAP_NET_ADMIN` over the namespace through its
/// user namespace; the builder does not, so it cannot remove them. The
/// namespace's own address (the one `pasta` copied) stays local: the local
/// table's rule comes first. Returns the prefixes blocked.
pub(super) fn block_private(dns_forward: Ipv4Addr, host: &[Prefix]) -> Result<Vec<Prefix>, Errno> {
    let fd = netlink_socket()?;
    let mut blocked: Vec<Prefix> = PRIVATE.to_vec();
    blocked.extend(host.iter().copied());
    blocked.extend(
        onlink_prefixes(&fd)?
            .into_iter()
            .filter(|p| !PRIVATE.iter().any(|q| q.contains(p))),
    );
    blocked.sort();
    blocked.dedup();
    let mut seq = 2;
    request(
        &fd,
        &rule_request(
            Prefix {
                addr: IpAddr::V4(dns_forward),
                len: 32,
            },
            FR_ACT_TO_TBL,
            DNS_RULE_PRIORITY,
            seq,
        ),
    )?;
    for p in &blocked {
        seq += 1;
        request(
            &fd,
            &rule_request(*p, FR_ACT_PROHIBIT, PROHIBIT_PRIORITY, seq),
        )?;
    }
    Ok(blocked)
}

impl Prefix {
    /// Whether `other` lies inside this prefix.
    fn contains(&self, other: &Prefix) -> bool {
        if other.len < self.len {
            return false;
        }
        match (self.addr, other.addr) {
            (IpAddr::V4(a), IpAddr::V4(b)) => {
                let mask = u32::MAX.checked_shl(32 - u32::from(self.len)).unwrap_or(0);
                u32::from(a) & mask == u32::from(b) & mask
            }
            (IpAddr::V6(a), IpAddr::V6(b)) => {
                let mask = u128::MAX
                    .checked_shl(128 - u32::from(self.len))
                    .unwrap_or(0);
                u128::from(a) & mask == u128::from(b) & mask
            }
            _ => false,
        }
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

    #[test]
    fn rule_bytes() {
        let m = rule_request(Prefix::v4([10, 0, 0, 0], 8), FR_ACT_PROHIBIT, 1001, 3);
        assert_eq!(m.len(), 16 + 12 + 8 + 8);
        assert_eq!(&m[0..4], &44u32.to_ne_bytes());
        assert_eq!(&m[4..6], &32u16.to_ne_bytes());
        assert_eq!(&m[6..8], &(1u16 | 4 | 0x400 | 0x200).to_ne_bytes());
        assert_eq!(&m[16..24], &[2, 8, 0, 0, 0, 0, 0, 8]);
        assert_eq!(&m[28..30], &8u16.to_ne_bytes());
        assert_eq!(&m[30..32], &1u16.to_ne_bytes());
        assert_eq!(&m[32..36], &[10, 0, 0, 0]);
        assert_eq!(&m[40..44], &1001u32.to_ne_bytes());
        let m = rule_request(Prefix::v6(0xfc00, 7), FR_ACT_TO_TBL, 1000, 4);
        assert_eq!(m.len(), 16 + 12 + 20 + 8);
        assert_eq!(&m[16..24], &[10, 7, 0, 0, 254, 0, 0, 1]);
        assert_eq!(&m[32..34], &[0xfc, 0]);
    }

    fn route_msg(family: u8, dst: &[u8], len: u8, table: u8, gateway: bool) -> Vec<u8> {
        let mut m = Vec::new();
        put_header(&mut m, RTM_NEWROUTE, 2, 1);
        m.extend_from_slice(&[family, len, 0, 0, table, 3, 253, RTN_UNICAST]);
        m.extend_from_slice(&0u32.to_ne_bytes());
        put_attr(&mut m, RTA_TABLE, &u32::from(table).to_ne_bytes());
        if !dst.is_empty() {
            put_attr(&mut m, RTA_DST, dst);
        }
        if gateway {
            put_attr(&mut m, RTA_GATEWAY, &[10, 0, 0, 1]);
        }
        finish(m)
    }

    #[test]
    fn onlink_routes() {
        let mut dump = Vec::new();
        dump.extend(route_msg(AF_INET, &[], 0, RT_TABLE_MAIN, true)); // default via
        dump.extend(route_msg(AF_INET, &[10, 0, 0, 0], 24, RT_TABLE_MAIN, false));
        dump.extend(route_msg(AF_INET, &[127, 0, 0, 0], 8, 255, false)); // local table
        let mut v6 = [0u8; 16];
        v6[0..4].copy_from_slice(&[0x26, 0x01, 0x06, 0x01]);
        dump.extend(route_msg(AF_INET6, &v6, 64, RT_TABLE_MAIN, false));
        let mut out = Vec::new();
        assert_eq!(parse_onlink_routes(&dump, &mut out), Ok(false));
        assert_eq!(
            out,
            vec![
                Prefix::v4([10, 0, 0, 0], 24),
                Prefix {
                    addr: IpAddr::V6(Ipv6Addr::from(v6)),
                    len: 64
                }
            ]
        );
        let mut done = Vec::new();
        put_header(&mut done, NLMSG_DONE, 2, 1);
        done.extend_from_slice(&0i32.to_ne_bytes());
        let done = finish(done);
        assert_eq!(parse_onlink_routes(&done, &mut out), Ok(true));
    }

    fn addr_msg(family: u8, attrs: &[(u16, &[u8])]) -> Vec<u8> {
        let mut m = Vec::new();
        put_header(&mut m, RTM_NEWADDR, 2, 1);
        m.extend_from_slice(&[family, 24, 0, 0]);
        m.extend_from_slice(&2u32.to_ne_bytes());
        for (ty, p) in attrs {
            put_attr(&mut m, *ty, p);
        }
        finish(m)
    }

    #[test]
    fn interface_addresses() {
        let m = addr_dump_request(5);
        assert_eq!(m.len(), 24);
        assert_eq!(&m[4..6], &22u16.to_ne_bytes());
        assert_eq!(&m[6..8], &(1u16 | 0x300).to_ne_bytes());
        let mut v6 = [0u8; 16];
        v6[0..4].copy_from_slice(&[0x20, 0x01, 0x0d, 0xb8]);
        v6[15] = 7;
        let mut dump = Vec::new();
        // Point-to-point: IFA_LOCAL is ours, IFA_ADDRESS the peer's.
        dump.extend(addr_msg(
            AF_INET,
            &[
                (IFA_ADDRESS, &[198, 51, 100, 9]),
                (IFA_LOCAL, &[203, 0, 113, 5]),
            ],
        ));
        dump.extend(addr_msg(AF_INET6, &[(IFA_ADDRESS, &v6)]));
        let mut out = Vec::new();
        assert_eq!(parse_addrs(&dump, &mut out), Ok(false));
        assert_eq!(
            out,
            vec![
                IpAddr::V4(Ipv4Addr::new(203, 0, 113, 5)),
                IpAddr::V6(Ipv6Addr::from(v6))
            ]
        );
        assert_eq!(Prefix::host(out[0]), Prefix::v4([203, 0, 113, 5], 32));
        assert_eq!(Prefix::host(out[1]).len, 128);
    }

    #[test]
    fn nat64_is_private() {
        let nat64: IpAddr = "64:ff9b::a00:1".parse().unwrap();
        let local_use: IpAddr = "64:ff9b:1:2::c0a8:101".parse().unwrap();
        for a in [nat64, local_use] {
            assert!(PRIVATE.iter().any(|p| p.contains(&Prefix::host(a))), "{a}");
        }
        let public: IpAddr = "2606:4700::1".parse().unwrap();
        assert!(!PRIVATE.iter().any(|p| p.contains(&Prefix::host(public))));
    }

    #[test]
    fn prefix_containment() {
        let ten = Prefix::v4([10, 0, 0, 0], 8);
        assert!(ten.contains(&Prefix::v4([10, 0, 0, 0], 24)));
        assert!(!ten.contains(&Prefix::v4([11, 0, 0, 0], 24)));
        assert!(!Prefix::v4([10, 0, 0, 0], 24).contains(&ten));
        assert!(Prefix::v6(0xfc00, 7).contains(&Prefix::v6(0xfd7a, 48)));
        assert!(!Prefix::v6(0xfc00, 7).contains(&Prefix::v6(0x2601, 64)));
        assert!(!ten.contains(&Prefix::v6(0x0a00, 64)));
    }
}
