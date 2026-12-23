//! Who is on the other end of a connection: `SO_PEERCRED`, then the user
//! and group names from `/etc/passwd` and `/etc/group`.
//!
//! Upstream (`nix:src/nix/unix/daemon.cc`, `getPeerInfo` and `authPeer`)
//! uses `getpwuid`/`getgrgid`/`getgrnam` through NSS; ekabuildd reads the
//! files directly (no libc NSS without `unsafe`). A uid or gid without an
//! entry falls back to its decimal form, as upstream does.

use std::os::fd::AsFd;

use ekabuild_config::PeerIdentity;

/// Credentials of a connected peer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct PeerCred {
    pub(crate) pid: Option<u32>,
    pub(crate) uid: u32,
    pub(crate) gid: u32,
}

/// `SO_PEERCRED` of a Unix socket.
pub(crate) fn peer_cred(fd: impl AsFd) -> std::io::Result<PeerCred> {
    let c = rustix::net::sockopt::socket_peercred(fd)?;
    Ok(PeerCred {
        pid: u32::try_from(c.pid.as_raw_nonzero().get()).ok(),
        uid: c.uid.as_raw(),
        gid: c.gid.as_raw(),
    })
}

/// One `name:x:id:...` line's name and id fields, plus field 3 (group
/// members) for `/etc/group`.
fn entries(text: &str) -> impl Iterator<Item = (&str, Option<u32>, &str)> {
    text.lines().filter_map(|l| {
        if l.starts_with('#') || l.starts_with('+') || l.starts_with('-') {
            return None;
        }
        let mut f = l.split(':');
        let name = f.next()?;
        let _pw = f.next();
        let id = f.next().and_then(|s| s.parse().ok());
        let fourth = f.next().unwrap_or("");
        Some((name, id, fourth))
    })
}

/// Resolves names from the given `passwd` and `group` file contents.
pub(crate) fn identity_from(cred: &PeerCred, passwd: &str, group: &str) -> PeerIdentity {
    let user = entries(passwd)
        .find(|(_, id, _)| *id == Some(cred.uid))
        .map(|(n, _, _)| n.to_owned());
    let group_name = entries(group)
        .find(|(_, id, _)| *id == Some(cred.gid))
        .map(|(n, _, _)| n.to_owned());
    let member_of = match &user {
        Some(u) => entries(group)
            .filter(|(_, _, members)| members.split(',').any(|m| m == u))
            .map(|(n, _, _)| n.to_owned())
            .collect(),
        None => Vec::new(),
    };
    PeerIdentity::new(Some(cred.uid), user, Some(cred.gid), group_name, member_of)
}

/// Resolves names from `/etc/passwd` and `/etc/group` (missing files mean
/// no names).
pub(crate) fn identity(cred: &PeerCred) -> PeerIdentity {
    let passwd = std::fs::read_to_string("/etc/passwd").unwrap_or_default();
    let group = std::fs::read_to_string("/etc/group").unwrap_or_default();
    identity_from(cred, &passwd, &group)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    #[test]
    fn resolves_names_and_members() {
        let passwd =
            "root:x:0:0:root:/root:/bin/sh\nnixbld:x:1000:100:Nix build user:/build:/noshell\n";
        let group = "root:x:0:\nnixbld:!:100:\nwheel:x:10:alice,nixbld\n";
        let cred = PeerCred {
            pid: Some(1),
            uid: 1000,
            gid: 100,
        };
        let id = identity_from(&cred, passwd, group);
        assert_eq!(id.user.as_deref(), Some("nixbld"));
        assert_eq!(id.group.as_deref(), Some("nixbld"));
        assert_eq!(id.member_of, vec!["wheel".to_owned()]);

        let unknown = PeerCred {
            pid: None,
            uid: 4242,
            gid: 4343,
        };
        let id = identity_from(&unknown, passwd, group);
        assert_eq!(id.user.as_deref(), Some("4242"));
        assert_eq!(id.group.as_deref(), Some("4343"));
        assert!(id.member_of.is_empty());
    }
}
