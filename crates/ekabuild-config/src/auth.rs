//! Client authorisation from `trusted-users` and `allowed-users`
//! (`nix:src/nix/unix/daemon.cc`, `matchUser` and `authPeer`).
//!
//! Names are resolved by the caller (NSS lookups are not done here), so
//! this module is pure and testable.

use crate::settings::DaemonSettings;

/// A connecting peer with names already resolved from `SO_PEERCRED`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PeerIdentity {
    /// The peer uid, if known.
    pub uid: Option<u32>,
    /// User name: the passwd name of `uid`, or the decimal uid when it has
    /// no passwd entry (upstream `authPeer`); `None` when `uid` is unknown.
    pub user: Option<String>,
    /// Primary group name of the peer gid, or the decimal gid; `None` when
    /// unknown.
    pub group: Option<String>,
    /// Names of other groups whose member list (`gr_mem`) contains `user`.
    /// Upstream checks only `gr_mem`, not the peer's actual supplementary
    /// groups.
    pub member_of: Vec<String>,
}

impl PeerIdentity {
    /// Build from raw ids and optional resolved names, applying upstream's
    /// numeric fallbacks.
    pub fn new(
        uid: Option<u32>,
        user_name: Option<String>,
        gid: Option<u32>,
        group_name: Option<String>,
        member_of: Vec<String>,
    ) -> Self {
        Self {
            uid,
            user: user_name.or_else(|| uid.map(|u| u.to_string())),
            group: group_name.or_else(|| gid.map(|g| g.to_string())),
            member_of,
        }
    }
}

/// Upstream `matchUser`: `*` matches everyone; otherwise a list entry equal
/// to the user name, or `@g` where `g` is the primary group name or a group
/// listing the user as a member.
pub fn match_user(list: &[String], peer: &PeerIdentity) -> bool {
    if list.iter().any(|e| e == "*") {
        return true;
    }
    if let Some(u) = &peer.user
        && list.contains(u)
    {
        return true;
    }
    list.iter().filter_map(|e| e.strip_prefix('@')).any(|g| {
        peer.group.as_deref() == Some(g)
            || (peer.user.is_some() && peer.member_of.iter().any(|m| m == g))
    })
}

/// Whether a connection is trusted (upstream `TrustedFlag`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Trust {
    /// May change restricted settings and import unsigned paths.
    Trusted,
    /// Ordinary user.
    NotTrusted,
}

/// A refused connection. Upstream message:
/// "user '%1%' is not allowed to connect to the Nix daemon".
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("user '{}' is not allowed to connect to the Nix daemon", .user.as_deref().unwrap_or("<unknown>"))]
pub struct NotAllowed {
    /// The user name, if known.
    pub user: Option<String>,
}

impl DaemonSettings {
    /// Whether `peer` matches `trusted-users`.
    pub fn is_trusted(&self, peer: &PeerIdentity) -> bool {
        match_user(&self.trusted_users, peer)
    }

    /// Whether `peer` may connect: trusted users always may, others must
    /// match `allowed-users`; but a peer whose **primary** group is the
    /// `build-users-group` is refused even if trusted.
    pub fn is_allowed(&self, peer: &PeerIdentity) -> bool {
        self.authorize(peer).is_ok()
    }

    /// Upstream `authPeer`: the trust level, or why the peer is refused.
    pub fn authorize(&self, peer: &PeerIdentity) -> Result<Trust, NotAllowed> {
        let trusted = self.is_trusted(peer);
        if (!trusted && !match_user(&self.allowed_users, peer))
            || peer.group.as_deref() == Some(self.build_users_group.as_str())
        {
            return Err(NotAllowed {
                user: peer.user.clone(),
            });
        }
        Ok(if trusted {
            Trust::Trusted
        } else {
            Trust::NotTrusted
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn peer(user: &str, group: &str, member_of: &[&str]) -> PeerIdentity {
        PeerIdentity::new(
            Some(1000),
            Some(user.into()),
            Some(100),
            Some(group.into()),
            member_of.iter().map(|s| (*s).to_owned()).collect(),
        )
    }

    fn list(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| (*s).to_owned()).collect()
    }

    #[test]
    fn matching() {
        let alice = peer("alice", "users", &["wheel"]);
        assert!(match_user(&list(&["*"]), &alice));
        assert!(match_user(&list(&["bob", "alice"]), &alice));
        assert!(match_user(&list(&["@users"]), &alice));
        assert!(match_user(&list(&["@wheel"]), &alice));
        assert!(!match_user(
            &list(&["@admin", "bob", "users", "wheel"]),
            &alice
        ));
        assert!(!match_user(&list(&[]), &alice));
        // `@` alone names the empty group.
        assert!(!match_user(&list(&["@"]), &alice));
    }

    #[test]
    fn numeric_fallbacks() {
        let p = PeerIdentity::new(Some(1234), None, Some(99), None, vec![]);
        assert_eq!(p.user.as_deref(), Some("1234"));
        assert!(match_user(&list(&["1234"]), &p));
        assert!(match_user(&list(&["@99"]), &p));
        let anon = PeerIdentity::default();
        assert!(!match_user(&list(&["@wheel", "root"]), &anon));
        assert!(match_user(&list(&["*"]), &anon));
        // Supplementary membership needs a user name.
        let nouser = PeerIdentity {
            member_of: vec!["wheel".into()],
            ..PeerIdentity::default()
        };
        assert!(!match_user(&list(&["@wheel"]), &nouser));
    }

    #[test]
    fn authorize() {
        let mut s = DaemonSettings::default();
        let root = peer("root", "root", &[]);
        let alice = peer("alice", "users", &["wheel"]);
        assert_eq!(s.authorize(&root), Ok(Trust::Trusted));
        assert_eq!(s.authorize(&alice), Ok(Trust::NotTrusted));
        assert!(s.is_trusted(&root) && !s.is_trusted(&alice));

        s.allowed_users = list(&["@admins"]);
        assert_eq!(
            s.authorize(&alice).unwrap_err().to_string(),
            "user 'alice' is not allowed to connect to the Nix daemon"
        );
        // Trusted users may always connect.
        assert!(s.is_allowed(&root));
        s.trusted_users = list(&["@wheel"]);
        assert_eq!(s.authorize(&alice), Ok(Trust::Trusted));
        assert!(!s.is_allowed(&root));

        s.trusted_users = list(&["*"]);
        assert_eq!(s.authorize(&peer("eve", "eve", &[])), Ok(Trust::Trusted));
        assert_eq!(
            PeerIdentity::default().user,
            None,
            "unknown peers print as <unknown>"
        );
        s.trusted_users = vec![];
        s.allowed_users = vec![];
        assert_eq!(
            s.authorize(&PeerIdentity::default())
                .unwrap_err()
                .to_string(),
            "user '<unknown>' is not allowed to connect to the Nix daemon"
        );
    }

    #[test]
    fn build_users_group_refused_even_if_trusted() {
        let mut s = DaemonSettings {
            build_users_group: "nixbld".into(),
            trusted_users: list(&["*"]),
            ..DaemonSettings::default()
        };
        assert!(!s.is_allowed(&peer("nixbld1", "nixbld", &[])));
        // Only the primary group counts.
        assert!(s.is_allowed(&peer("bob", "users", &["nixbld"])));
        // An empty build-users-group never matches a resolved group.
        s.build_users_group = String::new();
        assert!(s.is_allowed(&peer("nixbld1", "nixbld", &[])));
    }
}
