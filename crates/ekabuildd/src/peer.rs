//! Who is on the other end of a connection: `SO_PEERCRED`, then the user
//! and group names through NSS.
//!
//! Upstream (`nix:src/nix/unix/daemon.cc`, `authPeer` and `matchUser`)
//! calls `getpwuid`, `getgrgid` and, for each `@group` of `trusted-users`
//! and `allowed-users`, `getgrnam` (its `gr_mem`). Without libc NSS (no
//! `unsafe`, Decision 24), ekabuildd asks `getent` (`getent passwd <uid>`,
//! `getent group <gid>`, `getent group <name>`), so LDAP/SSSD, systemd-homed
//! and userdb users and groups resolve as they do for nix-daemon. Answers
//! (found or not) are cached for [`TTL`]. Without a `getent` (not in
//! `PATH`, `/run/current-system/sw/bin`, `/usr/bin` or `/bin`), or when it
//! fails otherwise than "not found", `/etc/passwd` and `/etc/group` are
//! read directly. A uid or gid without an entry falls back to its decimal
//! form, as upstream does.

use std::collections::HashMap;
use std::os::fd::AsFd;
use std::path::PathBuf;
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

use ekabuild_config::PeerIdentity;

/// How long a lookup is reused.
pub(crate) const TTL: Duration = Duration::from_secs(30);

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

/// A passwd or group database lookup.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum Query {
    /// `getpwuid`.
    User(u32),
    /// `getgrgid`.
    GroupId(u32),
    /// `getgrnam`.
    GroupName(String),
}

/// The answer: the entry's name and (groups) members, or `None` if there is
/// no such entry.
type Answer = Option<(String, Vec<String>)>;

/// Where names come from.
trait NameSource {
    fn lookup(&self, q: &Query) -> Answer;
}

/// Resolve names from the given `passwd` and `group` file contents.
struct Files<'a> {
    passwd: &'a str,
    group: &'a str,
}

impl NameSource for Files<'_> {
    fn lookup(&self, q: &Query) -> Answer {
        let members = |m: &str| -> Vec<String> {
            m.split(',')
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
                .collect()
        };
        match q {
            Query::User(uid) => entries(self.passwd)
                .find(|(_, id, _)| *id == Some(*uid))
                .map(|(n, _, _)| (n.to_owned(), Vec::new())),
            Query::GroupId(gid) => entries(self.group)
                .find(|(_, id, _)| *id == Some(*gid))
                .map(|(n, _, m)| (n.to_owned(), members(m))),
            Query::GroupName(name) => entries(self.group)
                .find(|(n, _, _)| n == name)
                .map(|(n, _, m)| (n.to_owned(), members(m))),
        }
    }
}

/// `getent`, with a cache, falling back to the files.
struct Nss {
    getent: Option<PathBuf>,
    cache: Mutex<HashMap<Query, (Instant, Answer)>>,
}

impl Nss {
    /// With the `getent` found in `path` (a `PATH` value) or the usual
    /// system locations.
    fn new(path: Option<&std::ffi::OsStr>) -> Self {
        let dirs: Vec<PathBuf> = path
            .map(|p| std::env::split_paths(p).collect())
            .unwrap_or_default();
        let getent = dirs
            .into_iter()
            .chain(
                ["/run/current-system/sw/bin", "/usr/bin", "/bin"]
                    .into_iter()
                    .map(PathBuf::from),
            )
            .map(|d| d.join("getent"))
            .find(|p| p.is_file());
        Self {
            getent,
            cache: Mutex::new(HashMap::new()),
        }
    }

    /// `getent <db> <key>`: `Some(answer)`, or `None` when `getent` is
    /// missing or failed (exit status other than 0 and 2, "not found").
    fn getent(&self, q: &Query) -> Option<Answer> {
        let getent = self.getent.as_deref()?;
        let (db, key) = match q {
            Query::User(uid) => ("passwd", uid.to_string()),
            Query::GroupId(gid) => ("group", gid.to_string()),
            Query::GroupName(name) => ("group", name.clone()),
        };
        let out = std::process::Command::new(getent)
            .args([db, "--", &key])
            .stdin(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .output()
            .ok()?;
        match out.status.code() {
            Some(0) => {}
            Some(2) => return Some(None),
            _ => return None,
        }
        let text = String::from_utf8_lossy(&out.stdout);
        // A numeric group name is looked up as a gid by getent; only take
        // an entry that answers the question.
        let line = text.lines().next()?;
        let mut f = line.split(':');
        let name = f.next()?.to_owned();
        let _pw = f.next();
        let id = f.next().and_then(|s| s.parse::<u32>().ok());
        let ok = match q {
            Query::User(uid) => id == Some(*uid),
            Query::GroupId(gid) => id == Some(*gid),
            Query::GroupName(n) => *n == name,
        };
        if !ok {
            return Some(None);
        }
        let members = match q {
            Query::User(_) => Vec::new(),
            _ => f
                .next()
                .unwrap_or("")
                .split(',')
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
                .collect(),
        };
        Some(Some((name, members)))
    }
}

impl NameSource for Nss {
    fn lookup(&self, q: &Query) -> Answer {
        if let Ok(c) = self.cache.lock()
            && let Some((at, a)) = c.get(q)
            && at.elapsed() < TTL
        {
            return a.clone();
        }
        let a = match self.getent(q) {
            Some(a) => a,
            None => {
                let passwd = std::fs::read_to_string("/etc/passwd").unwrap_or_default();
                let group = std::fs::read_to_string("/etc/group").unwrap_or_default();
                Files {
                    passwd: &passwd,
                    group: &group,
                }
                .lookup(q)
            }
        };
        if let Ok(mut c) = self.cache.lock() {
            if c.len() > 4096 {
                c.retain(|_, (at, _)| at.elapsed() < TTL);
            }
            c.insert(q.clone(), (Instant::now(), a.clone()));
        }
        a
    }
}

/// The peer's identity: user and primary group names, and which of
/// `groups` (the `@group` names of `trusted-users` and `allowed-users`)
/// list the user as a member (`gr_mem`, as upstream's `matchUser`).
fn identity_with(src: &dyn NameSource, cred: &PeerCred, groups: &[&str]) -> PeerIdentity {
    let user = src.lookup(&Query::User(cred.uid)).map(|(n, _)| n);
    let group_name = src.lookup(&Query::GroupId(cred.gid)).map(|(n, _)| n);
    let member_of = match &user {
        Some(u) => groups
            .iter()
            .filter(|g| {
                src.lookup(&Query::GroupName((**g).to_owned()))
                    .is_some_and(|(_, members)| members.iter().any(|m| m == u))
            })
            .map(|g| (*g).to_owned())
            .collect(),
        None => Vec::new(),
    };
    PeerIdentity::new(Some(cred.uid), user, Some(cred.gid), group_name, member_of)
}

/// The `@group` names of `trusted-users` and `allowed-users`.
pub(crate) fn listed_groups(s: &ekabuild_config::DaemonSettings) -> Vec<String> {
    let mut v: Vec<String> = s
        .trusted_users
        .iter()
        .chain(&s.allowed_users)
        .filter_map(|e| e.strip_prefix('@'))
        .map(str::to_owned)
        .collect();
    v.sort_unstable();
    v.dedup();
    v
}

fn nss() -> &'static Nss {
    static NSS: OnceLock<Nss> = OnceLock::new();
    NSS.get_or_init(|| Nss::new(std::env::var_os("PATH").as_deref()))
}

/// Resolves names through NSS (`getent`, cached), for `groups`
/// ([`listed_groups`]). Blocking: may run `getent`.
pub(crate) fn identity(cred: &PeerCred, groups: &[String]) -> PeerIdentity {
    let groups: Vec<&str> = groups.iter().map(String::as_str).collect();
    identity_with(nss(), cred, &groups)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    const PASSWD: &str =
        "root:x:0:0:root:/root:/bin/sh\nnixbld:x:1000:100:Nix build user:/build:/noshell\n";
    const GROUP: &str = "root:x:0:\nnixbld:!:100:\nwheel:x:10:alice,nixbld\n";

    #[test]
    fn resolves_names_and_members_from_files() {
        let files = Files {
            passwd: PASSWD,
            group: GROUP,
        };
        let cred = PeerCred {
            pid: Some(1),
            uid: 1000,
            gid: 100,
        };
        let id = identity_with(&files, &cred, &["wheel", "root", "nope"]);
        assert_eq!(id.user.as_deref(), Some("nixbld"));
        assert_eq!(id.group.as_deref(), Some("nixbld"));
        assert_eq!(id.member_of, vec!["wheel".to_owned()]);

        let unknown = PeerCred {
            pid: None,
            uid: 4242,
            gid: 4343,
        };
        let id = identity_with(&files, &unknown, &["wheel"]);
        assert_eq!(id.user.as_deref(), Some("4242"));
        assert_eq!(id.group.as_deref(), Some("4343"));
        assert!(id.member_of.is_empty());
    }

    /// A fake `getent` with users and groups that are in no file (as from
    /// LDAP/SSSD or userdb); it counts its calls.
    #[test]
    fn resolves_through_getent_with_a_cache() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let calls = dir.path().join("calls");
        let script = format!(
            "#!/bin/sh\necho \"$*\" >> {}\n\
             case \"$1 $3\" in\n\
             'passwd 70001') echo 'ldapuser:*:70001:70100:LDAP:/home/l:/bin/sh' ;;\n\
             'group 70100') echo 'ldapgroup:*:70100:' ;;\n\
             'group devs') echo 'devs:*:70200:other,ldapuser' ;;\n\
             'group 1234') echo 'gid1234:*:1234:ldapuser' ;;\n\
             'group broken') exit 1 ;;\n\
             *) exit 2 ;;\n\
             esac\n",
            calls.display()
        );
        let getent = dir.path().join("getent");
        std::fs::write(&getent, script).unwrap();
        std::fs::set_permissions(&getent, std::fs::Permissions::from_mode(0o755)).unwrap();
        let nss = Nss::new(Some(dir.path().as_os_str()));
        assert_eq!(nss.getent.as_deref(), Some(getent.as_path()));
        let cred = PeerCred {
            pid: None,
            uid: 70001,
            gid: 70100,
        };
        // "1234" names no group (getent answers it as a gid: not taken).
        let id = identity_with(&nss, &cred, &["devs", "nope", "1234"]);
        assert_eq!(id.user.as_deref(), Some("ldapuser"));
        assert_eq!(id.group.as_deref(), Some("ldapgroup"));
        assert_eq!(id.member_of, vec!["devs".to_owned()]);
        let s = ekabuild_config::DaemonSettings {
            trusted_users: vec!["@devs".into()],
            ..Default::default()
        };
        assert_eq!(s.authorize(&id), Ok(ekabuild_config::auth::Trust::Trusted));

        let n = std::fs::read_to_string(&calls).unwrap().lines().count();
        assert_eq!(n, 5);
        // Cached, found or not.
        identity_with(&nss, &cred, &["devs", "nope", "1234"]);
        assert_eq!(std::fs::read_to_string(&calls).unwrap().lines().count(), n);

        // A failing getent falls back to the files.
        assert_eq!(
            nss.getent(&Query::GroupName("broken".into())),
            None,
            "a failure is not an answer"
        );
    }
}
