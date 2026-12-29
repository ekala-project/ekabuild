//! `fod-network = pasta` (Decision 27; `docs/m7-design.md` M7b WP6): a
//! fixed-output or impure build gets its own network namespace, connected
//! to the host's network by rootless `pasta` (from passt), instead of the
//! host's network namespace (upstream's only mode; upstream Nix 2.37 has no
//! `pasta` support, so the setting names follow Lix's `pasta-path`).
//!
//! **What the builder can reach.** `pasta` copies the host's addresses and
//! routes into the namespace and turns the builder's connections into
//! ordinary sockets of the `pasta` process on the host, so the internet and
//! the LAN work as for any host process. Not reachable, unlike with the
//! host's namespace:
//!
//! - the host's loopback services (`127.0.0.0/8`, `::1`): the gateway is
//!   not mapped to the host's loopback (`--map-host-loopback none`), nor
//!   the namespace's own address to the host's (`--map-guest-addr none`),
//!   and no UDP port is forwarded from the namespace's loopback (`-U
//!   none`). Two exceptions. DNS: queries to [`DNS_FORWARD`] go to the
//!   host's first resolver, even a loopback one such as systemd-resolved's
//!   `127.0.0.53` (`--dns-forward`), and the chroot's `/etc/resolv.conf`
//!   names it instead of loopback resolvers ([`resolv_conf`]). Proxies
//!   (Decision 40 (a), concern 249): the TCP ports of loopback proxies
//!   named in the daemon's proxy environment ([`PastaSpec::tcp_ns`],
//!   [`proxy_ports`]) are forwarded from the namespace's loopback to the
//!   host's (`-T PORT,…`; `pasta` connects to the same loopback address
//!   and family on the host, so `127.0.0.1`, `127.0.0.2` and `::1` keep
//!   meaning what they mean there), as upstream FODs, which share the
//!   host's network namespace, reach a local proxy. Every other TCP port
//!   stays unforwarded (`-T none` without proxies);
//! - abstract unix sockets of the host (the CVE-2024-27297/CVE-2025-46416
//!   channel): they are per network namespace;
//! - the host's own address on its outbound interface, which the namespace
//!   owns too.
//!
//! Nothing is forwarded *into* the namespace (`-t none -u none`). The LAN
//! and the host's other addresses stay reachable for the daemon's own
//! builds; for peers' and leases' builds ([`PastaSpec::block_private`])
//! stage 1 adds `prohibit` routing rules for private, link-local and
//! on-link (LAN) destinations (concern 196). `pasta` itself has no egress
//! filter, and nftables would need the `nft` tool or a netlink encoder of
//! its rule bytecode; routing rules are enough since the builder holds no
//! capability over the namespace and cannot remove them. Still reachable
//! there: the host's public addresses other than the one `pasta` copied,
//! and anything behind the default route (the internet, and a private
//! network routed through a public gateway address, e.g. NAT64).
//!
//! **Mechanics.** Stage 1 spawns a launcher (`ekabuild-sandbox
//! --pasta-launch PASTA ARGS…`) while still in the host's namespaces, then
//! creates its own namespaces, and tells the launcher to `exec` `pasta`
//! with stage 1's pid: `pasta` joins stage 1's user and network
//! namespaces (the daemon's uid owns them), sets up the tap interface,
//! addresses and routes (`--config-net`), and forks into the background,
//! which is when the launcher's process exits and stage 1 goes on. The
//! background `pasta` is reparented to stage 1 (a child subreaper), which
//! kills it after the build; it also exits by itself when stage 1 does.

use std::ffi::OsString;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

/// The address the builder's resolver is pointed at for a loopback host
/// resolver (as podman's `pasta` setup).
pub const DNS_FORWARD: &str = "169.254.1.1";

/// `pasta` for one build ([`crate::NamespaceSpec::pasta`]).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PastaSpec {
    /// The `pasta` executable (absolute).
    pub path: PathBuf,
    /// Peers' and leases' builds (`FodNetwork::PastaRequired`, concern
    /// 196): once `pasta` has configured the namespace, stage 1 adds
    /// policy-routing `prohibit` rules for loopback, private (RFC 1918),
    /// shared (RFC 6598), link-local, unique-local and multicast
    /// destinations and for every on-link prefix `pasta` copied from the
    /// host (its LAN), except [`DNS_FORWARD`]. A `connect` there fails
    /// with `EACCES`.
    #[serde(default)]
    pub block_private: bool,
    /// TCP ports forwarded from the namespace's loopback to the host's
    /// (`pasta -T`): the loopback proxies of the daemon's environment
    /// and of the build's `impureEnvVars` ([`proxy_ports`]; Decision 40
    /// (a)). Empty: none (`-T none`). The egress rules of
    /// [`PastaSpec::block_private`] do not affect them: the builder
    /// connects to its own loopback, which the local routing table serves
    /// before any rule, and `pasta` makes the connection on the host.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tcp_ns: Vec<u16>,
}

/// The proxy variables whose loopback ports are forwarded (Decision 40
/// (a)): those curl and most fetchers read, in both cases, as
/// `nix:src/libcmd/network-proxy.cc` (without `no_proxy`, which names no
/// proxy); `nix:src/libexpr/fetchurl.nix` and nixpkgs' fetchers pass them
/// as `impureEnvVars`.
pub const PROXY_VARS: [&str; 8] = [
    "http_proxy",
    "HTTP_PROXY",
    "https_proxy",
    "HTTPS_PROXY",
    "all_proxy",
    "ALL_PROXY",
    "ftp_proxy",
    "FTP_PROXY",
];

/// The TCP ports to forward for `vars` (name, value pairs, e.g. the
/// daemon's environment): for each [`PROXY_VARS`] entry whose value is a
/// proxy URL on a loopback host ([`loopback_proxy_ports`]). Sorted,
/// without duplicates; other variables and non-UTF-8 values are ignored.
pub fn proxy_ports<K, V>(vars: impl IntoIterator<Item = (K, V)>) -> Vec<u16>
where
    K: AsRef<std::ffi::OsStr>,
    V: AsRef<std::ffi::OsStr>,
{
    let mut ports: Vec<u16> = vars
        .into_iter()
        .filter(|(k, _)| k.as_ref().to_str().is_some_and(|k| PROXY_VARS.contains(&k)))
        .filter_map(|(_, v)| v.as_ref().to_str().map(loopback_proxy_ports))
        .flatten()
        .collect();
    ports.sort_unstable();
    ports.dedup();
    ports
}

/// The ports of a proxy URL (`[SCHEME://][USER[:PASS]@]HOST[:PORT][/…]`)
/// if its host is `localhost` or a loopback address (`127.0.0.0/8`,
/// `[::1]`, `[::ffff:127.x.y.z]`), else none. Without a port: what the
/// clients that read these variables assume, so both where they differ
/// (curl takes 1080 for every proxy scheme but `https` (443); Python and
/// Go take the scheme's own port, 80 for `http`).
pub fn loopback_proxy_ports(url: &str) -> Vec<u16> {
    let url = url.trim();
    let (scheme, rest) = match url.split_once("://") {
        Some((s, r)) => (s.to_ascii_lowercase(), r),
        None => ("http".to_owned(), url),
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    let hostport = authority.rsplit_once('@').map_or(authority, |(_, h)| h);
    let (host, port) = if let Some(v6) = hostport.strip_prefix('[') {
        let Some((h, after)) = v6.split_once(']') else {
            return Vec::new();
        };
        (h, after.strip_prefix(':'))
    } else {
        match hostport.rsplit_once(':') {
            Some((h, p)) => (h, Some(p)),
            None => (hostport, None),
        }
    };
    let loopback = host.trim_end_matches('.').eq_ignore_ascii_case("localhost")
        || host
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.to_canonical().is_loopback());
    if !loopback {
        return Vec::new();
    }
    match port.filter(|p| !p.is_empty()) {
        Some(p) => p
            .parse::<u16>()
            .ok()
            .filter(|&p| p != 0)
            .into_iter()
            .collect(),
        None => match scheme.as_str() {
            "https" => vec![443],
            "http" => vec![80, 1080],
            _ => vec![1080],
        },
    }
}

/// The `pasta` to use: the `pasta-path` setting if set, else the daemon's
/// `EKABUILD_PASTA` environment variable, else that variable's value when
/// ekabuild was built (`nix/package.nix` sets passt's), else `pasta` on
/// `PATH`. `None` if that is not an executable file.
pub fn find(setting: Option<&str>) -> Option<PathBuf> {
    let configured = setting
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("EKABUILD_PASTA").map(PathBuf::from))
        .or_else(|| option_env!("EKABUILD_PASTA").map(PathBuf::from))
        .filter(|p| !p.as_os_str().is_empty());
    let candidate = match configured {
        Some(p) => p,
        None => std::env::split_paths(&std::env::var_os("PATH")?)
            .map(|d| d.join("pasta"))
            .find(|p| is_executable(p))?,
    };
    (candidate.is_absolute() && is_executable(&candidate)).then_some(candidate)
}

/// Whether `pasta` can create its tap device here: it opens
/// `/dev/net/tun`, which containers and Nix's own build sandbox often
/// lack (pasta then exits with "Failed to open() /dev/net/tun").
pub fn tun_available() -> bool {
    use std::os::unix::fs::FileTypeExt;
    std::fs::metadata("/dev/net/tun").is_ok_and(|m| m.file_type().is_char_device())
}

fn is_executable(p: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(p).is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
}

/// `pasta`'s arguments to attach to the user and network namespaces of
/// `pid`, forwarding the TCP ports `tcp_ns` from the namespace's loopback
/// to the host's (see the module docs for each option).
pub fn args(pid: u32, tcp_ns: &[u16]) -> Vec<OsString> {
    let tcp_ns = if tcp_ns.is_empty() {
        "none".to_owned()
    } else {
        tcp_ns
            .iter()
            .map(u16::to_string)
            .collect::<Vec<_>>()
            .join(",")
    };
    [
        "--config-net",
        "--quiet",
        // Nothing forwarded into the namespace, nor from the namespace's
        // loopback to the host's but the proxies' TCP ports.
        "-t",
        "none",
        "-u",
        "none",
        "-T",
        &tcp_ns,
        "-U",
        "none",
        // The gateway and the namespace's own address are what they say,
        // not aliases of the host.
        "--map-host-loopback",
        "none",
        "--map-guest-addr",
        "none",
        "--dns-forward",
        DNS_FORWARD,
    ]
    .into_iter()
    .map(OsString::from)
    .chain([OsString::from(pid.to_string())])
    .collect()
}

/// The chroot's `/etc/resolv.conf` under `pasta`: the host's, with every
/// loopback `nameserver` (unreachable from the namespace) replaced by one
/// [`DNS_FORWARD`] line.
pub fn resolv_conf(host: &str) -> String {
    let mut out = String::with_capacity(host.len());
    let mut forwarded = false;
    for line in host.lines() {
        let mut words = line.split_whitespace();
        let loopback = words.next() == Some("nameserver")
            && words.next().is_some_and(|a| {
                a.parse::<std::net::IpAddr>()
                    .is_ok_and(|ip| ip.is_loopback())
            });
        if loopback {
            if !forwarded {
                out.push_str("nameserver ");
                out.push_str(DNS_FORWARD);
                out.push('\n');
                forwarded = true;
            }
            continue;
        }
        out.push_str(line);
        out.push('\n');
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolv_conf_rewrites_loopback_resolvers() {
        let host = "# managed\nnameserver 127.0.0.53\nnameserver ::1\nnameserver 10.0.0.1\n\
                    options edns0 trust-ad\nsearch lan\n";
        assert_eq!(
            resolv_conf(host),
            "# managed\nnameserver 169.254.1.1\nnameserver 10.0.0.1\n\
             options edns0 trust-ad\nsearch lan\n"
        );
        assert_eq!(resolv_conf("nameserver 1.1.1.1"), "nameserver 1.1.1.1\n");
    }

    #[test]
    fn proxy_ports_of_loopback_proxies() {
        for (url, ports) in [
            ("http://127.0.0.1:3128", &[3128][..]),
            ("http://127.0.0.1:3128/", &[3128]),
            ("127.0.0.1:3128", &[3128]),
            ("http://user:p%40ss@localhost:8080", &[8080]),
            ("socks5h://LOCALHOST.:1081", &[1081]),
            ("http://[::1]:3129", &[3129]),
            ("http://[::ffff:127.0.0.1]:3130", &[3130]),
            ("http://127.1.2.3:3131", &[3131]),
            ("  http://127.0.0.1:3132  ", &[3132]),
            ("http://localhost", &[80, 1080]),
            ("https://localhost/", &[443]),
            ("socks5://127.0.0.1", &[1080]),
            ("http://localhost:", &[80, 1080]),
            ("http://10.0.0.1:3128", &[]),
            ("http://proxy.example:3128", &[]),
            ("http://localhost.example:3128", &[]),
            ("http://[fe80::1]:3128", &[]),
            ("http://127.0.0.1:0", &[]),
            ("http://127.0.0.1:99999", &[]),
            ("http://[::1", &[]),
            ("", &[]),
        ] {
            assert_eq!(loopback_proxy_ports(url), ports, "{url}");
        }
    }

    #[test]
    fn proxy_ports_of_an_environment() {
        let env = [
            ("http_proxy", "http://127.0.0.1:3128"),
            ("HTTPS_PROXY", "http://127.0.0.1:3128"),
            ("all_proxy", "socks5://[::1]:1080"),
            ("FTP_PROXY", "http://localhost:2121"),
            ("ftp_proxy", "http://192.168.1.1:2122"),
            ("no_proxy", "http://127.0.0.1:1"),
            ("HOME", "http://127.0.0.1:2"),
        ];
        assert_eq!(proxy_ports(env), [1080, 2121, 3128]);
        assert!(proxy_ports([("PATH", "/bin")]).is_empty());
    }

    #[test]
    fn forwarded_ports() {
        let a = args(7, &[1080, 3128]);
        let s: Vec<_> = a.iter().map(|x| x.to_str().unwrap()).collect();
        let i = s.iter().position(|x| *x == "-T").unwrap();
        assert_eq!(s[i + 1], "1080,3128");
        assert_eq!(s.iter().filter(|x| **x == "-T").count(), 1);
    }

    #[test]
    fn arguments() {
        let a = args(42, &[]);
        assert_eq!(a.last().unwrap(), "42");
        let s: Vec<_> = a.iter().map(|x| x.to_str().unwrap()).collect();
        for (opt, v) in [
            ("-T", "none"),
            ("-U", "none"),
            ("-t", "none"),
            ("-u", "none"),
            ("--map-host-loopback", "none"),
            ("--map-guest-addr", "none"),
        ] {
            let i = s.iter().position(|x| *x == opt).unwrap();
            assert_eq!(s[i + 1], v);
        }
    }

    #[test]
    fn find_respects_the_setting() {
        assert_eq!(find(Some("/nonexistent/pasta")), None);
        assert_eq!(find(Some("relative/pasta")), None);
        let sh = PathBuf::from("/bin/sh");
        if is_executable(&sh) {
            // `metadata` follows the symlink; any executable will do.
            assert_eq!(find(Some("/bin/sh")), Some(sh));
        }
    }
}
