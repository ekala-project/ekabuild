//! The `builders` setting and machines files: an exact port of upstream
//! `Machine::parseConfig` (`nix:src/libstore/machines.cc`,
//! `nix:src/libstore/include/nix/store/machines.hh`), plus the store
//! references it produces (`nix:src/libstore/store-reference.cc`), the
//! ekabuild extensions of `docs/m5-design.md` §1.1/§7 (the executor kind of
//! a machine, and per-machine `builder-trust`/`builder-keys` lookup), and a
//! reloading cache ([`MachinesCache`]).
//!
//! The format: machines are separated by newlines or `;`; `#` starts a
//! comment that runs to the end of the line (also across `;`); an entry
//! `@path` is replaced by the entries of that file (recursively; a missing
//! file contributes nothing). Each machine is whitespace-separated columns,
//! of which only the first is required and `-` (or absence) means the
//! default:
//!
//! | # | Column | Default |
//! |---|---|---|
//! | 0 | store URI (schemeless host ⇒ `ssh://host`) | required |
//! | 1 | systems, comma-separated | the daemon's `system` |
//! | 2 | ssh identity file | none |
//! | 3 | max jobs | 1 |
//! | 4 | speed factor (`0` ⇒ 1, `< 0` is an error) | 1 |
//! | 5 | supported features, comma-separated | none |
//! | 6 | mandatory features, comma-separated | none |
//! | 7 | ssh public host key, base64 | none |
//!
//! Columns past the eighth are ignored, as upstream. ekabuild's own
//! per-machine settings are therefore **not** extra columns (a C++ Nix
//! reading the same file would silently drop them, and a future upstream
//! column would collide): they live in the separate daemon-side settings
//! `builder-trust` and `builder-keys`, keyed by machine URI or host
//! ([`BuilderPolicy`]).

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::SystemTime;

use ekabuild_core::signature::base64_decode_lenient;

/// Errors of [`parse_config`]. Messages are upstream's.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum MachinesError {
    /// Upstream `FormatError`: a bad column, a missing URI or bad base64.
    #[error("{0}")]
    Format(String),
    /// Upstream `UsageError`: a negative speed factor or an unparsable
    /// store URI.
    #[error("{0}")]
    Usage(String),
    /// A machines file exists but cannot be read (upstream rethrows every
    /// `SystemError` but `ENOENT`).
    #[error("reading machines file '{path}': {msg}")]
    Io {
        /// The file.
        path: PathBuf,
        /// The OS error.
        msg: String,
    },
    /// ekabuild: `@file` nesting deeper than [`MAX_INCLUDE_DEPTH`] (upstream
    /// recurses until the stack overflows, e.g. on a self-include).
    #[error("machines file '{0}': '@' includes nested too deeply (a cycle?)")]
    TooDeep(PathBuf),
}

/// How deep `@file` includes may nest.
pub const MAX_INCLUDE_DEPTH: usize = 32;

// ---------------------------------------------------------------------
// Store references

/// The kinds of `StoreReference` (`store-reference.hh`).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum StoreVariant {
    /// `auto` or the empty string.
    Auto,
    /// `daemon` without parameters.
    Daemon,
    /// `local` without parameters.
    Local,
    /// `scheme://authority-and-path`.
    Specified {
        /// The URI scheme.
        scheme: String,
        /// Authority and path, as upstream `renderAuthorityAndPath`.
        authority: String,
    },
}

/// Upstream `StoreReference`: a store URI split into its variant and its
/// query parameters (a sorted map; for a repeated name the first wins).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct StoreReference {
    /// What the URI names.
    pub variant: StoreVariant,
    /// Query parameters, percent-decoded.
    pub params: BTreeMap<String, String>,
}

impl StoreReference {
    /// `StoreReference::parse` (`store-reference.cc`): a URL with a scheme,
    /// else `auto`/`""`, `daemon`, `local`, a path (`local://<abs path>`),
    /// or a scheme followed by an unbracketed IPv6 address (back-compat).
    pub fn parse(uri: &str) -> Result<Self, MachinesError> {
        if let Some((scheme, authority, query)) = parse_url(uri) {
            return Ok(Self {
                variant: StoreVariant::Specified {
                    scheme: scheme.to_owned(),
                    authority: authority.to_owned(),
                },
                params: decode_query(query),
            });
        }
        let (base, query) = uri.split_once('?').unwrap_or((uri, ""));
        let params = decode_query(query);
        let specified = |scheme: &str, authority: String, params| Self {
            variant: StoreVariant::Specified {
                scheme: scheme.to_owned(),
                authority,
            },
            params,
        };
        if base.is_empty() || base == "auto" {
            return Ok(Self {
                variant: StoreVariant::Auto,
                params,
            });
        }
        if base == "daemon" {
            if params.is_empty() {
                return Ok(Self {
                    variant: StoreVariant::Daemon,
                    params,
                });
            }
            return Ok(specified("unix", String::new(), params));
        }
        if base == "local" {
            if params.is_empty() {
                return Ok(Self {
                    variant: StoreVariant::Local,
                    params,
                });
            }
            return Ok(specified("local", String::new(), params));
        }
        if !base.contains("://") && base.contains('/') {
            return Ok(specified("local", encode_url_path(&abs_path(base)), params));
        }
        // Back-compat shim: `scheme://[user@]<unbracketed IPv6>[%zone]`.
        if let Some((scheme, rest)) = base.split_once(':') {
            let rest = rest.strip_prefix("//").unwrap_or(rest);
            let (userinfo, mut host) = match rest.split_once('@') {
                Some((u, h)) => (Some(u), h),
                None => (None, rest),
            };
            if let Some(h) = host.strip_prefix('[').and_then(|h| h.strip_suffix(']')) {
                host = h;
            }
            let (addr, zone) = match host.split_once('%') {
                Some((a, z)) => (a, Some(z)),
                None => (host, None),
            };
            if addr.parse::<std::net::Ipv6Addr>().is_ok() {
                let mut a = String::new();
                if let Some(u) = userinfo {
                    a.push_str(u);
                    a.push('@');
                }
                a.push('[');
                a.push_str(addr);
                if let Some(z) = zone {
                    a.push_str("%25");
                    a.push_str(z);
                }
                a.push(']');
                return Ok(specified(scheme, a, params));
            }
        }
        Err(MachinesError::Usage(format!(
            "Cannot parse Nix store '{uri}'"
        )))
    }

    /// `StoreReference::render`.
    pub fn render(&self, with_params: bool) -> String {
        let mut res = match &self.variant {
            StoreVariant::Auto => "auto".to_owned(),
            StoreVariant::Daemon => "daemon".to_owned(),
            StoreVariant::Local => "local".to_owned(),
            StoreVariant::Specified { scheme, authority } => format!("{scheme}://{authority}"),
        };
        if with_params && !self.params.is_empty() {
            res.push('?');
            let q: Vec<String> = self
                .params
                .iter()
                .map(|(k, v)| {
                    format!(
                        "{}={}",
                        percent_encode(k, b":@/?"),
                        percent_encode(v, b":@/?")
                    )
                })
                .collect();
            res.push_str(&q.join("&"));
        }
        res
    }

    /// The scheme of a [`StoreVariant::Specified`] reference.
    pub fn scheme(&self) -> Option<&str> {
        match &self.variant {
            StoreVariant::Specified { scheme, .. } => Some(scheme),
            _ => None,
        }
    }

    /// The authority (and path) of a [`StoreVariant::Specified`] reference.
    pub fn authority(&self) -> Option<&str> {
        match &self.variant {
            StoreVariant::Specified { authority, .. } => Some(authority),
            _ => None,
        }
    }

    /// The host of a network reference: the authority without `user@`,
    /// `:port`, IPv6 brackets or a path. `None` for references without a
    /// host (`auto`, `daemon`, paths, `unix://`).
    pub fn host(&self) -> Option<&str> {
        let a = self.authority()?;
        if a.starts_with('/') || a.is_empty() {
            return None;
        }
        let a = a.split('/').next().unwrap_or(a);
        let a = a.rsplit_once('@').map_or(a, |(_, h)| h);
        let h = if let Some(rest) = a.strip_prefix('[') {
            rest.split(']').next().unwrap_or(rest)
        } else {
            a.split(':').next().unwrap_or(a)
        };
        (!h.is_empty()).then_some(h)
    }
}

impl std::fmt::Display for StoreReference {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.render(true))
    }
}

/// The subset of upstream `parseURL(…, lenient = true)` that store
/// references need: `scheme:[//authority]path[?query][#fragment]`, where a
/// non-bracketed host's port must be numeric. Returns `None` where upstream
/// throws `BadURL`.
fn parse_url(uri: &str) -> Option<(&str, &str, &str)> {
    let (scheme, rest) = uri.split_once(':')?;
    let mut sc = scheme.bytes();
    if !sc.next().is_some_and(|c| c.is_ascii_alphabetic())
        || !sc.all(|c| c.is_ascii_alphanumeric() || matches!(c, b'+' | b'-' | b'.'))
    {
        return None;
    }
    let rest = rest.split('#').next().unwrap_or(rest);
    let (hier, query) = rest.split_once('?').unwrap_or((rest, ""));
    if let Some(after) = hier.strip_prefix("//") {
        let authority = after.split('/').next().unwrap_or(after);
        let hostport = authority.rsplit_once('@').map_or(authority, |(_, h)| h);
        let port = if let Some(b) = hostport.strip_prefix('[') {
            let (inner, port) = b.split_once(']')?;
            let addr = inner.split('%').next().unwrap_or(inner);
            if addr.parse::<std::net::Ipv6Addr>().is_err() && !inner.starts_with('v') {
                return None;
            }
            match port {
                "" => "",
                p => p.strip_prefix(':')?,
            }
        } else {
            hostport.split_once(':').map_or("", |(_, p)| p)
        };
        if !port.bytes().all(|c| c.is_ascii_digit()) {
            return None;
        }
        Some((scheme, after, query))
    } else {
        Some((scheme, hier, query))
    }
}

/// `decodeQuery(…, lenient = true)`: `&`-separated `name=value` pairs,
/// percent-decoded; a pair without `=` is ignored (upstream warns); the
/// first value of a repeated name wins.
fn decode_query(q: &str) -> BTreeMap<String, String> {
    let mut m = BTreeMap::new();
    for kv in q.split('&').filter(|kv| !kv.is_empty()) {
        if let Some((k, v)) = kv.split_once('=') {
            m.entry(percent_decode(k))
                .or_insert_with(|| percent_decode(v));
        }
    }
    m
}

fn percent_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%'
            && i + 2 < b.len()
            && let (Some(h), Some(l)) = (hex(b[i + 1]), hex(b[i + 2]))
        {
            out.push(h << 4 | l);
            i += 3;
            continue;
        }
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex(c: u8) -> Option<u8> {
    (c as char).to_digit(16).and_then(|d| u8::try_from(d).ok())
}

/// `percentEncode(s, keep)`: everything but RFC 3986 unreserved characters
/// and `keep` is `%XX`-encoded (upper-case hex, as boost.url).
fn percent_encode(s: &str, keep: &[u8]) -> String {
    let mut out = String::with_capacity(s.len());
    for &c in s.as_bytes() {
        if c.is_ascii_alphanumeric() || matches!(c, b'-' | b'.' | b'_' | b'~') || keep.contains(&c)
        {
            out.push(c as char);
        } else {
            out.push_str(&format!("%{c:02X}"));
        }
    }
    out
}

/// `encodeUrlPath(pathToUrlPath(p))`: each segment encoded, keeping `:@`.
fn encode_url_path(p: &str) -> String {
    p.split('/')
        .map(|seg| percent_encode(seg, b":@"))
        .collect::<Vec<_>>()
        .join("/")
}

/// `absPath`: relative paths are taken against the working directory;
/// `.`/`..` and repeated `/` are normalised lexically (`canonPath`).
fn abs_path(p: &str) -> String {
    let joined = if p.starts_with('/') {
        p.to_owned()
    } else {
        let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("/"));
        format!("{}/{p}", cwd.display())
    };
    let mut parts: Vec<&str> = Vec::new();
    for seg in joined.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            s => parts.push(s),
        }
    }
    format!("/{}", parts.join("/"))
}

// ---------------------------------------------------------------------
// Machines

/// One build machine (upstream `struct Machine`).
#[derive(Debug, Clone, PartialEq)]
pub struct Machine {
    /// The store URI (column 0), `ssh://`-prefixed when schemeless.
    pub store_uri: StoreReference,
    /// Systems the machine builds for (column 1).
    pub system_types: BTreeSet<String>,
    /// The ssh identity file (column 2).
    pub ssh_key: Option<PathBuf>,
    /// Builds run in parallel (column 3, default 1).
    pub max_jobs: u32,
    /// Relative speed (column 4, default 1; `0` reads as 1).
    pub speed_factor: f32,
    /// Supported system features (column 5).
    pub supported_features: BTreeSet<String>,
    /// Features a derivation must require to be built here (column 6).
    pub mandatory_features: BTreeSet<String>,
    /// The base64-encoded ssh public host key (column 7), or empty.
    pub ssh_public_host_key: String,
}

/// How ekabuild drives a machine (`docs/m5-design.md` §1.1, URI table).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum MachineKind {
    /// `ssh://` (and schemeless): `nix-store --serve --write` over ssh.
    Serve,
    /// `ssh-ng://`: the worker protocol over `ssh … --stdio`.
    SshNg,
    /// `unix://path` or `daemon`: the worker protocol over a socket.
    Unix,
    /// A local store (`/path`, `local`, `local?root=…`, `local://…`),
    /// driven through a child `ekabuildd --stdio --store …`.
    Local,
    /// ekabuild: `ekabuild://<node-id>?addr=…&relay=…`, an ekabuildd peer
    /// over iroh (`docs/m6-design.md` §2.5). Only for ekabuild's own
    /// machines file: C++ Nix does not know the scheme.
    Peer,
}

/// The URI scheme of ekabuildd peers ([`MachineKind::Peer`]).
pub const PEER_SCHEME: &str = "ekabuild";

/// Where an `ekabuild://` machine is dialled (`docs/m6-design.md` §2.5):
/// `ekabuild://<node-id>?addr=10.0.0.2:7461,[fd00::2]:7461&relay=<url>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerAddress {
    /// The node id: the peer's ed25519 public key, 64 lowercase hex digits.
    pub node_id: String,
    /// Direct addresses (`addr=`, comma-separated).
    pub addrs: Vec<std::net::SocketAddr>,
    /// A relay URL (`relay=`), overriding `peer-relays` for this peer.
    pub relay: Option<String>,
}

/// A node id as written in machines lines and `peer-allow`: 64 hex digits
/// (an iroh `EndpointId`'s display form), returned in lowercase.
pub fn parse_node_id(s: &str) -> Result<String, String> {
    if s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()) {
        Ok(s.to_ascii_lowercase())
    } else {
        Err(format!("'{s}' is not a node id (64 hexadecimal digits)"))
    }
}

/// Column 0 as upstream's `Machine` constructor reads it: a URI that is
/// schemeless, not a path and not one of the special store words gets
/// `ssh://` prepended (back-compat).
pub fn machine_store_reference(store_uri: &str) -> Result<StoreReference, MachinesError> {
    let keep = store_uri.contains("://")
        || store_uri.contains('/')
        || matches!(store_uri, "auto" | "daemon" | "local")
        || ["auto?", "daemon?", "local?", "?"]
            .iter()
            .any(|p| store_uri.starts_with(p));
    if keep {
        StoreReference::parse(store_uri)
    } else {
        StoreReference::parse(&format!("ssh://{store_uri}"))
    }
}

impl Machine {
    /// Upstream's constructor: the schemeless URI rule, `0` speed ⇒ 1, and
    /// the `speed factor must be >= 0` check (after the URI is parsed).
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        store_uri: &str,
        system_types: BTreeSet<String>,
        ssh_key: Option<PathBuf>,
        max_jobs: u32,
        speed_factor: f32,
        supported_features: BTreeSet<String>,
        mandatory_features: BTreeSet<String>,
        ssh_public_host_key: String,
    ) -> Result<Self, MachinesError> {
        let uri = machine_store_reference(store_uri)?;
        if speed_factor < 0.0 {
            return Err(MachinesError::Usage("speed factor must be >= 0".into()));
        }
        Ok(Self {
            store_uri: uri,
            system_types,
            ssh_key,
            max_jobs,
            speed_factor: if speed_factor == 0.0 {
                1.0
            } else {
                speed_factor
            },
            supported_features,
            mandatory_features,
            ssh_public_host_key,
        })
    }

    /// `systemSupported`: `builtin`, or one of the machine's systems.
    pub fn system_supported(&self, system: &str) -> bool {
        system == "builtin" || self.system_types.contains(system)
    }

    /// `allSupported`: `features` ⊆ supported ∪ mandatory.
    pub fn all_supported<'a>(&self, features: impl IntoIterator<Item = &'a str>) -> bool {
        features
            .into_iter()
            .all(|f| self.supported_features.contains(f) || self.mandatory_features.contains(f))
    }

    /// `mandatoryMet`: mandatory ⊆ `features`.
    pub fn mandatory_met(&self, features: &BTreeSet<String>) -> bool {
        self.mandatory_features.iter().all(|f| features.contains(f))
    }

    /// `completeStoreReference`: `ssh://` gets `max-connections=1` and
    /// `log-fd=4`; `ssh://` and `ssh-ng://` get `ssh-key` and
    /// `base64-ssh-public-host-key`; every store gets its features appended
    /// to `system-features` (space-separated, supported then mandatory).
    pub fn complete_store_reference(&self) -> StoreReference {
        let mut r = self.store_uri.clone();
        let scheme = r.scheme().map(str::to_owned);
        if scheme.as_deref() == Some("ssh") {
            r.params.insert("max-connections".into(), "1".into());
            r.params.insert("log-fd".into(), "4".into());
        }
        if matches!(scheme.as_deref(), Some("ssh" | "ssh-ng")) {
            if let Some(k) = &self.ssh_key {
                r.params
                    .insert("ssh-key".into(), k.to_string_lossy().into_owned());
            }
            if !self.ssh_public_host_key.is_empty() {
                r.params.insert(
                    "base64-ssh-public-host-key".into(),
                    self.ssh_public_host_key.clone(),
                );
            }
        }
        let fs = r.params.entry("system-features".into()).or_default();
        for f in self
            .supported_features
            .iter()
            .chain(&self.mandatory_features)
        {
            if !fs.is_empty() {
                fs.push(' ');
            }
            fs.push_str(f);
        }
        r
    }

    /// ekabuild: the executor for this machine, or `None` for store types
    /// ekabuild does not build on (`auto`, `http`, `s3`, `mounted-ssh-ng`,
    /// …), which the daemon refuses with [`Machine::unsupported_warning`].
    pub fn kind(&self) -> Option<MachineKind> {
        match &self.store_uri.variant {
            StoreVariant::Daemon => Some(MachineKind::Unix),
            StoreVariant::Local => Some(MachineKind::Local),
            StoreVariant::Auto => None,
            StoreVariant::Specified { scheme, .. } => match scheme.as_str() {
                "ssh" => Some(MachineKind::Serve),
                "ssh-ng" => Some(MachineKind::SshNg),
                "unix" => Some(MachineKind::Unix),
                "local" => Some(MachineKind::Local),
                PEER_SCHEME => Some(MachineKind::Peer),
                _ => None,
            },
        }
    }

    /// The warning for a machine whose [`Machine::kind`] is `None`.
    pub fn unsupported_warning(&self) -> String {
        format!(
            "ignoring build machine '{}': ekabuild builds only on 'ssh://', 'ssh-ng://', 'unix://', 'ekabuild://' and local stores",
            self.store_uri.render(false)
        )
    }

    /// ekabuild: the node id and addresses of an `ekabuild://` machine
    /// ([`MachineKind::Peer`]); `None` for other schemes.
    pub fn peer_address(&self) -> Option<Result<PeerAddress, String>> {
        if self.store_uri.scheme() != Some(PEER_SCHEME) {
            return None;
        }
        let uri = self.store_uri.render(false);
        let parse = || -> Result<PeerAddress, String> {
            let authority = self.store_uri.authority().unwrap_or("");
            if authority.contains(['/', '@', ':']) {
                return Err(format!(
                    "'{uri}': expected 'ekabuild://<node-id>' without user, port or path"
                ));
            }
            let node_id = parse_node_id(authority).map_err(|e| format!("'{uri}': {e}"))?;
            let mut addrs = Vec::new();
            for a in self
                .store_uri
                .params
                .get("addr")
                .map(String::as_str)
                .unwrap_or("")
                .split(',')
                .map(str::trim)
                .filter(|a| !a.is_empty())
            {
                addrs.push(
                    a.parse()
                        .map_err(|_| format!("'{uri}': invalid address '{a}' (want HOST:PORT)"))?,
                );
            }
            let relay = self
                .store_uri
                .params
                .get("relay")
                .filter(|r| !r.is_empty())
                .cloned();
            if addrs.is_empty() && relay.is_none() {
                return Err(format!(
                    "'{uri}': a peer needs at least one 'addr=' or a 'relay='"
                ));
            }
            Ok(PeerAddress {
                node_id,
                addrs,
                relay,
            })
        };
        Some(parse())
    }
}

/// `expandBuilderLines`: split into entries and expand `@file`s. Every
/// file named (also missing ones) is added to `files`, for reloading.
fn expand_builder_lines(
    builders: &str,
    depth: usize,
    files: &mut Vec<(PathBuf, FileStamp)>,
) -> Result<Vec<String>, MachinesError> {
    let mut result = Vec::new();
    for line in builders.split('\n').filter(|l| !l.is_empty()) {
        let line = line.split('#').next().unwrap_or("");
        for entry in line.split(';').filter(|e| !e.is_empty()) {
            let entry = trim(entry);
            if entry.is_empty() {
                continue;
            }
            if let Some(path) = entry.strip_prefix('@') {
                let path = PathBuf::from(trim(path));
                if depth >= MAX_INCLUDE_DEPTH {
                    return Err(MachinesError::TooDeep(path));
                }
                // Stamped before reading: a write racing the read is
                // seen by the next check.
                files.push((path.clone(), FileStamp::of(&path)));
                let text = match std::fs::read(&path) {
                    Ok(b) => String::from_utf8_lossy(&b).into_owned(),
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                    Err(e) => {
                        return Err(MachinesError::Io {
                            path,
                            msg: e.to_string(),
                        });
                    }
                };
                result.extend(expand_builder_lines(&text, depth + 1, files)?);
            } else {
                result.push(entry.to_owned());
            }
        }
    }
    Ok(result)
}

/// Upstream `trim`: strips ` \n\r\t`.
fn trim(s: &str) -> &str {
    s.trim_matches([' ', '\n', '\r', '\t'])
}

/// `tokenizeString<StringSet>(s, ",")`.
fn comma_set(s: &str) -> BTreeSet<String> {
    s.split(',')
        .filter(|t| !t.is_empty())
        .map(str::to_owned)
        .collect()
}

/// `string2Int<unsigned int>`: `boost::lexical_cast` accepts an optional
/// `+` and decimal digits; a leading `-` is rejected for unsigned types.
fn string2uint(s: &str) -> Option<u32> {
    let d = s.strip_prefix('+').unwrap_or(s);
    if d.is_empty() || !d.bytes().all(|c| c.is_ascii_digit()) {
        return None;
    }
    d.parse().ok()
}

/// `parseBuilderLine`.
fn parse_builder_line(
    default_systems: &BTreeSet<String>,
    line: &str,
) -> Result<Machine, MachinesError> {
    let tokens: Vec<&str> = line
        .split([' ', '\t', '\n', '\r'])
        .filter(|t| !t.is_empty())
        .collect();
    let is_set = |i: usize| tokens.get(i).is_some_and(|t| !t.is_empty() && *t != "-");
    let col_err = |i: usize, ty: &str| {
        MachinesError::Format(format!(
            "bad machine specification: failed to convert column #{i} in a row: '{line}' to '{ty}'"
        ))
    };
    if !is_set(0) {
        return Err(MachinesError::Format(format!(
            "bad machine specification: store URL was not found at the first column of a row: '{line}'"
        )));
    }
    let systems = if is_set(1) {
        comma_set(tokens[1])
    } else {
        default_systems.clone()
    };
    let ssh_key = is_set(2).then(|| PathBuf::from(tokens[2]));
    let max_jobs = if is_set(3) {
        string2uint(tokens[3]).ok_or_else(|| col_err(3, "unsigned int"))?
    } else {
        1
    };
    let speed = if is_set(4) {
        tokens[4].parse::<f32>().map_err(|_| col_err(4, "float"))?
    } else {
        1.0
    };
    let supported = if is_set(5) {
        comma_set(tokens[5])
    } else {
        BTreeSet::new()
    };
    let mandatory = if is_set(6) {
        comma_set(tokens[6])
    } else {
        BTreeSet::new()
    };
    let host_key = if is_set(7) {
        base64_decode_lenient(tokens[7]).map_err(|e| {
            MachinesError::Format(format!(
                "{e}\n… while parsing machine specification at a column #7 in a row: '{line}'"
            ))
        })?;
        tokens[7].to_owned()
    } else {
        String::new()
    };
    Machine::new(
        tokens[0], systems, ssh_key, max_jobs, speed, supported, mandatory, host_key,
    )
}

/// `Machine::parseConfig`: the machines of a `builders` value. Systems
/// default to `default_systems` (upstream passes `{settings.thisSystem}`).
pub fn parse_config(
    default_systems: &BTreeSet<String>,
    builders: &str,
) -> Result<Vec<Machine>, MachinesError> {
    parse_config_tracked(default_systems, builders).0
}

/// [`parse_config`], also returning every `@file` it looked at (read or
/// missing), so that a cache can tell when to re-read.
pub fn parse_config_tracked(
    default_systems: &BTreeSet<String>,
    builders: &str,
) -> (Result<Vec<Machine>, MachinesError>, Vec<PathBuf>) {
    let (r, files) = parse_stamped(default_systems, builders);
    (r, files.into_iter().map(|(p, _)| p).collect())
}

type Stamped = (
    Result<Vec<Machine>, MachinesError>,
    Vec<(PathBuf, FileStamp)>,
);

fn parse_stamped(default_systems: &BTreeSet<String>, builders: &str) -> Stamped {
    let mut files = Vec::new();
    let r = expand_builder_lines(builders, 0, &mut files).and_then(|lines| {
        lines
            .iter()
            .map(|l| parse_builder_line(default_systems, l))
            .collect()
    });
    (r, files)
}

// ---------------------------------------------------------------------
// ekabuild per-machine policy (`builder-trust`, `builder-keys`)

/// A machine's trust class (Decision 7, `docs/m5-design.md` §5.1), as set
/// by `builder-trust`. Unspecified machines are [`MachineTrust::Trusted`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum MachineTrust {
    /// Builds anything; input-addressed outputs must be signed (D2, strict).
    #[default]
    Trusted,
    /// `trusted-unsigned`: as `trusted`, but unsigned input-addressed
    /// outputs are imported (with a warning per import). The explicit
    /// opt-out of Decision 33.
    TrustedUnsigned,
    /// Outputs are accepted after a second machine agrees.
    Verified,
    /// Fixed-output derivations only.
    Untrusted,
}

impl MachineTrust {
    /// Parse a `builder-trust` class name.
    pub fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "trusted" => Self::Trusted,
            "trusted-unsigned" => Self::TrustedUnsigned,
            "verified" => Self::Verified,
            "untrusted" => Self::Untrusted,
            _ => return None,
        })
    }

    /// The class name.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Trusted => "trusted",
            Self::TrustedUnsigned => "trusted-unsigned",
            Self::Verified => "verified",
            Self::Untrusted => "untrusted",
        }
    }

    /// Whether unsigned input-addressed outputs may be imported.
    pub fn allows_unsigned(self) -> bool {
        self == Self::TrustedUnsigned
    }
}

/// Parse a `selector=value …` setting (`builder-trust`, `builder-keys`):
/// whitespace-separated, each with a non-empty selector and value. `check`
/// validates a value, returning an error text.
pub fn parse_keyed<T>(
    value: &str,
    mut check: impl FnMut(&str) -> Result<T, String>,
) -> Result<Vec<(String, T)>, String> {
    value
        .split([' ', '\t', '\n', '\r'])
        .filter(|t| !t.is_empty())
        .map(|t| {
            let (sel, v) = t
                .split_once('=')
                .filter(|(s, v)| !s.is_empty() && !v.is_empty())
                .ok_or_else(|| format!("'{t}' is not of the form 'machine=value'"))?;
            Ok((sel.to_owned(), check(v)?))
        })
        .collect()
}

/// A `builder-trust` value.
pub fn parse_builder_trust(value: &str) -> Result<Vec<(String, MachineTrust)>, String> {
    parse_keyed(value, |v| {
        MachineTrust::parse(v).ok_or_else(|| {
            format!(
                "unknown trust class '{v}' (expected 'trusted', 'trusted-unsigned', 'verified' or 'untrusted')"
            )
        })
    })
}

/// A `builder-keys` value: each key is `name:base64` (as
/// `trusted-public-keys`; the key bytes are checked when loaded).
pub fn parse_builder_keys(value: &str) -> Result<Vec<(String, String)>, String> {
    parse_keyed(value, |v| match v.split_once(':') {
        Some((n, d)) if !n.is_empty() && !d.is_empty() => base64_decode_lenient(d)
            .map(|_| v.to_owned())
            .map_err(|e| format!("public key '{v}': {e}")),
        _ => Err(format!("public key '{v}' is not of the form 'name:base64'")),
    })
}

/// Per-machine policy from `builder-trust` and `builder-keys`.
///
/// A selector names a machine by its store URI (as written in column 0,
/// or as rendered, with or without parameters) or by its host (the URI
/// without user, port and parameters). A URI match takes precedence over a
/// host match; among equal matches the last entry wins, so
/// `extra-builder-trust` overrides.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BuilderPolicy {
    /// `builder-trust` entries in order.
    pub trust: Vec<(String, MachineTrust)>,
    /// `builder-keys` entries in order.
    pub keys: Vec<(String, String)>,
}

/// How a selector matched a machine.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Match {
    Host,
    Uri,
}

fn selector_match(sel: &str, m: &Machine) -> Option<Match> {
    let uri = &m.store_uri;
    if sel == uri.render(true) || sel == uri.render(false) {
        return Some(Match::Uri);
    }
    // As written in a machines file: the schemeless form, or the same
    // parameters in another order.
    if machine_store_reference(sel).is_ok_and(|r| r == *uri) {
        return Some(Match::Uri);
    }
    (uri.host() == Some(sel)).then_some(Match::Host)
}

impl BuilderPolicy {
    /// The trust class of `m`.
    pub fn trust_for(&self, m: &Machine) -> MachineTrust {
        let mut best: Option<(Match, MachineTrust)> = None;
        for (sel, t) in &self.trust {
            if let Some(k) = selector_match(sel, m)
                && best.is_none_or(|(b, _)| k >= b)
            {
                best = Some((k, *t));
            }
        }
        best.map(|(_, t)| t).unwrap_or_default()
    }

    /// The output-signing keys of `m` (`name:base64`). Empty means "any key
    /// in `trusted-public-keys`" (D2). Keys of the most specific matching
    /// selector kind are returned (URI over host), in order.
    pub fn keys_for(&self, m: &Machine) -> Vec<&str> {
        let matched: Vec<(Match, &str)> = self
            .keys
            .iter()
            .filter_map(|(sel, k)| selector_match(sel, m).map(|x| (x, k.as_str())))
            .collect();
        let Some(best) = matched.iter().map(|(x, _)| *x).max() else {
            return Vec::new();
        };
        matched
            .into_iter()
            .filter(|(x, _)| *x == best)
            .map(|(_, k)| k)
            .collect()
    }
}

// ---------------------------------------------------------------------
// Reloading

/// What identifies a file's version: missing, or its mtime, size and inode.
#[derive(Debug, Clone, PartialEq, Eq)]
struct FileStamp(Option<(Option<SystemTime>, u64, u64)>);

impl FileStamp {
    fn of(p: &Path) -> Self {
        use std::os::unix::fs::MetadataExt;
        Self(
            std::fs::metadata(p)
                .ok()
                .map(|m| (m.modified().ok(), m.len(), m.ino())),
        )
    }
}

/// A parsed machine set.
#[derive(Debug, Clone)]
pub struct LoadedMachines {
    /// The machines, or why the configuration is invalid.
    pub machines: Arc<Result<Vec<Machine>, MachinesError>>,
    /// Bumped whenever the parse result changes, so the daemon can drain
    /// the connections of machines that went away.
    pub generation: u64,
}

#[derive(Debug)]
struct Cached {
    builders: String,
    default_systems: BTreeSet<String>,
    files: Vec<(PathBuf, FileStamp)>,
    loaded: LoadedMachines,
    /// Set by [`MachinesCache::invalidate`].
    stale: bool,
}

/// The daemon's machine set, re-read when the `builders` value or any
/// machines file it names changes (mtime, size, inode, or appearing or
/// disappearing), and after [`MachinesCache::invalidate`] (`SIGHUP`,
/// `docs/m5-design.md` §7). Checking costs one `stat` per file named.
#[derive(Debug, Default)]
pub struct MachinesCache {
    inner: Mutex<Option<Cached>>,
}

impl MachinesCache {
    /// An empty cache.
    pub fn new() -> Self {
        Self::default()
    }

    /// The machines of `builders`, re-parsed if anything changed.
    pub fn get(&self, default_systems: &BTreeSet<String>, builders: &str) -> LoadedMachines {
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(c) = g.as_ref()
            && !c.stale
            && c.builders == builders
            && c.default_systems == *default_systems
            && c.files.iter().all(|(p, s)| FileStamp::of(p) == *s)
        {
            return c.loaded.clone();
        }
        let (result, files) = parse_stamped(default_systems, builders);
        let generation = match g.as_ref() {
            Some(c) if *c.loaded.machines == result => c.loaded.generation,
            Some(c) => c.loaded.generation + 1,
            None => 0,
        };
        let loaded = LoadedMachines {
            machines: Arc::new(result),
            generation,
        };
        *g = Some(Cached {
            builders: builders.to_owned(),
            default_systems: default_systems.clone(),
            files,
            loaded: loaded.clone(),
            stale: false,
        });
        loaded
    }

    /// Forget the cached set (`SIGHUP`): the next [`MachinesCache::get`]
    /// re-reads every machines file.
    pub fn invalidate(&self) {
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(c) = g.as_mut() {
            c.stale = true;
        }
    }
}

#[cfg(test)]
mod tests {
    //! Mirrors `nix:src/libstore-tests/machines.cc`; its data files are read
    //! from `$EKABUILD_NIX_SRC/src/libstore-tests/data/machines` at test time.

    use super::*;
    use crate::client::{ClientOptions, IgnoreReason, apply_client_options};
    use crate::settings::DaemonSettings;

    fn set(xs: &[&str]) -> BTreeSet<String> {
        xs.iter().map(|s| (*s).to_owned()).collect()
    }

    fn sys() -> BTreeSet<String> {
        set(&["TEST_ARCH-TEST_OS"])
    }

    fn parse(s: &str) -> Vec<Machine> {
        parse_config(&BTreeSet::new(), s).unwrap()
    }

    fn sref(s: &str) -> StoreReference {
        StoreReference::parse(s).unwrap()
    }

    fn authorities(ms: &[Machine]) -> BTreeSet<String> {
        ms.iter()
            .map(|m| m.store_uri.authority().unwrap().to_owned())
            .collect()
    }

    fn data_dir() -> PathBuf {
        let root = std::env::var_os("EKABUILD_NIX_SRC")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../../nix"));
        let d = root.join("src/libstore-tests/data/machines");
        assert!(
            d.is_dir(),
            "{} does not exist. Set EKABUILD_NIX_SRC to a checkout of Nix 2.37.0 (2984107c).",
            d.display()
        );
        d
    }

    fn assert_defaults(m: &Machine) {
        assert_eq!(m.system_types, sys());
        assert_eq!(m.ssh_key, None);
        assert_eq!(m.max_jobs, 1);
        assert_eq!(m.speed_factor, 1.0);
        assert!(m.supported_features.is_empty());
        assert!(m.mandatory_features.is_empty());
        assert!(m.ssh_public_host_key.is_empty());
    }

    #[test]
    fn get_machines_with_empty_builders() {
        assert!(parse("").is_empty());
    }

    #[test]
    fn get_machines_uri_only() {
        let a = parse_config(&sys(), "nix@scratchy.labs.cs.uu.nl").unwrap();
        assert_eq!(a.len(), 1);
        assert_eq!(a[0].store_uri, sref("ssh://nix@scratchy.labs.cs.uu.nl"));
        assert_defaults(&a[0]);
    }

    #[test]
    fn get_machines_uri_with_port() {
        let a = parse_config(&sys(), "nix@scratchy.labs.cs.uu.nl:2222").unwrap();
        assert_eq!(a.len(), 1);
        assert_eq!(
            a[0].store_uri,
            sref("ssh://nix@scratchy.labs.cs.uu.nl:2222")
        );
    }

    #[test]
    fn get_machines_defaults() {
        let a = parse_config(&sys(), "nix@scratchy.labs.cs.uu.nl - - - - - - -").unwrap();
        assert_eq!(a.len(), 1);
        assert_eq!(a[0].store_uri, sref("ssh://nix@scratchy.labs.cs.uu.nl"));
        assert_defaults(&a[0]);
    }

    #[test]
    fn get_machines_with_new_line_separator() {
        let a = parse("nix@scratchy.labs.cs.uu.nl\nnix@itchy.labs.cs.uu.nl");
        assert_eq!(
            authorities(&a),
            set(&["nix@scratchy.labs.cs.uu.nl", "nix@itchy.labs.cs.uu.nl"])
        );
    }

    #[test]
    fn get_machines_with_semicolon_separator() {
        let a = parse("nix@scratchy.labs.cs.uu.nl ; nix@itchy.labs.cs.uu.nl");
        assert_eq!(a.len(), 2);
        assert_eq!(
            authorities(&a),
            set(&["nix@scratchy.labs.cs.uu.nl", "nix@itchy.labs.cs.uu.nl"])
        );
    }

    #[test]
    fn get_machines_with_comments_and_semicolon_separator() {
        let a = parse(
            "# This is a comment ; this is still that comment\n\
             nix@scratchy.labs.cs.uu.nl ; nix@itchy.labs.cs.uu.nl\n\
             # This is also a comment ; this also is still that comment\n\
             nix@scabby.labs.cs.uu.nl\n",
        );
        assert_eq!(a.len(), 3);
        assert_eq!(
            authorities(&a),
            set(&[
                "nix@scratchy.labs.cs.uu.nl",
                "nix@itchy.labs.cs.uu.nl",
                "nix@scabby.labs.cs.uu.nl"
            ])
        );
    }

    #[test]
    fn get_machines_with_funny_whitespace() {
        let a = parse(
            "        # comment ; comment\n   nix@scratchy.labs.cs.uu.nl ; nix@itchy.labs.cs.uu.nl   \n\n    \n\n ;;; \n\n ; ; \nnix@scabby.labs.cs.uu.nl\n\n",
        );
        assert_eq!(a.len(), 3);
        assert_eq!(
            authorities(&a),
            set(&[
                "nix@scratchy.labs.cs.uu.nl",
                "nix@itchy.labs.cs.uu.nl",
                "nix@scabby.labs.cs.uu.nl"
            ])
        );
    }

    fn assert_complete(m: &Machine) {
        assert_eq!(m.store_uri.authority(), Some("nix@scratchy.labs.cs.uu.nl"));
        assert_eq!(m.system_types, set(&["i686-linux"]));
        assert_eq!(
            m.ssh_key.as_deref(),
            Some(Path::new("/home/nix/.ssh/id_scratchy_auto"))
        );
        assert_eq!(m.max_jobs, 8);
        assert_eq!(m.speed_factor, 3.0);
        assert_eq!(m.supported_features, set(&["kvm"]));
        assert_eq!(m.mandatory_features, set(&["benchmark"]));
        assert_eq!(
            m.ssh_public_host_key,
            "SSH+HOST+PUBLIC+KEY+BASE64+ENCODED=="
        );
    }

    #[test]
    fn get_machines_with_correct_complete_single_builder() {
        let a = parse(
            "nix@scratchy.labs.cs.uu.nl     i686-linux      /home/nix/.ssh/id_scratchy_auto        8 3 kvm benchmark SSH+HOST+PUBLIC+KEY+BASE64+ENCODED==",
        );
        assert_eq!(a.len(), 1);
        assert_complete(&a[0]);
    }

    #[test]
    fn get_machines_with_correct_complete_single_builder_with_tab_column_delimiter() {
        let a = parse(
            "nix@scratchy.labs.cs.uu.nl\ti686-linux\t/home/nix/.ssh/id_scratchy_auto\t8\t3\tkvm\tbenchmark\tSSH+HOST+PUBLIC+KEY+BASE64+ENCODED==",
        );
        assert_eq!(a.len(), 1);
        assert_complete(&a[0]);
    }

    #[test]
    fn get_machines_with_multi_options() {
        let a = parse(
            "nix@scratchy.labs.cs.uu.nl Arch1,Arch2 - - - SupportedFeature1,SupportedFeature2 MandatoryFeature1,MandatoryFeature2",
        );
        assert_eq!(a.len(), 1);
        assert_eq!(
            a[0].store_uri.authority(),
            Some("nix@scratchy.labs.cs.uu.nl")
        );
        assert_eq!(a[0].system_types, set(&["Arch1", "Arch2"]));
        assert_eq!(
            a[0].supported_features,
            set(&["SupportedFeature1", "SupportedFeature2"])
        );
        assert_eq!(
            a[0].mandatory_features,
            set(&["MandatoryFeature1", "MandatoryFeature2"])
        );
    }

    #[test]
    fn get_machines_with_incorrect_format() {
        let e = |s: &str| parse_config(&BTreeSet::new(), s).unwrap_err();
        let h = "nix@scratchy.labs.cs.uu.nl";
        assert!(matches!(
            e(&format!("{h} - - eight")),
            MachinesError::Format(_)
        ));
        assert!(matches!(
            e(&format!("{h} - - -1")),
            MachinesError::Format(_)
        ));
        assert!(matches!(
            e(&format!("{h} - - 8 three")),
            MachinesError::Format(_)
        ));
        assert!(matches!(
            e(&format!("{h} - - 8 -3")),
            MachinesError::Usage(_)
        ));
        assert!(matches!(
            e(&format!("{h} - - 8 3 - - BAD_BASE64")),
            MachinesError::Format(_)
        ));
        // Upstream's messages.
        assert_eq!(
            e(&format!("{h} - - eight")).to_string(),
            format!(
                "bad machine specification: failed to convert column #3 in a row: '{h} - - eight' to 'unsigned int'"
            )
        );
        assert_eq!(
            e(&format!("{h} - - 8 three")).to_string(),
            format!(
                "bad machine specification: failed to convert column #4 in a row: '{h} - - 8 three' to 'float'"
            )
        );
        assert_eq!(
            e(&format!("{h} - - 8 -3")).to_string(),
            "speed factor must be >= 0"
        );
        assert!(
            e(&format!("{h} - - 8 3 - - BAD_BASE64"))
                .to_string()
                .starts_with("invalid character in Base64 string: '_'")
        );
        assert_eq!(
            e("- i686-linux").to_string(),
            "bad machine specification: store URL was not found at the first column of a row: '- i686-linux'"
        );
    }

    #[test]
    fn get_machines_with_correct_file_reference() {
        let path = data_dir().join("valid");
        let a = parse(&format!("@{}", path.display()));
        assert_eq!(a.len(), 3);
        assert_eq!(
            authorities(&a),
            set(&[
                "nix@scratchy.labs.cs.uu.nl",
                "nix@itchy.labs.cs.uu.nl",
                "nix@poochie.labs.cs.uu.nl"
            ])
        );
        // The full rows (the doc example plus a host key).
        let poochie = a
            .iter()
            .find(|m| m.store_uri.host() == Some("poochie.labs.cs.uu.nl"))
            .unwrap();
        assert_eq!(poochie.mandatory_features, set(&["benchmark"]));
        assert!(!poochie.ssh_public_host_key.is_empty());
        assert_eq!(a[1].speed_factor, 2.0);
    }

    #[test]
    fn get_machines_with_correct_file_reference_to_empty_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("empty-machines");
        std::fs::write(&path, "").unwrap();
        assert!(parse(&format!("@{}", path.display())).is_empty());
    }

    #[test]
    fn get_machines_with_incorrect_file_reference() {
        assert!(!Path::new("/not/a/file").exists());
        assert!(parse("@/not/a/file").is_empty());
    }

    #[test]
    fn get_machines_with_correct_file_reference_to_incorrect_file() {
        let path = data_dir().join("bad_format");
        let e = parse_config(&BTreeSet::new(), &format!("@{}", path.display())).unwrap_err();
        assert!(matches!(e, MachinesError::Format(_)), "{e}");
    }

    // ---- the rest of the format

    #[test]
    fn file_references_nest_and_mix_with_inline_machines() {
        let dir = tempfile::tempdir().unwrap();
        let inner = dir.path().join("inner");
        let outer = dir.path().join("outer");
        std::fs::write(&inner, "c # comment\nd;e\n").unwrap();
        std::fs::write(&outer, format!("b ; @ {} \n", inner.display())).unwrap();
        let (r, files) = parse_config_tracked(
            &BTreeSet::new(),
            &format!("a; @{}; @{}/missing", outer.display(), dir.path().display()),
        );
        let hosts: Vec<_> = r
            .unwrap()
            .iter()
            .map(|m| m.store_uri.host().unwrap().to_owned())
            .collect();
        assert_eq!(hosts, ["a", "b", "c", "d", "e"]);
        assert_eq!(files, [outer, inner, dir.path().join("missing")]);
    }

    #[test]
    fn unreadable_file_and_cycles_are_errors() {
        let dir = tempfile::tempdir().unwrap();
        let e = parse_config(&BTreeSet::new(), &format!("@{}", dir.path().display())).unwrap_err();
        assert!(matches!(e, MachinesError::Io { .. }), "{e}");
        let me = dir.path().join("self");
        std::fs::write(&me, format!("@{}", me.display())).unwrap();
        let e = parse_config(&BTreeSet::new(), &format!("@{}", me.display())).unwrap_err();
        assert!(matches!(e, MachinesError::TooDeep(_)), "{e}");
    }

    #[test]
    fn columns_past_the_eighth_are_ignored() {
        let a = parse("host x86_64-linux - 2 1 - - - trusted-unsigned whatever");
        assert_eq!(a.len(), 1);
        assert_eq!(a[0].max_jobs, 2);
    }

    #[test]
    fn numbers_as_boost_lexical_cast() {
        let a = parse("h - - +4 0");
        assert_eq!(a[0].max_jobs, 4);
        // `0` reads as 1.
        assert_eq!(a[0].speed_factor, 1.0);
        assert_eq!(parse("h - - 1 2.5")[0].speed_factor, 2.5);
        assert_eq!(parse("h - - 1 1e1")[0].speed_factor, 10.0);
        assert!(parse_config(&BTreeSet::new(), "h - - 4294967296").is_err());
        assert!(parse_config(&BTreeSet::new(), "h - - 0x10").is_err());
        assert_eq!(parse("h - - 0")[0].max_jobs, 0);
    }

    #[test]
    fn schemeless_rule_and_store_kinds() {
        let k = |s: &str| parse(s)[0].kind();
        assert_eq!(parse("host")[0].store_uri, sref("ssh://host"));
        assert_eq!(k("host"), Some(MachineKind::Serve));
        assert_eq!(k("ssh://host"), Some(MachineKind::Serve));
        assert_eq!(k("ssh-ng://u@host:22"), Some(MachineKind::SshNg));
        assert_eq!(k("unix:///run/nix/socket"), Some(MachineKind::Unix));
        assert_eq!(k("daemon"), Some(MachineKind::Unix));
        assert_eq!(parse("daemon")[0].store_uri.variant, StoreVariant::Daemon);
        assert_eq!(k("local"), Some(MachineKind::Local));
        assert_eq!(k("/tmp/machine2"), Some(MachineKind::Local));
        assert_eq!(
            parse("/tmp/./x/../machine2")[0].store_uri.render(true),
            "local:///tmp/machine2"
        );
        let l = parse("local?root=/tmp/m")[0].store_uri.clone();
        assert_eq!(l.scheme(), Some("local"));
        assert_eq!(l.params["root"], "/tmp/m");
        assert_eq!(k("local?root=/tmp/m"), Some(MachineKind::Local));
        assert_eq!(k("auto"), None);
        assert_eq!(k("https://cache.example.org"), None);
        assert_eq!(k("mounted-ssh-ng://host"), None);
        assert!(
            parse("s3://bucket")[0]
                .unsupported_warning()
                .contains("'s3://bucket'")
        );
    }

    #[test]
    fn peer_machines() {
        let id = "a".repeat(64);
        let line = format!(
            "ekabuild://{}?addr=10.0.0.2:7461,[fd00::2]:7461&relay=https://r.example/ x86_64-linux - 8 2 kvm,big-parallel -",
            id.to_ascii_uppercase()
        );
        let m = &parse(&line)[0];
        assert_eq!(m.kind(), Some(MachineKind::Peer));
        // The other columns keep their upstream meaning.
        assert_eq!(m.max_jobs, 8);
        assert_eq!(m.speed_factor, 2.0);
        assert!(m.supported_features.contains("kvm"));
        let p = m.peer_address().unwrap().unwrap();
        assert_eq!(p.node_id, id);
        assert_eq!(
            p.addrs,
            [
                "10.0.0.2:7461".parse().unwrap(),
                "[fd00::2]:7461".parse().unwrap()
            ]
        );
        assert_eq!(p.relay.as_deref(), Some("https://r.example/"));
        // Other schemes are not peers; bad peers say why.
        assert!(parse("ssh-ng://host")[0].peer_address().is_none());
        for bad in [
            "ekabuild://abc?addr=1.2.3.4:1",
            &format!("ekabuild://{id}"),
            &format!("ekabuild://{id}?addr=nowhere"),
            &format!("ekabuild://u@{id}?addr=1.2.3.4:1"),
        ] {
            assert!(parse(bad)[0].peer_address().unwrap().is_err(), "{bad}");
        }
        assert_eq!(parse_node_id(&id.to_ascii_uppercase()), Ok(id));
        assert!(parse_node_id("xyz").is_err());
    }

    #[test]
    fn ipv6_authorities() {
        assert_eq!(
            parse("ssh://[::1]:22")[0].store_uri.authority(),
            Some("[::1]:22")
        );
        // Unbracketed (back-compat shim).
        let r = sref("ssh://root@::1");
        assert_eq!(r.authority(), Some("root@[::1]"));
        assert_eq!(r.host(), Some("::1"));
        assert_eq!(
            sref("ssh://fe80::1%eth0").authority(),
            Some("[fe80::1%25eth0]")
        );
        assert!(StoreReference::parse("ssh://host:port").is_err());
    }

    /// `build-remote.sh`'s machines: the inner `remote-store` keeps its own
    /// query, and the features go into the outer `system-features`.
    #[test]
    fn complete_store_reference_as_build_remote_sh() {
        let a = parse(
            "ssh://localhost?remote-store=/t/machine1?system-features=foo%20ca-derivations - - 1 1 foo,ca-derivations ; \
             /t/machine2 - - 1 1 bar ; \
             ssh-ng://localhost?remote-store=/t/machine3?system-features=baz - /k/id 1 1 baz qux AAAA",
        );
        assert_eq!(a.len(), 3);
        assert_eq!(
            a[0].store_uri.params["remote-store"],
            "/t/machine1?system-features=foo ca-derivations"
        );
        let c0 = a[0].complete_store_reference();
        assert_eq!(c0.params["system-features"], "ca-derivations foo");
        assert_eq!(c0.params["max-connections"], "1");
        assert_eq!(c0.params["log-fd"], "4");
        assert!(!c0.params.contains_key("ssh-key"));
        let c1 = a[1].complete_store_reference();
        assert_eq!(c1.render(true), "local:///t/machine2?system-features=bar");
        let c2 = a[2].complete_store_reference();
        assert_eq!(c2.params["system-features"], "baz qux");
        assert_eq!(c2.params["ssh-key"], "/k/id");
        assert_eq!(c2.params["base64-ssh-public-host-key"], "AAAA");
        assert!(!c2.params.contains_key("max-connections"));
        assert_eq!(
            c2.render(true),
            "ssh-ng://localhost?base64-ssh-public-host-key=AAAA&remote-store=/t/machine3?system-features%3Dbaz&ssh-key=/k/id&system-features=baz%20qux"
        );
        // An existing `system-features` param is appended to.
        let m = &parse("ssh://h?system-features=a - - 1 1 b")[0];
        assert_eq!(
            m.complete_store_reference().params["system-features"],
            "a b"
        );
    }

    #[test]
    fn eligibility_predicates() {
        let m = &parse("h x86_64-linux - 1 1 kvm,big benchmark")[0];
        assert!(m.system_supported("x86_64-linux"));
        assert!(m.system_supported("builtin"));
        assert!(!m.system_supported("aarch64-linux"));
        assert!(m.all_supported(["kvm", "benchmark"]));
        assert!(!m.all_supported(["nixos-test"]));
        assert!(!m.mandatory_met(&set(&["kvm"])));
        assert!(m.mandatory_met(&set(&["kvm", "benchmark"])));
    }

    // ---- ekabuild extensions

    #[test]
    fn builder_trust_and_keys_settings() {
        let mut d = DaemonSettings::default();
        assert!(d.builder_trust.is_empty());
        d.set("builder-trust", "a=untrusted ssh-ng://b=verified")
            .unwrap();
        d.set("extra-builder-trust", "c=trusted-unsigned").unwrap();
        assert_eq!(
            d.builder_trust,
            [
                ("a".to_owned(), MachineTrust::Untrusted),
                ("ssh-ng://b".to_owned(), MachineTrust::Verified),
                ("c".to_owned(), MachineTrust::TrustedUnsigned),
            ]
        );
        d.set("builder-trust", "x=trusted").unwrap();
        assert_eq!(d.builder_trust.len(), 1);
        for bad in ["a", "=trusted", "a=", "a=sorta"] {
            let e = d.set("builder-trust", bad).unwrap_err();
            assert!(
                e.to_string()
                    .starts_with("setting 'builder-trust' has invalid value"),
                "{e}"
            );
        }
        d.set("builder-keys", "b=k1:AAAA b=k2:BBBB").unwrap();
        assert_eq!(d.builder_keys.len(), 2);
        for bad in ["b=k1", "b=:AAAA", "b=k1:", "b=k1:not_base64"] {
            assert!(d.set("builder-keys", bad).is_err(), "{bad}");
        }
        // Daemon-wide: a trusted client cannot set them.
        let s = apply_client_options(&d, &opts(&[("builder-trust", "b=trusted-unsigned")]), true);
        assert_eq!(s.settings.builder_trust, d.builder_trust);
        assert_eq!(s.ignored[0].reason, IgnoreReason::NotStoreSetting);
        assert!(MachineTrust::TrustedUnsigned.allows_unsigned());
        assert!(!MachineTrust::Trusted.allows_unsigned());
        assert_eq!(MachineTrust::default(), MachineTrust::Trusted);
    }

    #[test]
    fn policy_selectors() {
        let ms = parse("nix@b1:2222 ; ssh-ng://b2?remote-program=ekabuildd ; /srv/m ; ssh://other");
        let p = BuilderPolicy {
            trust: vec![
                ("b1".into(), MachineTrust::Untrusted),
                ("nix@b1:2222".into(), MachineTrust::Verified),
                ("b1".into(), MachineTrust::Trusted),
                ("ssh-ng://b2".into(), MachineTrust::TrustedUnsigned),
                ("local:///srv/m".into(), MachineTrust::Untrusted),
            ],
            keys: vec![
                ("b2".into(), "host:AAAA".into()),
                (
                    "ssh-ng://b2?remote-program=ekabuildd".into(),
                    "uri1:AAAA".into(),
                ),
                ("ssh-ng://b2".into(), "uri2:AAAA".into()),
                ("b1".into(), "h1:AAAA".into()),
            ],
        };
        // A URI match beats any host match, whatever the order.
        assert_eq!(p.trust_for(&ms[0]), MachineTrust::Verified);
        assert_eq!(p.trust_for(&ms[1]), MachineTrust::TrustedUnsigned);
        assert_eq!(p.trust_for(&ms[2]), MachineTrust::Untrusted);
        assert_eq!(p.trust_for(&ms[3]), MachineTrust::Trusted);
        assert_eq!(p.keys_for(&ms[1]), ["uri1:AAAA", "uri2:AAAA"]);
        assert_eq!(p.keys_for(&ms[0]), ["h1:AAAA"]);
        assert!(p.keys_for(&ms[3]).is_empty());
        // Last of equal matches wins.
        let p = BuilderPolicy {
            trust: vec![
                ("b1".into(), MachineTrust::Untrusted),
                ("b1".into(), MachineTrust::Verified),
            ],
            keys: vec![],
        };
        assert_eq!(p.trust_for(&ms[0]), MachineTrust::Verified);
        // The `/path` form of a local machine selects it too.
        let p = BuilderPolicy {
            trust: vec![("/srv/m".into(), MachineTrust::Untrusted)],
            keys: vec![],
        };
        assert_eq!(p.trust_for(&ms[2]), MachineTrust::Untrusted);
    }

    // ---- D3: client-supplied `builders`

    fn opts(kv: &[(&str, &str)]) -> ClientOptions {
        ClientOptions {
            max_build_jobs: 1,
            overrides: kv
                .iter()
                .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
                .collect(),
            ..ClientOptions::default()
        }
    }

    #[test]
    fn trusted_client_builders_replace_the_daemons() {
        let mut d = DaemonSettings::default();
        d.set("builders", "daemon-a ; daemon-b").unwrap();
        let s = apply_client_options(&d, &opts(&[("builders", "client-x x86_64-linux")]), true);
        assert!(s.ignored.is_empty());
        let ms = parse_config(&sys(), &s.settings.builders).unwrap();
        assert_eq!(ms.len(), 1);
        assert_eq!(ms[0].store_uri.host(), Some("client-x"));
        // `""` means local builds only.
        let s = apply_client_options(&d, &opts(&[("builders", "")]), true);
        assert!(
            parse_config(&sys(), &s.settings.builders)
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn untrusted_client_builders_are_ignored_with_a_warning() {
        let mut d = DaemonSettings::default();
        d.set("builders", "daemon-a").unwrap();
        let s = apply_client_options(&d, &opts(&[("builders", "evil")]), false);
        assert_eq!(s.settings.builders, "daemon-a");
        assert_eq!(s.ignored.len(), 1);
        assert!(s.ignored[0].warn_client());
        assert_eq!(
            s.ignored[0].message(),
            "ignoring the client-specified setting 'builders', because it is a restricted setting and you are not a trusted user"
        );
        // Only `""` (local only) is allowed, as upstream.
        let s = apply_client_options(&d, &opts(&[("builders", "")]), false);
        assert!(s.ignored.is_empty());
        assert_eq!(s.settings.builders, "");
    }

    // ---- reload

    #[test]
    fn cache_reloads_on_file_change_and_invalidate() {
        let dir = tempfile::tempdir().unwrap();
        let f = dir.path().join("machines");
        let builders = format!("@{}", f.display());
        let c = MachinesCache::new();
        let hosts = |l: &LoadedMachines| -> Vec<String> {
            l.machines
                .as_ref()
                .as_ref()
                .unwrap()
                .iter()
                .map(|m| m.store_uri.host().unwrap().to_owned())
                .collect()
        };

        // Missing file: no machines; creating it is noticed.
        let l0 = c.get(&sys(), &builders);
        assert!(hosts(&l0).is_empty());
        assert_eq!(l0.generation, 0);
        std::fs::write(&f, "a\n").unwrap();
        let l1 = c.get(&sys(), &builders);
        assert_eq!(hosts(&l1), ["a"]);
        assert_eq!(l1.generation, 1);

        // Unchanged: the same parse.
        let l1b = c.get(&sys(), &builders);
        assert!(Arc::ptr_eq(&l1.machines, &l1b.machines));

        // Changed contents (size differs, so no mtime granularity issue).
        std::fs::write(&f, "a ; bb\n").unwrap();
        let l2 = c.get(&sys(), &builders);
        assert_eq!(hosts(&l2), ["a", "bb"]);
        assert_eq!(l2.generation, 2);

        // SIGHUP: re-read even if the stamp is unchanged; same machines,
        // same generation.
        c.invalidate();
        let l3 = c.get(&sys(), &builders);
        assert!(!Arc::ptr_eq(&l2.machines, &l3.machines));
        assert_eq!(l3.generation, 2);

        // A nested file is watched too; an invalid file is reported and
        // recovers once fixed.
        let g = dir.path().join("more");
        std::fs::write(&f, format!("a ; @{}\n", g.display())).unwrap();
        assert_eq!(hosts(&c.get(&sys(), &builders)), ["a"]);
        std::fs::write(&g, "c - - nope\n").unwrap();
        assert!(c.get(&sys(), &builders).machines.is_err());
        std::fs::write(&g, "c\n").unwrap();
        assert_eq!(hosts(&c.get(&sys(), &builders)), ["a", "c"]);

        // Removing the file empties the set.
        std::fs::remove_file(&f).unwrap();
        assert!(hosts(&c.get(&sys(), &builders)).is_empty());

        // A different value (a trusted client's) is parsed as given.
        assert_eq!(hosts(&c.get(&sys(), "x ; y")), ["x", "y"]);
    }
}
