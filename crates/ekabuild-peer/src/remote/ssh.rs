//! The transport (`docs/m5-design.md` §2.2): how a connection to a
//! machine is opened, and the command it runs there.
//!
//! - **ssh** (`ssh://`, `ssh-ng://`): `ssh` as a child of the daemon user,
//!   with upstream's arguments (`nix:src/libstore/ssh.cc`,
//!   `SSHMaster::addCommonSSHOpts`/`startCommand`): `-x`, `$NIX_SSHOPTS`,
//!   `-i <key>`, a per-machine `UserKnownHostsFile` holding the machine's
//!   public host key, `-C` for `compress`, `-p <port>`. ekabuild adds
//!   `BatchMode=yes`, `ServerAliveInterval=15`/`ServerAliveCountMax=3`, and
//!   instead of upstream's `-M -N -S <tmp>/ssh.sock` master process,
//!   `ControlMaster=auto` with `ControlPath=<state>/ekabuild/ssh/%C` and
//!   `ControlPersist=60`, so one TCP session per machine serves every
//!   pooled connection and outlives a restart of the pool.
//! - **Fake ssh**: as upstream, an authority of exactly `localhost` runs the
//!   command locally without ssh (`SSHMaster::fakeSSH`); the functional
//!   tests rely on it.
//! - **unix** (`unix://path`, `daemon`): the worker protocol on the socket.
//! - **local stores** (`/path`, `local?root=…`): a child
//!   `ekabuildd --stdio --store <uri>`; ekabuild never opens a second store
//!   in-process (§1.1).
//! - **iroh** (`ekabuild://<node-id>`, `docs/m6-design.md` §2.2): a
//!   stream on the QUIC connection to an ekabuildd peer
//!   ([`crate::iroh::IrohConnector`]); the worker protocol runs on it as on
//!   a socket.
//!
//! The remote command is upstream's exactly: `<remote-program> --stdio
//! [--store <remote-store>]` for `ssh-ng` (`ssh-store.cc`,
//! `SSHStore::openConnection`) and `<remote-program> --serve --write
//! [--store <remote-store>]` for `ssh` (`legacy-ssh-store.cc`,
//! `LegacySSHStore::openConnection`); `remote-program` is split on
//! whitespace (a `Setting<Strings>`), followed for `ssh-ng` and local
//! stores by [`EndpointOptions::remote_options`] as `--option NAME VALUE`
//! (ekabuildd sets the design's `builders ""` and `substitute`; stock
//! `nix-daemon` and ekabuildd both accept `--option`).

use std::collections::VecDeque;
use std::ffi::{OsStr, OsString};
use std::io;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use ekabuild_config::machines::{Machine, MachineKind, StoreVariant};
use ekabuild_sched::executor::EventSink;
use parking_lot::Mutex;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite};
use tokio::process::{Child, Command};

use crate::iroh::{IrohConnector, PeerTarget};

/// A boxed read half of a connection.
pub type BoxRead = Box<dyn AsyncRead + Unpin + Send>;
/// A boxed write half of a connection.
pub type BoxWrite = Box<dyn AsyncWrite + Unpin + Send>;

/// How much of a child's stderr is kept for error messages.
const STDERR_TAIL: usize = 8 << 10;

/// Which protocol a machine speaks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Protocol {
    /// The worker protocol (`ssh-ng://`, `unix://`, local stores).
    Worker,
    /// The serve protocol (`ssh://`).
    Serve,
}

/// The `[user@]host[:port]` of an ssh store.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SshAuthority {
    pub user: Option<String>,
    pub host: String,
    pub port: Option<u16>,
}

impl SshAuthority {
    /// Parse an authority, with upstream's `checkValidAuthority`: no empty
    /// user or host, neither starting with `-`.
    pub fn parse(authority: &str) -> Result<Self, String> {
        let invalid = |why: String| format!("invalid SSH authority: '{authority}': {why}");
        let a = authority.split('/').next().unwrap_or(authority);
        let (user, hostport) = match a.rsplit_once('@') {
            Some((u, h)) => (Some(u.to_owned()), h),
            None => (None, a),
        };
        let (host, port) = if let Some(rest) = hostport.strip_prefix('[') {
            let (h, after) = rest
                .split_once(']')
                .ok_or_else(|| invalid("unterminated '['".into()))?;
            (h.to_owned(), after.strip_prefix(':'))
        } else {
            match hostport.rsplit_once(':') {
                Some((h, p)) => (h.to_owned(), Some(p)),
                None => (hostport.to_owned(), None),
            }
        };
        let port = match port {
            None | Some("") => None,
            Some(p) => Some(
                p.parse::<u16>()
                    .map_err(|_| invalid(format!("invalid port '{p}'")))?,
            ),
        };
        if let Some(u) = &user {
            if u.is_empty() {
                return Err(invalid("user name must not be empty".into()));
            }
            if u.starts_with('-') {
                return Err(invalid(format!("user name '{u}' must not start with '-'")));
            }
        }
        if host.is_empty() {
            return Err(invalid("host name must not be empty".into()));
        }
        if host.starts_with('-') {
            return Err(invalid(format!(
                "host name '{host}' must not start with '-'"
            )));
        }
        Ok(Self { user, host, port })
    }

    /// `user@host`, as passed to `ssh`.
    pub fn destination(&self) -> String {
        match &self.user {
            Some(u) => format!("{u}@{}", self.host),
            None => self.host.clone(),
        }
    }

    /// Upstream's `fakeSSH`: the authority is exactly `localhost`.
    pub fn is_fake(&self) -> bool {
        self.user.is_none() && self.port.is_none() && self.host == "localhost"
    }
}

/// Daemon-wide ssh settings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SshOptions {
    /// The `ssh` program (looked up on `PATH`).
    pub program: PathBuf,
    /// Where control sockets and known-hosts files live
    /// (`<state>/ekabuild/ssh`). Keep it short: a Unix socket path is at
    /// most 107 bytes.
    pub state_dir: PathBuf,
    /// Share one session per machine (`ControlMaster=auto`).
    pub control_master: bool,
    /// `ControlPersist`, seconds.
    pub control_persist: u32,
    /// `ServerAliveInterval`, seconds (0 = off).
    pub server_alive_interval: u32,
    /// `ServerAliveCountMax`.
    pub server_alive_count_max: u32,
    /// `$NIX_SSHOPTS`, already split.
    pub extra_args: Vec<OsString>,
}

impl Default for SshOptions {
    fn default() -> Self {
        Self {
            program: PathBuf::from("ssh"),
            state_dir: std::env::temp_dir().join("ekabuild-ssh"),
            control_master: true,
            control_persist: 60,
            server_alive_interval: 15,
            server_alive_count_max: 3,
            extra_args: Vec::new(),
        }
    }
}

impl SshOptions {
    /// Split `$NIX_SSHOPTS` as upstream's `shellSplitString` does for the
    /// common cases (whitespace, single and double quotes, backslash).
    pub fn split_nix_sshopts(s: &str) -> Vec<OsString> {
        let mut out = Vec::new();
        let mut cur = String::new();
        let mut have = false;
        let mut quote: Option<char> = None;
        let mut chars = s.chars();
        while let Some(c) = chars.next() {
            match (quote, c) {
                (None, c) if c.is_whitespace() => {
                    if have {
                        out.push(OsString::from(std::mem::take(&mut cur)));
                        have = false;
                    }
                }
                (None, '\'' | '"') => {
                    quote = Some(c);
                    have = true;
                }
                (Some(q), c) if c == q => quote = None,
                (Some('\''), c) => cur.push(c),
                (_, '\\') => {
                    if let Some(n) = chars.next() {
                        cur.push(n);
                    }
                    have = true;
                }
                (_, c) => {
                    cur.push(c);
                    have = true;
                }
            }
        }
        if have {
            out.push(OsString::from(cur));
        }
        out
    }
}

/// Settings for building an [`Endpoint`] from a machine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EndpointOptions {
    pub ssh: SshOptions,
    /// The program for local-store machines (`ekabuildd`).
    pub ekabuildd: PathBuf,
    /// The socket of the `daemon` store.
    pub daemon_socket: PathBuf,
    /// `--option name value` pairs appended to `ssh-ng` and local-store
    /// commands (the daemon sets the design's `builders = ""` and
    /// `substitute`). Empty by default: the command is then exactly
    /// upstream's.
    pub remote_options: Vec<(String, String)>,
    /// Extra environment for local children (fake ssh, local stores).
    pub env: Vec<(OsString, OsString)>,
    /// Dials `ekabuild://` machines; without one they are refused.
    pub iroh: Option<IrohConnector>,
}

impl Default for EndpointOptions {
    fn default() -> Self {
        Self {
            ssh: SshOptions::default(),
            ekabuildd: PathBuf::from("ekabuildd"),
            daemon_socket: PathBuf::from("/nix/var/nix/daemon-socket/socket"),
            remote_options: Vec::new(),
            env: Vec::new(),
            iroh: None,
        }
    }
}

/// How a connection is carried.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Transport {
    /// `ssh <authority> … -- <command>`.
    Ssh {
        authority: SshAuthority,
        /// `ssh-key` (column 3).
        key: Option<PathBuf>,
        /// The decoded `base64-ssh-public-host-key` (column 8): a
        /// `known_hosts` key (`<type> <base64>`).
        host_key: Option<String>,
        /// `compress`: `-C`.
        compress: bool,
        options: SshOptions,
    },
    /// The command runs as a local child (fake ssh, local stores).
    Child,
    /// A daemon socket.
    Unix(PathBuf),
    /// A stream to an ekabuildd peer (`ekabuild://`).
    Iroh {
        target: PeerTarget,
        connector: IrohConnector,
    },
}

/// Where and how to open a machine's connections.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Endpoint {
    pub transport: Transport,
    /// The remote command (unused for [`Transport::Unix`]).
    pub command: Vec<OsString>,
    /// Extra environment of the local child (`ssh` or the command).
    pub env: Vec<(OsString, OsString)>,
    pub protocol: Protocol,
}

/// A word the remote shell passes through unchanged.
fn shell_safe(s: &OsStr) -> bool {
    !s.is_empty()
        && s.as_encoded_bytes()
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || b"_-./=:,@+%".contains(b))
}

/// Quote `s` for the remote shell, if needed. Upstream passes words
/// unquoted, which breaks a `remote-store` with `&` or spaces; safe words
/// are sent exactly as upstream sends them.
fn shell_quote(s: &OsStr) -> OsString {
    if shell_safe(s) {
        return s.to_owned();
    }
    let t = s.to_string_lossy().replace('\'', r"'\''");
    OsString::from(format!("'{t}'"))
}

impl Endpoint {
    /// The endpoint of a `builders` machine: transport, remote command and
    /// protocol by [`Machine::kind`]. `None` for unsupported store types.
    pub fn for_machine(m: &Machine, opts: &EndpointOptions) -> Result<Self, String> {
        let kind = m.kind().ok_or_else(|| m.unsupported_warning())?;
        let r = m.complete_store_reference();
        let param = |k: &str| r.params.get(k).map(String::as_str);
        let program = |default: &str| -> Vec<OsString> {
            let p = param("remote-program").unwrap_or(default);
            let words: Vec<OsString> = p.split_whitespace().map(OsString::from).collect();
            if words.is_empty() {
                vec![OsString::from(default)]
            } else {
                words
            }
        };
        let store_args = || -> Vec<OsString> {
            match param("remote-store") {
                Some(s) if !s.is_empty() => vec!["--store".into(), s.into()],
                _ => Vec::new(),
            }
        };
        let options = || -> Vec<OsString> {
            opts.remote_options
                .iter()
                .flat_map(|(k, v)| ["--option".into(), k.into(), v.into()])
                .collect()
        };
        let ssh = |authority: &str| -> Result<Transport, String> {
            let authority = SshAuthority::parse(authority)?;
            if authority.is_fake() {
                return Ok(Transport::Child);
            }
            let host_key = match param("base64-ssh-public-host-key") {
                Some(b) if !b.is_empty() => {
                    let raw = ekabuild_core::signature::base64_decode_lenient(b).map_err(|e| {
                        format!(
                            "{e}: while decoding ssh public host key for host '{}'",
                            authority.host
                        )
                    })?;
                    Some(String::from_utf8_lossy(&raw).trim().to_owned())
                }
                _ => None,
            };
            Ok(Transport::Ssh {
                key: param("ssh-key")
                    .filter(|k| !k.is_empty())
                    .map(PathBuf::from),
                host_key,
                compress: param("compress").is_some_and(|v| v == "true"),
                options: opts.ssh.clone(),
                authority,
            })
        };
        let authority = r.authority().unwrap_or("");
        let (transport, command, protocol) = match kind {
            MachineKind::SshNg => {
                let mut c = program("nix-daemon");
                c.push("--stdio".into());
                c.extend(store_args());
                c.extend(options());
                (ssh(authority)?, c, Protocol::Worker)
            }
            MachineKind::Serve => {
                let mut c = program("nix-store");
                c.extend(["--serve".into(), "--write".into()]);
                c.extend(store_args());
                (ssh(authority)?, c, Protocol::Serve)
            }
            MachineKind::Unix => {
                let socket = match &r.variant {
                    StoreVariant::Specified { authority, .. } if !authority.is_empty() => {
                        PathBuf::from(authority)
                    }
                    _ => opts.daemon_socket.clone(),
                };
                (Transport::Unix(socket), Vec::new(), Protocol::Worker)
            }
            MachineKind::Peer => {
                let addr = m
                    .peer_address()
                    .unwrap_or_else(|| Err("not an 'ekabuild://' machine".into()))?;
                let target = PeerTarget::from_address(&addr)?;
                let connector = opts.iroh.clone().ok_or_else(|| {
                    format!(
                        "cannot build on '{}': peering over iroh is not available here",
                        m.store_uri.render(false)
                    )
                })?;
                (
                    Transport::Iroh { target, connector },
                    Vec::new(),
                    Protocol::Worker,
                )
            }
            MachineKind::Local => {
                // The store as ekabuildd's `--store` reads it: the root
                // path (or `local`) and the machine's own parameters, with
                // its features as `system-features`, as upstream's hook
                // opens it (`completeStoreReference`).
                let mut store = match &m.store_uri.variant {
                    StoreVariant::Specified { authority, .. } if !authority.is_empty() => {
                        authority.clone()
                    }
                    _ => "local".to_owned(),
                };
                let q: Vec<String> = r.params.iter().map(|(k, v)| format!("{k}={v}")).collect();
                if !q.is_empty() {
                    store.push('?');
                    store.push_str(&q.join("&"));
                }
                let mut c = vec![
                    opts.ekabuildd.clone().into_os_string(),
                    "--stdio".into(),
                    "--store".into(),
                    store.into(),
                ];
                c.extend(options());
                (Transport::Child, c, Protocol::Worker)
            }
        };
        Ok(Self {
            transport,
            command,
            env: opts.env.clone(),
            protocol,
        })
    }

    /// The program and arguments of the local child (`ssh …` or the
    /// command itself); `None` for sockets. Writes the known-hosts file.
    pub fn child_argv(&self) -> io::Result<Option<(PathBuf, Vec<OsString>)>> {
        match &self.transport {
            Transport::Unix(_) | Transport::Iroh { .. } => Ok(None),
            Transport::Child => {
                let (p, args) = self
                    .command
                    .split_first()
                    .ok_or_else(|| io::Error::other("empty remote command"))?;
                Ok(Some((PathBuf::from(p), args.to_vec())))
            }
            Transport::Ssh {
                authority,
                key,
                host_key,
                compress,
                options,
            } => {
                let mut a: Vec<OsString> = vec![authority.destination().into(), "-x".into()];
                a.extend(options.extra_args.iter().cloned());
                if let Some(k) = key {
                    a.push("-i".into());
                    a.push(k.clone().into_os_string());
                }
                if let Some(hk) = host_key {
                    let f = known_hosts_file(&options.state_dir, authority, hk)?;
                    let mut o = OsString::from("-oUserKnownHostsFile=");
                    o.push(f);
                    a.push(o);
                    a.push("-oStrictHostKeyChecking=yes".into());
                }
                if *compress {
                    a.push("-C".into());
                }
                if let Some(p) = authority.port {
                    a.push(format!("-p{p}").into());
                }
                a.push("-oBatchMode=yes".into());
                if options.server_alive_interval > 0 {
                    a.push(
                        format!("-oServerAliveInterval={}", options.server_alive_interval).into(),
                    );
                    a.push(
                        format!("-oServerAliveCountMax={}", options.server_alive_count_max).into(),
                    );
                }
                if options.control_master {
                    std::fs::create_dir_all(&options.state_dir)?;
                    a.push("-oControlMaster=auto".into());
                    let mut cp = OsString::from("-oControlPath=");
                    cp.push(options.state_dir.join("%C"));
                    a.push(cp);
                    a.push(format!("-oControlPersist={}", options.control_persist).into());
                }
                a.push("--".into());
                a.extend(self.command.iter().map(|w| shell_quote(w)));
                Ok(Some((options.program.clone(), a)))
            }
        }
    }

    /// Open one connection.
    pub(crate) async fn open(&self) -> io::Result<Link> {
        let stderr = Arc::new(StderrTail::default());
        let Some((program, args)) = self.child_argv()? else {
            if let Transport::Iroh { target, connector } = &self.transport {
                let (send, recv, conn) = connector.open(target).await?;
                return Ok(Link {
                    r: Box::new(recv),
                    w: Box::new(send),
                    guard: LinkGuard {
                        child: None,
                        peer: Some(conn),
                        stderr,
                    },
                });
            }
            let Transport::Unix(socket) = &self.transport else {
                return Err(io::Error::other("no socket"));
            };
            let s = tokio::net::UnixStream::connect(socket).await.map_err(|e| {
                io::Error::new(
                    e.kind(),
                    format!("cannot connect to socket at '{}': {e}", socket.display()),
                )
            })?;
            let (r, w) = s.into_split();
            return Ok(Link {
                r: Box::new(r),
                w: Box::new(w),
                guard: LinkGuard {
                    child: None,
                    peer: None,
                    stderr,
                },
            });
        };
        let mut cmd = Command::new(&program);
        cmd.args(&args)
            .envs(self.env.iter().map(|(k, v)| (k, v)))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(false);
        let mut child = cmd.spawn().map_err(|e| {
            io::Error::new(e.kind(), format!("cannot run '{}': {e}", program.display()))
        })?;
        let (Some(out), Some(inp), Some(err)) =
            (child.stdout.take(), child.stdin.take(), child.stderr.take())
        else {
            return Err(io::Error::other("child without pipes"));
        };
        let tail = Arc::clone(&stderr);
        tokio::spawn(async move { tail.pump(err).await });
        Ok(Link {
            r: Box::new(out),
            w: Box::new(inp),
            guard: LinkGuard {
                child: Some(child),
                peer: None,
                stderr,
            },
        })
    }
}

/// Write `<state>/known-hosts-<host>[-<port>]` with the machine's key, as
/// upstream's `host-key` file (with `[host]:port` for other ports).
fn known_hosts_file(state: &Path, a: &SshAuthority, key: &str) -> io::Result<PathBuf> {
    std::fs::create_dir_all(state)?;
    let safe: String = a
        .host
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '.' || c == '-' {
                c
            } else {
                '_'
            }
        })
        .collect();
    let (name, pattern) = match a.port {
        Some(p) if p != 22 => (
            format!("known-hosts-{safe}-{p}"),
            format!("[{}]:{p}", a.host),
        ),
        _ => (format!("known-hosts-{safe}"), a.host.clone()),
    };
    let f = state.join(name);
    let content = format!("{pattern} {key}\n");
    if std::fs::read_to_string(&f).ok().as_deref() != Some(content.as_str()) {
        let tmp = f.with_extension("tmp");
        std::fs::write(&tmp, &content)?;
        std::fs::rename(&tmp, &f)?;
    }
    Ok(f)
}

/// An open connection: its stream halves and what keeps the child alive.
pub(crate) struct Link {
    pub(crate) r: BoxRead,
    pub(crate) w: BoxWrite,
    pub(crate) guard: LinkGuard,
}

/// The local child of a connection (if any) and its stderr. Dropping it
/// lets the child exit on end of input, and kills it after 10 s.
pub(crate) struct LinkGuard {
    child: Option<Child>,
    /// The QUIC connection of an iroh stream (shared by the machine's
    /// streams; closed when the last holder drops it).
    peer: Option<::iroh::endpoint::Connection>,
    pub(crate) stderr: Arc<StderrTail>,
}

impl std::fmt::Debug for LinkGuard {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LinkGuard")
            .field("pid", &self.child.as_ref().and_then(Child::id))
            .finish()
    }
}

impl LinkGuard {
    /// Whether the child has exited (or the peer connection closed).
    pub(crate) fn exited(&mut self) -> bool {
        if self
            .peer
            .as_ref()
            .is_some_and(|c| c.close_reason().is_some())
        {
            return true;
        }
        self.child
            .as_mut()
            .is_some_and(|c| !matches!(c.try_wait(), Ok(None)))
    }

    /// The child's pid.
    pub(crate) fn pid(&self) -> Option<u32> {
        self.child.as_ref().and_then(Child::id)
    }

    /// After a failed handshake: give the child a second to exit, so its
    /// stderr (ssh's or the program's message) is complete.
    pub(crate) async fn settle(&mut self) {
        if let Some(c) = self.child.as_mut() {
            let _ = tokio::time::timeout(Duration::from_secs(1), c.wait()).await;
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }
}

impl Drop for LinkGuard {
    fn drop(&mut self) {
        let Some(mut child) = self.child.take() else {
            return;
        };
        match tokio::runtime::Handle::try_current() {
            Ok(h) => {
                h.spawn(async move {
                    if tokio::time::timeout(Duration::from_secs(10), child.wait())
                        .await
                        .is_err()
                    {
                        let _ = child.start_kill();
                        let _ = child.wait().await;
                    }
                });
            }
            Err(_) => {
                let _ = child.start_kill();
            }
        }
    }
}

/// A child's stderr: the last [`STDERR_TAIL`] bytes for error messages
/// (the serve protocol has no error channel), and while a `ssh://` build
/// runs, its log (`log-fd`, `legacy-ssh-store.hh`).
#[derive(Debug, Default)]
pub(crate) struct StderrTail {
    tail: Mutex<VecDeque<u8>>,
    forward: Mutex<Option<EventSink>>,
}

impl StderrTail {
    async fn pump<R: AsyncRead + Unpin>(&self, mut r: R) {
        let mut buf = vec![0u8; 8192];
        loop {
            match r.read(&mut buf).await {
                Ok(0) | Err(_) => return,
                Ok(n) => {
                    let chunk = &buf[..n];
                    if let Some(ev) = &*self.forward.lock() {
                        ev.log(Bytes::copy_from_slice(chunk));
                    }
                    let mut t = self.tail.lock();
                    t.extend(chunk);
                    while t.len() > STDERR_TAIL {
                        t.pop_front();
                    }
                }
            }
        }
    }

    /// Forward stderr to `events` (or stop).
    pub(crate) fn forward(&self, events: Option<EventSink>) {
        *self.forward.lock() = events;
    }

    /// The last lines, trimmed.
    pub(crate) fn text(&self) -> String {
        let t = self.tail.lock();
        let v: Vec<u8> = t.iter().copied().collect();
        String::from_utf8_lossy(&v).trim().to_owned()
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use std::collections::BTreeSet;

    use super::*;

    fn machine(line: &str) -> Machine {
        let ms = ekabuild_config::machines::parse_config(
            &BTreeSet::from(["x86_64-linux".to_owned()]),
            line,
        )
        .unwrap();
        ms.into_iter().next().unwrap()
    }

    fn argv(e: &Endpoint) -> Vec<String> {
        let (p, a) = e.child_argv().unwrap().unwrap();
        std::iter::once(p.into_os_string())
            .chain(a)
            .map(|s| s.to_string_lossy().into_owned())
            .collect()
    }

    #[test]
    fn authority() {
        let a = SshAuthority::parse("alice@host.example:2222").unwrap();
        assert_eq!(a.destination(), "alice@host.example");
        assert_eq!(a.port, Some(2222));
        assert!(!a.is_fake());
        assert!(SshAuthority::parse("localhost").unwrap().is_fake());
        assert!(!SshAuthority::parse("me@localhost").unwrap().is_fake());
        let v6 = SshAuthority::parse("[::1]:22").unwrap();
        assert_eq!((v6.host.as_str(), v6.port), ("::1", Some(22)));
        assert!(SshAuthority::parse("-oProxyCommand=x").is_err());
        assert!(SshAuthority::parse("@host").is_err());
        assert!(SshAuthority::parse("-u@host").is_err());
    }

    #[test]
    fn upstream_commands() {
        let tmp = tempfile::tempdir().unwrap();
        let opts = EndpointOptions {
            ssh: SshOptions {
                state_dir: tmp.path().to_owned(),
                ..SshOptions::default()
            },
            ..EndpointOptions::default()
        };
        // ssh-ng: `nix-daemon --stdio [--store …]`.
        let key = "c3NoLWVkMjU1MTkgQUFBQUMzTnphQzFsWkRJMU5URTVBQUFBSUhlbGxv";
        let e = Endpoint::for_machine(
            &machine(&format!(
                "ssh-ng://bob@b1:2200?remote-store=/root&remote-program=/opt/nix-daemon%20-v x86_64-linux /k 2 1 - - {key}"
            )),
            &opts,
        )
        .unwrap();
        assert_eq!(e.protocol, Protocol::Worker);
        let a = argv(&e);
        let kh = tmp.path().join("known-hosts-b1-2200");
        assert_eq!(
            a,
            [
                "ssh",
                "bob@b1",
                "-x",
                "-i",
                "/k",
                &format!("-oUserKnownHostsFile={}", kh.display()),
                "-oStrictHostKeyChecking=yes",
                "-p2200",
                "-oBatchMode=yes",
                "-oServerAliveInterval=15",
                "-oServerAliveCountMax=3",
                "-oControlMaster=auto",
                &format!("-oControlPath={}/%C", tmp.path().display()),
                "-oControlPersist=60",
                "--",
                "/opt/nix-daemon",
                "-v",
                "--stdio",
                "--store",
                "/root",
            ]
        );
        assert_eq!(
            std::fs::read_to_string(kh).unwrap(),
            "[b1]:2200 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIHello\n"
        );
        // ssh (and schemeless): `nix-store --serve --write`.
        let e = Endpoint::for_machine(&machine("b2"), &opts).unwrap();
        assert_eq!(e.protocol, Protocol::Serve);
        let a = argv(&e);
        assert_eq!(a[1], "b2");
        assert_eq!(a[a.len() - 3..], ["nix-store", "--serve", "--write"]);
        // Fake ssh: `localhost` runs the command locally.
        let e = Endpoint::for_machine(
            &machine("ssh-ng://localhost?remote-store=local%3Froot%3D/r%26x%3Dy"),
            &opts,
        )
        .unwrap();
        assert_eq!(e.transport, Transport::Child);
        assert_eq!(
            argv(&e),
            ["nix-daemon", "--stdio", "--store", "local?root=/r&x=y"]
        );
        // Over ssh, words the remote shell would split are quoted.
        let e = Endpoint::for_machine(
            &machine("ssh-ng://h?remote-store=local%3Froot%3D/r%26x%3Dy"),
            &opts,
        )
        .unwrap();
        assert_eq!(argv(&e).last().unwrap(), "'local?root=/r&x=y'");
        // Sockets and local stores.
        let e = Endpoint::for_machine(&machine("unix:///run/d.sock"), &opts).unwrap();
        assert_eq!(e.transport, Transport::Unix("/run/d.sock".into()));
        let e = Endpoint::for_machine(&machine("daemon"), &opts).unwrap();
        assert_eq!(
            e.transport,
            Transport::Unix("/nix/var/nix/daemon-socket/socket".into())
        );
        let e = Endpoint::for_machine(&machine("/srv/b?a=b"), &opts).unwrap();
        assert_eq!(
            argv(&e),
            [
                "ekabuildd",
                "--stdio",
                "--store",
                "/srv/b?a=b&system-features="
            ]
        );
        let e = Endpoint::for_machine(&machine("/srv/b - - 1 1 bar,baz qux"), &opts).unwrap();
        assert_eq!(
            argv(&e),
            [
                "ekabuildd",
                "--stdio",
                "--store",
                "/srv/b?system-features=bar baz qux"
            ]
        );
        assert!(Endpoint::for_machine(&machine("http://cache"), &opts).is_err());
    }

    #[test]
    fn nix_sshopts() {
        assert_eq!(
            SshOptions::split_nix_sshopts(r#"-o "A B" -p 22 'x y'\ z"#),
            ["-o", "A B", "-p", "22", "x y z"].map(OsString::from)
        );
    }
}
