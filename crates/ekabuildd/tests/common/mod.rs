//! The test harness: spawn `ekabuildd` on a temporary socket with
//! temporary `NIX_*` directories and drive it with ekabuild-wire's own
//! encoders.
//!
//! Never touches `/nix/var/nix` or `/nix/store`: every directory is under a
//! temp dir, and the store is opened `--coexistence isolated`.

#![allow(clippy::unwrap_used, clippy::expect_used, dead_code, unreachable_pub)]

use std::collections::BTreeSet;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use ekabuild_core::{Hash, HashAlgo, StoreDir, StorePath, UnkeyedValidPathInfo, ValidPathInfo};
use ekabuild_nar::NarWriter;
use ekabuild_wire::aio::{self, ReadLimits, shapes};
use ekabuild_wire::daemon::{
    AddToStoreNarRequest, ClientSettings, OpError, Request, Response, StderrMessage,
};
use ekabuild_wire::primitives::write_u64;
use ekabuild_wire::worker::{Op, TrustedFlag, WORKER_MAGIC_1, WORKER_MAGIC_2};
use ekabuild_wire::{VersionNumber, WireContext, WireDecode, WorkerVersion};
use tokio::io::{AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixStream;
use tokio::net::unix::{OwnedReadHalf, OwnedWriteHalf};

/// A free UDP port on loopback for a daemon's `peer-listen`.
///
/// Not an ephemeral one: a port the kernel just handed out (`bind` to port
/// 0) and released is free for the next ephemeral bind of any process
/// until the daemon binds it, and iroh endpoints (other tests' daemons and
/// dial-only connectors) bind several each, so under parallel tests the
/// daemon could find it taken, or a peer dial reach another test's
/// endpoint. Ports are picked below the kernel's ephemeral range
/// (`ip_local_port_range`), and reserved across concurrent test processes
/// by a lock on `$TMPDIR/ekabuild-test-ports/<port>`, held until this
/// process exits (two processes did pick the same port without it).
pub fn free_udp_port() -> u16 {
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicU32, Ordering};
    static NEXT: AtomicU32 = AtomicU32::new(0);
    static HELD: Mutex<Vec<std::fs::File>> = Mutex::new(Vec::new());
    let low: u32 = std::fs::read_to_string("/proc/sys/net/ipv4/ip_local_port_range")
        .ok()
        .and_then(|s| s.split_whitespace().next()?.parse().ok())
        .unwrap_or(32768);
    let (base, span) = (10_000u32, low.saturating_sub(10_000).max(1));
    let locks = std::env::temp_dir().join("ekabuild-test-ports");
    std::fs::create_dir_all(&locks).unwrap();
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .subsec_nanos();
    let seed = std::process::id()
        .wrapping_mul(2_654_435_761)
        .wrapping_add(nanos);
    for _ in 0..1000 {
        let n = NEXT.fetch_add(1, Ordering::Relaxed);
        let port = base + seed.wrapping_add(n.wrapping_mul(7919)) % span;
        let port = u16::try_from(port).unwrap();
        let Ok(f) = std::fs::File::create(locks.join(port.to_string())) else {
            continue;
        };
        if f.try_lock().is_err() {
            continue;
        }
        if std::net::UdpSocket::bind(("127.0.0.1", port)).is_ok() {
            HELD.lock().unwrap().push(f);
            return port;
        }
    }
    panic!("no free UDP port below {low}");
}

/// A running daemon with its private directories.
pub struct Daemon {
    pub child: Child,
    pub dir: ekabuild_store::testutil::TestDir,
    pub socket: PathBuf,
    pub store_dir: StoreDir,
}

impl Daemon {
    pub fn start(flags: &[&str], conf: &str) -> Self {
        Self::start_env(flags, conf, &[])
    }

    /// [`start`](Self::start) with extra environment variables.
    pub fn start_env(flags: &[&str], conf: &str, env: &[(&str, &std::ffi::OsStr)]) -> Self {
        let dir = ekabuild_store::testutil::TestDir::new().unwrap();
        let root = dir.path().canonicalize().unwrap();
        for d in ["store", "var/nix", "var/log/nix/drvs", "etc"] {
            std::fs::create_dir_all(root.join(d)).unwrap();
        }
        // No network: no substituters unless the test configures some.
        std::fs::write(root.join("etc/nix.conf"), format!("substituters =\n{conf}")).unwrap();
        let socket = root.join("socket");
        let child = Self::spawn(&root, &socket, flags, env);
        let store_dir = StoreDir::new(root.join("store").to_str().unwrap());
        Self {
            child,
            dir,
            socket,
            store_dir,
        }
    }

    /// Stops the daemon (`SIGTERM`) and starts it again on the same
    /// directories and configuration, with `flags`.
    pub fn restart(&mut self, flags: &[&str]) {
        self.stop();
        let _ = std::fs::remove_file(&self.socket);
        self.child = Self::spawn(&self.root(), &self.socket, flags, &[]);
    }

    fn stop(&mut self) {
        let pid = rustix::process::Pid::from_raw(i32::try_from(self.child.id()).unwrap()).unwrap();
        let _ = rustix::process::kill_process(pid, rustix::process::Signal::TERM);
        let t0 = Instant::now();
        loop {
            if self.child.try_wait().unwrap().is_some() {
                break;
            }
            if t0.elapsed() > Duration::from_secs(10) {
                let _ = self.child.kill();
                let _ = self.child.wait();
                panic!("daemon did not exit on SIGTERM");
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    fn spawn(
        root: &Path,
        socket: &Path,
        flags: &[&str],
        env: &[(&str, &std::ffi::OsStr)],
    ) -> Child {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_ekabuildd"));
        cmd.args(["--coexistence", "isolated"])
            .args(flags)
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("HOME", root)
            .env("NIX_STORE_DIR", root.join("store"))
            .env("NIX_STATE_DIR", root.join("var/nix"))
            .env("NIX_LOG_DIR", root.join("var/log/nix"))
            .env("NIX_CONF_DIR", root.join("etc"))
            .env("NIX_USER_CONF_FILES", "")
            .env("NIX_DAEMON_SOCKET_PATH", socket)
            .envs(env.iter().copied())
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::inherit());
        let mut child = cmd.spawn().unwrap();
        let t0 = Instant::now();
        while !socket.exists() {
            if let Some(st) = child.try_wait().unwrap() {
                panic!("daemon exited: {st}");
            }
            assert!(t0.elapsed() < Duration::from_secs(30), "no socket");
            std::thread::sleep(Duration::from_millis(20));
        }
        child
    }

    /// Kill the daemon with `SIGKILL` (a crash) and start it again on the
    /// same store and state, with `flags`.
    pub fn crash_and_restart(&mut self, flags: &[&str]) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let root = self.root();
        let _ = std::fs::remove_file(&self.socket);
        self.child = Self::spawn(&root, &self.socket, flags, &[]);
    }

    pub fn root(&self) -> PathBuf {
        self.dir.path().canonicalize().unwrap()
    }

    pub async fn connect(&self) -> Client {
        self.connect_with(&WorkerVersion::latest()).await
    }

    pub async fn connect_with(&self, v: &WorkerVersion) -> Client {
        Client::handshake(&self.socket, v, self.store_dir.clone()).await
    }
}

impl Drop for Daemon {
    fn drop(&mut self) {
        self.stop();
    }
}

/// A worker-protocol client over a socket connection (or, with
/// [`Client::handshake_over`], any stream: an iroh peer stream).
pub struct Client<R = OwnedReadHalf, W = OwnedWriteHalf> {
    pub r: BufReader<R>,
    pub w: W,
    pub version: WorkerVersion,
    pub ctx: WireContext,
    pub trusted: Option<TrustedFlag>,
}

pub type Outcome = Result<Response, OpError>;

impl Client {
    pub async fn handshake(socket: &Path, local: &WorkerVersion, store_dir: StoreDir) -> Self {
        let (r, w) = UnixStream::connect(socket).await.unwrap().into_split();
        Self::handshake_over(r, w, local, store_dir).await
    }
}

impl<R, W> Client<R, W>
where
    R: tokio::io::AsyncRead + Unpin,
    W: tokio::io::AsyncWrite + Unpin,
{
    pub async fn handshake_over(
        r: R,
        mut w: W,
        local: &WorkerVersion,
        store_dir: StoreDir,
    ) -> Self {
        let mut r = BufReader::new(r);
        let mut out = Vec::new();
        write_u64(&mut out, WORKER_MAGIC_1).unwrap();
        write_u64(&mut out, local.number.to_wire()).unwrap();
        w.write_all(&out).await.unwrap();
        assert_eq!(aio::read_u64(&mut r).await.unwrap(), WORKER_MAGIC_2);
        let daemon = VersionNumber::from_wire(aio::read_u64(&mut r).await.unwrap());
        let number = daemon.min(local.number);
        let mut features = BTreeSet::new();
        if number >= VersionNumber::new(1, 38) {
            let mut out = Vec::new();
            ekabuild_wire::primitives::write_strings(
                &mut out,
                local.features.iter().map(String::as_str),
            )
            .unwrap();
            w.write_all(&out).await.unwrap();
            let theirs: BTreeSet<String> = aio::read_value(
                &mut r,
                &WireContext::common(),
                &shapes::STRS,
                ReadLimits::default(),
            )
            .await
            .unwrap();
            features = theirs.intersection(&local.features).cloned().collect();
        }
        let version = WorkerVersion { number, features };
        let ctx = WireContext::worker(version.clone()).with_store_dir(store_dir);
        let mut out = Vec::new();
        write_u64(&mut out, 0).unwrap();
        write_u64(&mut out, 0).unwrap();
        w.write_all(&out).await.unwrap();
        let mut trusted = None;
        if version.at_least(1, 33) {
            assert_eq!(aio::read_string(&mut r, 1024).await.unwrap(), "2.37.0");
        }
        if version.at_least(1, 35) {
            let n = aio::read_u64(&mut r).await.unwrap();
            trusted = Option::<TrustedFlag>::decode(&ctx, &mut &n.to_le_bytes()[..]).unwrap();
        }
        let mut c = Self {
            r,
            w,
            version,
            ctx,
            trusted,
        };
        let (_, err) = c.messages().await;
        assert!(err.is_none());
        c
    }

    pub async fn messages(&mut self) -> (Vec<StderrMessage>, Option<OpError>) {
        let mut msgs = Vec::new();
        loop {
            match StderrMessage::read(&mut self.r, &self.version, 1 << 20)
                .await
                .unwrap()
            {
                StderrMessage::Last => return (msgs, None),
                StderrMessage::Error(e) => return (msgs, Some(e)),
                m => msgs.push(m),
            }
        }
    }

    pub async fn send(&mut self, req: &Request) {
        let mut out = Vec::new();
        req.write(&self.ctx, &mut out).unwrap();
        self.w.write_all(&out).await.unwrap();
    }

    pub async fn finish(&mut self, op: Op) -> Outcome {
        match self.messages().await.1 {
            Some(e) => Err(e),
            None => Ok(
                Response::read(op, &self.ctx, &mut self.r, ReadLimits::default())
                    .await
                    .unwrap(),
            ),
        }
    }

    /// [`call`](Self::call), also returning the `STDERR_NEXT` lines.
    pub async fn call_logged(&mut self, req: &Request) -> (String, Outcome) {
        self.send(req).await;
        let (msgs, err) = self.messages().await;
        let log: String = msgs
            .into_iter()
            .filter_map(|m| match m {
                StderrMessage::Next(s) => Some(s),
                _ => None,
            })
            .collect();
        let out = match err {
            Some(e) => Err(e),
            None => Ok(
                Response::read(req.op(), &self.ctx, &mut self.r, ReadLimits::default())
                    .await
                    .unwrap(),
            ),
        };
        (log, out)
    }

    pub async fn call(&mut self, req: &Request) -> Outcome {
        self.send(req).await;
        self.finish(req.op()).await
    }

    pub async fn call_framed(&mut self, req: &Request, data: &[u8]) -> Outcome {
        self.send(req).await;
        aio::write_framed(&mut self.w, data, 4096).await.unwrap();
        self.finish(req.op()).await
    }

    pub async fn is_valid(&mut self, p: &StorePath) -> bool {
        match self.call(&Request::IsValidPath(p.clone())).await.unwrap() {
            Response::Bool(b) => b,
            r => panic!("{r:?}"),
        }
    }

    pub async fn nar_from_path(&mut self, p: &StorePath) -> Vec<u8> {
        self.send(&Request::NarFromPath(p.clone())).await;
        let (_, err) = self.messages().await;
        assert!(err.is_none(), "{err:?}");
        aio::read_raw_nar(&mut self.r, 1 << 30).await.unwrap()
    }

    pub async fn expect_closed(&mut self) {
        let mut rest = Vec::new();
        let _ = self.r.read_to_end(&mut rest).await;
    }
}

pub fn file_nar(contents: &[u8], executable: bool) -> Vec<u8> {
    let mut w = NarWriter::new(Vec::new()).unwrap();
    w.file(executable, contents.len() as u64).unwrap();
    w.write_all(contents).unwrap();
    w.finish().unwrap()
}

pub fn dir_nar() -> Vec<u8> {
    let mut w = NarWriter::new(Vec::new()).unwrap();
    w.directory().unwrap();
    w.entry(b"bin").unwrap();
    w.directory().unwrap();
    w.entry(b"hello").unwrap();
    w.file(true, 5).unwrap();
    w.write_all(b"#!sh\n").unwrap();
    w.end_directory().unwrap();
    w.entry(b"link").unwrap();
    w.symlink(b"bin/hello").unwrap();
    w.end_directory().unwrap();
    w.finish().unwrap()
}

pub fn info_for(path: StorePath, nar: &[u8]) -> ValidPathInfo {
    let mut i = UnkeyedValidPathInfo::new(Hash::compute(HashAlgo::Sha256, nar));
    i.nar_size = nar.len() as u64;
    ValidPathInfo { path, info: i }
}

pub fn input_addressed(name: &str) -> StorePath {
    StorePath::from_base_name(&format!("0123456789abcdfghijklmnpqrsvwxyz-{name}")).unwrap()
}

/// `AddToStoreNar` as `nix copy --no-check-sigs` sends it (honoured for
/// trusted clients only).
pub fn nar_req(info: ValidPathInfo) -> Request {
    Request::AddToStoreNar(AddToStoreNarRequest {
        info,
        repair: false,
        dont_check_sigs: true,
    })
}

/// `SetOptions` with these overrides (substitution on, verbosity `info`
/// as the nix CLI's default).
pub fn set_options(overrides: &[(&str, &str)]) -> Request {
    Request::SetOptions(ClientSettings {
        use_substitutes: true,
        max_build_jobs: 1,
        verbosity: ekabuild_wire::daemon::Verbosity::Info,
        overrides: overrides
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect(),
        ..ClientSettings::default()
    })
}

/// Overwrites every record of every CAS pack (keeping the pack headers
/// and sizes), so that no path can be repaired from the CAS.
#[allow(dead_code)]
pub fn corrupt_cas_packs(d: &Daemon) {
    fn walk(dir: &std::path::Path, out: &mut Vec<PathBuf>) {
        for e in std::fs::read_dir(dir).into_iter().flatten().flatten() {
            let p = e.path();
            if p.is_dir() {
                walk(&p, out);
            } else if p.parent().is_some_and(|d| d.ends_with("packs")) {
                out.push(p);
            }
        }
    }
    let mut packs = Vec::new();
    walk(&d.root().join("var/nix/ekabuild"), &mut packs);
    assert!(!packs.is_empty(), "no CAS packs");
    for p in packs {
        let len = std::fs::metadata(&p).unwrap().len();
        let header = ekabuild_store::objects::PACK_HEADER_LEN.min(len);
        let mut f = std::fs::OpenOptions::new().write(true).open(&p).unwrap();
        use std::io::{Seek as _, SeekFrom, Write as _};
        f.seek(SeekFrom::Start(header)).unwrap();
        f.write_all(&vec![0xa5; usize::try_from(len - header).unwrap()])
            .unwrap();
    }
}

/// Replaces the contents of the store file `<store>/<p>[/rel]` by
/// `bytes`, keeping its mode (the parent directory is made writable for
/// the moment).
#[allow(dead_code)]
pub fn corrupt_file(d: &Daemon, p: &StorePath, rel: &str, bytes: &[u8]) {
    use std::os::unix::fs::PermissionsExt;
    let mut f = d.root().join("store").join(p.base_name());
    if !rel.is_empty() {
        f = f.join(rel);
    }
    let mode = std::fs::metadata(&f).unwrap().permissions().mode();
    std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o644)).unwrap();
    std::fs::write(&f, bytes).unwrap();
    std::fs::set_permissions(&f, std::fs::Permissions::from_mode(mode)).unwrap();
}
