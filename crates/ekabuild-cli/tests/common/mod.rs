//! Test harness: a temporary ekabuildd (as `crates/ekabuildd/tests/common`
//! does), a worker-protocol client to seed it, the `ekabuild` binary, and
//! fixtures.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    dead_code,
    unreachable_pub,
    missing_debug_implementations
)]

use std::io::{BufRead, Write};
use std::os::unix::net::UnixStream as StdUnixStream;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::OnceLock;
use std::time::{Duration, Instant};

use ekabuild_core::{Hash, HashAlgo, StoreDir, StorePath, UnkeyedValidPathInfo, ValidPathInfo};
use ekabuild_nar::NarWriter;
use ekabuild_store::testutil::{KillOnDrop, TestDir};
use ekabuild_wire::aio::{self, ReadLimits};
use ekabuild_wire::daemon::{
    AddToStoreNarRequest, ClientSettings, Request, Response, StderrMessage,
};
use ekabuild_wire::worker::{client_handshake, client_post_handshake};
use ekabuild_wire::{WireContext, WorkerVersion};
use ekacas::SecretKey;
use tokio::io::{AsyncWriteExt, BufReader};
use tokio::net::UnixStream;
use tokio::net::unix::{OwnedReadHalf, OwnedWriteHalf};

/// The `ekabuildd` binary: `$EKABUILDD` if set, else the one next to this
/// package's `ekabuild` binary in the target directory. `cargo test
/// --workspace` builds it; under `cargo test -p ekabuild-cli` it is built
/// here once if missing (an existing one is used as it is: rebuild it
/// after changing the daemon).
pub fn ekabuildd() -> PathBuf {
    static BIN: OnceLock<PathBuf> = OnceLock::new();
    BIN.get_or_init(|| {
        if let Some(p) = std::env::var_os("EKABUILDD").filter(|v| !v.is_empty()) {
            return PathBuf::from(p);
        }
        let cli = Path::new(env!("CARGO_BIN_EXE_ekabuild"));
        let bin = cli.with_file_name("ekabuildd");
        if !bin.exists() {
            build_daemon(cli);
        }
        assert!(
            bin.exists(),
            "{} is missing: run `cargo build -p ekabuildd` or set EKABUILDD",
            bin.display()
        );
        bin
    })
    .clone()
}

/// `cargo build -p ekabuildd` into the target directory and profile that
/// `cli` (`<target-dir>/[<triple>/]<profile-dir>/ekabuild`) was built in.
fn build_daemon(cli: &Path) {
    let profile_dir = cli.parent().unwrap();
    let profile = match profile_dir.file_name().and_then(|n| n.to_str()) {
        Some("debug") | None => "dev",
        Some(p) => p,
    };
    let mut target_dir = profile_dir.parent().unwrap();
    let cargo = std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
    let mut cmd = Command::new(cargo);
    cmd.args([
        "build",
        "--offline",
        "-p",
        "ekabuildd",
        "--bin",
        "ekabuildd",
    ])
    .args(["--profile", profile])
    .current_dir(env!("CARGO_MANIFEST_DIR"));
    // A cross build puts its artifacts under `<target-dir>/<triple>/`.
    if !target_dir.join("CACHEDIR.TAG").exists()
        && let (Some(parent), Some(triple)) = (target_dir.parent(), target_dir.file_name())
    {
        cmd.arg("--target").arg(triple);
        target_dir = parent;
    }
    cmd.arg("--target-dir").arg(target_dir);
    let status = cmd.status().expect("running cargo");
    assert!(status.success(), "cargo build -p ekabuildd failed");
}

/// A temporary ekabuildd on an isolated store. Its directory is removed
/// (read-only store trees included) and the process killed on drop.
pub struct Daemon {
    pub child: KillOnDrop,
    pub socket: PathBuf,
    pub store_dir: StoreDir,
    /// `http://127.0.0.1:<port>` when started with `cas-serve-listen`.
    pub cache_url: Option<String>,
    conf: String,
    relocated: bool,
    pub dir: TestDir,
}

impl Daemon {
    pub fn start(conf: &str) -> Self {
        Self::start_with(None, conf)
    }

    /// A daemon whose store has the logical store dir `store_dir` (another
    /// daemon's), relocated under its own directory (`--store
    /// local?root=…`), so both can exchange paths.
    pub fn start_relocated(store_dir: &StoreDir, conf: &str) -> Self {
        Self::start_with(Some(store_dir), conf)
    }

    fn start_with(store_dir: Option<&StoreDir>, conf: &str) -> Self {
        let dir = TestDir::new().unwrap();
        let root = dir.path().canonicalize().unwrap();
        let store_dir = store_dir
            .cloned()
            .unwrap_or_else(|| StoreDir::new(root.join("store").to_str().unwrap()));
        let relocated = !store_dir.as_str().starts_with(root.to_str().unwrap());
        let (child, cache_url) = spawn(&root, conf, &store_dir, relocated);
        Self {
            child,
            socket: root.join("socket"),
            store_dir,
            cache_url,
            conf: conf.to_owned(),
            relocated,
            dir,
        }
    }

    /// Configuration enabling the HTTP endpoint on a free loopback port,
    /// with push for `token` (if given), written under `dir`.
    pub fn serve_conf(dir: &Path, token: Option<&str>) -> String {
        let mut conf = "cas-serve-listen = 127.0.0.1:0\n".to_owned();
        if let Some(t) = token {
            let f = dir.join("push-token");
            std::fs::write(&f, format!("{t}\n")).unwrap();
            conf.push_str(&format!("cas-serve-push-token-file = {}\n", f.display()));
        }
        conf
    }

    /// The ekabuild state dir (for `ekacas+file://`).
    pub fn ekabuild_state(&self) -> PathBuf {
        if self.relocated {
            self.root().join("chroot/nix/var/nix/ekabuild")
        } else {
            self.root().join("var/nix/ekabuild")
        }
    }

    /// Where the store's paths are on disk.
    pub fn real_store_dir(&self) -> PathBuf {
        if self.relocated {
            self.root()
                .join("chroot")
                .join(self.store_dir.as_str().trim_start_matches('/'))
        } else {
            PathBuf::from(self.store_dir.as_str())
        }
    }

    /// Stops the daemon, empties its store and state, and starts it again
    /// on the same (now empty) store directory.
    pub fn wipe_and_restart(&mut self) {
        self.stop();
        let root = self.root();
        for d in ["store", "var", "chroot"] {
            if root.join(d).exists() {
                ekabuild_store::remove_tree(&root.join(d)).unwrap();
            }
        }
        let _ = std::fs::remove_file(&self.socket);
        let (child, url) = spawn(&root, &self.conf, &self.store_dir, self.relocated);
        self.child = child;
        self.cache_url = url;
    }

    fn stop(&mut self) {
        let pid = rustix::process::Pid::from_raw(i32::try_from(self.child.id()).unwrap()).unwrap();
        let _ = rustix::process::kill_process(pid, rustix::process::Signal::TERM);
        let t0 = Instant::now();
        while self.child.try_wait().unwrap().is_none() {
            if t0.elapsed() > Duration::from_secs(10) {
                let _ = self.child.kill();
                let _ = self.child.wait();
                break;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    pub fn root(&self) -> PathBuf {
        self.dir.path().canonicalize().unwrap()
    }

    pub async fn connect(&self) -> Client {
        Client::connect(&self.socket, &self.store_dir).await
    }

    /// `ekabuild push` against this daemon, with `home` as its cache home.
    pub fn push_cmd(&self, home: &Path, args: &[&str]) -> Command {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_ekabuild"));
        cmd.arg("push")
            .args(args)
            .env("NIX_STORE_DIR", self.store_dir.as_str())
            .env("NIX_DAEMON_SOCKET_PATH", &self.socket)
            .env("XDG_CACHE_HOME", home)
            .env("TMPDIR", home)
            .env_remove(PAUSE_ENV)
            .stdin(Stdio::null());
        cmd
    }

    pub fn push(&self, home: &Path, args: &[&str]) -> PushSummary {
        let out = self.push_cmd(home, args).output().unwrap();
        PushSummary::of(&out)
    }
}

impl Drop for Daemon {
    fn drop(&mut self) {
        self.stop();
    }
}

/// The line ekabuildd prints once its cache endpoint listens.
const SERVING: &str = "serving the store as a binary cache on ";

fn spawn(
    root: &Path,
    conf: &str,
    store_dir: &StoreDir,
    relocated: bool,
) -> (KillOnDrop, Option<String>) {
    for d in ["store", "var/nix", "var/log/nix/drvs", "etc"] {
        std::fs::create_dir_all(root.join(d)).unwrap();
    }
    let store_arg = format!("local?root={}", root.join("chroot").display());
    std::fs::write(root.join("etc/nix.conf"), format!("substituters =\n{conf}")).unwrap();
    let socket = root.join("socket");
    let serving = conf.contains("cas-serve-listen");
    let mut child = KillOnDrop(
        Command::new(ekabuildd())
            .args(["--coexistence", "isolated", "--force-trusted"])
            .args(if relocated {
                vec!["--store", store_arg.as_str()]
            } else {
                vec![]
            })
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("HOME", root)
            .env("NIX_STORE_DIR", store_dir.as_str())
            .env("NIX_STATE_DIR", root.join("var/nix"))
            .env("NIX_LOG_DIR", root.join("var/log/nix"))
            .env("NIX_CONF_DIR", root.join("etc"))
            .env("NIX_USER_CONF_FILES", "")
            .env("NIX_DAEMON_SOCKET_PATH", &socket)
            .envs(std::env::var_os("EKABUILD_LOG").map(|v| ("EKABUILD_LOG", v)))
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(if serving {
                Stdio::piped()
            } else {
                Stdio::inherit()
            })
            .spawn()
            .unwrap(),
    );
    let mut url = None;
    if serving {
        // The endpoint line comes before the socket's; then forward the
        // rest of the daemon's stderr.
        let mut lines = std::io::BufReader::new(child.stderr.take().unwrap()).lines();
        for line in lines.by_ref() {
            let line = line.unwrap();
            eprintln!("{line}");
            if let Some(rest) = line.split(SERVING).nth(1) {
                url = Some(rest.split_whitespace().next().unwrap().to_owned());
                break;
            }
        }
        assert!(url.is_some(), "the daemon exited before serving");
        std::thread::spawn(move || {
            for line in lines.map_while(Result::ok) {
                eprintln!("{line}");
            }
        });
    }
    let t0 = Instant::now();
    while !socket.exists() {
        if let Some(st) = child.try_wait().unwrap() {
            panic!("daemon exited: {st}");
        }
        assert!(t0.elapsed() < Duration::from_secs(30), "no socket");
        std::thread::sleep(Duration::from_millis(20));
    }
    (child, url)
}

pub const PAUSE_ENV: &str = "EKABUILD_TEST_PAUSE_AFTER_PACKS";

/// The summary line of a successful push.
#[derive(Debug, PartialEq, Eq)]
pub struct PushSummary {
    pub pushed: usize,
    pub closure: usize,
    pub objects: usize,
    pub packs: usize,
}

impl PushSummary {
    pub fn of(out: &Output) -> Self {
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(out.status.success(), "push failed: {err}");
        Self::parse(&err).unwrap_or_else(|| panic!("no summary in: {err}"))
    }

    pub fn parse(err: &str) -> Option<Self> {
        let line = err.lines().find(|l| l.starts_with("pushed "))?;
        let n: Vec<usize> = line
            .split(|c: char| !c.is_ascii_digit())
            .filter(|s| !s.is_empty())
            .map(|s| s.parse().unwrap())
            .collect();
        Some(Self {
            pushed: n[0],
            closure: n[1],
            objects: n[2],
            packs: n[3],
        })
    }
}

/// A worker-protocol client.
pub struct Client {
    ctx: WireContext,
    version: WorkerVersion,
    r: BufReader<OwnedReadHalf>,
    w: OwnedWriteHalf,
}

impl Client {
    pub async fn connect(socket: &Path, store_dir: &StoreDir) -> Self {
        let s = StdUnixStream::connect(socket).unwrap();
        let version = client_handshake(&mut &s, &mut &s, &WorkerVersion::latest()).unwrap();
        let ctx = WireContext::worker(version.clone()).with_store_dir(store_dir.clone());
        client_post_handshake(&ctx, &mut &s, &mut &s).unwrap();
        s.set_nonblocking(true).unwrap();
        let (r, w) = UnixStream::from_std(s).unwrap().into_split();
        let mut c = Self {
            ctx,
            version,
            r: BufReader::new(r),
            w,
        };
        c.messages().await.unwrap();
        c
    }

    async fn messages(&mut self) -> Result<(), String> {
        loop {
            match StderrMessage::read(&mut self.r, &self.version, 1 << 20)
                .await
                .unwrap()
            {
                StderrMessage::Last => return Ok(()),
                StderrMessage::Error(e) => return Err(e.msg),
                _ => {}
            }
        }
    }

    async fn send(&mut self, req: &Request) {
        let mut out = Vec::new();
        req.write(&self.ctx, &mut out).unwrap();
        self.w.write_all(&out).await.unwrap();
    }

    pub async fn call(&mut self, req: &Request) -> Result<Response, String> {
        self.send(req).await;
        self.messages().await?;
        Ok(
            Response::read(req.op(), &self.ctx, &mut self.r, ReadLimits::default())
                .await
                .unwrap(),
        )
    }

    /// `AddToStoreNar` (no signature check: the daemon trusts us).
    pub async fn add(&mut self, info: ValidPathInfo, nar: &[u8]) {
        let req = Request::AddToStoreNar(AddToStoreNarRequest {
            info,
            repair: false,
            dont_check_sigs: true,
        });
        self.send(&req).await;
        aio::write_framed(&mut self.w, nar, 4096).await.unwrap();
        self.messages().await.unwrap();
        Response::read(req.op(), &self.ctx, &mut self.r, ReadLimits::default())
            .await
            .unwrap();
    }

    /// `SetOptions` with `substitute = true` and `overrides`.
    pub async fn set_options(&mut self, overrides: &[(&str, &str)]) {
        let req = Request::SetOptions(ClientSettings {
            use_substitutes: true,
            max_build_jobs: 1,
            overrides: overrides
                .iter()
                .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
                .collect(),
            ..ClientSettings::default()
        });
        self.call(&req).await.unwrap();
    }

    /// Whether `p` is valid.
    pub async fn is_valid(&mut self, p: &StorePath) -> bool {
        match self.call(&Request::IsValidPath(p.clone())).await.unwrap() {
            Response::Bool(b) => b,
            other => panic!("IsValidPath: {other:?}"),
        }
    }

    pub async fn nar_from_path(&mut self, p: &StorePath) -> Vec<u8> {
        self.send(&Request::NarFromPath(p.clone())).await;
        self.messages().await.unwrap();
        aio::read_raw_nar(&mut self.r, 1 << 30).await.unwrap()
    }
}

// --- fixtures ---

pub fn key() -> SecretKey {
    SecretKey::from_seed("cache.test-1", &[7; 32])
}

pub fn write_key(dir: &Path) -> PathBuf {
    let f = dir.join("key.sec");
    std::fs::write(&f, key().to_string_repr()).unwrap();
    f
}

/// Deterministic incompressible bytes.
pub fn noise(len: usize, seed: u64) -> Vec<u8> {
    let mut x = seed | 1;
    (0..len)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x as u8
        })
        .collect()
}

pub fn store_path(n: u8, name: &str) -> StorePath {
    let alphabet = b"0123456789abcdfghijklmnpqrsvwxyz";
    let hash: String = (0..32)
        .map(|i| alphabet[(usize::from(n) * 7 + i * 3) % 32] as char)
        .collect();
    StorePath::from_base_name(&format!("{hash}-{name}")).unwrap()
}

/// `lib`: a chunked file, a small file and a symlink.
pub fn lib_nar(big: &[u8]) -> Vec<u8> {
    let mut w = NarWriter::new(Vec::new()).unwrap();
    w.directory().unwrap();
    w.entry(b"big.bin").unwrap();
    w.file(false, big.len() as u64).unwrap();
    w.write_all(big).unwrap();
    w.entry(b"lib").unwrap();
    w.directory().unwrap();
    w.entry(b"small.txt").unwrap();
    w.file(false, 6).unwrap();
    w.write_all(b"hello\n").unwrap();
    w.end_directory().unwrap();
    w.entry(b"link").unwrap();
    w.symlink(b"lib/small.txt").unwrap();
    w.end_directory().unwrap();
    w.finish().unwrap()
}

/// `app`: an executable script referring to `lib`.
pub fn app_nar(lib: &str) -> Vec<u8> {
    let script = format!("#!/bin/sh\nexec cat {lib}/lib/small.txt\n");
    let mut w = NarWriter::new(Vec::new()).unwrap();
    w.directory().unwrap();
    w.entry(b"bin").unwrap();
    w.directory().unwrap();
    w.entry(b"app").unwrap();
    w.file(true, script.len() as u64).unwrap();
    w.write_all(script.as_bytes()).unwrap();
    w.end_directory().unwrap();
    w.end_directory().unwrap();
    w.finish().unwrap()
}

pub fn info(path: &StorePath, nar: &[u8], refs: &[&StorePath]) -> ValidPathInfo {
    let mut i = UnkeyedValidPathInfo::new(Hash::compute(HashAlgo::Sha256, nar));
    i.nar_size = nar.len() as u64;
    i.references = refs.iter().map(|r| (*r).clone()).collect();
    ValidPathInfo {
        path: path.clone(),
        info: i,
    }
}

/// A daemon holding `lib` (with `big_len` bytes of noise) and `app`
/// (referring to `lib`). Returns `(daemon, lib, app)` and their NARs.
pub async fn seeded(big_len: usize) -> (Daemon, Vec<(StorePath, Vec<u8>)>) {
    seeded_with(big_len, "").await
}

/// [`seeded`] with daemon configuration `conf`.
pub async fn seeded_with(big_len: usize, conf: &str) -> (Daemon, Vec<(StorePath, Vec<u8>)>) {
    let d = Daemon::start(conf);
    let lib = store_path(1, "lib-1.0");
    let app = store_path(2, "app-1.0");
    let lib_nar = lib_nar(&noise(big_len, 42));
    let app_nar = app_nar(&d.store_dir.display(&lib));
    let mut c = d.connect().await;
    c.add(info(&lib, &lib_nar, &[]), &lib_nar).await;
    c.add(info(&app, &app_nar, &[&lib]), &app_nar).await;
    (d, vec![(lib, lib_nar), (app, app_nar)])
}
