//! End-to-end: spawn `ekabuildd` on a temporary socket with temporary
//! `NIX_*` directories and drive it with ekabuild-wire's own encoders.
//!
//! Never touches `/nix/var/nix` or `/nix/store`: every directory is under a
//! temp dir, and the store is opened `--coexistence isolated`.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::BTreeSet;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use ekabuild_core::content_address::ContentAddressMethod;
use ekabuild_core::{
    DerivedPath, Hash, HashAlgo, OutputsSpec, StoreDir, StorePath, UnkeyedValidPathInfo,
    ValidPathInfo,
};
use ekabuild_nar::NarWriter;
use ekabuild_wire::aio::{self, ReadLimits, shapes};
use ekabuild_wire::daemon::{
    AddBuildLogRequest, AddTextToStoreRequest, AddToStoreNarRequest, AddToStoreRequest,
    BuildPathsRequest, DumpFormat, OpError, QueryValidPathsRequest, Request, Response,
    StderrMessage,
};
use ekabuild_wire::primitives::write_u64;
use ekabuild_wire::version::{FEATURE_EKABUILD_FORCE_UNTRUSTED, FEATURE_REALISATION_WITH_PATH};
use ekabuild_wire::worker::{BuildMode, Op, TrustedFlag, WORKER_MAGIC_1, WORKER_MAGIC_2};
use ekabuild_wire::{VersionNumber, WireContext, WireDecode, WorkerVersion};
use tokio::io::{AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixStream;
use tokio::net::unix::{OwnedReadHalf, OwnedWriteHalf};

/// A running daemon with its private directories.
struct Daemon {
    child: Child,
    dir: tempfile::TempDir,
    socket: PathBuf,
    store_dir: StoreDir,
}

impl Daemon {
    fn start(flags: &[&str], conf: &str) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        for d in ["store", "var/nix", "var/log/nix/drvs", "etc"] {
            std::fs::create_dir_all(root.join(d)).unwrap();
        }
        std::fs::write(root.join("etc/nix.conf"), conf).unwrap();
        let socket = root.join("socket");
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_ekabuildd"));
        cmd.args(["--coexistence", "isolated"])
            .args(flags)
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("HOME", &root)
            .env("NIX_STORE_DIR", root.join("store"))
            .env("NIX_STATE_DIR", root.join("var/nix"))
            .env("NIX_LOG_DIR", root.join("var/log/nix"))
            .env("NIX_CONF_DIR", root.join("etc"))
            .env("NIX_USER_CONF_FILES", "")
            .env("NIX_DAEMON_SOCKET_PATH", &socket)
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
        let store_dir = StoreDir::new(root.join("store").to_str().unwrap());
        Self {
            child,
            dir,
            socket,
            store_dir,
        }
    }

    fn root(&self) -> PathBuf {
        self.dir.path().canonicalize().unwrap()
    }

    async fn connect(&self) -> Client {
        self.connect_with(&WorkerVersion::latest()).await
    }

    async fn connect_with(&self, v: &WorkerVersion) -> Client {
        Client::handshake(&self.socket, v, self.store_dir.clone()).await
    }
}

impl Drop for Daemon {
    fn drop(&mut self) {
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
        // The store dir is read-only after materialisation.
        let _ = Command::new("chmod")
            .args(["-R", "u+w"])
            .arg(self.dir.path())
            .status();
    }
}

struct Client {
    r: BufReader<OwnedReadHalf>,
    w: OwnedWriteHalf,
    version: WorkerVersion,
    ctx: WireContext,
    trusted: Option<TrustedFlag>,
}

type Outcome = Result<Response, OpError>;

impl Client {
    async fn handshake(socket: &Path, local: &WorkerVersion, store_dir: StoreDir) -> Self {
        let (r, mut w) = UnixStream::connect(socket).await.unwrap().into_split();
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

    async fn messages(&mut self) -> (Vec<StderrMessage>, Option<OpError>) {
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

    async fn send(&mut self, req: &Request) {
        let mut out = Vec::new();
        req.write(&self.ctx, &mut out).unwrap();
        self.w.write_all(&out).await.unwrap();
    }

    async fn finish(&mut self, op: Op) -> Outcome {
        match self.messages().await.1 {
            Some(e) => Err(e),
            None => Ok(
                Response::read(op, &self.ctx, &mut self.r, ReadLimits::default())
                    .await
                    .unwrap(),
            ),
        }
    }

    async fn call(&mut self, req: &Request) -> Outcome {
        self.send(req).await;
        self.finish(req.op()).await
    }

    async fn call_framed(&mut self, req: &Request, data: &[u8]) -> Outcome {
        self.send(req).await;
        aio::write_framed(&mut self.w, data, 4096).await.unwrap();
        self.finish(req.op()).await
    }

    async fn is_valid(&mut self, p: &StorePath) -> bool {
        match self.call(&Request::IsValidPath(p.clone())).await.unwrap() {
            Response::Bool(b) => b,
            r => panic!("{r:?}"),
        }
    }

    async fn nar_from_path(&mut self, p: &StorePath) -> Vec<u8> {
        self.send(&Request::NarFromPath(p.clone())).await;
        let (_, err) = self.messages().await;
        assert!(err.is_none(), "{err:?}");
        aio::read_raw_nar(&mut self.r, 1 << 30).await.unwrap()
    }

    async fn expect_closed(&mut self) {
        let mut rest = Vec::new();
        let _ = self.r.read_to_end(&mut rest).await;
    }
}

fn file_nar(contents: &[u8], executable: bool) -> Vec<u8> {
    let mut w = NarWriter::new(Vec::new()).unwrap();
    w.file(executable, contents.len() as u64).unwrap();
    w.write_all(contents).unwrap();
    w.finish().unwrap()
}

fn dir_nar() -> Vec<u8> {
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

fn info_for(path: StorePath, nar: &[u8]) -> ValidPathInfo {
    let mut i = UnkeyedValidPathInfo::new(Hash::compute(HashAlgo::Sha256, nar));
    i.nar_size = nar.len() as u64;
    ValidPathInfo { path, info: i }
}

fn input_addressed(name: &str) -> StorePath {
    StorePath::from_base_name(&format!("0123456789abcdfghijklmnpqrsvwxyz-{name}")).unwrap()
}

/// `AddToStoreNar` as `nix copy --no-check-sigs` sends it (honoured for
/// trusted clients only).
fn nar_req(info: ValidPathInfo) -> Request {
    Request::AddToStoreNar(AddToStoreNarRequest {
        info,
        repair: false,
        dont_check_sigs: true,
    })
}

#[tokio::test(flavor = "multi_thread")]
async fn add_query_and_nar_round_trip() {
    let d = Daemon::start(&["--force-trusted"], "");
    let mut c = d.connect().await;
    assert_eq!(c.trusted, Some(TrustedFlag::Trusted));

    // AddToStore, flat: the path is the fixed-output path of the content.
    let req = Request::AddToStore(AddToStoreRequest {
        name: "hello.txt".into(),
        method: ContentAddressMethod::Flat,
        hash_algo: HashAlgo::Sha256,
        references: BTreeSet::new(),
        repair: false,
        dump: DumpFormat::Flat,
    });
    let Response::ValidPathInfo(info) = c.call_framed(&req, b"hello world").await.unwrap() else {
        panic!()
    };
    let want = d
        .store_dir
        .make_fixed_output_path(
            "hello.txt",
            ContentAddressMethod::Flat,
            &Hash::compute(HashAlgo::Sha256, b"hello world"),
            &BTreeSet::new(),
            false,
        )
        .unwrap();
    assert_eq!(info.path, want);
    let nar = file_nar(b"hello world", false);
    assert_eq!(info.info.nar_hash, Hash::compute(HashAlgo::Sha256, &nar));
    assert_eq!(info.info.nar_size, nar.len() as u64);
    assert!(c.is_valid(&want).await);
    // Materialised before the reply.
    let on_disk = d.root().join("store").join(want.base_name());
    assert_eq!(std::fs::read(&on_disk).unwrap(), b"hello world");
    assert_eq!(c.nar_from_path(&want).await, nar);

    // Text, with a reference.
    let text = Request::AddTextToStore(AddTextToStoreRequest {
        name: "t".into(),
        text: "refers".into(),
        references: [want.clone()].into(),
    });
    let Response::Path(tp) = c.call(&text).await.unwrap() else {
        panic!()
    };
    assert_eq!(
        tp,
        d.store_dir
            .make_text_path(
                "t",
                &Hash::compute(HashAlgo::Sha256, b"refers"),
                &[want.clone()].into(),
                false
            )
            .unwrap()
    );
    let Response::PathSet(referrers) = c
        .call(&Request::QueryReferrers(want.clone()))
        .await
        .unwrap()
    else {
        panic!()
    };
    assert_eq!(referrers, [tp.clone()].into());

    // A directory NAR with metadata.
    let nar = dir_nar();
    let p = input_addressed("tree");
    let mut info = info_for(p.clone(), &nar);
    info.info.references = [want.clone()].into();
    c.call_framed(&nar_req(info.clone()), &nar).await.unwrap();
    assert!(c.is_valid(&p).await);
    assert_eq!(c.nar_from_path(&p).await, nar);
    let link = d.root().join("store").join(p.base_name()).join("link");
    assert_eq!(std::fs::read_link(link).unwrap(), Path::new("bin/hello"));
    let Response::PathInfo(Some(got)) = c.call(&Request::QueryPathInfo(p.clone())).await.unwrap()
    else {
        panic!()
    };
    assert_eq!(got.nar_hash, info.info.nar_hash);
    assert_eq!(got.references, info.info.references);

    let Response::PathSet(valid) = c
        .call(&Request::QueryValidPaths(QueryValidPathsRequest {
            paths: [p.clone(), input_addressed("missing")].into(),
            substitute: false,
        }))
        .await
        .unwrap()
    else {
        panic!()
    };
    assert_eq!(valid, [p.clone()].into());
    let Response::PathSet(all) = c.call(&Request::QueryAllValidPaths).await.unwrap() else {
        panic!()
    };
    assert_eq!(all, [want.clone(), tp, p.clone()].into());
    let Response::OptPath(found) = c
        .call(&Request::QueryPathFromHashPart(p.hash_part().into()))
        .await
        .unwrap()
    else {
        panic!()
    };
    assert_eq!(found, Some(p.clone()));

    // A second connection sees the same store; the daemon restarts on it.
    let mut c2 = d.connect().await;
    assert!(c2.is_valid(&p).await);
}

#[tokio::test(flavor = "multi_thread")]
async fn errors_are_framed_like_upstream() {
    let d = Daemon::start(&["--force-trusted"], "");
    let mut c = d.connect().await;

    // Wrong narHash: a recoverable error, nothing registered.
    let nar = file_nar(b"x", false);
    let p = input_addressed("bad");
    let mut info = info_for(p.clone(), &nar);
    info.info.nar_hash = Hash::compute(HashAlgo::Sha256, b"other");
    let e = c.call_framed(&nar_req(info), &nar).await.unwrap_err();
    assert!(e.msg.contains("hash mismatch importing path"), "{e:?}");
    assert!(!c.is_valid(&p).await);

    // Wrong content address: refused even for a trusted client.
    let mut info = info_for(input_addressed("ca"), &nar);
    info.info.ca = Some(ekabuild_core::ContentAddress {
        method: ContentAddressMethod::Flat,
        hash: Hash::compute(HashAlgo::Sha256, b"x"),
    });
    let e = c.call_framed(&nar_req(info), &nar).await.unwrap_err();
    assert!(e.msg.contains("claims to be content-addressed"), "{e:?}");

    // A reference that is not valid.
    let mut info = info_for(input_addressed("dangling"), &nar);
    info.info.references = [input_addressed("nowhere")].into();
    let e = c.call_framed(&nar_req(info), &nar).await.unwrap_err();
    assert!(e.msg.contains("is not valid"), "{e:?}");

    // Builds are stubs until M3.
    let e = c
        .call(&Request::BuildPaths(BuildPathsRequest {
            paths: vec![DerivedPath::built(
                input_addressed("x.drv"),
                OutputsSpec::All,
            )],
            mode: BuildMode::Normal,
        }))
        .await
        .unwrap_err();
    assert_eq!(e.msg, "building is not implemented yet (M3)");
    // ... but an already valid path "builds".
    let req = Request::AddToStore(AddToStoreRequest {
        name: "src".into(),
        method: ContentAddressMethod::NixArchive,
        hash_algo: HashAlgo::Sha256,
        references: BTreeSet::new(),
        repair: false,
        dump: DumpFormat::Nar,
    });
    let Response::ValidPathInfo(info) = c.call_framed(&req, &dir_nar()).await.unwrap() else {
        panic!()
    };
    c.call(&Request::BuildPaths(BuildPathsRequest {
        paths: vec![DerivedPath::Opaque(info.path.clone())],
        mode: BuildMode::Normal,
    }))
    .await
    .unwrap();

    // NarFromPath of an invalid path: fatal (after STDERR_LAST), sent twice.
    c.send(&Request::NarFromPath(input_addressed("missing")))
        .await;
    assert!(c.messages().await.1.is_none());
    let StderrMessage::Error(e) = StderrMessage::read(&mut c.r, &c.version, 1 << 20)
        .await
        .unwrap()
    else {
        panic!()
    };
    assert!(e.msg.contains("is not valid"), "{e:?}");
    c.expect_closed().await;

    // The daemon is still serving.
    let mut c = d.connect().await;
    assert!(c.is_valid(&info.path).await);
}

#[tokio::test(flavor = "multi_thread")]
async fn untrusted_clients() {
    let d = Daemon::start(&["--force-untrusted"], "");
    let mut c = d.connect().await;
    assert_eq!(c.trusted, Some(TrustedFlag::NotTrusted));

    // Unsigned input-addressed paths are refused (require-sigs default).
    let nar = file_nar(b"unsigned", false);
    let p = input_addressed("unsigned");
    let e = c
        .call_framed(
            &Request::AddToStoreNar(AddToStoreNarRequest {
                info: info_for(p.clone(), &nar),
                repair: false,
                dont_check_sigs: true,
            }),
            &nar,
        )
        .await
        .unwrap_err();
    assert!(
        e.msg.contains("lacks a signature by a trusted key"),
        "{e:?}"
    );
    assert!(!c.is_valid(&p).await);

    // Content-addressed paths need no signature.
    let hash = Hash::compute(HashAlgo::Sha256, b"unsigned");
    let ca = d
        .store_dir
        .make_fixed_output_path(
            "ok",
            ContentAddressMethod::Flat,
            &hash,
            &BTreeSet::new(),
            false,
        )
        .unwrap();
    let mut info = info_for(ca.clone(), &nar);
    info.info.ca = Some(ekabuild_core::ContentAddress {
        method: ContentAddressMethod::Flat,
        hash,
    });
    c.call_framed(&nar_req(info), &nar).await.unwrap();
    assert!(c.is_valid(&ca).await);

    // Logs: not privileged (recoverable).
    let e = c
        .call_framed(
            &Request::AddBuildLog(AddBuildLogRequest {
                drv_path: input_addressed("x.drv"),
            }),
            b"log",
        )
        .await
        .unwrap_err();
    assert_eq!(e.msg, "you are not privileged to add logs");
    assert!(c.is_valid(&ca).await);
}

#[tokio::test(flavor = "multi_thread")]
async fn trust_from_config_and_downgrade_feature() {
    // Everyone is trusted by configuration...
    let d = Daemon::start(&[], "trusted-users = *\n");
    let c = d.connect().await;
    assert_eq!(c.trusted, Some(TrustedFlag::Trusted));
    // ... unless the client asks to be distrusted.
    let v = WorkerVersion::latest().with_features([
        FEATURE_REALISATION_WITH_PATH,
        FEATURE_EKABUILD_FORCE_UNTRUSTED,
    ]);
    let c = d.connect_with(&v).await;
    assert_eq!(c.trusted, Some(TrustedFlag::NotTrusted));

    let d = Daemon::start(&[], "trusted-users =\nallowed-users = *\n");
    let c = d.connect().await;
    assert_eq!(c.trusted, Some(TrustedFlag::NotTrusted));
}

#[tokio::test(flavor = "multi_thread")]
async fn build_logs_are_bzip2_in_upstream_layout() {
    let d = Daemon::start(&["--force-trusted"], "");
    let mut c = d.connect().await;
    let drv = input_addressed("foo.drv");
    c.call_framed(
        &Request::AddBuildLog(AddBuildLogRequest {
            drv_path: drv.clone(),
        }),
        b"building foo\n",
    )
    .await
    .unwrap();
    let base = drv.base_name();
    let path = d
        .root()
        .join("var/log/nix/drvs")
        .join(&base[..2])
        .join(format!("{}.bz2", &base[2..]));
    let mut text = String::new();
    bzip2::read::BzDecoder::new(std::fs::File::open(path).unwrap())
        .read_to_string(&mut text)
        .unwrap();
    assert_eq!(text, "building foo\n");
}

#[tokio::test(flavor = "multi_thread")]
async fn unknown_op_closes_the_connection() {
    let d = Daemon::start(&["--force-trusted"], "");
    let mut c = d.connect().await;
    let mut out = Vec::new();
    write_u64(&mut out, 4242).unwrap();
    c.w.write_all(&out).await.unwrap();
    // Sent twice (before startWork), then closed.
    for _ in 0..2 {
        let m = StderrMessage::read(&mut c.r, &c.version, 1 << 20)
            .await
            .unwrap();
        assert!(matches!(m, StderrMessage::Error(_)), "{m:?}");
    }
    c.expect_closed().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn stdio_session_serves_directly() {
    // No daemon socket: `--stdio --store auto` serves the store itself.
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().canonicalize().unwrap();
    for d in ["store", "var/nix", "etc"] {
        std::fs::create_dir_all(root.join(d)).unwrap();
    }
    let mut child = Command::new(env!("CARGO_BIN_EXE_ekabuildd"))
        .args(["--coexistence", "isolated", "--stdio", "--store", "auto"])
        .env_clear()
        .env("NIX_STORE_DIR", root.join("store"))
        .env("NIX_STATE_DIR", root.join("var/nix"))
        .env("NIX_CONF_DIR", root.join("etc"))
        .env("NIX_USER_CONF_FILES", "")
        .env("NIX_DAEMON_SOCKET_PATH", root.join("no-socket"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    let mut stdout = child.stdout.take().unwrap();
    let mut out = Vec::new();
    write_u64(&mut out, WORKER_MAGIC_1).unwrap();
    write_u64(&mut out, VersionNumber::new(1, 37).to_wire()).unwrap();
    write_u64(&mut out, 0).unwrap();
    write_u64(&mut out, 0).unwrap();
    stdin.write_all(&out).unwrap();
    let mut buf = [0u8; 16];
    stdout.read_exact(&mut buf).unwrap();
    assert_eq!(
        u64::from_le_bytes(buf[..8].try_into().unwrap()),
        WORKER_MAGIC_2
    );
    drop(stdin);
    let st = child.wait().unwrap();
    assert!(st.success(), "{st}");
}
