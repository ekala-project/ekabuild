//! ekabuildd peers over iroh (`docs/m6-design.md` §2, M6 WP1): two
//! daemons on temporary relocated stores (logical store dir `/nix/store`,
//! so paths mean the same on both), iroh on loopback with relays off.
//!
//! - a build on daemon A goes to B through an `ekabuild://` machine (direct
//!   addresses, no relay) and its output comes back;
//! - B serves a peer in `peer-allow` as an **untrusted** session (§8.2), and
//!   refuses other node ids;
//! - the node key persists across restarts and rotates;
//! - (WP2) each `peer-allow` role reaches exactly its operations, with
//!   recoverable refusals, and the per-node quotas hold (pending bytes,
//!   sessions, operations per minute);
//! - (WP4) `InventoryWatch` pushes a delta right after a validity change
//!   and resumes from `(epoch, seq)`; a build is placed on the peer whose
//!   pushed inventory holds its input.
//!
//! The remote build runs in B's namespace sandbox (a relocated store), so
//! it needs `EKABUILD_SANDBOX_SHELL` for `/bin/sh`; without it, that test
//! is skipped with a message.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use common::{Client, free_udp_port};
use ekabuild_core::derivation::{
    Derivation, DerivationError, DerivationInputs, DerivationOutput, ExperimentalFeatures,
    MaskedHashCache, Masker,
};
use ekabuild_core::{BuildOutcome, DerivedPath, OutputsSpec, StoreDir, StorePath};
use ekabuild_peer::iroh::{EndpointConfig, IrohConnector, PeerTarget, SecretKey};
use ekabuild_wire::WorkerVersion;
use ekabuild_wire::client::{WorkerClient, WorkerClientConfig};
use ekabuild_wire::daemon::{AddTextToStoreRequest, BuildPathsRequest, Request, Response};
use ekabuild_wire::worker::{BuildMode, TrustedFlag};

const BIN: &str = env!("CARGO_BIN_EXE_ekabuildd");

/// A daemon on a relocated store under `dir`.
struct Peer {
    dir: PathBuf,
    child: Option<Child>,
    /// More environment for the daemon (fault hooks).
    env: Vec<(&'static str, String)>,
}

impl Peer {
    fn new(dir: &Path) -> Self {
        for d in ["root", "etc"] {
            std::fs::create_dir_all(dir.join(d)).unwrap();
        }
        Self {
            dir: dir.to_owned(),
            child: None,
            env: Vec::new(),
        }
    }

    fn socket(&self) -> PathBuf {
        self.dir.join("socket")
    }

    fn log_file(&self) -> PathBuf {
        self.dir.join("daemon.log")
    }

    fn log(&self) -> String {
        std::fs::read_to_string(self.log_file()).unwrap_or_default()
    }

    fn command(&self) -> Command {
        let mut cmd = Command::new(BIN);
        cmd.arg("--store")
            .arg(self.dir.join("root"))
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("HOME", &self.dir)
            .env("NIX_CONF_DIR", self.dir.join("etc"))
            .env("NIX_USER_CONF_FILES", "")
            .env("NIX_DAEMON_SOCKET_PATH", self.socket());
        if let Some(sh) = std::env::var_os("EKABUILD_SANDBOX_SHELL") {
            cmd.env("EKABUILD_SANDBOX_SHELL", sh);
        }
        cmd.envs(self.env.iter().map(|(k, v)| (k, v)));
        cmd
    }

    /// `ekabuildd --peer-id` (or `--rotate-peer-key`).
    fn key(&self, flag: &str) -> String {
        let out = self.command().arg(flag).output().unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        let id = String::from_utf8(out.stdout).unwrap().trim().to_owned();
        assert_eq!(id.len(), 64, "{id}");
        id
    }

    fn node_key_file(&self) -> PathBuf {
        self.dir.join("root/nix/var/nix/ekabuild/peer/node.key")
    }

    fn start(&mut self, conf: &str) {
        self.start_logged(conf, None);
    }

    /// With `log`: `EKABUILD_LOG` is that filter and stderr goes to
    /// [`Peer::log_file`].
    fn start_logged(&mut self, conf: &str, log: Option<&str>) {
        std::fs::write(
            self.dir.join("etc/nix.conf"),
            format!("substituters =\nbuild-users-group =\nrequire-sigs = false\n{conf}"),
        )
        .unwrap();
        let _ = std::fs::remove_file(self.socket());
        let mut cmd = self.command();
        cmd.args(["--coexistence", "isolated", "--force-trusted"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::inherit());
        if let Some(filter) = log {
            cmd.env("EKABUILD_LOG", filter)
                .stderr(std::fs::File::create(self.log_file()).unwrap());
        }
        let child = cmd.spawn().unwrap();
        self.child = Some(child);
        // Ready once the socket accepts a connection (it exists a moment
        // before it listens).
        let t0 = Instant::now();
        while std::os::unix::net::UnixStream::connect(self.socket()).is_err() {
            if let Some(st) = self.child.as_mut().unwrap().try_wait().unwrap() {
                panic!("daemon exited: {st}\n{}", self.log());
            }
            assert!(t0.elapsed() < Duration::from_secs(30), "no socket");
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    async fn connect(&self) -> Client {
        if let Err(e) = tokio::net::UnixStream::connect(self.socket()).await {
            let alive = self.child.as_ref().is_some_and(|c| {
                rustix::process::test_kill_process(
                    rustix::process::Pid::from_raw(i32::try_from(c.id()).unwrap()).unwrap(),
                )
                .is_ok()
            });
            panic!(
                "cannot connect to the daemon (alive: {alive}): {e}\n{}",
                self.log()
            );
        }
        Client::handshake(
            &self.socket(),
            &WorkerVersion::latest(),
            StoreDir::default(),
        )
        .await
    }

    fn stop(&mut self) {
        if let Some(mut c) = self.child.take() {
            let pid = rustix::process::Pid::from_raw(i32::try_from(c.id()).unwrap()).unwrap();
            let _ = rustix::process::kill_process(pid, rustix::process::Signal::TERM);
            let t0 = Instant::now();
            while c.try_wait().unwrap().is_none() {
                if t0.elapsed() > Duration::from_secs(10) {
                    let _ = c.kill();
                    let _ = c.wait();
                    break;
                }
                std::thread::sleep(Duration::from_millis(20));
            }
        }
    }
}

impl Drop for Peer {
    fn drop(&mut self) {
        self.stop();
    }
}

/// An input-addressed derivation running `script` with `/bin/sh`.
fn derivation(name: &str, script: &str) -> Derivation {
    let store_dir = StoreDir::default();
    let env: BTreeMap<_, _> = [
        ("builder", "/bin/sh"),
        ("name", name),
        ("system", "x86_64-linux"),
        ("out", ""),
    ]
    .into_iter()
    .map(|(k, v)| (k.as_bytes().into(), v.as_bytes().into()))
    .collect();
    let mut drv = Derivation {
        name: name.to_owned(),
        outputs: [("out".to_owned(), DerivationOutput::Deferred)].into(),
        inputs: DerivationInputs {
            srcs: BTreeSet::new(),
            drvs: BTreeMap::new(),
        },
        platform: b"x86_64-linux".as_slice().into(),
        builder: b"/bin/sh".as_slice().into(),
        args: vec![b"-c".as_slice().into(), script.as_bytes().into()],
        env,
        structured_attrs: None,
    };
    let read = |p: &StorePath| -> Result<Derivation, DerivationError> {
        Err(DerivationError::Read(p.to_string()))
    };
    let cache = MaskedHashCache::default();
    Masker {
        store_dir: &store_dir,
        read: &read,
        cache: &cache,
        xp: ExperimentalFeatures::default(),
    }
    .fill_in_output_paths(&mut drv)
    .unwrap();
    drv
}

#[test]
fn node_key_persists_and_rotates() {
    let dir = tempfile::tempdir().unwrap();
    let p = Peer::new(dir.path());
    let id = p.key("--peer-id");
    assert_eq!(p.key("--peer-id"), id);
    use std::os::unix::fs::PermissionsExt;
    let mode = std::fs::metadata(p.node_key_file())
        .unwrap()
        .permissions()
        .mode();
    assert_eq!(mode & 0o777, 0o600);
    let new = p.key("--rotate-peer-key");
    assert_ne!(new, id);
    assert_eq!(p.key("--peer-id"), new);
}

/// B admits A's node id only, as an untrusted session; strangers are
/// refused before any session runs.
#[tokio::test(flavor = "multi_thread")]
async fn peer_sessions_are_untrusted_and_strangers_refused() {
    let dir = tempfile::tempdir().unwrap();
    let friend = SecretKey::generate();
    let mut b = Peer::new(&dir.path().join("b"));
    let b_id = b.key("--peer-id");
    let port = free_udp_port();
    b.start(&format!(
        "peer-listen = 127.0.0.1:{port}\npeer-allow = {}=build\n",
        friend.public()
    ));
    let target = PeerTarget {
        node: b_id.parse().unwrap(),
        addrs: vec![format!("127.0.0.1:{port}").parse().unwrap()],
        relay: None,
    };
    let handshake = |key: SecretKey| {
        let target = target.clone();
        async move {
            let c = IrohConnector::new(EndpointConfig::dial_only(key));
            let (send, recv, _conn) = c.open(&target).await.map_err(|e| e.to_string())?;
            let client =
                WorkerClient::handshake(recv, send, WorkerClientConfig::new(StoreDir::default()))
                    .await
                    .map_err(|e| e.to_string())?;
            Ok::<_, String>(client.remote_trusts_us())
        }
    };
    // `--force-trusted` makes every socket client trusted; a peer still
    // is not (§8.2).
    let trust = tokio::time::timeout(Duration::from_secs(60), handshake(friend))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(trust, Some(TrustedFlag::NotTrusted));
    let r = tokio::time::timeout(Duration::from_secs(60), handshake(SecretKey::generate()))
        .await
        .unwrap();
    assert!(r.is_err(), "{r:?}");
}

/// A builds on B through `ekabuild://`: B's session is untrusted, so A
/// copies the `.drv` and B builds it with `BuildPathsWithResults`; the
/// output comes back over NARs.
#[tokio::test(flavor = "multi_thread")]
async fn build_on_an_ekabuild_machine() {
    if std::env::var_os("EKABUILD_SANDBOX_SHELL").is_none_or(|v| v.is_empty()) {
        eprintln!("skipping: EKABUILD_SANDBOX_SHELL is not set (no /bin/sh in the sandbox)");
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let mut a = Peer::new(&dir.path().join("a"));
    let mut b = Peer::new(&dir.path().join("b"));
    let a_id = a.key("--peer-id");
    let b_id = b.key("--peer-id");
    let port = free_udp_port();
    b.start(&format!(
        "peer-listen = 127.0.0.1:{port}\npeer-allow = {a_id}=build\nmax-jobs = 1\nbuilders =\n"
    ));
    let machine = format!("ekabuild://{b_id}");
    a.start(&format!(
        "max-jobs = 0\nbuilders = {machine}?addr=127.0.0.1:{port} x86_64-linux - 1\n\
         builder-trust = {machine}=trusted-unsigned\n"
    ));

    let mut c = a.connect().await;
    let drv = derivation("over-iroh", "echo built-by-a-peer > $out");
    let text = String::from_utf8(drv.to_aterm(&StoreDir::default()).unwrap()).unwrap();
    let Response::Path(drv_path) = c
        .call(&Request::AddTextToStore(AddTextToStoreRequest {
            name: "over-iroh.drv".into(),
            text,
            references: BTreeSet::new(),
        }))
        .await
        .unwrap()
    else {
        panic!()
    };
    let DerivationOutput::InputAddressed { path: out } = &drv.outputs["out"] else {
        panic!()
    };
    let req = Request::BuildPathsWithResults(BuildPathsRequest {
        paths: vec![DerivedPath::built(drv_path.clone(), OutputsSpec::All)],
        mode: BuildMode::Normal,
    });
    let r = tokio::time::timeout(Duration::from_secs(120), c.call(&req))
        .await
        .unwrap()
        .unwrap();
    let Response::KeyedBuildResults(r) = r else {
        panic!("{r:?}")
    };
    let BuildOutcome::Success(s) = &r[0].result.outcome else {
        panic!("{:?}", r[0].result)
    };
    assert_eq!(&s.built_outputs["out"].out_path, out);
    assert!(c.is_valid(out).await);
    let real = |p: &Peer| {
        p.dir
            .join("root")
            .join(StoreDir::default().display(out).trim_start_matches('/'))
    };
    assert_eq!(
        std::fs::read_to_string(real(&a)).unwrap(),
        "built-by-a-peer\n"
    );
    // Built on B, not locally (A has `max-jobs = 0`).
    assert_eq!(
        std::fs::read_to_string(real(&b)).unwrap(),
        "built-by-a-peer\n"
    );
}

// ---------------------------------------------------------------------
// M6 WP2 (peer sessions: roles, authorisation, quotas) and WP4
// (`ekabuild-peer-1`: `PeerHello`, `Ping`, `InventoryWatch`; placement)

use ekabuild_wire::aio;
use ekabuild_wire::cas::{InventoryDelta, StreamItem};
use ekabuild_wire::daemon::{GcOptions, GcPaths, OpError};
use ekabuild_wire::peer::{NodeInfo, PeerLoad, WatchRequest};
use ekabuild_wire::version::{
    FEATURE_EKABUILD_CAS, FEATURE_EKABUILD_CAS_STREAM, FEATURE_EKABUILD_PEER,
};
use ekabuild_wire::worker::{GcAction, Op};

type PeerClient = Client<iroh::endpoint::RecvStream, iroh::endpoint::SendStream>;

/// A session to `target` from the node `key` over `c`: the client, and
/// the connection to keep alive with it.
async fn peer_session(
    c: &IrohConnector,
    target: &PeerTarget,
) -> Result<(PeerClient, iroh::endpoint::Connection), String> {
    let (send, recv, conn) = c.open(target).await.map_err(|e| e.to_string())?;
    let v = WorkerVersion::latest().with_features([
        FEATURE_EKABUILD_CAS,
        FEATURE_EKABUILD_CAS_STREAM,
        FEATURE_EKABUILD_PEER,
    ]);
    let h = Client::handshake_over(recv, send, &v, StoreDir::default());
    let client = tokio::time::timeout(Duration::from_secs(60), h)
        .await
        .map_err(|_| "handshake timed out".to_owned())?;
    Ok((client, conn))
}

/// The plain message of an error (no ANSI escapes).
fn plain(e: &OpError) -> String {
    let mut out = String::new();
    let mut esc = false;
    for ch in e.msg.chars() {
        match (esc, ch) {
            (false, '\x1b') => esc = true,
            (true, 'm') => esc = false,
            (true, _) => {}
            (false, c) => out.push(c),
        }
    }
    out
}

async fn private(c: &mut PeerClient, op: Op, body: &[u8]) -> Result<Vec<u8>, String> {
    match c.call_framed(&Request::Private(op), body).await {
        Ok(Response::Framed(b)) => Ok(b),
        Ok(r) => panic!("{op:?}: {r:?}"),
        Err(e) => Err(plain(&e)),
    }
}

fn short(id: &str) -> &str {
    &id[..10]
}

async fn add_text(c: &mut Client, name: &str, text: &str) -> StorePath {
    match c
        .call(&Request::AddTextToStore(AddTextToStoreRequest {
            name: name.into(),
            text: text.into(),
            references: BTreeSet::new(),
        }))
        .await
        .unwrap()
    {
        Response::Path(p) => p,
        r => panic!("{r:?}"),
    }
}

fn b_target(b_id: &str, port: u16) -> PeerTarget {
    PeerTarget {
        node: b_id.parse().unwrap(),
        addrs: vec![format!("127.0.0.1:{port}").parse().unwrap()],
        relay: None,
    }
}

/// §8.2 over the wire: each role reaches exactly its operations, refusals
/// are recoverable with the exact message, and no role gets trusted-user
/// powers. Then the quotas of §8.3: pending bytes, sessions, operations.
#[tokio::test(flavor = "multi_thread")]
async fn peer_roles_authorise_operations_and_quotas_hold() {
    let dir = tempfile::tempdir().unwrap();
    let builder = SecretKey::generate();
    let server = SecretKey::generate();
    let (bid, sid) = (builder.public().to_string(), server.public().to_string());
    let mut b = Peer::new(&dir.path().join("b"));
    let b_id = b.key("--peer-id");
    let port = free_udp_port();
    b.start(&format!(
        "peer-listen = 127.0.0.1:{port}\npeer-allow = {bid}=build {sid}=serve\n\
         peer-max-streams = 2\npeer-pending-quota = 4K\npeer-max-ops = 30\n"
    ));
    let target = b_target(&b_id, port);
    let mut local = b.connect().await;
    let p = add_text(&mut local, "hello", "hello").await;

    // `build`.
    let cb = IrohConnector::new(EndpointConfig::dial_only(builder.clone()));
    let (mut s, _conn) = peer_session(&cb, &target).await.unwrap();
    assert_eq!(s.trusted, Some(TrustedFlag::NotTrusted));
    let hello = private(&mut s, Op::PeerHello, &NodeInfo::default().encode())
        .await
        .unwrap();
    let hello = NodeInfo::decode(&hello).unwrap();
    assert_eq!(hello.roles, ["build"]);
    assert_eq!(hello.store_dir, "/nix/store");
    assert_eq!(hello.sample_divisor, 64);
    assert!(hello.version.starts_with("ekabuildd "), "{hello:?}");
    let load = PeerLoad::decode(&private(&mut s, Op::Ping, &[]).await.unwrap()).unwrap();
    assert!(load.slots_total >= 1, "{load:?}");
    assert!(s.is_valid(&p).await);
    let refused = |op: &str, why: &str| format!("peer {} may not use {op}: {why}", short(&bid));
    let e = s.call(&Request::QueryAllValidPaths).await.unwrap_err();
    assert_eq!(
        plain(&e),
        refused("QueryAllValidPaths", "it needs the 'serve' role here")
    );
    let gc = Request::CollectGarbage(GcOptions {
        action: GcAction::ReturnLive,
        paths: GcPaths::WholeStore,
        ignore_liveness: false,
        max_freed: 0,
    });
    let e = s.call(&gc).await.unwrap_err();
    assert_eq!(
        plain(&e),
        refused("CollectGarbage", "peers are never trusted users")
    );
    let paths = ekabuild_wire::cas::Writer::new()
        .paths([p.clone()].iter())
        .clone()
        .finish();
    assert_eq!(
        private(&mut s, Op::CasManifests, &paths).await.unwrap_err(),
        refused("CasManifests", "it needs the 'serve' role here")
    );
    let watch = WatchRequest::default().encode();
    s.send(&Request::Private(Op::InventoryWatch)).await;
    aio::write_framed(&mut s.w, &watch, 4096).await.unwrap();
    let e = s.messages().await.1.expect("refused");
    assert_eq!(
        plain(&e),
        refused("InventoryWatch", "it needs the 'serve' role here")
    );
    // The session is still usable after each refusal.
    assert!(s.is_valid(&p).await);
    // `build` may push objects, within the pending quota.
    let e = private(&mut s, Op::CasPushPack, &vec![0u8; 5000])
        .await
        .unwrap_err();
    assert_eq!(
        e,
        format!(
            "peer {} exceeded its pending quota (4096 bytes; 0 pending, 5000 more pushed)",
            short(&bid)
        )
    );
    // A text path is content-addressed, so a peer may add it.
    let q = {
        let r = s
            .call(&Request::AddTextToStore(AddTextToStoreRequest {
                name: "from-a-peer".into(),
                text: "peer text".into(),
                references: BTreeSet::new(),
            }))
            .await
            .unwrap();
        let Response::Path(q) = r else {
            panic!("{r:?}")
        };
        q
    };
    assert!(local.is_valid(&q).await);

    // `serve`.
    let cs = IrohConnector::new(EndpointConfig::dial_only(server.clone()));
    let (mut v, _vconn) = peer_session(&cs, &target).await.unwrap();
    let hello = private(&mut v, Op::PeerHello, &NodeInfo::default().encode())
        .await
        .unwrap();
    assert_eq!(NodeInfo::decode(&hello).unwrap().roles, ["serve"]);
    let m = private(&mut v, Op::CasManifests, &paths).await.unwrap();
    assert_eq!(ekabuild_wire::cas::decode_manifests(&m).unwrap()[0].path, p);
    let r = v
        .call(&Request::AddTextToStore(AddTextToStoreRequest {
            name: "nope".into(),
            text: "nope".into(),
            references: BTreeSet::new(),
        }))
        .await
        .unwrap_err();
    assert_eq!(
        plain(&r),
        format!(
            "peer {} may not use AddTextToStore: it needs the 'build' role here",
            short(&sid)
        )
    );
    let e = private(&mut v, Op::CasPushPack, &[]).await.unwrap_err();
    assert_eq!(
        e,
        format!(
            "peer {} may not use CasPushPack: it needs the 'build' role here",
            short(&sid)
        )
    );
    assert!(matches!(
        v.call(&Request::QueryAllValidPaths).await.unwrap(),
        Response::PathSet(s) if s.contains(&p)
    ));

    // Sessions: `peer-max-streams` = 2 per node over all its connections.
    // The builder holds one; a second connection from the same node gets
    // one more, and the third is reset.
    let cb2 = IrohConnector::new(EndpointConfig::dial_only(builder.clone()));
    let (mut s2, _c2) = peer_session(&cb2, &target).await.unwrap();
    assert!(s2.is_valid(&p).await);
    let refused_stream = |c: IrohConnector| {
        let target = target.clone();
        async move {
            let (mut send, mut recv, _c) = c.open(&target).await.unwrap();
            let mut hello = Vec::new();
            ekabuild_wire::primitives::write_u64(&mut hello, ekabuild_wire::worker::WORKER_MAGIC_1)
                .unwrap();
            ekabuild_wire::primitives::write_u64(
                &mut hello,
                WorkerVersion::latest().number.to_wire(),
            )
            .unwrap();
            let _ = send.write_all(&hello).await;
            let mut magic = [0u8; 8];
            tokio::time::timeout(Duration::from_secs(30), recv.read_exact(&mut magic))
                .await
                .unwrap()
                .is_err()
        }
    };
    assert!(
        refused_stream(cb2.clone()).await,
        "a third session was served"
    );
    // A session that ends gives its place back.
    drop(s2);
    tokio::time::sleep(Duration::from_millis(500)).await;
    let (mut s3, _c3) = peer_session(&cb2, &target).await.unwrap();
    assert!(s3.is_valid(&p).await);
    drop(s3);

    // Operations: `peer-max-ops` = 30 per minute over the node's
    // sessions; a refusal leaves the session usable.
    let mut refusal = None;
    for _ in 0..40 {
        match s.call(&Request::IsValidPath(p.clone())).await {
            Ok(_) => {}
            Err(e) => {
                refusal = Some(plain(&e));
                break;
            }
        }
    }
    assert_eq!(
        refusal.as_deref(),
        Some(
            format!(
                "peer {} exceeded its operation quota (30 per minute)",
                short(&bid)
            )
            .as_str()
        )
    );
    // Another node's quota is its own.
    assert!(v.is_valid(&p).await);
}

/// Open an `InventoryWatch` from `(epoch, seq)` on a peer session.
/// `peer-bandwidth` (§8.3): a peer's reads are paced at the rate, over all
/// its sessions; another peer has its own bucket.
#[tokio::test(flavor = "multi_thread")]
async fn peer_bandwidth_paces_each_peer() {
    let dir = tempfile::tempdir().unwrap();
    let (p1, p2) = (SecretKey::generate(), SecretKey::generate());
    let (id1, id2) = (p1.public().to_string(), p2.public().to_string());
    let mut b = Peer::new(&dir.path().join("b"));
    let b_id = b.key("--peer-id");
    let port = free_udp_port();
    b.start(&format!(
        "peer-listen = 127.0.0.1:{port}\npeer-allow = {id1}=build {id2}=build\n\
         peer-bandwidth = 512K\n"
    ));
    let target = b_target(&b_id, port);
    let mut local = b.connect().await;
    // 2 MiB of text: the first 512 KiB are the burst, the rest take 3 s.
    let text = "x".repeat(2 << 20);
    let p = add_text(&mut local, "big", &text).await;
    let read = |key: SecretKey| {
        let (target, p) = (target.clone(), p.clone());
        async move {
            let c = IrohConnector::new(EndpointConfig::dial_only(key));
            let (mut s, _conn) = peer_session(&c, &target).await.unwrap();
            let t0 = Instant::now();
            let nar = s.nar_from_path(&p).await;
            (t0.elapsed(), nar.len())
        }
    };
    let ((t1, n1), (t2, n2)) = tokio::join!(read(p1), read(p2));
    for (t, n) in [(t1, n1), (t2, n2)] {
        assert!(n > 2 << 20, "{n}");
        // Each peer alone at 512 KiB/s: about 3 s, not 6 (separate
        // buckets), and not at once.
        assert!(t >= Duration::from_millis(2500), "{t:?}");
        assert!(t < Duration::from_secs(5), "{t:?}");
    }
}

/// `remote-orchestrator-max-slots` (Decision 6) without reservations: one
/// orchestrator's second build request waits for its first, although the
/// builder has a free slot; another orchestrator is not held up by it.
#[tokio::test(flavor = "multi_thread")]
async fn orchestrator_slots_are_capped() {
    if !sandbox_shell() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let (o1, o2) = (SecretKey::generate(), SecretKey::generate());
    let (id1, id2) = (o1.public().to_string(), o2.public().to_string());
    let mut b = Peer::new(&dir.path().join("b"));
    let b_id = b.key("--peer-id");
    let port = free_udp_port();
    b.start_logged(
        &format!(
            "peer-listen = 127.0.0.1:{port}\npeer-allow = {id1}=build {id2}=build\n\
             max-jobs = 3\nbuilders =\nremote-orchestrator-max-slots = 1\n"
        ),
        Some("warn,ekabuildd=debug"),
    );
    let target = b_target(&b_id, port);
    let spin = "i=0; while [ $i -lt 1500000 ]; do i=$((i+1)); done";
    let run = |key: SecretKey, name: &'static str| {
        let target = target.clone();
        async move {
            let c = IrohConnector::new(EndpointConfig::dial_only(key));
            let (mut s, _conn) = peer_session(&c, &target).await.unwrap();
            let d = derivation(name, &format!("{spin}; echo {name} > $out"));
            let t0 = Instant::now();
            build(&mut s, &d).await;
            t0.elapsed()
        }
    };
    let (a, b2, c) = tokio::join!(run(o1.clone(), "o1-a"), run(o1, "o1-b"), run(o2, "o2-a"));
    let short1 = &id1[..10];
    let log = b.log();
    assert!(
        log.lines().any(|l| l.contains(&format!(
            "peer {short1} has 1 builds running here (remote-orchestrator-max-slots); waiting"
        ))),
        "{log}"
    );
    let short2 = &id2[..10];
    assert!(
        !log.lines()
            .any(|l| l.contains(&format!("peer {short2} has")) && l.contains("waiting")),
        "{log}"
    );
    // o1's two builds ran one after the other: the slower took about twice
    // as long as o2's one.
    assert!(a.max(b2) > c, "{a:?} {b2:?} {c:?}");
}

async fn start_watch(s: &mut PeerClient, epoch: u64, seq: u64) {
    start_watch_with(s, epoch, seq, false).await;
}

/// As [`start_watch`], asking for roots (`ekabuild-cas-sync-1`) or not.
async fn start_watch_with(s: &mut PeerClient, epoch: u64, seq: u64, roots: bool) {
    let req = WatchRequest {
        epoch,
        seq,
        samples: false,
        roots,
    };
    s.send(&Request::Private(Op::InventoryWatch)).await;
    aio::write_framed(&mut s.w, &req.encode(), 4096)
        .await
        .unwrap();
    let (_, e) = s.messages().await;
    assert!(e.is_none(), "{e:?}");
}

/// The next non-heartbeat watch entry (within `wait`).
async fn next_entry(
    src: &mut aio::FramedSource<&mut tokio::io::BufReader<iroh::endpoint::RecvStream>>,
    wait: Duration,
) -> InventoryDelta {
    tokio::time::timeout(wait, async {
        loop {
            match ekabuild_wire::cas::read_item(src).await.unwrap() {
                Some(StreamItem::Record(b)) => {
                    let d = InventoryDelta::decode(&b).unwrap();
                    if d.full || !d.added.is_empty() || !d.removed.is_empty() {
                        return d;
                    }
                }
                other => panic!("{other:?}"),
            }
        }
    })
    .await
    .expect("no inventory entry in time")
}

/// `InventoryWatch` (§4.3): a snapshot, then a pushed delta right after a
/// validity change; after a reconnect, the watcher resumes from its
/// `(epoch, seq)` with a delta of what it missed; a stale epoch gets a
/// snapshot.
#[tokio::test(flavor = "multi_thread")]
async fn inventory_watch_pushes_and_resumes() {
    let dir = tempfile::tempdir().unwrap();
    let watcher = SecretKey::generate();
    let mut b = Peer::new(&dir.path().join("b"));
    let b_id = b.key("--peer-id");
    let port = free_udp_port();
    b.start(&format!(
        "peer-listen = 127.0.0.1:{port}\npeer-allow = {}=serve\n",
        watcher.public()
    ));
    let target = b_target(&b_id, port);
    let mut local = b.connect().await;
    let first = add_text(&mut local, "first", "1").await;

    let c = IrohConnector::new(EndpointConfig::dial_only(watcher.clone()));
    let (mut s, _conn) = peer_session(&c, &target).await.unwrap();
    start_watch(&mut s, 0, 0).await;
    let (epoch, seq) = {
        let mut src = aio::FramedSource::new(&mut s.r, u64::MAX);
        let snap = next_entry(&mut src, Duration::from_secs(10)).await;
        assert!(snap.full, "{snap:?}");
        assert!(snap.added.contains(&first), "{snap:?}");
        // A change is pushed, without asking, well within a second or two.
        let t0 = Instant::now();
        let second = add_text(&mut local, "second", "2").await;
        let d = next_entry(&mut src, Duration::from_secs(5)).await;
        assert!(!d.full, "{d:?}");
        assert_eq!(d.added, [second]);
        assert!(d.removed.is_empty());
        assert_eq!(d.epoch, snap.epoch);
        assert!(d.seq > snap.seq);
        assert!(t0.elapsed() < Duration::from_secs(3), "{:?}", t0.elapsed());
        (d.epoch, d.seq)
    };
    // The watcher goes away; the store changes meanwhile.
    drop(s);
    c.close_all();
    let third = add_text(&mut local, "third", "3").await;

    // Resumed from (epoch, seq): only what it missed.
    let c = IrohConnector::new(EndpointConfig::dial_only(watcher.clone()));
    let (mut s, _conn) = peer_session(&c, &target).await.unwrap();
    start_watch(&mut s, epoch, seq).await;
    {
        let mut src = aio::FramedSource::new(&mut s.r, u64::MAX);
        let d = next_entry(&mut src, Duration::from_secs(10)).await;
        assert!(!d.full, "{d:?}");
        assert_eq!(d.added, std::slice::from_ref(&third));
        assert_eq!(d.epoch, epoch);
    }
    // Another epoch: a snapshot of everything.
    let (mut s2, _conn2) = peer_session(&c, &target).await.unwrap();
    start_watch(&mut s2, epoch ^ 1, seq).await;
    let mut src = aio::FramedSource::new(&mut s2.r, u64::MAX);
    let d = next_entry(&mut src, Duration::from_secs(10)).await;
    assert!(d.full);
    assert!(
        d.added.contains(&first) && d.added.contains(&third),
        "{d:?}"
    );

    // With roots (`ekabuild-cas-sync-1`, the hints of `CasStage`): one per
    // added path, its CAS root's id.
    let (mut s3, _conn3) = peer_session(&c, &target).await.unwrap();
    start_watch_with(&mut s3, 0, 0, true).await;
    let mut src = aio::FramedSource::new(&mut s3.r, u64::MAX);
    let snap = match ekabuild_wire::cas::read_item(&mut src).await.unwrap() {
        Some(StreamItem::Record(b)) => InventoryDelta::decode_with(&b, true).unwrap(),
        other => panic!("{other:?}"),
    };
    assert!(snap.full && snap.added.contains(&first), "{snap:?}");
    assert_eq!(snap.roots.len(), snap.added.len());
    assert!(snap.roots.iter().all(|r| *r != [0; 32]), "{snap:?}");
    assert_ne!(snap.roots[0], snap.roots[snap.roots.len() - 1]);
}

/// An input-addressed derivation with input sources `srcs`.
fn derivation_with(name: &str, script: &str, srcs: &[StorePath]) -> Derivation {
    let mut d = derivation(name, "");
    d.args = vec![b"-c".as_slice().into(), script.as_bytes().into()];
    d.inputs.srcs = srcs.iter().cloned().collect();
    for o in d.outputs.values_mut() {
        *o = DerivationOutput::Deferred;
    }
    d.env
        .insert(b"out".as_slice().into(), b"".as_slice().into());
    let store_dir = StoreDir::default();
    let read = |p: &StorePath| -> Result<Derivation, DerivationError> {
        Err(DerivationError::Read(p.to_string()))
    };
    let cache = MaskedHashCache::default();
    Masker {
        store_dir: &store_dir,
        read: &read,
        cache: &cache,
        xp: ExperimentalFeatures::default(),
    }
    .fill_in_output_paths(&mut d)
    .unwrap();
    d
}

/// Upload `drv` to `c` and build it; its output path.
async fn build<R, W>(c: &mut Client<R, W>, drv: &Derivation) -> StorePath
where
    R: tokio::io::AsyncRead + Unpin,
    W: tokio::io::AsyncWrite + Unpin,
{
    let text = String::from_utf8(drv.to_aterm(&StoreDir::default()).unwrap()).unwrap();
    let mut refs: BTreeSet<StorePath> = drv.inputs.srcs.clone();
    refs.extend(drv.inputs.drvs.keys().cloned());
    let Response::Path(drv_path) = c
        .call(&Request::AddTextToStore(AddTextToStoreRequest {
            name: format!("{}.drv", drv.name),
            text,
            references: refs,
        }))
        .await
        .unwrap()
    else {
        panic!()
    };
    let req = Request::BuildPathsWithResults(BuildPathsRequest {
        paths: vec![DerivedPath::built(drv_path, OutputsSpec::All)],
        mode: BuildMode::Normal,
    });
    let r = tokio::time::timeout(Duration::from_secs(180), c.call(&req))
        .await
        .unwrap()
        .unwrap();
    let Response::KeyedBuildResults(r) = r else {
        panic!("{r:?}")
    };
    let BuildOutcome::Success(s) = &r[0].result.outcome else {
        panic!("{:?}", r[0].result)
    };
    s.built_outputs["out"].out_path.clone()
}

/// Wait until `p`'s log has a line containing every one of `needles`.
fn wait_log(p: &Peer, needles: &[&str], what: &str) {
    let t0 = Instant::now();
    loop {
        if p.log()
            .lines()
            .any(|l| needles.iter().all(|n| l.contains(n)))
        {
            return;
        }
        assert!(
            t0.elapsed() < Duration::from_secs(60),
            "no {what} in the log:\n{}",
            p.log()
        );
        std::thread::sleep(Duration::from_millis(100));
    }
}

/// WP4 end to end: home A (`max-jobs = 0`) has two `ekabuild://` peers B
/// and C that grant it `build` and `serve`. A follows both inventories by
/// `InventoryWatch`; when an input appears on C, the pushed delta reaches
/// A, and the build that needs it is placed on C, which holds it, not on
/// B. Staging and copy-back go by CAS although A is not trusted there.
///
/// The warm-up build needs a feature only B is listed with, so C's store
/// stays empty until the input appears and C's first delta is the input's
/// (concern 370: a warm-up on C made the wait match C's older deltas).
#[tokio::test(flavor = "multi_thread")]
async fn build_placed_on_the_peer_holding_its_input() {
    if std::env::var_os("EKABUILD_SANDBOX_SHELL").is_none_or(|v| v.is_empty()) {
        eprintln!("skipping: EKABUILD_SANDBOX_SHELL is not set (no /bin/sh in the sandbox)");
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let mut a = Peer::new(&dir.path().join("a"));
    let mut b = Peer::new(&dir.path().join("b"));
    let mut c = Peer::new(&dir.path().join("c"));
    let a_id = a.key("--peer-id");
    let b_id = b.key("--peer-id");
    let c_id = c.key("--peer-id");
    let (bp, cp) = (free_udp_port(), free_udp_port());
    for (p, port) in [(&mut b, bp), (&mut c, cp)] {
        p.start(&format!(
            "peer-listen = 127.0.0.1:{port}\npeer-allow = {a_id}=build,serve\n\
             max-jobs = 1\nbuilders =\nsystem-features = warm\n"
        ));
    }
    let (mb, mc) = (format!("ekabuild://{b_id}"), format!("ekabuild://{c_id}"));
    a.start_logged(
        &format!(
            "max-jobs = 0\nbuilders = {mb}?addr=127.0.0.1:{bp} x86_64-linux - 1 1 warm - ; \
             {mc}?addr=127.0.0.1:{cp} x86_64-linux - 1\n\
             builder-trust = {mb}=trusted-unsigned {mc}=trusted-unsigned\n"
        ),
        Some("warn,ekabuild::place=debug,ekabuild_peer::remote=debug"),
    );
    let mut ca = a.connect().await;
    // A first build loads A's machines, which start their watches. Only B
    // has `warm`: the warm-up never adds paths to C.
    build(
        &mut ca,
        &pipeline_drv("warm-up", "echo warm > $out", "warm", &[]),
    )
    .await;
    for m in [&b_id, &c_id] {
        wait_log(&a, &[m.as_str(), "(watch)", "(full"], "inventory snapshot");
    }

    // An 8 MiB input appears on C (and at home): C pushes it to A.
    let text = "x".repeat(8 << 20);
    let mut cc = c.connect().await;
    let x = add_text(&mut cc, "big-input", &text).await;
    let shown = StoreDir::default().display(&x);
    // The input is C's only path: its delta is the first with 1 path.
    wait_log(
        &a,
        &[c_id.as_str(), "(watch): 1 paths (delta"],
        "pushed delta from C",
    );
    assert_eq!(add_text(&mut ca, "big-input", &text).await, x);

    let drv = derivation_with(
        "needs-big-input",
        &format!("test -s {shown} && echo placed-near-its-input > $out"),
        std::slice::from_ref(&x),
    );
    let out = build(&mut ca, &drv).await;
    let real = |p: &Peer| {
        p.dir
            .join("root")
            .join(StoreDir::default().display(&out).trim_start_matches('/'))
    };
    assert_eq!(
        std::fs::read_to_string(real(&a)).unwrap(),
        "placed-near-its-input\n"
    );
    assert!(real(&c).exists(), "not built on C");
    assert!(!real(&b).exists(), "built on B");
    let log = a.log();
    let placed = log
        .lines()
        .find(|l| l.contains("place ") && l.contains("needs-big-input"))
        .unwrap_or_else(|| panic!("no decision in the log:\n{log}"));
    assert!(placed.contains(&format!("-> {mc}")), "{placed}");
    // Chosen for the input it holds, not by a tie: B would have to stage
    // it (`S` > 0), so its total is higher.
    let num = |key: &str| -> f64 {
        let at = placed.find(key).unwrap() + key.len();
        placed[at..]
            .split(|c: char| c != '.' && !c.is_ascii_digit())
            .next()
            .unwrap()
            .parse()
            .unwrap()
    };
    assert!(placed.contains(&format!("alt={mb}")), "{placed}");
    assert!(num(" T2=") > num(" T="), "{placed}");
    // Staged by CAS though A is not trusted on C: the `build` role.
    assert!(
        log.contains(&format!("staged 1 paths to '{mc}' by CAS")),
        "{log}"
    );
}

// ---------------------------------------------------------------------
// M6 WP5: peer-to-peer intermediates (grants, countersigning, `PeerFetch`,
// relay fallback, holders lost)

use ekabuild_core::BuildResult;
use ekabuild_core::derivation::InputNode;

/// A Nix signing key pair: (`name:secret`, `name:public`).
fn nix_key(name: &str) -> (String, String) {
    let seed: [u8; 32] = SecretKey::generate().to_bytes();
    let sk = ekabuild_subst::SecretKey::from_seed(name, &seed);
    let pk = sk.to_public_key().unwrap().to_string_repr();
    (sk.to_string_repr(), pk)
}

/// Write `text` to `dir/name`; its path.
fn write_file(dir: &Path, name: &str, text: &str) -> String {
    let p = dir.join(name);
    std::fs::write(&p, text).unwrap();
    p.to_str().unwrap().to_owned()
}

/// What differs between the WP5 meshes.
#[derive(Clone, Copy)]
struct MeshOpts {
    /// B honours home's grants (`orchestrate`).
    b_orchestrate: bool,
    /// B signs its outputs (with a key home trusts).
    b_signs: bool,
    /// The machines' supported features steer the stages (`on-a` on A,
    /// `on-b` on B); without, neither has any.
    features: bool,
    /// B's `EKABUILD_TEST_CUT_FETCH_STREAM` (`<bytes>,<cuts>`).
    b_cut: Option<&'static str>,
    /// B runs without `ekabuild-cas-sync-1` (`EKABUILD_TEST_NO_CAS_SYNC`).
    b_no_sync: bool,
}

/// Home (`max-jobs = 0`, logging to a file) and two iroh peers A and B.
/// Home holds an upload key that A and B trust; A signs its outputs with a
/// key home trusts. A and B grant home `build`, `serve` and (A always, B
/// per `opts`) `orchestrate`; neither lists the other.
struct Mesh3 {
    _dir: tempfile::TempDir,
    home: Peer,
    a: Peer,
    b: Peer,
    a_line: String,
    b_line: String,
}

impl Mesh3 {
    fn start(opts: MeshOpts) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let mut home = Peer::new(&dir.path().join("home"));
        let mut a = Peer::new(&dir.path().join("a"));
        let mut b = Peer::new(&dir.path().join("b"));
        let home_id = home.key("--peer-id");
        let a_id = a.key("--peer-id");
        let b_id = b.key("--peer-id");
        let (ap, bp) = (free_udp_port(), free_udp_port());
        let keys = dir.path().join("keys");
        std::fs::create_dir_all(&keys).unwrap();
        let (up_sk, up_pk) = nix_key("home-upload-1");
        let (a_sk, a_pk) = nix_key("peer-a-1");
        let (b_sk, b_pk) = nix_key("peer-b-1");
        let up = write_file(&keys, "upload.sec", &up_sk);
        let a_sec = write_file(&keys, "a.sec", &a_sk);
        let b_sec = write_file(&keys, "b.sec", &b_sk);
        if let Some(cut) = opts.b_cut {
            b.env
                .push(("EKABUILD_TEST_CUT_FETCH_STREAM", cut.to_owned()));
        }
        if opts.b_no_sync {
            b.env.push(("EKABUILD_TEST_NO_CAS_SYNC", "1".to_owned()));
        }
        let fa = if opts.features { "on-a" } else { "-" };
        let fb = if opts.features { "on-b" } else { "-" };
        a.start_logged(
            &format!(
                "peer-listen = 127.0.0.1:{ap}\npeer-allow = {home_id}=build,serve,orchestrate\n\
                 max-jobs = 1\nbuilders =\nsystem-features = on-a\n\
                 trusted-public-keys = {up_pk}\nsecret-key-files = {a_sec}\n"
            ),
            Some("warn,ekabuildd=info"),
        );
        // Without `orchestrate` for home, B honours another node's grants,
        // so A is admitted and its grant (by home) refused.
        let b_roles = if opts.b_orchestrate {
            "build,serve,orchestrate".to_owned()
        } else {
            format!("build,serve {}=orchestrate", SecretKey::generate().public())
        };
        let b_signs = if opts.b_signs {
            format!("secret-key-files = {b_sec}\n")
        } else {
            String::new()
        };
        b.start(&format!(
            "peer-listen = 127.0.0.1:{bp}\npeer-allow = {home_id}={b_roles}\n\
             max-jobs = 1\nbuilders =\nsystem-features = on-b\n\
             trusted-public-keys = {up_pk}\n{b_signs}"
        ));
        let a_line = format!("ekabuild://{a_id}?addr=127.0.0.1:{ap} x86_64-linux - 1 1 {fa} -");
        let b_line = format!("ekabuild://{b_id}?addr=127.0.0.1:{bp} x86_64-linux - 1 1 {fb} -");
        home.start_logged(
            &format!(
                "max-jobs = 0\nbuilders = {a_line} ; {b_line}\n\
                 trusted-public-keys = {a_pk} {b_pk}\n\
                 remote-upload-secret-key-file = {up}\n"
            ),
            Some("warn,ekabuild::transfer=info,ekabuild_peer::remote=debug,ekabuildd=info,ekabuild_sched=info"),
        );
        Self {
            _dir: dir,
            home,
            a,
            b,
            a_line,
            b_line,
        }
    }

    /// Home's machine status (`remote/machines.json`), once it reports
    /// `pred`.
    fn status(&self, pred: impl Fn(&serde_json::Value) -> bool) -> serde_json::Value {
        let file = self
            .home
            .dir
            .join("root/nix/var/nix/ekabuild/remote/machines.json");
        let t0 = Instant::now();
        loop {
            if let Ok(t) = std::fs::read_to_string(&file)
                && let Ok(v) = serde_json::from_str::<serde_json::Value>(&t)
                && pred(&v)
            {
                return v;
            }
            assert!(
                t0.elapsed() < Duration::from_secs(30),
                "status never matched: {}\n{}",
                std::fs::read_to_string(&file).unwrap_or_default(),
                self.home.log()
            );
            std::thread::sleep(Duration::from_millis(200));
        }
    }
}

/// The machine of `status` whose id starts with `line`'s URI.
fn machine<'a>(status: &'a serde_json::Value, line: &str) -> &'a serde_json::Value {
    find_machine(status, line).unwrap_or_else(|| panic!("no machine {line} in {status}"))
}

/// [`machine`], or `None` while `status` does not list it.
fn find_machine<'a>(status: &'a serde_json::Value, line: &str) -> Option<&'a serde_json::Value> {
    let uri = line.split_whitespace().next()?;
    let node = uri.split('?').next()?;
    status["machines"]
        .as_array()?
        .iter()
        .find(|m| m["id"].as_str().is_some_and(|id| id.starts_with(node)))
}

/// A derivation running `script`, requiring `features`, with `inputs`
/// (other derivations, output `out`).
fn pipeline_drv(name: &str, script: &str, features: &str, inputs: &[&Derivation]) -> Derivation {
    let store_dir = StoreDir::default();
    let mut d = derivation(name, "");
    d.args = vec![b"-c".as_slice().into(), script.as_bytes().into()];
    if !features.is_empty() {
        d.env.insert(
            b"requiredSystemFeatures".as_slice().into(),
            features.as_bytes().into(),
        );
    }
    let mut known: BTreeMap<StorePath, Derivation> = BTreeMap::new();
    for i in inputs {
        let p = i.store_path(&store_dir).unwrap();
        d.inputs.drvs.insert(p.clone(), InputNode::outputs(["out"]));
        known.insert(p, (*i).clone());
    }
    for o in d.outputs.values_mut() {
        *o = DerivationOutput::Deferred;
    }
    d.env
        .insert(b"out".as_slice().into(), b"".as_slice().into());
    let read = |p: &StorePath| -> Result<Derivation, DerivationError> {
        known
            .get(p)
            .cloned()
            .ok_or_else(|| DerivationError::Read(p.to_string()))
    };
    let cache = MaskedHashCache::default();
    Masker {
        store_dir: &store_dir,
        read: &read,
        cache: &cache,
        xp: ExperimentalFeatures::default(),
    }
    .fill_in_output_paths(&mut d)
    .unwrap();
    d
}

fn out_of(d: &Derivation) -> StorePath {
    let DerivationOutput::InputAddressed { path } = &d.outputs["out"] else {
        panic!("{d:?}")
    };
    path.clone()
}

/// Upload `d` (its input derivations first).
async fn upload_drv(c: &mut Client, d: &Derivation, inputs: &[&Derivation]) -> StorePath {
    for i in inputs {
        Box::pin(upload_drv(c, i, &[])).await;
    }
    let text = String::from_utf8(d.to_aterm(&StoreDir::default()).unwrap()).unwrap();
    let refs: BTreeSet<StorePath> = d.inputs.drvs.keys().cloned().collect();
    match c
        .call(&Request::AddTextToStore(AddTextToStoreRequest {
            name: format!("{}.drv", d.name),
            text,
            references: refs,
        }))
        .await
        .unwrap()
    {
        Response::Path(p) => {
            assert_eq!(p, d.store_path(&StoreDir::default()).unwrap());
            p
        }
        r => panic!("{r:?}"),
    }
}

/// Build `drv_path`'s `out`.
async fn build_drv(c: &mut Client, drv_path: &StorePath) -> BuildResult {
    let req = Request::BuildPathsWithResults(BuildPathsRequest {
        paths: vec![DerivedPath::built(drv_path.clone(), OutputsSpec::All)],
        mode: BuildMode::Normal,
    });
    let (log, r) = tokio::time::timeout(Duration::from_secs(240), c.call_logged(&req))
        .await
        .expect("the build timed out");
    let Response::KeyedBuildResults(mut r) = r.unwrap() else {
        panic!("{log}")
    };
    let r = r.remove(0).result;
    if !matches!(r.outcome, BuildOutcome::Success(_)) {
        eprintln!("build log of '{drv_path}':\n{log}");
    }
    r
}

fn sandbox_shell() -> bool {
    if std::env::var_os("EKABUILD_SANDBOX_SHELL").is_none_or(|v| v.is_empty()) {
        eprintln!("skipping: EKABUILD_SANDBOX_SHELL is not set (no /bin/sh in the sandbox)");
        return false;
    }
    true
}

/// Lines of stage 1's output.
const LINES: usize = 131_072;

/// The two-stage pipeline: stage 1 (about 6 MiB of pseudo-random numbers,
/// written by shell builtins only: the sandbox has nothing but `/bin/sh`)
/// needs `on-b`; stage 2 (its line count, no reference to it) needs `on-a`.
fn pipeline(features: bool, tag: &str) -> (Derivation, Derivation) {
    pipeline_seeded(features, tag, 7)
}

/// [`pipeline`] with stage 1's generator seeded with `seed` (another
/// content of the same size and compressibility).
fn pipeline_seeded(features: bool, tag: &str, seed: u32) -> (Derivation, Derivation) {
    let (fa, fb) = if features { ("on-a", "on-b") } else { ("", "") };
    let s1 = pipeline_drv(
        &format!("stage1-{tag}"),
        &format!(
            "x={seed}; i=0; while [ $i -lt {LINES} ]; do \
             a=$(( (x * 1103515245 + 12345) % 2147483648 )); \
             b=$(( (a * 1103515245 + 12345) % 2147483648 )); \
             c=$(( (b * 1103515245 + 12345) % 2147483648 )); \
             x=$(( (c * 1103515245 + 12345) % 2147483648 )); \
             printf '%d %d %d %d\n' $a $b $c $x; i=$((i + 1)); done > $out"
        ),
        fb,
        &[],
    );
    let shown = StoreDir::default().display(&out_of(&s1));
    let s2 = pipeline_drv(
        &format!("stage2-{tag}"),
        &format!("n=0; while read l; do n=$((n + 1)); done < {shown}; echo $n > $out"),
        fa,
        &[&s1],
    );
    (s1, s2)
}

fn real(p: &Peer, path: &StorePath) -> PathBuf {
    p.dir
        .join("root")
        .join(StoreDir::default().display(path).trim_start_matches('/'))
}

/// E1 (`docs/m6-design.md` §1.2): stage 1 builds on B, stage 2 on A and
/// consumes stage 1's output. A fetches it directly from B under home's
/// grant: **no intermediate byte crosses home's links** (relayed bytes 0,
/// no fallback, nothing copied back from B, the intermediate never valid
/// at home), and stage 2's output arrives home signed by A.
#[tokio::test(flavor = "multi_thread")]
async fn intermediates_go_peer_to_peer() {
    if !sandbox_shell() {
        return;
    }
    let m = Mesh3::start(MeshOpts {
        b_orchestrate: true,
        b_signs: true,
        features: true,
        b_cut: None,
        b_no_sync: false,
    });
    let (s1, s2) = pipeline(true, "e1");
    let mut c = m.home.connect().await;
    let drv = upload_drv(&mut c, &s2, &[&s1]).await;
    let r = build_drv(&mut c, &drv).await;
    let BuildOutcome::Success(s) = &r.outcome else {
        panic!("{r:?}\n{}", m.home.log())
    };
    let out = &s.built_outputs["out"].out_path;
    let (o1, o2) = (out_of(&s1), out_of(&s2));
    assert_eq!(out, &o2);
    assert_eq!(
        std::fs::read_to_string(real(&m.home, &o2)).unwrap(),
        format!("{LINES}\n")
    );
    // Built where they had to be; the intermediate reached A, not home.
    assert!(real(&m.b, &o1).exists() && real(&m.a, &o1).exists());
    assert!(real(&m.a, &o2).exists() && !real(&m.b, &o2).exists());
    assert!(!c.is_valid(&o1).await, "the intermediate came home");
    assert!(!real(&m.home, &o1).exists());

    // The counters (§1.2 E1).
    // (The file is rewritten every 2 s: wait for the copy-back.)
    let st = m.status(|v| {
        v["machines"].as_array().is_some_and(|ms| {
            ms.iter().any(|x| {
                x["transfer"]["fetchedPaths"] == 1
                    && x["builds"].as_array().is_some_and(|b| !b.is_empty())
            })
        })
    });
    assert_eq!(st["homeLink"]["relayedBytes"], 0, "{st}");
    assert_eq!(st["homeLink"]["relayFallbacks"], 0, "{st}");
    let (ma, mb) = (machine(&st, &m.a_line), machine(&st, &m.b_line));
    assert_eq!(ma["transfer"]["relayedBytes"], 0, "{st}");
    assert_eq!(ma["transfer"]["peerPaths"], 1, "{st}");
    assert!(
        ma["transfer"]["peerBytes"].as_u64().unwrap() >= 1 << 20,
        "{st}"
    );
    assert_eq!(ma["transfer"]["peerFallbacks"], 0, "{st}");
    // Placement pinged both peers for `W` (concern 169 (b)).
    for x in [ma, mb] {
        assert!(x["load"]["slotsTotal"].as_u64().unwrap() >= 1, "{st}");
        assert!(x["load"]["freeStore"].as_u64().unwrap() > 0, "{st}");
    }
    // Nothing was copied back from B; only stage 2's output from A.
    assert_eq!(mb["transfer"]["fetchedPaths"], 0, "{st}");
    assert_eq!(mb["transfer"]["fetchedBytes"], 0, "{st}");
    assert_eq!(ma["transfer"]["fetchedPaths"], 1, "{st}");
    assert!(
        ma["transfer"]["fetchedBytes"].as_u64().unwrap() < 1 << 20,
        "{st}"
    );
    // Per build: stage 2's inputs took no byte of home's link.
    let b2 = ma["builds"]
        .as_array()
        .unwrap()
        .iter()
        .find(|b| b["derivation"].as_str().unwrap().ends_with("stage2-e1.drv"))
        .unwrap_or_else(|| panic!("{st}"));
    assert_eq!(b2["relayedBytes"], 0, "{st}");
    assert_eq!(b2["homeBytes"], 0, "{st}");
    assert!(b2["peerBytes"].as_u64().unwrap() >= 1 << 20, "{st}");
    // `bw(B→A)` was learnt for the cost model.
    let bw = &ma["pairBandwidth"];
    assert!(
        bw.as_object()
            .unwrap()
            .values()
            .all(|v| v.as_f64().unwrap() > 0.0)
            && !bw.as_object().unwrap().is_empty(),
        "{st}"
    );

    // The final output came home signed by A, checked by signature.
    let Response::PathInfo(Some(info)) = c.call(&Request::QueryPathInfo(o2.clone())).await.unwrap()
    else {
        panic!()
    };
    assert!(
        info.sigs.iter().any(|s| s.key_name == "peer-a-1"),
        "{:?}",
        info.sigs
    );
    assert_eq!(st["imports"]["unchecked"], 0, "{st}");
    assert!(st["imports"]["bySignature"].as_u64().unwrap() >= 1, "{st}");
    // A adopted the intermediate under its own rule: home's
    // countersignature (A does not trust B's key).
    let mut ca = m.a.connect().await;
    let Response::PathInfo(Some(i1)) = ca.call(&Request::QueryPathInfo(o1.clone())).await.unwrap()
    else {
        panic!()
    };
    assert!(
        i1.sigs.iter().any(|s| s.key_name == "home-upload-1"),
        "{:?}",
        i1.sigs
    );
    let log = m.home.log();
    assert!(log.contains("peer to peer"), "{log}");
    // Every peer has `ekabuild-cas-sync-1`, but no path here has a base on
    // its receiver, so every transfer kept the complete sequence (concern
    // 269); `cas_sync_tests` cover the single-round-trip ops.
    print_phases(&m);
}

/// Print the per-phase timings of the transfers (§8 step 1 of the sync
/// proposal) from A's and home's logs.
fn print_phases(m: &Mesh3) {
    let (a, home) = (m.a.log(), m.home.log());
    for l in a.lines().chain(home.lines()).filter(|l| {
        l.contains("directly from peer")
            || l.contains("copy-back from")
            || l.contains("staged ")
            || l.contains("staging to")
    }) {
        eprintln!("phases: {l}");
    }
}

/// B does not honour home's grants (home has no `orchestrate` there), so it
/// refuses the grant A presents: home falls back to relaying the
/// intermediate (counted), with its countersignature so that A still
/// accepts it. (A node B does not know at all is refused at the handshake
/// when no node has `orchestrate` there:
/// `peer_sessions_are_untrusted_and_strangers_refused`.)
#[tokio::test(flavor = "multi_thread")]
async fn refused_grant_falls_back_to_a_relay() {
    if !sandbox_shell() {
        return;
    }
    let m = Mesh3::start(MeshOpts {
        b_orchestrate: false,
        b_signs: true,
        features: true,
        b_cut: None,
        b_no_sync: false,
    });
    let (s1, s2) = pipeline(true, "refused");
    let mut c = m.home.connect().await;
    let drv = upload_drv(&mut c, &s2, &[&s1]).await;
    let r = build_drv(&mut c, &drv).await;
    assert!(
        matches!(r.outcome, BuildOutcome::Success(_)),
        "{r:?}\n{}",
        m.home.log()
    );
    // Wait for a status written after stage 2 finished on A (concern 217).
    // The fallback is counted when the grant is refused, before the relay;
    // the relayed paths and bytes as the relay runs. A file written in
    // between (every 2 s) already shows `relayFallbacks: 1`, so waiting for
    // that alone could read relay counters that had not landed yet.
    let a_line = m.a_line.clone();
    let st = m.status(move |v| {
        v["homeLink"]["relayFallbacks"] == 1
            && find_machine(v, &a_line).is_some_and(|a| {
                a["running"].as_array().is_some_and(|r| r.is_empty())
                    && a["builds"].as_array().is_some_and(|b| {
                        b.iter().any(|b| {
                            b["derivation"]
                                .as_str()
                                .is_some_and(|d| d.ends_with("stage2-refused.drv"))
                        })
                    })
            })
    });
    let ma = machine(&st, &m.a_line);
    assert_eq!(ma["transfer"]["peerPaths"], 0, "{st}");
    assert_eq!(ma["transfer"]["peerFallbacks"], 1, "{st}");
    assert_eq!(ma["transfer"]["relayedPaths"], 1, "{st}");
    assert!(
        ma["transfer"]["relayedBytes"].as_u64().unwrap() >= 1 << 20,
        "{st}"
    );
    assert!(
        st["homeLink"]["relayedBytes"].as_u64().unwrap() >= 1 << 20,
        "{st}"
    );
    assert!(real(&m.a, &out_of(&s1)).exists());
    assert!(!c.is_valid(&out_of(&s1)).await);
    let log = m.home.log();
    assert!(
        log.contains("through home") && log.contains("grant refused: grants by node"),
        "{log}"
    );
}

/// An intermediate that B did not sign, from a strict machine: home
/// refuses to vouch for it (Decision 33), so it is never fetched or
/// relayed, and the consumer fails with the import refusal.
#[tokio::test(flavor = "multi_thread")]
async fn unsigned_intermediate_from_a_strict_machine_is_refused() {
    if !sandbox_shell() {
        return;
    }
    let m = Mesh3::start(MeshOpts {
        b_orchestrate: true,
        b_signs: false,
        features: true,
        b_cut: None,
        b_no_sync: false,
    });
    let (s1, s2) = pipeline(true, "unsigned");
    let mut c = m.home.connect().await;
    let drv = upload_drv(&mut c, &s2, &[&s1]).await;
    let r = build_drv(&mut c, &drv).await;
    let BuildOutcome::Failure(f) = &r.outcome else {
        panic!("{r:?}")
    };
    assert_eq!(
        f.status,
        ekabuild_core::BuildFailureStatus::MiscFailure,
        "{f:?}"
    );
    let b_uri = m.b_line.split_whitespace().next().unwrap();
    let want = "lacks a valid signature by a key trusted for that machine";
    assert!(
        f.msg.contains(want) && f.msg.contains(b_uri.split('?').next().unwrap()),
        "{f:?}"
    );
    let o1 = out_of(&s1);
    assert!(real(&m.b, &o1).exists());
    assert!(!real(&m.a, &o1).exists(), "A got the unsigned intermediate");
    assert!(!c.is_valid(&o1).await);
    let st = m.status(|v| v["machines"].is_array());
    assert_eq!(st["homeLink"]["relayedBytes"], 0, "{st}");
    assert_eq!(machine(&st, &m.a_line)["transfer"]["peerPaths"], 0, "{st}");
}

/// B is lost after building stage 1 (E3): A cannot fetch from it, nor can
/// home relay from it, so B is dropped as the holder and stage 1 is
/// rebuilt on A (re-placed); stage 2 then completes. No partial path is
/// valid anywhere.
#[tokio::test(flavor = "multi_thread")]
async fn lost_holder_is_rebuilt_elsewhere() {
    if !sandbox_shell() {
        return;
    }
    let mut m = Mesh3::start(MeshOpts {
        b_orchestrate: true,
        b_signs: true,
        features: false,
        b_cut: None,
        b_no_sync: false,
    });
    let (s1, s2) = pipeline(false, "lost");
    let (o1, o2) = (out_of(&s1), out_of(&s2));
    // Another consumer of stage 1, so that stage 1 is built on B and stays
    // there (only the consumer's output is wanted at home).
    let shown = StoreDir::default().display(&o1);
    let probe = pipeline_drv(
        "probe-lost",
        &format!("n=0; while read l; do n=$((n + 1)); done < {shown}; echo $n > $out"),
        "",
        &[&s1],
    );
    let mut c = m.home.connect().await;
    // Both on B only (this client's own machines, D3).
    c.call(&common::set_options(&[
        ("builders", m.b_line.as_str()),
        ("max-jobs", "0"),
    ]))
    .await
    .unwrap();
    let dp = upload_drv(&mut c, &probe, &[&s1]).await;
    let r = build_drv(&mut c, &dp).await;
    assert!(matches!(r.outcome, BuildOutcome::Success(_)), "{r:?}");
    assert!(real(&m.b, &o1).exists());
    assert!(!c.is_valid(&o1).await);
    // B goes away for good.
    m.b.stop();
    // Stage 2 on A only.
    let mut c = m.home.connect().await;
    c.call(&common::set_options(&[
        ("builders", m.a_line.as_str()),
        ("max-jobs", "0"),
    ]))
    .await
    .unwrap();
    let d2 = upload_drv(&mut c, &s2, &[&s1]).await;
    let r = build_drv(&mut c, &d2).await;
    let BuildOutcome::Success(_) = &r.outcome else {
        panic!("{r:?}\n{}", m.home.log())
    };
    assert_eq!(
        std::fs::read_to_string(real(&m.home, &o2)).unwrap(),
        format!("{LINES}\n")
    );
    // Rebuilt on A (and copied home for the rebuild's demand).
    assert!(real(&m.a, &o1).exists());
    let log = m.home.log();
    assert!(log.contains("dropping it as a holder"), "{log}");
}

/// E2 end to end (`docs/m6-design.md` §1.2, §6.2): the source cuts A's
/// object stream three times (B's fault hook,
/// `EKABUILD_TEST_CUT_FETCH_STREAM`, as a lost connection), each after
/// 256 KiB. A re-dials B, re-presents home's grant, asks what is still
/// missing and goes on: the fetch completes peer to peer (no relay, no
/// fallback) with 3 resumes, and re-sends at most one commit window
/// (here: almost nothing, since a cut commits the verified records). The
/// bytes are compared with an uncut fetch of a second intermediate of the
/// same size and compressibility (another generator seed).
#[tokio::test(flavor = "multi_thread")]
async fn peer_fetch_cut_mid_transfer_resumes() {
    if !sandbox_shell() {
        return;
    }
    let m = Mesh3::start(MeshOpts {
        b_orchestrate: true,
        b_signs: true,
        features: true,
        b_cut: Some("262144,3"),
        b_no_sync: false,
    });
    let mut c = m.home.connect().await;
    let mut peer_bytes = Vec::new();
    // The hook's three cuts go to the first fetch; the second is uncut.
    for (tag, seed) in [("cut", 11), ("whole", 13)] {
        let (s1, s2) = pipeline_seeded(true, tag, seed);
        let drv = upload_drv(&mut c, &s2, &[&s1]).await;
        let r = build_drv(&mut c, &drv).await;
        assert!(
            matches!(r.outcome, BuildOutcome::Success(_)),
            "{r:?}\n{}",
            m.home.log()
        );
        assert_eq!(
            std::fs::read_to_string(real(&m.home, &out_of(&s2))).unwrap(),
            format!("{LINES}\n")
        );
        assert!(
            !c.is_valid(&out_of(&s1)).await,
            "the intermediate came home"
        );
        let n = peer_bytes.len() as u64 + 1;
        let st = m.status(|v| {
            v["machines"].as_array().is_some_and(|ms| {
                ms.iter()
                    .any(|x| x["transfer"]["peerPaths"] == n && x["transfer"]["fetchedPaths"] == n)
            })
        });
        assert_eq!(st["homeLink"]["relayedBytes"], 0, "{st}");
        assert_eq!(st["homeLink"]["relayFallbacks"], 0, "{st}");
        let ma = machine(&st, &m.a_line);
        assert_eq!(ma["transfer"]["peerFallbacks"], 0, "{st}");
        peer_bytes.push(ma["transfer"]["peerBytes"].as_u64().unwrap());
    }
    let log = m.home.log();
    assert!(log.contains("(3 resumes)"), "{log}");
    let cut = peer_bytes[0];
    let whole = peer_bytes[1] - peer_bytes[0];
    eprintln!("E2: cut 3x: {cut} bytes; uncut: {whole} bytes");
    // Never restarted from zero: a restart would re-send at least the
    // 3 × 256 KiB before the cuts (about 30% more).
    assert!(whole >= 1 << 20, "{whole}");
    assert!(
        cut <= whole + whole / 20,
        "the cut fetch sent {cut} bytes, the uncut one {whole}"
    );
}

/// A source peer without `ekabuild-cas-sync-1` (B, with the test hook
/// `EKABUILD_TEST_NO_CAS_SYNC`): A fetches the intermediate from it with
/// the complete sequence (`CasManifests`, `CasDeltas`, `CasFetchStream`),
/// still peer to peer; home stages to B and copies back from it the same
/// way.
#[tokio::test(flavor = "multi_thread")]
async fn peer_without_cas_sync_falls_back() {
    if !sandbox_shell() {
        return;
    }
    let m = Mesh3::start(MeshOpts {
        b_orchestrate: true,
        b_signs: true,
        features: true,
        b_cut: None,
        b_no_sync: true,
    });
    let (s1, s2) = pipeline(true, "nosync");
    let mut c = m.home.connect().await;
    let drv = upload_drv(&mut c, &s2, &[&s1]).await;
    let r = build_drv(&mut c, &drv).await;
    assert!(
        matches!(r.outcome, BuildOutcome::Success(_)),
        "{r:?}\n{}",
        m.home.log()
    );
    assert_eq!(
        std::fs::read_to_string(real(&m.home, &out_of(&s2))).unwrap(),
        format!("{LINES}\n")
    );
    assert!(real(&m.a, &out_of(&s1)).exists());
    let st = m.status(|v| {
        v["machines"].as_array().is_some_and(|ms| {
            ms.iter()
                .any(|x| x["transfer"]["peerPaths"] == 1 && x["transfer"]["fetchedPaths"] == 1)
        })
    });
    assert_eq!(st["homeLink"]["relayedBytes"], 0, "{st}");
    assert_eq!(st["homeLink"]["relayFallbacks"], 0, "{st}");
    let alog = m.a.log();
    assert!(alog.contains("directly from peer"), "{alog}");
    assert!(!alog.contains("by sync"), "{alog}");
    print_phases(&m);
}

// ---------------------------------------------------------------------
// Relays (concern 166, D4): `peer-relays` and a machine's `relay=` through
// a local iroh relay (`iroh-relay`'s server, a dev-dependency only).

/// A local relay without TLS on loopback: the server and its `http://` URL.
async fn local_relay() -> (iroh_relay::server::Server, String) {
    let mut cfg = iroh_relay::server::ServerConfig::default();
    cfg.relay = Some(iroh_relay::server::RelayConfig::new(
        std::net::SocketAddr::from(([127, 0, 0, 1], 0)),
    ));
    let server = iroh_relay::server::Server::spawn(cfg).await.unwrap();
    let url = format!("http://{}/", server.http_addr().unwrap());
    (server, url)
}

/// Home knows B by node id and relay only (`ekabuild://<id>?relay=…`, no
/// `addr=`), and has no `peer-relays` of its own: the machine's `relay=`
/// alone must get the first packets to B, whose endpoint is homed on the
/// relay by its `peer-relays`. The build runs on B and comes back; the
/// relay saw both endpoints and forwarded datagrams between them. (On
/// loopback iroh may then move the connection to a direct path; the VM
/// test `vm-peers` blocks UDP between the peers, so there every byte goes
/// through the relay.)
#[tokio::test(flavor = "multi_thread")]
async fn build_through_a_local_relay() {
    if !sandbox_shell() {
        return;
    }
    let (relay, url) = local_relay().await;
    let dir = tempfile::tempdir().unwrap();
    let mut a = Peer::new(&dir.path().join("a"));
    let mut b = Peer::new(&dir.path().join("b"));
    let a_id = a.key("--peer-id");
    let b_id = b.key("--peer-id");
    let port = free_udp_port();
    b.start_logged(
        &format!(
            "peer-listen = 127.0.0.1:{port}\npeer-relays = {url}\npeer-allow = {a_id}=build\n\
             max-jobs = 1\nbuilders =\n"
        ),
        Some("info"),
    );
    let machine = format!("ekabuild://{b_id}?relay={url}");
    a.start_logged(
        &format!(
            "max-jobs = 0\nbuilders = {machine} x86_64-linux - 1\n\
             builder-trust = ekabuild://{b_id}=trusted-unsigned\n"
        ),
        Some("info"),
    );

    let mut c = a.connect().await;
    let drv = derivation("over-a-relay", "echo built-via-relay > $out");
    let drv_path = upload_drv(&mut c, &drv, &[]).await;
    let r = build_drv(&mut c, &drv_path).await;
    let BuildOutcome::Success(s) = &r.outcome else {
        panic!("{r:?}\nhome:\n{}\nB:\n{}", a.log(), b.log())
    };
    let out = &s.built_outputs["out"].out_path;
    assert_eq!(
        std::fs::read_to_string(real(&a, out)).unwrap(),
        "built-via-relay\n"
    );
    assert!(real(&b, out).exists(), "not built on B");

    let m = &relay.metrics().server;
    assert!(m.accepts.get() >= 2, "accepts {}", m.accepts.get());
    assert!(
        m.unique_client_keys.get() >= 2,
        "unique keys {}",
        m.unique_client_keys.get()
    );
    assert!(
        m.send_packets_sent.get() > 0 && m.bytes_sent.get() > 0,
        "nothing relayed: {} packets, {} bytes",
        m.send_packets_sent.get(),
        m.bytes_sent.get()
    );
}
