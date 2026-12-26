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

use common::Client;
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
}

impl Peer {
    fn new(dir: &Path) -> Self {
        for d in ["root", "etc"] {
            std::fs::create_dir_all(dir.join(d)).unwrap();
        }
        Self {
            dir: dir.to_owned(),
            child: None,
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
        let t0 = Instant::now();
        while !self.socket().exists() {
            if let Some(st) = self.child.as_mut().unwrap().try_wait().unwrap() {
                panic!("daemon exited: {st}");
            }
            assert!(t0.elapsed() < Duration::from_secs(30), "no socket");
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    async fn connect(&self) -> Client {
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

/// A free UDP port on loopback (for `peer-listen`).
fn free_udp_port() -> u16 {
    std::net::UdpSocket::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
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
async fn start_watch(s: &mut PeerClient, epoch: u64, seq: u64) {
    let req = WatchRequest {
        epoch,
        seq,
        samples: false,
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
async fn build(c: &mut Client, drv: &Derivation) -> StorePath {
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
             max-jobs = 1\nbuilders =\n"
        ));
    }
    let (mb, mc) = (format!("ekabuild://{b_id}"), format!("ekabuild://{c_id}"));
    a.start_logged(
        &format!(
            "max-jobs = 0\nbuilders = {mb}?addr=127.0.0.1:{bp} x86_64-linux - 1 ; \
             {mc}?addr=127.0.0.1:{cp} x86_64-linux - 1\n\
             builder-trust = {mb}=trusted-unsigned {mc}=trusted-unsigned\n"
        ),
        Some("warn,ekabuild::place=debug,ekabuild_peer::remote=debug"),
    );
    let mut ca = a.connect().await;
    // A first build loads A's machines, which start their watches.
    build(&mut ca, &derivation("warm-up", "echo warm > $out")).await;
    for m in [&b_id, &c_id] {
        wait_log(&a, &[m.as_str(), "(watch)", "(full"], "inventory snapshot");
    }

    // An 8 MiB input appears on C (and at home): C pushes it to A.
    let text = "x".repeat(8 << 20);
    let mut cc = c.connect().await;
    let x = add_text(&mut cc, "big-input", &text).await;
    let shown = StoreDir::default().display(&x);
    wait_log(
        &a,
        &[c_id.as_str(), "(watch)", "(delta"],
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
