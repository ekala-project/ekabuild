//! `ekabuild-reserve-1` between ekabuildd peers over iroh
//! (`docs/m7-design.md` §5.2, M7d WP13): one builder B with
//! `peer-reservations = on` and `max-jobs = 1`, and two orchestrators.
//!
//! - over the wire: grants while a slot is free, queues behind it,
//!   `peer-share` weights in the shares report, only the reserving
//!   orchestrator may see, bind or cancel, an unused grant expires after
//!   `peer-reserve-ttl`, a bound grant is released when its session ends,
//!   unsupported shapes are refused, and after a restart old tokens are
//!   `Refused{restarted}`; without the setting the feature is not offered;
//! - end to end: two orchestrator daemons build on B at once through
//!   `ekabuild://` machines; each reserves, one queues behind the other,
//!   and both builds succeed (needs `EKABUILD_SANDBOX_SHELL`);
//! - late binding: one orchestrator, two builders: a job reserves on
//!   both, runs on the one that grants first, and its reservation on the
//!   other is cancelled (concern 225).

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
use ekabuild_wire::daemon::{AddTextToStoreRequest, BuildPathsRequest, OpError, Request, Response};
use ekabuild_wire::peer::{
    RefuseReason, ReserveAnswer, ReserveRequest, ReserveStatusReport, ReserveStatusRequest,
    ReserveToken,
};
use ekabuild_wire::version::{FEATURE_EKABUILD_PEER, FEATURE_EKABUILD_RESERVE};
use ekabuild_wire::worker::{BuildMode, Op};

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

    fn log(&self) -> String {
        std::fs::read_to_string(self.dir.join("daemon.log")).unwrap_or_default()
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

    fn id(&self) -> String {
        let out = self.command().arg("--peer-id").output().unwrap();
        assert!(out.status.success());
        String::from_utf8(out.stdout).unwrap().trim().to_owned()
    }

    /// Start with `conf`; the log (reservation decisions at debug) goes
    /// to `daemon.log`.
    fn start(&mut self, conf: &str) {
        std::fs::write(
            self.dir.join("etc/nix.conf"),
            format!("substituters =\nbuild-users-group =\nrequire-sigs = false\n{conf}"),
        )
        .unwrap();
        let _ = std::fs::remove_file(self.socket());
        let mut cmd = self.command();
        cmd.args(["--coexistence", "isolated", "--force-trusted"])
            .env("EKABUILD_LOG", "info,ekabuildd::reserve=debug")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(std::fs::File::create(self.dir.join("daemon.log")).unwrap());
        self.child = Some(cmd.spawn().unwrap());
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

type PeerClient = Client<iroh::endpoint::RecvStream, iroh::endpoint::SendStream>;

fn target(id: &str, port: u16) -> PeerTarget {
    PeerTarget {
        node: id.parse().unwrap(),
        addrs: vec![format!("127.0.0.1:{port}").parse().unwrap()],
        relay: None,
    }
}

/// A session to `t` as the node of `c`, offering the reservation feature.
async fn session(c: &IrohConnector, t: &PeerTarget) -> (PeerClient, iroh::endpoint::Connection) {
    let (send, recv, conn) = tokio::time::timeout(Duration::from_secs(60), c.open(t))
        .await
        .unwrap()
        .unwrap();
    let v =
        WorkerVersion::latest().with_features([FEATURE_EKABUILD_PEER, FEATURE_EKABUILD_RESERVE]);
    let client = tokio::time::timeout(
        Duration::from_secs(60),
        Client::handshake_over(recv, send, &v, StoreDir::default()),
    )
    .await
    .unwrap();
    (client, conn)
}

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

fn shape() -> ReserveRequest {
    ReserveRequest {
        system: "x86_64-linux".into(),
        ..ReserveRequest::default()
    }
}

async fn reserve(c: &mut PeerClient, req: &ReserveRequest) -> ReserveAnswer {
    ReserveAnswer::decode(&private(c, Op::ReserveSlot, &req.encode()).await.unwrap()).unwrap()
}

async fn status(c: &mut PeerClient, t: Option<ReserveToken>, wait_ms: u64) -> ReserveStatusReport {
    let q = ReserveStatusRequest { token: t, wait_ms };
    ReserveStatusReport::decode(&private(c, Op::ReserveStatus, &q.encode()).await.unwrap()).unwrap()
}

async fn bind(c: &mut PeerClient, t: ReserveToken) -> ReserveAnswer {
    ReserveAnswer::decode(&private(c, Op::ReserveBind, &t.encode()).await.unwrap()).unwrap()
}

async fn cancel(c: &mut PeerClient, t: ReserveToken) -> bool {
    private(c, Op::ReserveCancel, &t.encode()).await.unwrap() == 1u64.to_le_bytes()
}

fn refusal(a: &ReserveAnswer) -> Option<RefuseReason> {
    match a {
        ReserveAnswer::Refused { reason, .. } => Some(*reason),
        _ => None,
    }
}

/// The protocol over iroh against one builder, two orchestrators.
#[tokio::test(flavor = "multi_thread")]
async fn reservations_queue_bind_expire_and_survive_restarts() {
    let dir = tempfile::tempdir().unwrap();
    let mut b = Peer::new(&dir.path().join("b"));
    let b_id = b.id();
    let (k1, k2, k3) = (
        SecretKey::generate(),
        SecretKey::generate(),
        SecretKey::generate(),
    );
    let (o1, o2, o3) = (
        k1.public().to_string(),
        k2.public().to_string(),
        k3.public().to_string(),
    );
    let port = free_udp_port();
    let conf = format!(
        "peer-listen = 127.0.0.1:{port}\npeer-allow = {o1}=build {o2}=build {o3}=serve\n\
         max-jobs = 1\nbuilders =\nsystem = x86_64-linux\npeer-reservations = on\n\
         peer-share = {o1}=2\npeer-reserve-ttl = 2\n"
    );
    b.start(&conf);
    let t = target(&b_id, port);
    let c1 = IrohConnector::new(EndpointConfig::dial_only(k1));
    let c2 = IrohConnector::new(EndpointConfig::dial_only(k2));
    let c3 = IrohConnector::new(EndpointConfig::dial_only(k3));
    let (mut s1, _x1) = session(&c1, &t).await;
    let (mut s2, _x2) = session(&c2, &t).await;
    assert!(s1.version.has_feature(FEATURE_EKABUILD_RESERVE));

    // o2 gets the only slot; o1 queues behind it.
    let a2 = reserve(&mut s2, &shape()).await;
    let ReserveAnswer::Granted { token: g2, .. } = a2 else {
        panic!("{a2:?}")
    };
    let a1 = reserve(&mut s1, &shape()).await;
    let ReserveAnswer::Queued {
        token: q1,
        position: 1,
        ..
    } = a1
    else {
        panic!("{a1:?}")
    };
    // Only o1 may look at, bind or cancel its reservation.
    let peek = status(&mut s2, Some(q1), 0).await;
    assert_eq!(
        peek.answer.as_ref().and_then(refusal),
        Some(RefuseReason::Expired)
    );
    assert!(!cancel(&mut s2, q1).await);
    assert_eq!(
        refusal(&bind(&mut s2, q1).await),
        Some(RefuseReason::Expired)
    );
    // Still queued, polled within the ttl.
    let st = status(&mut s1, Some(q1), 300).await;
    assert!(
        matches!(st.answer, Some(ReserveAnswer::Queued { .. })),
        "{st:?}"
    );
    // The shares: o1 weighs 2, o2 holds the slot.
    assert_eq!(st.slots, 1);
    let w: BTreeMap<&str, (u64, u64, u64)> = st
        .shares
        .iter()
        .map(|s| {
            (
                s.orchestrator.as_str(),
                (s.weight_milli, s.granted, s.queued),
            )
        })
        .collect();
    assert_eq!(w[o1.as_str()], (2000, 0, 1));
    assert_eq!(w[o2.as_str()], (1000, 1, 0));
    // o2 cancels: o1's long poll sees the grant; o1 binds it.
    assert!(cancel(&mut s2, g2).await);
    let st = status(&mut s1, Some(q1), 5000).await;
    assert!(
        matches!(st.answer, Some(ReserveAnswer::Granted { .. })),
        "{st:?}"
    );
    assert!(matches!(
        bind(&mut s1, q1).await,
        ReserveAnswer::Bound { .. }
    ));
    let st = status(&mut s1, Some(q1), 0).await;
    assert!(
        matches!(st.answer, Some(ReserveAnswer::Bound { .. })),
        "{st:?}"
    );

    // o2 queues behind the bound grant, and binds while queued; o1's
    // session ends without a build, which gives the slot back, and o2's
    // reservation goes straight to bound.
    let ReserveAnswer::Queued { token: q2, .. } = reserve(&mut s2, &shape()).await else {
        panic!()
    };
    let a = bind(&mut s2, q2).await;
    assert!(matches!(a, ReserveAnswer::Queued { .. }), "{a:?}");
    drop(s1);
    let st = status(&mut s2, Some(q2), 5000).await;
    assert!(
        matches!(st.answer, Some(ReserveAnswer::Bound { .. })),
        "{st:?}"
    );
    // A grant nobody binds: o2 cancels its bound one, reserves again.
    assert!(cancel(&mut s2, q2).await);
    let a = reserve(&mut s2, &shape()).await;
    let ReserveAnswer::Granted { token: q2, .. } = a else {
        panic!("{a:?}")
    };
    // Unused, the grant expires after `peer-reserve-ttl` (2 s).
    tokio::time::sleep(Duration::from_millis(2500)).await;
    let st = status(&mut s2, Some(q2), 0).await;
    assert_eq!(
        st.answer.as_ref().and_then(refusal),
        Some(RefuseReason::Expired)
    );
    assert_eq!(st.free, 1, "{st:?}");
    assert_eq!(
        refusal(&bind(&mut s2, q2).await),
        Some(RefuseReason::Expired)
    );

    // Shapes the builder cannot build are refused.
    let a = reserve(
        &mut s2,
        &ReserveRequest {
            system: "riscv64-linux".into(),
            ..ReserveRequest::default()
        },
    )
    .await;
    assert_eq!(refusal(&a), Some(RefuseReason::Unsupported));
    let a = reserve(
        &mut s2,
        &ReserveRequest {
            features: vec!["kvm".into()],
            ..shape()
        },
    )
    .await;
    assert_eq!(refusal(&a), Some(RefuseReason::Unsupported));
    // A peer without the `build` role may not reserve.
    let (mut s3, _x3) = session(&c3, &t).await;
    let e = private(&mut s3, Op::ReserveSlot, &shape().encode())
        .await
        .unwrap_err();
    assert!(e.contains("needs the 'build' role"), "{e}");

    // A restart drops the grant table: the old token is `restarted`.
    let ReserveAnswer::Granted { token: g, .. } = reserve(&mut s2, &shape()).await else {
        panic!()
    };
    drop(s2);
    b.stop();
    b.start(&conf);
    let (mut s2, _x2) = session(&c2, &t).await;
    assert_eq!(
        refusal(&bind(&mut s2, g).await),
        Some(RefuseReason::Restarted)
    );
    let st = status(&mut s2, Some(g), 0).await;
    assert_eq!(
        st.answer.as_ref().and_then(refusal),
        Some(RefuseReason::Restarted)
    );
    assert!(matches!(
        reserve(&mut s2, &shape()).await,
        ReserveAnswer::Granted { .. }
    ));

    // Off (the default): the feature is not offered.
    drop(s2);
    b.stop();
    b.start(&conf.replace("peer-reservations = on", "peer-reservations = off"));
    let (s2, _x2) = session(&c2, &t).await;
    assert!(!s2.version.has_feature(FEATURE_EKABUILD_RESERVE));
    assert!(s2.version.has_feature(FEATURE_EKABUILD_PEER));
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

async fn build(c: &mut Client, drv: &Derivation) -> StorePath {
    let text = String::from_utf8(drv.to_aterm(&StoreDir::default()).unwrap()).unwrap();
    let Response::Path(drv_path) = c
        .call(&Request::AddTextToStore(AddTextToStoreRequest {
            name: format!("{}.drv", drv.name),
            text,
            references: BTreeSet::new(),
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

/// Two orchestrator daemons (`max-jobs = 0`) build on one builder with a
/// single slot at once: both reserve, the second queues behind the first
/// and is granted when the first build ends; both builds succeed.
#[tokio::test(flavor = "multi_thread")]
async fn two_orchestrators_share_a_builder() {
    if std::env::var_os("EKABUILD_SANDBOX_SHELL").is_none_or(|v| v.is_empty()) {
        eprintln!("skipping: EKABUILD_SANDBOX_SHELL is not set (no /bin/sh in the sandbox)");
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let mut b = Peer::new(&dir.path().join("b"));
    let mut a1 = Peer::new(&dir.path().join("a1"));
    let mut a2 = Peer::new(&dir.path().join("a2"));
    let (b_id, a1_id, a2_id) = (b.id(), a1.id(), a2.id());
    let port = free_udp_port();
    b.start(&format!(
        "peer-listen = 127.0.0.1:{port}\npeer-allow = {a1_id}=build {a2_id}=build\n\
         max-jobs = 1\nbuilders =\npeer-reservations = on\npeer-share = {a1_id}=2\n"
    ));
    let machine = format!("ekabuild://{b_id}");
    let orch = format!(
        "max-jobs = 0\nbuilders = {machine}?addr=127.0.0.1:{port} x86_64-linux - 1\n\
         builder-trust = {machine}=trusted-unsigned\npeer-reservations = on\n"
    );
    a1.start(&orch);
    a2.start(&orch);
    let mut c1 = a1.connect().await;
    let mut c2 = a2.connect().await;
    // About 2 s of shell arithmetic (the sandbox has no `sleep`).
    let spin = "i=0; while [ $i -lt 1500000 ]; do i=$((i+1)); done";
    let d1 = derivation("from-a1", &format!("{spin}; echo a1 > $out"));
    let d2 = derivation("from-a2", &format!("{spin}; echo a2 > $out"));
    let (p1, p2) = tokio::join!(build(&mut c1, &d1), build(&mut c2, &d2));
    let real = |p: &Peer, path: &StorePath| {
        p.dir
            .join("root")
            .join(StoreDir::default().display(path).trim_start_matches('/'))
    };
    assert_eq!(std::fs::read_to_string(real(&a1, &p1)).unwrap(), "a1\n");
    assert_eq!(std::fs::read_to_string(real(&a2, &p2)).unwrap(), "a2\n");
    let log = b.log();
    let short = |id: &str| id[..10].to_owned();
    for id in [&a1_id, &a2_id] {
        assert!(
            log.lines()
                .any(|l| l.contains(&format!("reserve from {}", short(id)))),
            "{id} did not reserve:\n{log}"
        );
    }
    assert!(log.contains("queued at 1"), "nobody queued:\n{log}");
}

/// Late binding (`docs/m7-design.md` §5.2, concern 225): an orchestrator
/// with two equal builders (`peer-reservations = on`, one slot each)
/// reserves a job on both; the builder busy with a local build (local
/// clients keep strict priority) queues the reservation, the idle one
/// grants it, the job binds there, and the queued reservation is
/// cancelled at once (not left to expire: the ttl is 60 s). Run twice,
/// with each builder busy in turn, so either can be the one that grants.
#[tokio::test(flavor = "multi_thread")]
async fn late_binding_runs_where_the_first_grant_comes_from() {
    if std::env::var_os("EKABUILD_SANDBOX_SHELL").is_none_or(|v| v.is_empty()) {
        eprintln!("skipping: EKABUILD_SANDBOX_SHELL is not set (no /bin/sh in the sandbox)");
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let mut o = Peer::new(&dir.path().join("o"));
    let mut bs = [
        Peer::new(&dir.path().join("b1")),
        Peer::new(&dir.path().join("b2")),
    ];
    let o_id = o.id();
    let ids = [bs[0].id(), bs[1].id()];
    let ports = [free_udp_port(), free_udp_port()];
    let watcher = SecretKey::generate();
    let w_id = watcher.public().to_string();
    for (b, port) in bs.iter_mut().zip(ports) {
        b.start(&format!(
            "peer-listen = 127.0.0.1:{port}\npeer-allow = {o_id}=build {w_id}=build\n\
             max-jobs = 1\nbuilders =\nsystem = x86_64-linux\npeer-reservations = on\n"
        ));
    }
    let machines: Vec<String> = ids.iter().map(|id| format!("ekabuild://{id}")).collect();
    o.start(&format!(
        "max-jobs = 0\nbuilders = {m0}?addr=127.0.0.1:{p0} x86_64-linux - 1 ; \
         {m1}?addr=127.0.0.1:{p1} x86_64-linux - 1\n\
         builder-trust = {m0}=trusted-unsigned {m1}=trusted-unsigned\n\
         peer-reservations = on\npeer-reserve-ttl = 60\n",
        m0 = machines[0],
        m1 = machines[1],
        p0 = ports[0],
        p1 = ports[1],
    ));
    let w = IrohConnector::new(EndpointConfig::dial_only(watcher));
    let real = |p: &Peer, path: &StorePath| {
        p.dir
            .join("root")
            .join(StoreDir::default().display(path).trim_start_matches('/'))
    };
    let mut oc = o.connect().await;
    for busy in [0usize, 1] {
        let free = 1 - busy;
        let (mut ws, _wx) = session(&w, &target(&ids[busy], ports[busy])).await;
        // A local build holds the busy builder's only slot.
        let mut bc = bs[busy].connect().await;
        let spin = "i=0; while [ $i -lt 6000000 ]; do i=$((i+1)); done";
        let hold = derivation(
            &format!("hold-{busy}"),
            &format!("{spin}; echo held > $out"),
        );
        let local = tokio::spawn(async move { build(&mut bc, &hold).await });
        let t0 = Instant::now();
        while status(&mut ws, None, 0).await.free != 0 {
            assert!(
                t0.elapsed() < Duration::from_secs(60),
                "the local build never started"
            );
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        let job = derivation(&format!("late-{busy}"), "echo late > $out");
        let out = build(&mut oc, &job).await;
        assert!(
            real(&bs[free], &out).exists() && !real(&bs[busy], &out).exists(),
            "built on the busy builder\n{}",
            o.log()
        );
        assert!(!local.is_finished(), "the local build ended first: no race");
        // The busy builder had queued it, and it was cancelled, not left
        // to expire.
        let short = &o_id[..10];
        assert!(
            bs[busy]
                .log()
                .lines()
                .any(|l| l.contains(&format!("reserve from {short}: queued"))),
            "no reservation on the busy builder:\n{}",
            bs[busy].log()
        );
        let t0 = Instant::now();
        loop {
            let r = status(&mut ws, None, 0).await;
            let left = r
                .shares
                .iter()
                .find(|s| s.orchestrator == o_id)
                .map_or(0, |s| s.queued + s.granted + s.bound);
            if left == 0 {
                break;
            }
            assert!(
                t0.elapsed() < Duration::from_secs(10),
                "the other reservation was not released: {r:?}\n{}\n{}",
                bs[busy].log(),
                o.log()
            );
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        let log = o.log();
        assert!(
            log.lines().any(|l| l.contains("late binding")
                && l.contains("late-")
                && l.contains(&format!(
                    "bound to the first grant, from '{}",
                    machines[free]
                ))),
            "{log}"
        );
        local.await.unwrap();
    }
}
