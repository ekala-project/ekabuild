//! Leases between two ekabuildd daemons over iroh (`docs/m6-design.md`
//! §3, M6b WP6): daemons on temporary relocated stores, iroh on loopback
//! with relays off.
//!
//! - issue on the lender, accept on the borrower, build through executor
//!   `lease:<id>` (trusted with the key from the ticket), drain, revoke;
//! - the default class `verified`: a lease build counts only once a second
//!   machine agrees;
//! - lender limits: cores per build, disk quota, redemption attempts;
//!   reads outside the lease set refused (`NarFromPath`, `CasManifests`);
//! - ticket expiry and tampering, single redemption, lease expiry;
//! - an ekapkgs `ekalease1` lender (its protocol, splicing each stream to
//!   `ekabuildd --stdio --force-untrusted`, as `ekapkgs lease grant` runs
//!   `nix daemon`).
//!
//! The builds run in the lender's namespace sandbox, so they need
//! `EKABUILD_SANDBOX_SHELL`; without it those tests are skipped.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use common::{Client, free_udp_port};
use data_encoding::BASE64URL_NOPAD;
use ekabuild_core::derivation::{
    Derivation, DerivationError, DerivationInputs, DerivationOutput, ExperimentalFeatures,
    MaskedHashCache, Masker,
};
use ekabuild_core::{BuildOutcome, DerivedPath, OutputsSpec, StoreDir, StorePath};
use ekabuild_peer::iroh::{EndpointConfig, IrohConnector, PeerTarget, SecretKey};
use ekabuild_peer::lease::ekalease1;
use ekabuild_peer::lease::wire::{RedeemReply, RedeemRequest, RedeemStatus};
use ekabuild_wire::WorkerVersion;
use ekabuild_wire::daemon::{
    AddTextToStoreRequest, BuildPathsRequest, OpError, Request, Response, StderrMessage,
};
use ekabuild_wire::version::{FEATURE_EKABUILD_CAS, FEATURE_EKABUILD_PEER};
use ekabuild_wire::worker::{BuildMode, Op};
use serde_json::{Value, json};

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

    fn env(&self, cmd: &mut Command) {
        cmd.env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("HOME", &self.dir)
            .env("NIX_CONF_DIR", self.dir.join("etc"))
            .env("NIX_USER_CONF_FILES", "")
            .env("NIX_DAEMON_SOCKET_PATH", self.socket());
        if let Some(sh) = std::env::var_os("EKABUILD_SANDBOX_SHELL") {
            cmd.env("EKABUILD_SANDBOX_SHELL", sh);
        }
    }

    fn command(&self) -> Command {
        let mut cmd = Command::new(BIN);
        cmd.arg("--store").arg(self.dir.join("root"));
        self.env(&mut cmd);
        cmd
    }

    fn id(&self) -> String {
        let out = self.command().arg("--peer-id").output().unwrap();
        assert!(out.status.success());
        String::from_utf8(out.stdout).unwrap().trim().to_owned()
    }

    fn start(&mut self, conf: &str) {
        std::fs::write(
            self.dir.join("etc/nix.conf"),
            format!("substituters =\nbuild-users-group =\nrequire-sigs = false\n{conf}"),
        )
        .unwrap();
        let _ = std::fs::remove_file(self.socket());
        let mut cmd = self.command();
        cmd.args(["--coexistence", "isolated", "--force-trusted"])
            .env(
                "EKABUILD_LOG",
                "warn,ekabuildd=info,ekabuildd::lease=debug,ekabuild_sched=info",
            )
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(std::fs::File::create(self.dir.join("daemon.log")).unwrap());
        self.child = Some(cmd.spawn().unwrap());
        let t0 = Instant::now();
        while !self.socket().exists() {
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

    /// `ekabuild lease …` as the daemon gets it (`LeaseAdmin`).
    async fn admin(&self, req: Value) -> Result<Value, String> {
        let v = WorkerVersion::latest().with_features([FEATURE_EKABUILD_PEER]);
        let mut c = Client::handshake(&self.socket(), &v, StoreDir::default()).await;
        let body = serde_json::to_vec(&req).unwrap();
        match c
            .call_framed(&Request::Private(Op::LeaseAdmin), &body)
            .await
        {
            Ok(Response::Framed(b)) => Ok(serde_json::from_slice(&b).unwrap()),
            Ok(r) => panic!("{r:?}"),
            Err(e) => Err(plain(&e)),
        }
    }

    async fn issue(&self, extra: Value) -> (String, String) {
        let mut req = json!({"action": "issue", "duration": 3600, "jobs": 1});
        for (k, v) in extra.as_object().unwrap() {
            req[k] = v.clone();
        }
        let v = self.admin(req).await.unwrap();
        (
            v["id"].as_str().unwrap().to_owned(),
            v["ticket"].as_str().unwrap().to_owned(),
        )
    }

    /// `lease list` until `pred` holds.
    async fn list_until(&self, what: &str, pred: impl Fn(&Value) -> bool) -> Value {
        let t0 = Instant::now();
        loop {
            let v = self.admin(json!({"action": "list"})).await.unwrap();
            if pred(&v) {
                return v;
            }
            assert!(
                t0.elapsed() < Duration::from_secs(40),
                "{what}: never matched: {v:#}\n{}",
                self.log()
            );
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
    }

    fn real(&self, p: &StorePath) -> PathBuf {
        self.dir
            .join("root")
            .join(StoreDir::default().display(p).trim_start_matches('/'))
    }

    /// The machine status (`remote/machines.json`, rewritten every 2 s)
    /// once `pred` holds.
    fn status(&self, pred: impl Fn(&Value) -> bool) -> Value {
        let f = self
            .dir
            .join("root/nix/var/nix/ekabuild/remote/machines.json");
        let t0 = Instant::now();
        loop {
            let v: Value = serde_json::from_str(&std::fs::read_to_string(&f).unwrap_or_default())
                .unwrap_or_default();
            if pred(&v) {
                return v;
            }
            assert!(
                t0.elapsed() < Duration::from_secs(30),
                "status never matched: {v:#}\n{}",
                self.log()
            );
            std::thread::sleep(Duration::from_millis(200));
        }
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

fn sandbox_shell() -> bool {
    if std::env::var_os("EKABUILD_SANDBOX_SHELL").is_none_or(|v| v.is_empty()) {
        eprintln!("skipping: EKABUILD_SANDBOX_SHELL is not set (no /bin/sh in the sandbox)");
        return false;
    }
    true
}

/// A Nix signing key pair: (`name:secret`, `name:public`).
fn nix_key(name: &str) -> (String, String) {
    let seed: [u8; 32] = SecretKey::generate().to_bytes();
    let sk = ekabuild_subst::SecretKey::from_seed(name, &seed);
    let pk = sk.to_public_key().unwrap().to_string_repr();
    (sk.to_string_repr(), pk)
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

/// An input-addressed derivation running `script` with `/bin/sh`.
fn derivation(name: &str, script: &str) -> Derivation {
    derivation_env(name, script, &[])
}

/// [`derivation`] with more environment (`__noChroot`, …).
fn derivation_env(name: &str, script: &str, extra: &[(&str, &str)]) -> Derivation {
    let store_dir = StoreDir::default();
    let env: BTreeMap<_, _> = [
        ("builder", "/bin/sh"),
        ("name", name),
        ("system", "x86_64-linux"),
        ("out", ""),
    ]
    .into_iter()
    .chain(extra.iter().copied())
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

async fn add_text<R, W>(c: &mut Client<R, W>, name: &str, text: &str) -> Result<StorePath, String>
where
    R: tokio::io::AsyncRead + Unpin,
    W: tokio::io::AsyncWrite + Unpin,
{
    match c
        .call(&Request::AddTextToStore(AddTextToStoreRequest {
            name: name.into(),
            text: text.into(),
            references: BTreeSet::new(),
        }))
        .await
    {
        Ok(Response::Path(p)) => Ok(p),
        Ok(r) => panic!("{r:?}"),
        Err(e) => Err(plain(&e)),
    }
}

/// Build `drv` through `c` (its `.drv` added first): the output, or the
/// failure.
async fn build(c: &mut Client, drv: &Derivation) -> Result<StorePath, String> {
    build_logged(c, drv).await.0
}

/// [`build`], with the daemon's messages to the client (`Debug`).
async fn build_logged(c: &mut Client, drv: &Derivation) -> (Result<StorePath, String>, String) {
    let text = String::from_utf8(drv.to_aterm(&StoreDir::default()).unwrap()).unwrap();
    let drv_path = add_text(c, &format!("{}.drv", drv.name), &text)
        .await
        .unwrap();
    let req = Request::BuildPathsWithResults(BuildPathsRequest {
        paths: vec![DerivedPath::built(drv_path, OutputsSpec::All)],
        mode: BuildMode::Normal,
    });
    c.send(&req).await;
    let (msgs, err) = tokio::time::timeout(Duration::from_secs(180), c.messages())
        .await
        .expect("build timed out");
    let log = format!("{msgs:?}");
    if let Some(e) = err {
        return (Err(plain(&e)), log);
    }
    let r = Response::read(
        req.op(),
        &c.ctx,
        &mut c.r,
        ekabuild_wire::aio::ReadLimits::default(),
    )
    .await
    .unwrap();
    let Response::KeyedBuildResults(r) = r else {
        panic!("{r:?}")
    };
    let out = match &r[0].result.outcome {
        BuildOutcome::Success(s) => Ok(s.built_outputs["out"].out_path.clone()),
        BuildOutcome::Failure(f) => Err(format!("{f:?}")),
    };
    (out, log)
}

/// A lender (B, listening) and a borrower (A).
struct Pair {
    _dir: tempfile::TempDir,
    a: Peer,
    b: Peer,
    b_pk: String,
}

impl Pair {
    fn start(a_conf: &str, b_conf: &str) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let mut a = Peer::new(&dir.path().join("a"));
        let mut b = Peer::new(&dir.path().join("b"));
        let port = free_udp_port();
        let (b_sk, b_pk) = nix_key("lender-1");
        let b_sec = dir.path().join("b.sec");
        std::fs::write(&b_sec, b_sk).unwrap();
        b.start(&format!(
            "peer-listen = 127.0.0.1:{port}\nmax-jobs = 2\nbuilders =\n\
             secret-key-files = {}\n{b_conf}",
            b_sec.display()
        ));
        a.start(&format!("builders =\n{a_conf}"));
        Self {
            _dir: dir,
            a,
            b,
            b_pk,
        }
    }
}

fn lease<'a>(list: &'a Value, side: &str, id: &str) -> &'a Value {
    list[side]
        .as_array()
        .unwrap()
        .iter()
        .find(|l| l["id"] == id)
        .unwrap_or_else(|| panic!("no {side} lease {id} in {list:#}"))
}

/// Issue on B, accept on A (trusted, with the key from the ticket), build
/// through `lease:<id>` within B's limits, then drain and revoke.
#[tokio::test(flavor = "multi_thread")]
async fn issue_accept_build_drain_revoke() {
    if !sandbox_shell() {
        return;
    }
    let p = Pair::start("max-jobs = 0\n", "cores = 8\n");
    let (id, ticket) = p.b.issue(json!({"jobs": 1, "cores": 1})).await;
    assert!(ticket.starts_with("ekalease2"), "{ticket}");
    // The ticket names the lender and carries its signing key.
    let t = ekabuild_peer::lease::Ticket::decode(&ticket).unwrap();
    assert_eq!(t.node.to_string(), p.b.id());
    assert_eq!(t.signing_key.as_deref(), Some(p.b_pk.as_str()));
    assert_eq!(t.id.to_string(), id);

    // `trusted` needs a key: the ticket's.
    let acc =
        p.a.admin(json!({"action": "accept", "ticket": ticket, "trust": "trusted"}))
            .await
            .unwrap();
    assert_eq!(acc["executor"], format!("lease:{id}"));
    assert_eq!(acc["kind"], "ekalease2");
    // Single redemption: not twice.
    let again =
        p.a.admin(json!({"action": "accept", "ticket": ticket}))
            .await
            .unwrap_err();
    assert!(again.contains("accepted already"), "{again}");

    // A builds nothing itself (`max-jobs = 0`): the lease does, with at
    // most 1 core.
    let mut c = p.a.connect().await;
    let drv = derivation("on-lease", "echo $NIX_BUILD_CORES > $out");
    let out = build(&mut c, &drv)
        .await
        .unwrap_or_else(|e| panic!("{e}\nA:\n{}\nB:\n{}", p.a.log(), p.b.log()));
    assert_eq!(std::fs::read_to_string(p.a.real(&out)).unwrap(), "1\n");
    assert_eq!(std::fs::read_to_string(p.b.real(&out)).unwrap(), "1\n");
    // Imported by B's signature, which the lease pinned.
    let st =
        p.a.status(|v| v["imports"]["bySignature"].as_u64() >= Some(1));
    let m = st["machines"]
        .as_array()
        .unwrap()
        .iter()
        .find(|m| m["id"] == format!("lease:{id}"))
        .unwrap_or_else(|| panic!("{st:#}"));
    assert_eq!(m["source"], "lease");
    assert_eq!(m["trust"], "trusted");
    assert!(
        st["imports"]["bySignature"].as_u64().unwrap() >= 1,
        "{st:#}"
    );

    // The borrower watches the lease set's inventory (concern 179 (c)):
    // pushed by the lender, filtered to what was built or uploaded under
    // the lease, so it holds the output without probing for it.
    let lease_id = format!("lease:{id}");
    let st = p.a.status(|v| {
        v["machines"].as_array().is_some_and(|ms| {
            ms.iter().any(|m| {
                m["id"] == lease_id
                    && m["inventoryWatch"]["live"] == true
                    && m["inventory"].as_u64() >= Some(1)
            })
        })
    });
    let m = st["machines"]
        .as_array()
        .unwrap()
        .iter()
        .find(|m| m["id"] == lease_id)
        .unwrap();
    assert!(
        m["inventoryWatch"]["entries"].as_u64().unwrap() >= 1,
        "{st:#}"
    );

    // Both sides list it, with B's counters.
    let lb =
        p.b.list_until("lender usage", |v| {
            lease(v, "lent", &id)["usage"]["builds"].as_u64() >= Some(1)
        })
        .await;
    let l = lease(&lb, "lent", &id);
    assert_eq!(l["state"], "active");
    assert_eq!(l["node"].as_str().unwrap(), p.a.id());
    assert!(l["usage"]["bytes_out"].as_u64().unwrap() > 0, "{l}");
    assert!(l["leaseSet"].as_u64().unwrap() >= 2, "{l}");
    let la =
        p.a.list_until("borrower usage", |v| {
            lease(v, "borrowed", &id)["usage"].is_object()
        })
        .await;
    assert_eq!(lease(&la, "borrowed", &id)["state"], "active");

    // Drain on the lender: the borrower stops placing there.
    let d =
        p.b.admin(json!({"action": "drain", "id": id}))
            .await
            .unwrap();
    assert_eq!(d["state"], "draining");
    // Pushed (the borrower's long-polled `LeaseStatus`), not polled every
    // 3 s.
    let t0 = std::time::Instant::now();
    p.a.list_until("borrower sees the drain", |v| {
        lease(v, "borrowed", &id)["state"] == "draining"
    })
    .await;
    assert!(
        t0.elapsed() < Duration::from_millis(2500),
        "the drain took {:?} to reach the borrower",
        t0.elapsed()
    );
    let e = build(&mut c, &derivation("after-drain", "echo no > $out"))
        .await
        .unwrap_err();
    assert!(!e.is_empty());

    // Revoke on the lender: the borrower retires the executor.
    let r =
        p.b.admin(json!({"action": "revoke", "id": format!("lease:{id}")}))
            .await
            .unwrap();
    assert_eq!(r["state"], "revoked");
    p.a.list_until("borrower sees the revocation", |v| {
        lease(v, "borrowed", &id)["state"] == "revoked"
    })
    .await;
    let gone = format!("lease:{id}");
    p.a.status(|v| {
        v["machines"]
            .as_array()
            .is_some_and(|ms| ms.iter().all(|m| m["id"] != gone))
    });
    let e =
        p.b.admin(json!({"action": "revoke", "id": id}))
            .await
            .unwrap_err();
    assert!(e.contains("ended already"), "{e}");
}

/// Lease builds always run in the lender's sandbox (`docs/m6-design.md`
/// §8.4, concern 179 (g)), even where the lender's own `sandbox` is
/// `relaxed`: a borrower never places a `__noChroot` derivation on a lease
/// (here, with `max-jobs = 0`, nothing can build it), and the lender
/// refuses one sent over a lease session anyway. An ordinary build still
/// runs, and `lease list` carries the CPU counter.
#[tokio::test(flavor = "multi_thread")]
async fn lease_builds_are_always_sandboxed() {
    if !sandbox_shell() {
        return;
    }
    let p = Pair::start("max-jobs = 0\n", "sandbox = relaxed\n");
    let (id, ticket) = p.b.issue(json!({"jobs": 1})).await;
    p.a.admin(json!({"action": "accept", "ticket": ticket, "trust": "trusted"}))
        .await
        .unwrap();
    let mut c = p.a.connect().await;
    let nc = derivation_env("no-chroot", "echo x > $out", &[("__noChroot", "1")]);
    let e = build(&mut c, &nc).await.unwrap_err();
    assert!(e.contains("local builds are disabled"), "{e}");
    assert!(!p.b.real(&nc_out(&nc)).exists());
    // An ordinary derivation still goes to the lease.
    let out = build(&mut c, &derivation("sandboxed", "echo y > $out"))
        .await
        .unwrap_or_else(|e| panic!("{e}\nA:\n{}\nB:\n{}", p.a.log(), p.b.log()));
    assert!(p.b.real(&out).exists());
    let lb =
        p.b.list_until("lender usage", |v| {
            lease(v, "lent", &id)["usage"]["builds"].as_u64() >= Some(1)
        })
        .await;
    // Without `use-cgroups` there is no cgroup to read: 0, but present.
    assert!(
        lease(&lb, "lent", &id)["usage"]["cpu_usec"].is_u64(),
        "{lb:#}"
    );

    // The lender refuses it on a lease session of its own.
    let (_, ticket2) = p.b.issue(json!({"jobs": 1})).await;
    let t2 = ekabuild_peer::lease::Ticket::decode(&ticket2).unwrap();
    let me = Node::new(&ticket2);
    assert_eq!(
        me.redeem(&t2.id.to_string(), &t2.secret).await.status,
        RedeemStatus::Ok
    );
    let (mut s, _conn) = me.session().await.unwrap();
    let text = String::from_utf8(nc.to_aterm(&StoreDir::default()).unwrap()).unwrap();
    let drv_path = add_text(&mut s, "no-chroot.drv", &text).await.unwrap();
    let req = Request::BuildPathsWithResults(BuildPathsRequest {
        paths: vec![DerivedPath::built(drv_path, OutputsSpec::All)],
        mode: BuildMode::Normal,
    });
    let r = tokio::time::timeout(Duration::from_secs(120), s.call(&req))
        .await
        .unwrap();
    let msg = match r {
        Ok(Response::KeyedBuildResults(r)) => match &r[0].result.outcome {
            BuildOutcome::Failure(f) => f.msg.clone(),
            o => panic!("built: {o:?}"),
        },
        Ok(r) => panic!("{r:?}"),
        Err(e) => plain(&e),
    };
    assert!(
        msg.contains("builds requested by peers and leases always run in the sandbox"),
        "{msg}"
    );
    assert!(!p.b.real(&nc_out(&nc)).exists());
}

fn nc_out(d: &Derivation) -> StorePath {
    let DerivationOutput::InputAddressed { path } = &d.outputs["out"] else {
        panic!()
    };
    path.clone()
}

/// The default class is `verified`: the lease's run counts only once a
/// second machine (here A itself) produced the same output.
#[tokio::test(flavor = "multi_thread")]
async fn verified_lease_builds_need_agreement() {
    if !sandbox_shell() {
        return;
    }
    let p = Pair::start("max-jobs = 1\n", "");
    let (id, ticket) = p.b.issue(json!({})).await;
    let acc =
        p.a.admin(json!({"action": "accept", "ticket": ticket, "speed": 100.0}))
            .await
            .unwrap();
    assert_eq!(acc["trust"], "verified");
    let mut c = p.a.connect().await;
    let (out, log) = build_logged(&mut c, &derivation("verified", "echo same > $out")).await;
    let out = out.unwrap_or_else(|e| panic!("{e}\nA:\n{}\nB:\n{}", p.a.log(), p.b.log()));
    // Built on the lease, held back, and confirmed by a second run (A's
    // own): the same output on both, nothing imported unconfirmed.
    assert!(
        log.contains(&format!(
            "on verified machine 'lease:{id}'; building it again elsewhere to confirm the output"
        )),
        "{log}"
    );
    assert_eq!(std::fs::read_to_string(p.b.real(&out)).unwrap(), "same\n");
    assert_eq!(std::fs::read_to_string(p.a.real(&out)).unwrap(), "same\n");
    let st = p.a.status(|v| {
        v["machines"]
            .as_array()
            .is_some_and(|ms| ms.iter().any(|m| m["id"] == format!("lease:{id}")))
    });
    let m = st["machines"]
        .as_array()
        .unwrap()
        .iter()
        .find(|m| m["id"] == format!("lease:{id}"))
        .unwrap_or_else(|| panic!("{st:#}"));
    assert_eq!(m["trust"], "verified");
    assert_eq!(st["imports"]["unsigned"], 0, "{st:#}");
    assert_eq!(st["imports"]["bySignature"], 0, "{st:#}");
}

type PeerClient = Client<iroh::endpoint::RecvStream, iroh::endpoint::SendStream>;

/// A node of the test acting as a borrower of B's leases.
struct Node {
    c: IrohConnector,
    target: PeerTarget,
    key: SecretKey,
}

impl Node {
    fn new(ticket: &str) -> Self {
        let t = ekabuild_peer::lease::Ticket::decode(ticket).unwrap();
        let key = SecretKey::generate();
        Self {
            c: IrohConnector::new(EndpointConfig::dial_only(key.clone())),
            target: PeerTarget {
                node: t.node,
                addrs: t.addrs,
                relay: None,
            },
            key,
        }
    }

    async fn session(&self) -> Result<(PeerClient, iroh::endpoint::Connection), String> {
        let (send, recv, conn) = self.c.open(&self.target).await.map_err(|e| e.to_string())?;
        let v =
            WorkerVersion::latest().with_features([FEATURE_EKABUILD_CAS, FEATURE_EKABUILD_PEER]);
        let h = Client::handshake_over(recv, send, &v, StoreDir::default());
        let client = tokio::time::timeout(Duration::from_secs(60), h)
            .await
            .map_err(|_| "handshake timed out".to_owned())?;
        Ok((client, conn))
    }

    async fn redeem(&self, id: &str, secret: &[u8]) -> RedeemReply {
        let (mut s, _c) = self.session().await.unwrap();
        let body = serde_json::to_vec(&RedeemRequest {
            id: id.into(),
            secret: BASE64URL_NOPAD.encode(secret),
        })
        .unwrap();
        match s
            .call_framed(&Request::Private(Op::LeaseRedeem), &body)
            .await
        {
            Ok(Response::Framed(b)) => serde_json::from_slice(&b).unwrap(),
            r => panic!("{r:?}"),
        }
    }
}

async fn private(c: &mut PeerClient, op: Op, body: &[u8]) -> Result<Vec<u8>, String> {
    match c.call_framed(&Request::Private(op), body).await {
        Ok(Response::Framed(b)) => Ok(b),
        Ok(r) => panic!("{op:?}: {r:?}"),
        Err(e) => Err(plain(&e)),
    }
}

async fn nar_from(c: &mut PeerClient, p: &StorePath) -> Result<usize, String> {
    c.send(&Request::NarFromPath(p.clone())).await;
    let (_, err) = c.messages().await;
    if let Some(e) = err {
        return Err(plain(&e));
    }
    Ok(ekabuild_wire::aio::read_raw_nar(&mut c.r, 1 << 30)
        .await
        .unwrap()
        .len())
}

/// Redemption (secret, single node, attempts), the lease session's
/// powers, reads confined to the lease set, the disk quota.
#[tokio::test(flavor = "multi_thread")]
async fn scoped_reads_quota_and_redemption() {
    let dir = tempfile::tempdir().unwrap();
    let mut b = Peer::new(&dir.path().join("b"));
    let port = free_udp_port();
    b.start(&format!("peer-listen = 127.0.0.1:{port}\n"));
    let mut local = b.connect().await;
    let private_path = add_text(&mut local, "lenders-own", "not for borrowers")
        .await
        .unwrap();
    let (id, ticket) = b.issue(json!({"disk": 4096})).await;
    let t = ekabuild_peer::lease::Ticket::decode(&ticket).unwrap();

    // A wrong secret is refused and does not use the lease up.
    let me = Node::new(&ticket);
    assert_eq!(
        me.redeem(&id, &[0u8; 32]).await.status,
        RedeemStatus::BadSecret
    );
    // An unknown lease looks the same.
    assert_eq!(
        me.redeem("00000000000000000000000000000000", &t.secret)
            .await
            .status,
        RedeemStatus::BadSecret
    );
    let ok = me.redeem(&id, &t.secret).await;
    assert_eq!(ok.status, RedeemStatus::Ok);
    assert_eq!(ok.limits.disk, 4096);
    assert_eq!(ok.expiry, t.expiry);
    // Redeeming again from the same node is fine; another node is refused.
    assert_eq!(me.redeem(&id, &t.secret).await.status, RedeemStatus::Ok);
    let thief = Node::new(&ticket);
    assert_eq!(
        thief.redeem(&id, &t.secret).await.status,
        RedeemStatus::AlreadyRedeemed
    );

    // A lease session: `build`, never trusted, no `serve`.
    let (mut s, _conn) = me.session().await.unwrap();
    assert_eq!(
        s.trusted,
        Some(ekabuild_wire::worker::TrustedFlag::NotTrusted)
    );
    let hello = private(
        &mut s,
        Op::PeerHello,
        &ekabuild_wire::peer::NodeInfo::default().encode(),
    )
    .await
    .unwrap();
    let hello = ekabuild_wire::peer::NodeInfo::decode(&hello).unwrap();
    // `build`, plus the lease-filtered inventory (concern 179 (c)); no
    // chunk samples for a lease.
    assert_eq!(hello.roles, ["build", "lease-inventory"]);
    assert_eq!(hello.sample_divisor, 0);
    let short = &me.key.public().to_string()[..10];
    let e = s.call(&Request::QueryAllValidPaths).await.unwrap_err();
    assert_eq!(
        plain(&e),
        format!("peer {short} may not use QueryAllValidPaths: it needs the 'serve' role here")
    );
    // Truthful about validity, but the contents stay home. (A refused
    // `NarFromPath` ends the session after `STDERR_LAST`, as an invalid
    // path does upstream.)
    assert!(s.is_valid(&private_path).await);
    {
        let (mut once, _c) = me.session().await.unwrap();
        once.send(&Request::NarFromPath(private_path.clone())).await;
        assert!(once.messages().await.1.is_none());
        let e = match StderrMessage::read(&mut once.r, &once.version, 1 << 20)
            .await
            .unwrap()
        {
            StderrMessage::Error(e) => plain(&e),
            m => panic!("{m:?}"),
        };
        assert_eq!(
            e,
            format!(
                "peer {short} may not use NarFromPath: '{}' is outside its lease",
                StoreDir::default().display(&private_path)
            )
        );
        once.expect_closed().await;
    }
    let paths = |p: &StorePath| {
        ekabuild_wire::cas::Writer::new()
            .paths([p.clone()].iter())
            .clone()
            .finish()
    };
    let e = private(&mut s, Op::CasManifests, &paths(&private_path))
        .await
        .unwrap_err();
    assert!(e.contains("is outside its lease"), "{e}");
    // What the borrower added is in its lease set.
    let mine = add_text(&mut s, "borrowers", "mine").await.unwrap();
    assert!(nar_from(&mut s, &mine).await.unwrap() > 0);
    let m = private(&mut s, Op::CasManifests, &paths(&mine))
        .await
        .unwrap();
    assert!(!m.is_empty());
    // The lease-filtered inventory (concern 179 (c)): the snapshot holds
    // the borrower's path, not the lender's private one.
    {
        let (mut w, _c) = me.session().await.unwrap();
        let req = ekabuild_wire::peer::WatchRequest {
            epoch: 0,
            seq: 0,
            samples: false,
            roots: false,
        };
        w.send(&Request::Private(Op::InventoryWatch)).await;
        ekabuild_wire::aio::write_framed(&mut w.w, &req.encode(), 4096)
            .await
            .unwrap();
        let (_, e) = w.messages().await;
        assert!(e.is_none(), "{e:?}");
        let mut src = ekabuild_wire::aio::FramedSource::new(&mut w.r, 64 << 20);
        let first = tokio::time::timeout(Duration::from_secs(10), async {
            match ekabuild_wire::cas::read_item(&mut src).await.unwrap() {
                Some(ekabuild_wire::cas::StreamItem::Record(b)) => {
                    ekabuild_wire::cas::InventoryDelta::decode(&b).unwrap()
                }
                other => panic!("{other:?}"),
            }
        })
        .await
        .unwrap();
        assert!(first.full);
        assert!(first.added.contains(&mine), "{first:?}");
        assert!(!first.added.contains(&private_path), "{first:?}");
    }
    // Objects outside the set's manifests are refused.
    let other = ekabuild_wire::cas::Writer::new()
        .keys(&[[7u8; 33]])
        .clone()
        .finish();
    let e = private(&mut s, Op::CasFetch, &other).await.unwrap_err();
    assert!(e.contains("an object is outside its lease"), "{e}");

    // The disk quota (4 KiB): a 5 KB path is charged after the fact,
    // then nothing more is taken.
    add_text(&mut s, "big", &"x".repeat(5000)).await.unwrap();
    let e = add_text(&mut s, "more", "y").await.unwrap_err();
    assert!(e.contains("disk quota (4096 bytes) is used up"), "{e}");
    let l = b.list_until("usage", |_| true).await;
    let l = lease(&l, "lent", &id);
    assert!(l["usage"]["disk"].as_u64().unwrap() > 4096, "{l}");
    assert!(l["usage"]["bytes_out"].as_u64().unwrap() > 0, "{l}");

    // Five wrong secrets lock a lease, even against the right one.
    let (id2, ticket2) = b.issue(json!({})).await;
    let t2 = ekabuild_peer::lease::Ticket::decode(&ticket2).unwrap();
    let guesser = Node::new(&ticket2);
    for _ in 0..5 {
        assert_eq!(
            guesser.redeem(&id2, &[1u8; 32]).await.status,
            RedeemStatus::BadSecret
        );
    }
    assert_eq!(
        guesser.redeem(&id2, &t2.secret).await.status,
        RedeemStatus::TooManyAttempts
    );
    // A node holds one live lease per lender.
    let (id3, ticket3) = b.issue(json!({})).await;
    let t3 = ekabuild_peer::lease::Ticket::decode(&ticket3).unwrap();
    assert_eq!(
        me.redeem(&id3, &t3.secret).await.status,
        RedeemStatus::NodeHasLease
    );
}

/// Expired and altered tickets are refused before anything is dialled; a
/// redeemed lease ends at its expiry: its sessions are cut and new ones
/// hold no role.
#[tokio::test(flavor = "multi_thread")]
async fn ticket_expiry_tampering_and_lease_end() {
    let dir = tempfile::tempdir().unwrap();
    let mut a = Peer::new(&dir.path().join("a"));
    let mut b = Peer::new(&dir.path().join("b"));
    let port = free_udp_port();
    b.start(&format!(
        "peer-listen = 127.0.0.1:{port}\nremote-pin-lease = 30\n"
    ));
    a.start("");

    // Altered: one character of the signed record.
    let (_, ticket) = b.issue(json!({})).await;
    let mut chars: Vec<char> = ticket.chars().collect();
    let i = chars.len() / 2;
    chars[i] = if chars[i] == 'A' { 'B' } else { 'A' };
    let altered: String = chars.into_iter().collect();
    let e = a
        .admin(json!({"action": "accept", "ticket": altered}))
        .await
        .unwrap_err();
    assert!(
        e.contains("signature does not verify") || e.contains("corrupt"),
        "{e}"
    );
    let e = a
        .admin(json!({"action": "accept", "ticket": "ekalease3xyz"}))
        .await
        .unwrap_err();
    assert!(e.contains("not a lease ticket"), "{e}");

    // Expired: refused by the borrower, and by the lender.
    let (id, ticket) = b.issue(json!({"duration": 2})).await;
    let t = ekabuild_peer::lease::Ticket::decode(&ticket).unwrap();
    tokio::time::sleep(Duration::from_millis(2500)).await;
    let e = a
        .admin(json!({"action": "accept", "ticket": ticket}))
        .await
        .unwrap_err();
    assert!(e.contains("this lease expired at"), "{e}");
    let late = Node::new(&ticket);
    assert_eq!(
        late.redeem(&id, &t.secret).await.status,
        RedeemStatus::Expired
    );

    // A lease that ends while in use.
    let (id, ticket) = b.issue(json!({"duration": 4})).await;
    let t = ekabuild_peer::lease::Ticket::decode(&ticket).unwrap();
    let me = Node::new(&ticket);
    assert_eq!(me.redeem(&id, &t.secret).await.status, RedeemStatus::Ok);
    let (mut s, conn) = me.session().await.unwrap();
    add_text(&mut s, "while-it-lasts", "x").await.unwrap();
    tokio::time::timeout(Duration::from_secs(15), conn.closed())
        .await
        .expect("the lease's connection outlived it");
    let l = b
        .list_until("expired", |v| lease(v, "lent", &id)["state"] == "expired")
        .await;
    assert_eq!(lease(&l, "lent", &id)["state"], "expired");
    // Within `remote-pin-lease` the node may still connect, but holds
    // no role.
    let (mut s, _c) = me.session().await.unwrap();
    let e = add_text(&mut s, "after", "y").await.unwrap_err();
    assert!(e.contains("it needs the 'build' role here"), "{e}");
}

// ---------------------------------------------------------------------
// `ekalease1`: an ekapkgs lender

/// ekapkgs-cli's `lease grant` lender, reduced to its protocol
/// (`crates/ekapkgs/src/commands/lease/grant.rs`): each connection redeems
/// on its first stream, then every stream runs one session of
/// `ekabuildd --stdio --force-untrusted` against B's socket (for `nix
/// daemon --stdio --force-untrusted`).
async fn ekapkgs_lender(b: &Peer, secret: [u8; 32], jobs: u32) -> (iroh::Endpoint, String) {
    use iroh::endpoint::presets;
    let ep = iroh::Endpoint::builder(presets::Minimal)
        .relay_mode(iroh::RelayMode::Disabled)
        .alpns(vec![ekalease1::ALPN.to_vec()])
        .clear_ip_transports()
        .bind_addr("127.0.0.1:0".parse::<std::net::SocketAddr>().unwrap())
        .unwrap()
        .bind()
        .await
        .unwrap();
    let addr = ep.bound_sockets()[0];
    let expires_at = ekabuild_peer::lease::unix_now() + 3600;
    let ticket = ekalease1::Ticket {
        addr: iroh::EndpointAddr::new(ep.id()).with_ip_addr(addr),
        secret: BASE64URL_NOPAD.encode(&secret),
        expires_at,
        systems: vec!["x86_64-linux".into()],
        features: vec![],
        jobs,
    };
    let mut env = Command::new(BIN);
    b.env(&mut env);
    let envs: Vec<(std::ffi::OsString, std::ffi::OsString)> = env
        .get_envs()
        .filter_map(|(k, v)| v.map(|v| (k.to_owned(), v.to_owned())))
        .collect();
    let server = ep.clone();
    tokio::spawn(async move {
        let redeemed = std::sync::Arc::new(parking_lot::Mutex::new(None));
        while let Some(incoming) = server.accept().await {
            let envs = envs.clone();
            let redeemed = std::sync::Arc::clone(&redeemed);
            tokio::spawn(async move {
                let Ok(conn) = incoming.await else { return };
                let Ok((mut send, mut recv)) = conn.accept_bi().await else {
                    return;
                };
                let Ok(got) = ekalease1::read_redemption(&mut recv).await else {
                    return;
                };
                let status = {
                    let mut r = redeemed.lock();
                    if got != secret {
                        ekalease1::Status::BadSecret
                    } else if r.is_some_and(|n| n != conn.remote_id()) {
                        ekalease1::Status::AlreadyRedeemed
                    } else {
                        *r = Some(conn.remote_id());
                        ekalease1::Status::Ok
                    }
                };
                let _ = ekalease1::send_status(&mut send, status, expires_at).await;
                if status != ekalease1::Status::Ok {
                    let _ = tokio::time::timeout(Duration::from_secs(2), send.stopped()).await;
                    conn.close(ekalease1::CLOSE_DENIED.into(), b"lease denied");
                    return;
                }
                while let Ok((mut qs, mut qr)) = conn.accept_bi().await {
                    let mut cmd = tokio::process::Command::new(BIN);
                    cmd.env_clear()
                        .envs(envs.iter().map(|(k, v)| (k, v)))
                        .args(["--stdio", "--force-untrusted"])
                        .stdin(Stdio::piped())
                        .stdout(Stdio::piped())
                        .stderr(Stdio::null())
                        .kill_on_drop(true);
                    let Ok(mut child) = cmd.spawn() else { return };
                    let mut stdin = child.stdin.take().unwrap();
                    let mut stdout = child.stdout.take().unwrap();
                    tokio::spawn(async move {
                        let out = async {
                            let _ = tokio::io::copy(&mut stdout, &mut qs).await;
                            let _ = qs.finish();
                        };
                        let inp = async move {
                            let _ = tokio::io::copy(&mut qr, &mut stdin).await;
                            drop(stdin);
                        };
                        tokio::join!(out, inp);
                        let _ = child.wait().await;
                    });
                }
            });
        }
    });
    (ep, ticket.encode().unwrap())
}

/// A borrower accepts an ekapkgs `ekalease1` ticket and builds on it;
/// a wrong secret gets ekapkgs's refusal.
#[tokio::test(flavor = "multi_thread")]
async fn ekalease1_tickets_from_an_ekapkgs_lender() {
    let dir = tempfile::tempdir().unwrap();
    let mut a = Peer::new(&dir.path().join("a"));
    let mut b = Peer::new(&dir.path().join("b"));
    b.start("max-jobs = 2\nbuilders =\n");
    a.start("max-jobs = 0\nbuilders =\n");
    let secret = [5u8; 32];
    let (_ep, ticket) = ekapkgs_lender(&b, secret, 2).await;
    assert!(ticket.starts_with("ekalease1"));

    // A ticket with the wrong secret (and the right lender).
    let mut wrong = ekalease1::Ticket::decode(&ticket).unwrap();
    wrong.secret = BASE64URL_NOPAD.encode(&[6u8; 32]);
    let e = a
        .admin(json!({"action": "accept", "ticket": wrong.encode().unwrap()}))
        .await
        .unwrap_err();
    assert!(
        e.contains("the lender rejected this ticket's secret"),
        "{e}"
    );

    // The lender's daemon does not sign: opt out explicitly (Decision 33).
    let acc = a
        .admin(json!({"action": "accept", "ticket": ticket, "trust": "trusted-unsigned"}))
        .await
        .unwrap();
    assert_eq!(acc["kind"], "ekalease1");
    let id = acc["id"].as_str().unwrap().to_owned();
    let l = a.list_until("listed", |_| true).await;
    assert_eq!(lease(&l, "borrowed", &id)["state"], "active");
    if !sandbox_shell() {
        return;
    }
    let mut c = a.connect().await;
    let out = build(
        &mut c,
        &derivation("on-ekalease1", "echo via-ekapkgs > $out"),
    )
    .await
    .unwrap_or_else(|e| panic!("{e}\nA:\n{}\nB:\n{}", a.log(), b.log()));
    assert_eq!(
        std::fs::read_to_string(a.real(&out)).unwrap(),
        "via-ekapkgs\n"
    );
    assert_eq!(
        std::fs::read_to_string(b.real(&out)).unwrap(),
        "via-ekapkgs\n"
    );
    a.status(|v| v["imports"]["unsigned"].as_u64() >= Some(1));
    // Revoking an ekalease1 lease on the borrower retires the executor.
    let r = a
        .admin(json!({"action": "revoke", "id": id}))
        .await
        .unwrap();
    assert_eq!(r["state"], "revoked");
}
