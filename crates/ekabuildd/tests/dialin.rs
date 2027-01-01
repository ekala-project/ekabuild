//! Dial-in builders (`docs/m8-dialin-design.md`): an orchestrator with
//! `dialin = true` and builders that dial it with a join token, daemons on
//! temporary relocated stores, iroh on loopback with relays off.
//!
//! - a builder joins with a token and gets a build (imported by the key
//!   the token pins);
//! - bad, tampered, expired and revoked tokens are refused;
//! - SIGTERM drains: the running build finishes, nothing new is placed
//!   there, then the builder leaves and exits;
//! - a builder that is killed is removed and its build is rescheduled on
//!   another;
//! - revoking a token kicks its builders, which do not get back in.
//!
//! The builds run in the builders' namespace sandbox, so those tests need
//! `EKABUILD_SANDBOX_SHELL`; without it they are skipped.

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
use ekabuild_peer::dialin::{JoinRequest, JoinStatus, JoinToken};
use ekabuild_peer::iroh::{EndpointConfig, IrohConnector, PeerTarget, SecretKey};
use ekabuild_wire::WorkerVersion;
use ekabuild_wire::daemon::{AddTextToStoreRequest, BuildPathsRequest, OpError, Request, Response};
use ekabuild_wire::version::FEATURE_EKABUILD_PEER;
use ekabuild_wire::worker::{BuildMode, Op};
use serde_json::{Value, json};

const BIN: &str = env!("CARGO_BIN_EXE_ekabuildd");

/// A daemon on a relocated store under `dir`.
struct Node {
    dir: PathBuf,
    child: Option<Child>,
}

impl Node {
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
        cmd.arg("--store").arg(self.dir.join("root"));
        cmd.env_clear()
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
                "warn,ekabuildd=info,ekabuildd::dialin=debug,ekabuild_sched=info",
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

    /// `ekabuild dialin …` as the daemon gets it (`DialinAdmin`).
    async fn admin(&self, req: Value) -> Result<Value, String> {
        let v = WorkerVersion::latest().with_features([FEATURE_EKABUILD_PEER]);
        let mut c = Client::handshake(&self.socket(), &v, StoreDir::default()).await;
        let body = serde_json::to_vec(&req).unwrap();
        match c
            .call_framed(&Request::Private(Op::DialinAdmin), &body)
            .await
        {
            Ok(Response::Framed(b)) => Ok(serde_json::from_slice(&b).unwrap()),
            Ok(r) => panic!("{r:?}"),
            Err(e) => Err(plain(&e)),
        }
    }

    /// Issue a token (`extra` merged into the request).
    async fn issue(&self, extra: Value) -> (String, String) {
        let mut req = json!({"action": "issue-token", "duration": 3600});
        for (k, v) in extra.as_object().unwrap() {
            req[k] = v.clone();
        }
        let v = self.admin(req).await.unwrap();
        (
            v["id"].as_str().unwrap().to_owned(),
            v["token"].as_str().unwrap().to_owned(),
        )
    }

    /// `dialin status` until `pred` holds.
    async fn dialin_until(&self, what: &str, pred: impl Fn(&Value) -> bool) -> Value {
        let t0 = Instant::now();
        loop {
            let v = self.admin(json!({"action": "status"})).await.unwrap();
            if pred(&v) {
                return v;
            }
            assert!(
                t0.elapsed() < Duration::from_secs(40),
                "{what}: never matched: {v:#}\n{}",
                self.log()
            );
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
    }

    fn real(&self, p: &StorePath) -> PathBuf {
        self.dir
            .join("root")
            .join(StoreDir::default().display(p).trim_start_matches('/'))
    }

    /// The machine status (`remote/machines.json`, rewritten every 2 s)
    /// once `pred` holds.
    fn status(&self, what: &str, pred: impl Fn(&Value) -> bool) -> Value {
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
                t0.elapsed() < Duration::from_secs(40),
                "{what}: status never matched: {v:#}\n{}",
                self.log()
            );
            std::thread::sleep(Duration::from_millis(200));
        }
    }

    fn signal(&self, sig: rustix::process::Signal) {
        if let Some(c) = &self.child {
            let pid = rustix::process::Pid::from_raw(i32::try_from(c.id()).unwrap()).unwrap();
            let _ = rustix::process::kill_process(pid, sig);
        }
    }

    /// Wait for the daemon to exit by itself.
    fn wait_exit(&mut self, within: Duration) -> bool {
        let t0 = Instant::now();
        while let Some(c) = self.child.as_mut() {
            if c.try_wait().unwrap().is_some() {
                self.child = None;
                return true;
            }
            if t0.elapsed() > within {
                return false;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        true
    }

    fn kill(&mut self) {
        if let Some(mut c) = self.child.take() {
            let _ = c.kill();
            let _ = c.wait();
        }
    }

    fn stop(&mut self) {
        // Twice: a dial-in builder drains on the first.
        self.signal(rustix::process::Signal::TERM);
        std::thread::sleep(Duration::from_millis(50));
        self.signal(rustix::process::Signal::TERM);
        if !self.wait_exit(Duration::from_secs(10)) {
            self.kill();
        }
    }
}

impl Drop for Node {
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
fn derivation(name: &str, script: &str, extra: &[(&str, &str)]) -> Derivation {
    derivation_with_outputs(name, script, extra, &["out"])
}

/// An input-addressed derivation with `outputs`, running `script`.
fn derivation_with_outputs(
    name: &str,
    script: &str,
    extra: &[(&str, &str)],
    outputs: &[&str],
) -> Derivation {
    let store_dir = StoreDir::default();
    let names = outputs.join(" ");
    let env: BTreeMap<_, _> = [
        ("builder", "/bin/sh"),
        ("name", name),
        ("system", "x86_64-linux"),
    ]
    .into_iter()
    .chain(outputs.iter().map(|o| (*o, "")))
    .chain((outputs != ["out"]).then_some(("outputs", names.as_str())))
    .chain(extra.iter().copied())
    .map(|(k, v)| (k.as_bytes().into(), v.as_bytes().into()))
    .collect();
    let mut drv = Derivation {
        name: name.to_owned(),
        outputs: outputs
            .iter()
            .map(|o| ((*o).to_owned(), DerivationOutput::Deferred))
            .collect(),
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

fn out_path(d: &Derivation) -> StorePath {
    output_path(d, "out")
}

fn output_path(d: &Derivation, output: &str) -> StorePath {
    let DerivationOutput::InputAddressed { path } = &d.outputs[output] else {
        panic!()
    };
    path.clone()
}

/// Build `drv` through `c` (its `.drv` added first): the output, or the
/// failure.
async fn build(c: &mut Client, drv: &Derivation) -> Result<StorePath, String> {
    build_outputs(c, drv, OutputsSpec::All, "out").await
}

/// Build `outputs` of `drv` through `c`: output `shown`, or the failure.
async fn build_outputs(
    c: &mut Client,
    drv: &Derivation,
    outputs: OutputsSpec,
    shown: &str,
) -> Result<StorePath, String> {
    let text = String::from_utf8(drv.to_aterm(&StoreDir::default()).unwrap()).unwrap();
    let drv_path = match c
        .call(&Request::AddTextToStore(AddTextToStoreRequest {
            name: format!("{}.drv", drv.name),
            text,
            references: BTreeSet::new(),
        }))
        .await
    {
        Ok(Response::Path(p)) => p,
        r => panic!("{r:?}"),
    };
    let req = Request::BuildPathsWithResults(BuildPathsRequest {
        paths: vec![DerivedPath::built(drv_path, outputs)],
        mode: BuildMode::Normal,
    });
    c.send(&req).await;
    let (_msgs, err) = tokio::time::timeout(Duration::from_secs(180), c.messages())
        .await
        .expect("build timed out");
    if let Some(e) = err {
        return Err(plain(&e));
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
    match &r[0].result.outcome {
        BuildOutcome::Success(s) => Ok(s.built_outputs[shown].out_path.clone()),
        BuildOutcome::Failure(f) => Err(format!("{f:?}")),
    }
}

/// The machine of `v` with executor `id`.
fn machine<'a>(v: &'a Value, id: &str) -> Option<&'a Value> {
    v["machines"].as_array()?.iter().find(|m| m["id"] == id)
}

/// An orchestrator and its builders' directory and fleet signing key.
struct Fleet {
    dir: tempfile::TempDir,
    o: Node,
    sk: PathBuf,
    pk: String,
}

impl Fleet {
    /// An orchestrator with `dialin = true` and `conf`.
    fn start(conf: &str) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let mut o = Node::new(&dir.path().join("o"));
        let port = free_udp_port();
        o.start(&format!(
            "peer-listen = 127.0.0.1:{port}\ndialin = true\ndialin-heartbeat = 1s\n\
             builders =\n{conf}"
        ));
        let (sk, pk) = nix_key("fleet-1");
        let sk_file = dir.path().join("fleet.sec");
        std::fs::write(&sk_file, sk).unwrap();
        Self {
            dir,
            o,
            sk: sk_file,
            pk,
        }
    }

    /// A builder `name` that joins with `token` (from a token file).
    fn builder(&self, name: &str, token: &str, conf: &str) -> Node {
        let mut b = Node::new(&self.dir.path().join(name));
        let tf = self.dir.path().join(format!("{name}.token"));
        std::fs::write(&tf, token).unwrap();
        b.start(&format!(
            "builders =\nmax-jobs = 2\nsecret-key-files = {}\ndialin-token-file = {}\n{conf}",
            self.sk.display(),
            tf.display()
        ));
        b
    }

    /// The executor of builder `b`, once the orchestrator lists it.
    fn joined(&self, b: &Node) -> String {
        let id = format!("dialin:{}", b.id());
        self.o
            .status("builder joined", |v| machine(v, &id).is_some());
        id
    }
}

/// A builder joins with a token and gets the build; its output is imported
/// by the fleet key the token pins; both sides report the membership.
#[tokio::test(flavor = "multi_thread")]
async fn builder_joins_with_a_token_and_builds() {
    if !sandbox_shell() {
        return;
    }
    let f = Fleet::start("max-jobs = 0\n");
    let (tid, token) =
        f.o.issue(json!({"name": "asg", "keys": [f.pk], "max_builders": 4}))
            .await;
    assert!(token.starts_with("ekadialin1"), "{token}");
    let t = JoinToken::decode(&token).unwrap();
    assert_eq!(t.node.to_string(), f.o.id());
    assert_eq!(t.id.to_string(), tid);

    let b = f.builder("b", &token, "dialin-speed-factor = 3\n");
    let exec = f.joined(&b);
    let st = f.o.status("dialin fields", |v| {
        machine(v, &exec).is_some_and(|m| m["dialin"]["state"] == "active")
    });
    let m = machine(&st, &exec).unwrap();
    assert_eq!(m["source"], "dialin");
    assert_eq!(m["trust"], "trusted");
    assert_eq!(m["maxJobs"], 2);
    assert_eq!(m["speedFactor"], 3.0);
    assert_eq!(m["dialin"]["token"], tid);

    let mut c = f.o.connect().await;
    let drv = derivation("on-dialin", "echo built-remotely > $out", &[]);
    let out = build(&mut c, &drv)
        .await
        .unwrap_or_else(|e| panic!("{e}\nO:\n{}\nB:\n{}", f.o.log(), b.log()));
    assert_eq!(
        std::fs::read_to_string(f.o.real(&out)).unwrap(),
        "built-remotely\n"
    );
    assert!(b.real(&out).exists(), "built on the builder");
    let st = f.o.status("import counted", |v| {
        v["imports"]["bySignature"].as_u64() >= Some(1)
    });
    assert_eq!(st["imports"]["unsigned"], 0, "{st:#}");

    // `ekabuild dialin status` on both sides; `token list` counts it.
    let os = f.o.admin(json!({"action": "status"})).await.unwrap();
    let members = os["orchestrator"]["members"].as_array().unwrap();
    assert_eq!(members.len(), 1, "{os:#}");
    assert_eq!(members[0]["executor"], exec);
    assert_eq!(os["orchestrator"]["tokens"][0]["members"], 1);
    assert_eq!(os["orchestrator"]["tokens"][0]["name"], "asg");
    let bs = b.admin(json!({"action": "status"})).await.unwrap();
    assert_eq!(bs["builder"]["state"], "active", "{bs:#}");
    assert_eq!(bs["builder"]["executor"], exec);
    assert_eq!(bs["builder"]["orchestrator"], f.o.id());
    assert_eq!(bs["builder"]["source"], "dialin-token-file");
}

/// A test node speaking `DialinJoin` itself.
struct Raw {
    c: IrohConnector,
    target: PeerTarget,
}

impl Raw {
    fn new(token: &JoinToken) -> Self {
        Self {
            c: IrohConnector::new(EndpointConfig::dial_only(SecretKey::generate())),
            target: token.target().unwrap(),
        }
    }

    async fn join(&self, token: &JoinToken, secret: &[u8]) -> JoinStatus {
        let conn = self.c.connection(&self.target).await.unwrap();
        let req = JoinRequest::Join {
            token: token.id.to_string(),
            secret: data_encoding::BASE64URL_NOPAD.encode(secret),
            systems: vec!["x86_64-linux".into()],
            supported_features: Vec::new(),
            mandatory_features: Vec::new(),
            max_jobs: 1,
            speed_factor: 1.0,
        };
        ekabuild_peer::dialin::join(&conn, &req)
            .await
            .unwrap()
            .status
    }
}

/// Wrong secrets, unknown, tampered, expired and revoked tokens are
/// refused; a token's builder limit holds.
#[tokio::test(flavor = "multi_thread")]
async fn bad_expired_and_revoked_tokens_are_refused() {
    let f = Fleet::start("max-jobs = 0\n");
    let (tid, token) = f.o.issue(json!({"max_builders": 1})).await;
    let t = JoinToken::decode(&token).unwrap();
    let raw = Raw::new(&t);
    assert_eq!(raw.join(&t, &[0u8; 32]).await, JoinStatus::BadToken);
    let mut unknown = t.clone();
    unknown.id = ekabuild_peer::dialin::TokenId([1; 16]);
    assert_eq!(raw.join(&unknown, &t.secret).await, JoinStatus::BadToken);
    // The right secret joins; a second node exceeds `max-builders`.
    assert_eq!(raw.join(&t, &t.secret).await, JoinStatus::Ok);
    let raw2 = Raw::new(&t);
    assert_eq!(raw2.join(&t, &t.secret).await, JoinStatus::Full);

    // A tampered token never reaches the orchestrator.
    let dir = tempfile::tempdir().unwrap();
    let mut b = Node::new(&dir.path().join("b"));
    b.start("builders =\n");
    let mut bad = token.clone();
    let i = bad.len() - 5;
    let ch = if &bad[i..=i] == "A" { "B" } else { "A" };
    bad.replace_range(i..=i, ch);
    let e = b
        .admin(json!({"action": "join", "token": bad}))
        .await
        .unwrap_err();
    assert!(
        e.contains("does not verify") || e.contains("corrupt"),
        "{e}"
    );

    // Expired: refused by the builder before dialling, and by the
    // orchestrator.
    let (_, short) = f.o.issue(json!({"duration": 1})).await;
    let st = JoinToken::decode(&short).unwrap();
    tokio::time::sleep(Duration::from_millis(2100)).await;
    let e = b
        .admin(json!({"action": "join", "token": short}))
        .await
        .unwrap_err();
    assert!(e.contains("expired"), "{e}");
    assert_eq!(
        Raw::new(&st).join(&st, &st.secret).await,
        JoinStatus::Expired
    );

    // Revoked.
    let r =
        f.o.admin(json!({"action": "revoke-token", "id": tid}))
            .await
            .unwrap();
    assert_eq!(r["state"], "revoked");
    assert_eq!(Raw::new(&t).join(&t, &t.secret).await, JoinStatus::Revoked);
    let l = f.o.admin(json!({"action": "list-tokens"})).await.unwrap();
    let mut states: Vec<&str> = l["tokens"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["state"].as_str().unwrap())
        .collect();
    states.sort_unstable();
    assert_eq!(states, ["expired", "revoked"], "{l:#}");
    // `dialin = false` refuses tokens too.
    let e = b
        .admin(json!({"action": "issue-token", "duration": 60}))
        .await
        .unwrap_err();
    assert!(e.contains("dialin = true"), "{e}");
}

/// SIGTERM drains: the running build finishes there, a new build goes
/// elsewhere, then the builder leaves and exits.
#[tokio::test(flavor = "multi_thread")]
async fn sigterm_drains_then_leaves() {
    if !sandbox_shell() {
        return;
    }
    let f = Fleet::start("max-jobs = 1\n");
    let (_, token) = f.o.issue(json!({"keys": [f.pk]})).await;
    let mut b = f.builder(
        "b",
        &token,
        "system-features = dialin-only\ndialin-speed-factor = 100\n",
    );
    let exec = f.joined(&b);

    // Only the builder can build this one (its feature).
    let slow = derivation(
        "slow",
        "sleep 6; echo slow > $out",
        &[("requiredSystemFeatures", "dialin-only")],
    );
    let o_sock = f.o.socket();
    let slow2 = slow.clone();
    let running = tokio::spawn(async move {
        let mut c = Client::handshake(&o_sock, &WorkerVersion::latest(), StoreDir::default()).await;
        build(&mut c, &slow2).await
    });
    f.o.status("slow build running on the builder", |v| {
        machine(v, &exec).is_some_and(|m| m["running"].as_array().is_some_and(|r| !r.is_empty()))
    });

    b.signal(rustix::process::Signal::TERM);
    f.o.status("builder draining", |v| {
        machine(v, &exec).is_some_and(|m| m["dialin"]["state"] == "draining")
    });
    // Draining: a new build goes to the orchestrator's own slot.
    let mut c = f.o.connect().await;
    let quick = derivation("quick", "echo quick > $out", &[]);
    let q = build(&mut c, &quick)
        .await
        .unwrap_or_else(|e| panic!("{e}\nO:\n{}\nB:\n{}", f.o.log(), b.log()));
    assert!(f.o.real(&q).exists());
    assert!(!b.real(&q).exists(), "a draining builder took a new build");

    // The running build finishes on the builder and comes home.
    let out = running
        .await
        .unwrap()
        .unwrap_or_else(|e| panic!("{e}\nO:\n{}\nB:\n{}", f.o.log(), b.log()));
    assert_eq!(out, out_path(&slow));
    assert_eq!(std::fs::read_to_string(f.o.real(&out)).unwrap(), "slow\n");
    assert!(b.real(&out).exists());
    // Then it leaves and exits by itself.
    assert!(
        b.wait_exit(Duration::from_secs(30)),
        "the builder did not exit after draining\n{}",
        b.log()
    );
    assert!(b.log().contains("left the orchestrator"), "{}", b.log());
    f.o.status("builder gone", |v| machine(v, &exec).is_none());
}

/// A builder that dies is removed (missed heartbeats or the closed
/// connection), and its build is rescheduled on another builder.
#[tokio::test(flavor = "multi_thread")]
async fn lost_builder_build_is_rescheduled() {
    if !sandbox_shell() {
        return;
    }
    let f = Fleet::start("max-jobs = 0\n");
    let (_, token) = f.o.issue(json!({"keys": [f.pk]})).await;
    let mut b1 = f.builder("b1", &token, "max-jobs = 1\n");
    let mut b2 = f.builder("b2", &token, "max-jobs = 1\n");
    let (e1, e2) = (f.joined(&b1), f.joined(&b2));

    let drv = derivation("survivor", "sleep 8; echo done > $out", &[]);
    let o_sock = f.o.socket();
    let d2 = drv.clone();
    let running = tokio::spawn(async move {
        let mut c = Client::handshake(&o_sock, &WorkerVersion::latest(), StoreDir::default()).await;
        build(&mut c, &d2).await
    });
    let st = f.o.status("build running on a builder", |v| {
        [&e1, &e2].iter().any(|e| {
            machine(v, e).is_some_and(|m| m["running"].as_array().is_some_and(|r| !r.is_empty()))
        })
    });
    let on_b1 =
        machine(&st, &e1).is_some_and(|m| m["running"].as_array().is_some_and(|r| !r.is_empty()));
    let (victim, survivor, gone) = if on_b1 {
        (&mut b1, &b2, e1.clone())
    } else {
        (&mut b2, &b1, e2.clone())
    };
    victim.kill();
    f.o.status("dead builder removed", |v| machine(v, &gone).is_none());
    let out = running
        .await
        .unwrap()
        .unwrap_or_else(|e| panic!("{e}\nO:\n{}\nsurvivor:\n{}", f.o.log(), survivor.log()));
    assert_eq!(std::fs::read_to_string(f.o.real(&out)).unwrap(), "done\n");
    assert!(survivor.real(&out).exists(), "rebuilt on the other builder");
}

/// Concern 462: a draining builder leaves only once the outputs only it
/// holds are home. Here that is the output of a build the client did not
/// ask for (`dev`); an intermediate of a larger build is the same case.
/// Leaving earlier made the next consumer fail or rebuild it.
#[tokio::test(flavor = "multi_thread")]
async fn drain_copies_sole_held_outputs_home() {
    if !sandbox_shell() {
        return;
    }
    let f = Fleet::start("max-jobs = 0\n");
    let (_, token) = f.o.issue(json!({"keys": [f.pk]})).await;
    let mut b = f.builder("b", &token, "");
    let exec = f.joined(&b);

    let drv = derivation_with_outputs(
        "split",
        "echo out > $out; echo dev > $dev",
        &[],
        &["out", "dev"],
    );
    let mut c = f.o.connect().await;
    let out = build_outputs(&mut c, &drv, OutputsSpec::names(["out".to_owned()]), "out")
        .await
        .unwrap_or_else(|e| panic!("{e}\nO:\n{}\nB:\n{}", f.o.log(), b.log()));
    let dev = output_path(&drv, "dev");
    assert!(f.o.real(&out).exists());
    assert!(b.real(&dev).exists());
    assert!(
        !f.o.real(&dev).exists(),
        "the unrequested output came home at once"
    );

    b.signal(rustix::process::Signal::TERM);
    assert!(
        b.wait_exit(Duration::from_secs(30)),
        "the builder did not exit after draining\n{}",
        b.log()
    );
    assert!(b.log().contains("left the orchestrator"), "{}", b.log());
    assert_eq!(
        std::fs::read_to_string(f.o.real(&dev)).unwrap_or_default(),
        "dev\n",
        "the output only the builder held was not copied home\nO:\n{}",
        f.o.log()
    );
    f.o.status("builder gone", |v| machine(v, &exec).is_none());
}

/// Revoking a token disconnects its builders at once; they are refused
/// when they try to rejoin, and stop trying.
#[tokio::test(flavor = "multi_thread")]
async fn revoked_token_kicks_its_builders() {
    let f = Fleet::start("max-jobs = 0\n");
    let (tid, token) = f.o.issue(json!({})).await;
    let (_, other) = f.o.issue(json!({})).await;
    let b = f.builder("b", &token, "");
    let c = f.builder("c", &other, "");
    let (eb, ec) = (f.joined(&b), f.joined(&c));

    let r =
        f.o.admin(json!({"action": "revoke-token", "id": tid}))
            .await
            .unwrap();
    assert_eq!(r["kicked"].as_array().unwrap().len(), 1, "{r:#}");
    f.o.status("revoked builder gone", |v| {
        machine(v, &eb).is_none() && machine(v, &ec).is_some()
    });
    let s = b
        .dialin_until("builder refused", |v| v["builder"]["state"] == "refused")
        .await;
    assert!(
        s["builder"]["reason"].as_str().unwrap().contains("revoked"),
        "{s:#}"
    );
    // The other token's builder stays.
    let s = c.admin(json!({"action": "status"})).await.unwrap();
    assert_eq!(s["builder"]["state"], "active", "{s:#}");
}

/// `ekabuild dialin join` keeps the token and joins at once, the daemon
/// rejoins after a restart, and `leave` drains and leaves for good.
#[tokio::test(flavor = "multi_thread")]
async fn join_command_persists_and_leave_forgets() {
    let f = Fleet::start("max-jobs = 0\n");
    let (_, token) = f.o.issue(json!({})).await;
    let dir = tempfile::tempdir().unwrap();
    let mut b = Node::new(&dir.path().join("b"));
    b.start("builders =\n");
    let j = b
        .admin(json!({"action": "join", "token": token}))
        .await
        .unwrap();
    assert_eq!(j["state"], "active", "{j:#}");
    assert_eq!(j["source"], "ekabuild dialin join");
    let exec = f.joined(&b);
    // A restart rejoins (the kept token).
    b.stop();
    f.o.status("builder gone after stop", |v| machine(v, &exec).is_none());
    b.start("builders =\n");
    f.o.status("builder back after restart", |v| {
        machine(v, &exec).is_some()
    });
    let l = b
        .admin(json!({"action": "leave", "wait": true}))
        .await
        .unwrap();
    assert_eq!(l["state"], "left", "{l:#}");
    f.o.status("builder gone after leave", |v| machine(v, &exec).is_none());
    b.stop();
    b.start("builders =\n");
    let s = b.admin(json!({"action": "status"})).await.unwrap();
    assert!(s["builder"].is_null(), "{s:#}");
}
