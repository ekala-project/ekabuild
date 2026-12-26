//! ekabuildd peers over iroh (`docs/m6-design.md` §2, M6 WP1): two
//! daemons on temporary relocated stores (logical store dir `/nix/store`,
//! so paths mean the same on both), iroh on loopback with relays off.
//!
//! - a build on daemon A goes to B through an `ekabuild://` machine (direct
//!   addresses, no relay) and its output comes back;
//! - B serves a peer in `peer-allow` as an **untrusted** session (§8.2), and
//!   refuses other node ids;
//! - the node key persists across restarts and rotates.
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
        std::fs::write(
            self.dir.join("etc/nix.conf"),
            format!("substituters =\nbuild-users-group =\nrequire-sigs = false\n{conf}"),
        )
        .unwrap();
        let _ = std::fs::remove_file(self.socket());
        let child = self
            .command()
            .args(["--coexistence", "isolated", "--force-trusted"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::inherit())
            .spawn()
            .unwrap();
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
