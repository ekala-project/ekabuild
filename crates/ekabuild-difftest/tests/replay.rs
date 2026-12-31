//! Record and replay against an in-process toy daemon (this crate's server
//! side of the worker protocol over an in-memory store): a session
//! recorded through the proxy replays on the same kind of daemon without a
//! divergence, an injected difference is caught, and a registered one is
//! accepted.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use ekabuild_core::{Hash, HashAlgo, StoreDir, StorePath, UnkeyedValidPathInfo, ValidPathInfo};
use ekabuild_difftest::replay::{self, Registry};
use ekabuild_wire::client::{WorkerClient, WorkerClientConfig};
use ekabuild_wire::daemon::{
    AddToStoreNarRequest, ClientSettings, NarSink, OpContext, OpError, OpHandler, OpResult,
    Payload, ServerConfig, ServerConnection, Verbosity, serve_connection,
};
use ekabuild_wire::recording::{self, ProxyConfig, Recording, RecordingWriter};
use tokio::io::AsyncWriteExt;
use tokio::net::UnixListener;

const HASH: &str = "g1w7hy3qg1w7hy3qg1w7hy3qg1w7hy3q";

fn sp(name: &str) -> StorePath {
    StorePath::from_base_name(&format!("{HASH}-{name}")).unwrap()
}

fn s(out: &mut Vec<u8>, x: &[u8]) {
    out.extend_from_slice(&(x.len() as u64).to_le_bytes());
    out.extend_from_slice(x);
    out.resize(out.len() + (8 - x.len() % 8) % 8, 0);
}

fn nar_file(contents: &[u8]) -> Vec<u8> {
    let mut v = Vec::new();
    for t in [
        &b"nix-archive-1"[..],
        b"(",
        b"type",
        b"regular",
        b"contents",
        contents,
        b")",
    ] {
        s(&mut v, t);
    }
    v
}

type Paths = Arc<Mutex<BTreeMap<StorePath, (UnkeyedValidPathInfo, Vec<u8>)>>>;

/// An in-memory daemon. `skew` changes what `QueryPathInfo` reports (the
/// injected difference).
#[derive(Clone, Default)]
struct Toy {
    paths: Paths,
    skew: u64,
    registered_at: i64,
}

impl OpHandler for Toy {
    async fn is_valid_path(&mut self, _: &OpContext, path: StorePath) -> OpResult<bool> {
        Ok(self.paths.lock().unwrap().contains_key(&path))
    }

    async fn query_path_info(
        &mut self,
        cx: &OpContext,
        path: StorePath,
    ) -> OpResult<Option<UnkeyedValidPathInfo>> {
        cx.logger
            .log(Verbosity::Error, &format!("querying {}", path.name()))
            .await;
        if path.name() == "boom" {
            return Err(OpError::new("boom").with_trace("while querying"));
        }
        Ok(self.paths.lock().unwrap().get(&path).map(|(i, _)| {
            let mut i = i.clone();
            i.nar_size += self.skew;
            i.registration_time = self.registered_at;
            i
        }))
    }

    async fn add_to_store_nar(
        &mut self,
        _: &OpContext,
        req: AddToStoreNarRequest,
        payload: &mut Payload<'_>,
    ) -> OpResult<()> {
        let nar = payload.read_to_end_bounded(1 << 20).await?;
        self.paths
            .lock()
            .unwrap()
            .insert(req.info.path, (req.info.info, nar));
        Ok(())
    }

    async fn nar_from_path(
        &mut self,
        _: &OpContext,
        path: StorePath,
        sink: &mut NarSink,
    ) -> OpResult<()> {
        let nar = self
            .paths
            .lock()
            .unwrap()
            .get(&path)
            .map(|(_, n)| n.clone())
            .ok_or_else(|| OpError::new("not valid"))?;
        sink.write_all(&nar)
            .await
            .map_err(|e| OpError::new(e.to_string()))?;
        Ok(())
    }
}

/// Serve `toy` on a new socket in `dir`, announcing `version`.
fn start_toy(dir: &Path, name: &str, toy: Toy, version: &str) -> PathBuf {
    let sock = dir.join(name);
    let listener = UnixListener::bind(&sock).unwrap();
    let version = version.to_owned();
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                return;
            };
            let (toy, version) = (toy.clone(), version.clone());
            tokio::spawn(async move {
                let (r, w) = stream.into_split();
                let mut cfg = ServerConfig::new(true);
                cfg.daemon_nix_version = version;
                let conn = ServerConnection::handshake(r, w, cfg).await.unwrap();
                let mut toy = toy;
                let _ = serve_connection(conn, &mut toy).await;
            });
        }
    });
    sock
}

/// Record one client session against a toy daemon.
async fn record(dir: &Path) -> Recording {
    let upstream = start_toy(
        dir,
        "toy-rec.sock",
        Toy {
            registered_at: 1_700_000_000,
            ..Toy::default()
        },
        "toy 1.0",
    );
    let proxy_sock = dir.join("proxy.sock");
    let out = dir.join("session.ekwrec");
    let meta = BTreeMap::from([(
        recording::META_STORE_DIR.to_owned(),
        StoreDir::default().as_str().to_owned(),
    )]);
    let writer = Arc::new(Mutex::new(RecordingWriter::create(&out, &meta).unwrap()));
    let listener = UnixListener::bind(&proxy_sock).unwrap();
    let (tx, rx) = tokio::sync::oneshot::channel::<()>();
    let proxy = tokio::spawn(recording::run_proxy(
        listener,
        ProxyConfig {
            upstream,
            store_dir: StoreDir::default(),
            // One connection: the proxy returns once it has ended, without
            // `stop`.
            max_sessions: Some(1),
            drain: Duration::from_secs(30),
        },
        writer,
        async {
            let _ = rx.await;
        },
    ));

    let nar = nar_file(b"hello, replay\n");
    let path = sp("hello");
    let mut info = UnkeyedValidPathInfo::new(Hash::compute(HashAlgo::Sha256, &nar));
    info.nar_size = nar.len() as u64;
    let vpi = ValidPathInfo {
        path: path.clone(),
        info,
    };
    let mut c =
        WorkerClient::connect_unix(&proxy_sock, WorkerClientConfig::new(StoreDir::default()))
            .await
            .unwrap();
    c.set_options(&ClientSettings::default()).await.unwrap();
    assert!(!c.is_valid_path(&path).await.unwrap());
    c.add_to_store_nar(&vpi, nar.as_slice(), false, true)
        .await
        .unwrap();
    assert!(c.is_valid_path(&path).await.unwrap());
    assert!(c.query_path_info(&path).await.unwrap().is_some());
    assert!(c.query_path_info(&sp("missing")).await.unwrap().is_none());
    assert!(c.query_path_info(&sp("boom")).await.is_err());
    let mut got = Vec::new();
    c.nar_from_path(&path, &mut got).await.unwrap();
    assert_eq!(got, nar);
    drop(c);

    // The proxy writes the session once both directions have closed.
    let written = tokio::time::timeout(Duration::from_secs(30), proxy)
        .await
        .expect("the proxy returns after its one session")
        .unwrap()
        .unwrap();
    assert_eq!(written, 1);
    drop(tx);
    Recording::read_file(&out).unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn record_replay_compare() {
    let dir = tempfile::tempdir().unwrap();
    let rec = record(dir.path()).await;

    // The recording: one session, cut per operation.
    assert_eq!(rec.sessions.len(), 1);
    let s = &rec.sessions[0];
    assert!(s.tail.is_none(), "{:?}", s.tail);
    let names: Vec<String> = s.ops.iter().map(|o| o.name()).collect();
    assert_eq!(
        names,
        [
            "SetOptions",
            "IsValidPath",
            "AddToStoreNar",
            "IsValidPath",
            "QueryPathInfo",
            "QueryPathInfo",
            "QueryPathInfo",
            "NarFromPath",
        ]
    );
    let hello = recording::decode_hello(&s.hello).unwrap();
    assert_eq!(
        hello.daemon.info.daemon_nix_version.as_deref(),
        Some("toy 1.0")
    );
    // The format round-trips.
    assert_eq!(Recording::decode(&rec.encode().unwrap()).unwrap(), rec);

    let registry = Registry::default();

    // The same kind of daemon, with another version string and other
    // registration times: no divergence.
    let same = start_toy(
        dir.path(),
        "toy-same.sock",
        Toy {
            registered_at: 1_800_000_000,
            ..Toy::default()
        },
        "toy 2.0",
    );
    let live = replay::replay_on_socket(&rec, &same, None, Duration::from_secs(30)).await;
    let report = replay::compare(&rec, &live, "toy", &registry);
    assert!(
        report.accepted.is_empty() && report.unknown.is_empty(),
        "{}",
        report.render()
    );
    assert_eq!(report.ops, 8);

    // An injected difference is caught, in the right operation and field.
    let skewed = start_toy(
        dir.path(),
        "toy-skew.sock",
        Toy {
            skew: 1,
            ..Toy::default()
        },
        "toy 1.0",
    );
    let live = replay::replay_on_socket(&rec, &skewed, None, Duration::from_secs(30)).await;
    let report = replay::compare(&rec, &live, "toy", &registry);
    assert!(!report.is_clean());
    assert_eq!(report.unknown.len(), 1, "{}", report.render());
    let d = &report.unknown[0];
    assert_eq!(
        (d.step, d.op.as_str(), d.field.as_str()),
        (Some(4), "QueryPathInfo", "result.narSize")
    );
    assert_eq!(
        d.candidate.parse::<u64>().unwrap(),
        d.reference.parse::<u64>().unwrap() + 1
    );

    // A registered difference is accepted, only on its backend.
    let registry = Registry::parse(
        r#"
[[divergence]]
op = "QueryPathInfo"
field = "result.narSize"
concern = 9999
reason = "test"
backend = "toy"
"#,
    )
    .unwrap();
    let report = replay::compare(&rec, &live, "toy", &registry);
    assert!(report.is_clean(), "{}", report.render());
    assert_eq!(report.accepted.len(), 1);
    assert_eq!(report.accepted[0].concern, Some(9999));
    assert!(!replay::compare(&rec, &live, "other", &registry).is_clean());

    // A missing daemon is a divergence of every session, not a hang.
    let live = replay::replay_on_socket(
        &rec,
        &dir.path().join("nothing.sock"),
        None,
        Duration::from_secs(5),
    )
    .await;
    let report = replay::compare(&rec, &live, "toy", &Registry::default());
    assert!(!report.is_clean());
}
