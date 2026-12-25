//! The async worker client against our own server (`serve_connection`
//! with an in-memory store) over `tokio::io::duplex`, for every operation
//! the client offers and every version where the encoding changes.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex};

use ekabuild_core::build_result::{BuildFailureStatus, BuildOutcome, BuildSuccessStatus};
use ekabuild_core::{
    BuildResult, DerivedPath, DrvOutput, Hash, HashAlgo, KeyedBuildResult, OutputsSpec, Signature,
    StoreDir, StorePath, UnkeyedRealisation, UnkeyedValidPathInfo, ValidPathInfo,
};
use ekabuild_wire::WorkerVersion;
use ekabuild_wire::aio::ReadLimits;
use ekabuild_wire::client::{ClientError, WorkerClient, WorkerClientConfig};
use ekabuild_wire::daemon::{
    ActivityType, AddMultipleToStoreReader, AddMultipleToStoreRequest, AddSignaturesRequest,
    AddToStoreNarRequest, BasicDerivation, BuildDerivationRequest, BuildPathsRequest,
    ClientSettings, DerivationOutputRaw, Field, MissingInfo, NarSink, OpContext, OpError,
    OpHandler, OpResult, Payload, QueryValidPathsRequest, ResultType, ServerConfig,
    ServerConnection, StderrMessage, Verbosity, serve_connection,
};
use ekabuild_wire::version::{FEATURE_ADD_TEMP_ROOTS, FEATURE_REALISATION_WITH_PATH};
use ekabuild_wire::worker::{BuildMode, TrustedFlag};
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream, ReadHalf, WriteHalf, split};
use tokio::task::JoinHandle;

const HASH: &str = "g1w7hy3qg1w7hy3qg1w7hy3qg1w7hy3q";

fn sp(name: &str) -> StorePath {
    StorePath::from_base_name(&format!("{HASH}-{name}")).unwrap()
}

fn s(out: &mut Vec<u8>, x: &[u8]) {
    out.extend_from_slice(&(x.len() as u64).to_le_bytes());
    out.extend_from_slice(x);
    out.resize(out.len() + (8 - x.len() % 8) % 8, 0);
}

/// A NAR holding one regular file.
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

fn info_for(path: StorePath, nar: &[u8], refs: &[&StorePath]) -> ValidPathInfo {
    let mut i = UnkeyedValidPathInfo::new(Hash::compute(HashAlgo::Sha256, nar));
    i.nar_size = nar.len() as u64;
    i.references = refs.iter().map(|p| (*p).clone()).collect();
    i.registration_time = 1_700_000_000;
    ValidPathInfo { path, info: i }
}

// ---------------------------------------------------------------------------
// In-memory store
// ---------------------------------------------------------------------------

#[derive(Debug, Default)]
struct State {
    paths: BTreeMap<StorePath, (UnkeyedValidPathInfo, Vec<u8>)>,
    temp_roots: BTreeSet<StorePath>,
    options: Vec<ClientSettings>,
    calls: Vec<&'static str>,
    flags: Vec<(bool, bool)>,
}

#[derive(Clone, Default)]
struct MemStore(Arc<Mutex<State>>);

impl MemStore {
    fn call(&self, c: &'static str) {
        self.0.lock().unwrap().calls.push(c);
    }

    fn add(&self, info: ValidPathInfo, nar: Vec<u8>) -> OpResult<()> {
        if nar.len() as u64 != info.info.nar_size
            || Hash::compute(HashAlgo::Sha256, &nar) != info.info.nar_hash
        {
            return Err(OpError::new(format!(
                "hash mismatch importing '{}'",
                info.path
            )));
        }
        self.0
            .lock()
            .unwrap()
            .paths
            .insert(info.path, (info.info, nar));
        Ok(())
    }

    fn valid(&self, p: &StorePath) -> bool {
        self.0.lock().unwrap().paths.contains_key(p)
    }
}

impl OpHandler for MemStore {
    async fn is_valid_path(&mut self, _: &OpContext, path: StorePath) -> OpResult<bool> {
        Ok(self.valid(&path))
    }

    async fn query_valid_paths(
        &mut self,
        _: &OpContext,
        req: QueryValidPathsRequest,
    ) -> OpResult<BTreeSet<StorePath>> {
        self.call(if req.substitute {
            "query_valid_paths+subst"
        } else {
            "query_valid_paths"
        });
        Ok(req.paths.into_iter().filter(|p| self.valid(p)).collect())
    }

    async fn query_path_info(
        &mut self,
        _: &OpContext,
        path: StorePath,
    ) -> OpResult<Option<UnkeyedValidPathInfo>> {
        if path.name() == "boom" {
            return Err(OpError::new("boom").with_trace("while querying"));
        }
        Ok(self
            .0
            .lock()
            .unwrap()
            .paths
            .get(&path)
            .map(|(i, _)| i.clone()))
    }

    async fn add_to_store_nar(
        &mut self,
        _: &OpContext,
        req: AddToStoreNarRequest,
        payload: &mut Payload<'_>,
    ) -> OpResult<()> {
        self.call("add_to_store_nar");
        if req.info.path.name() == "reject" {
            return Err(OpError::new("rejected without reading"));
        }
        self.0
            .lock()
            .unwrap()
            .flags
            .push((req.repair, req.dont_check_sigs));
        let nar = payload.read_to_end_bounded(1 << 20).await?;
        self.add(req.info, nar)
    }

    async fn add_multiple_to_store(
        &mut self,
        cx: &OpContext,
        req: AddMultipleToStoreRequest,
        payload: &mut Payload<'_>,
    ) -> OpResult<()> {
        self.call("add_multiple_to_store");
        self.0
            .lock()
            .unwrap()
            .flags
            .push((req.repair, req.dont_check_sigs));
        let mut reader =
            AddMultipleToStoreReader::new(payload, cx.store_dir().clone(), ReadLimits::default());
        while let Some(info) = reader.next().await? {
            let mut nar = Vec::new();
            reader.nar().read_to_end(&mut nar).await?;
            if info.path.name() == "reject" {
                return Err(OpError::new("rejected mid-stream"));
            }
            self.add(info, nar)?;
        }
        Ok(())
    }

    async fn nar_from_path(
        &mut self,
        _: &OpContext,
        path: StorePath,
        sink: &mut NarSink,
    ) -> OpResult<()> {
        let nar = self
            .0
            .lock()
            .unwrap()
            .paths
            .get(&path)
            .map(|(_, n)| n.clone());
        let nar = nar.ok_or_else(|| OpError::new("path is not valid"))?;
        sink.write_all(&nar).await?;
        Ok(())
    }

    async fn add_temp_root(&mut self, _: &OpContext, path: StorePath) -> OpResult<()> {
        self.call("add_temp_root");
        self.0.lock().unwrap().temp_roots.insert(path);
        Ok(())
    }

    async fn add_temp_roots(&mut self, _: &OpContext, paths: BTreeSet<StorePath>) -> OpResult<()> {
        self.call("add_temp_roots");
        self.0.lock().unwrap().temp_roots.extend(paths);
        Ok(())
    }

    async fn add_signatures(&mut self, cx: &OpContext, req: AddSignaturesRequest) -> OpResult<()> {
        let mut st = self.0.lock().unwrap();
        let Some((info, _)) = st.paths.get_mut(&req.path) else {
            return Err(OpError::new(format!(
                "path '{}' is not valid",
                cx.store_dir().display(&req.path)
            )));
        };
        info.sigs.extend(req.sigs);
        Ok(())
    }

    async fn set_options(&mut self, _: &OpContext, settings: ClientSettings) -> OpResult<()> {
        self.0.lock().unwrap().options.push(settings);
        Ok(())
    }

    async fn query_realisation(
        &mut self,
        _: &OpContext,
        id: DrvOutput,
    ) -> OpResult<Option<UnkeyedRealisation>> {
        Ok((id.output_name == "out").then(|| UnkeyedRealisation {
            out_path: sp("realised"),
            signatures: BTreeSet::new(),
        }))
    }

    async fn build_derivation(
        &mut self,
        cx: &OpContext,
        req: BuildDerivationRequest,
    ) -> OpResult<BuildResult> {
        let act = cx
            .logger
            .start_activity(
                Verbosity::Info,
                ActivityType::BUILD,
                "building",
                vec![Field::from(req.drv_path.to_string())],
                0,
            )
            .await;
        cx.logger
            .result(
                act,
                ResultType::BUILD_LOG_LINE,
                vec!["hello from the build".into()],
            )
            .await;
        cx.logger.stop_activity(act).await;
        cx.logger.log(Verbosity::Info, "built it").await;
        if req.drv.env.contains_key("fail") {
            return Ok(BuildResult::failure(
                BuildFailureStatus::PermanentFailure,
                "builder failed",
            ));
        }
        let mut r = BuildResult::success(BuildSuccessStatus::Built);
        r.timings.times_built = 1;
        r.timings.start_time = 10;
        r.timings.stop_time = 20;
        if let BuildOutcome::Success(s) = &mut r.outcome {
            for (name, o) in &req.drv.outputs {
                let out_path = cx
                    .store_dir()
                    .parse_path(&o.path)
                    .map_err(|e| OpError::new(e.to_string()))?;
                s.built_outputs.insert(
                    name.clone(),
                    UnkeyedRealisation {
                        out_path,
                        signatures: BTreeSet::new(),
                    },
                );
            }
        }
        Ok(r)
    }

    async fn build_paths(&mut self, _: &OpContext, req: BuildPathsRequest) -> OpResult<()> {
        for p in &req.paths {
            if let DerivedPath::Opaque(p) = p
                && !self.valid(p)
            {
                return Err(OpError::new(format!("path '{p}' does not exist")));
            }
        }
        Ok(())
    }

    async fn build_paths_with_results(
        &mut self,
        _: &OpContext,
        req: BuildPathsRequest,
    ) -> OpResult<Vec<KeyedBuildResult>> {
        Ok(req
            .paths
            .into_iter()
            .map(|path| {
                let result = match &path {
                    DerivedPath::Opaque(p) if self.valid(p) => {
                        BuildResult::success(BuildSuccessStatus::AlreadyValid)
                    }
                    _ => BuildResult::failure(BuildFailureStatus::MiscFailure, "cannot build"),
                };
                KeyedBuildResult { path, result }
            })
            .collect())
    }

    async fn query_missing(
        &mut self,
        _: &OpContext,
        paths: Vec<DerivedPath>,
    ) -> OpResult<MissingInfo> {
        let mut m = MissingInfo::default();
        for p in paths {
            if let DerivedPath::Opaque(p) = p
                && !self.valid(&p)
            {
                m.unknown.insert(p);
            }
        }
        Ok(m)
    }
}

// ---------------------------------------------------------------------------
// Harness
// ---------------------------------------------------------------------------

type Client = WorkerClient<ReadHalf<DuplexStream>, WriteHalf<DuplexStream>>;

/// The client's offer at `minor`: the default features from 1.38.
fn client_version(minor: u8) -> WorkerVersion {
    let def = WorkerClientConfig::default().version;
    if minor >= 38 {
        def
    } else {
        WorkerVersion::new(1, minor)
    }
}

async fn connect(minor: u8, store: MemStore) -> (Client, JoinHandle<()>) {
    let (c, s) = tokio::io::duplex(1 << 16);
    let server = tokio::spawn(async move {
        let (r, w) = split(s);
        let conn = ServerConnection::handshake(r, w, ServerConfig::new(true))
            .await
            .unwrap();
        let mut store = store;
        let _ = serve_connection(conn, &mut store).await;
    });
    let (r, w) = split(c);
    let cfg = WorkerClientConfig::new(StoreDir::default()).with_version(client_version(minor));
    let client = WorkerClient::handshake(r, w, cfg).await.unwrap();
    (client, server)
}

const VERSIONS: [u8; 15] = [18, 19, 20, 21, 22, 23, 25, 28, 29, 30, 32, 34, 35, 37, 38];

type Seen = Arc<Mutex<Vec<StderrMessage>>>;

fn logs() -> (Seen, Box<dyn FnMut(StderrMessage) + Send>) {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let s2 = seen.clone();
    (seen, Box::new(move |m| s2.lock().unwrap().push(m)))
}

#[tokio::test]
async fn every_op_at_every_version() {
    for minor in VERSIONS {
        every_op(minor).await;
    }
}

async fn every_op(minor: u8) {
    let ctx = format!("at 1.{minor}");
    let store = MemStore::default();
    let (mut c, server) = connect(minor, store.clone()).await;
    assert_eq!(c.version().number.minor, minor, "{ctx}");
    assert_eq!(c.daemon_nix_version().is_some(), minor >= 33, "{ctx}");
    assert_eq!(
        c.remote_trusts_us(),
        (minor >= 35).then_some(TrustedFlag::Trusted),
        "{ctx}"
    );
    assert_eq!(
        c.version().has_feature(FEATURE_ADD_TEMP_ROOTS),
        minor >= 38,
        "{ctx}"
    );
    let (seen, sink) = logs();
    c.set_log_sink(Box::new(sink));

    // SetOptions.
    let settings = ClientSettings {
        verbosity: Verbosity::Info,
        max_build_jobs: 3,
        overrides: [("builders".to_owned(), String::new())].into(),
        ..ClientSettings::default()
    };
    c.set_options(&settings).await.unwrap();
    assert_eq!(store.0.lock().unwrap().options, vec![settings], "{ctx}");

    // AddToStoreNar (framed, tunnelled or raw depending on the version).
    let (a, b, cc, d) = (sp("a"), sp("b"), sp("c"), sp("d"));
    let nar_a = nar_file(&vec![b'a'; 200_000]);
    let info_a = info_for(a.clone(), &nar_a, &[]);
    c.add_to_store_nar(&info_a, nar_a.as_slice(), false, true)
        .await
        .unwrap();
    assert!(store.valid(&a), "{ctx}");

    // A handler error without reading the payload keeps the connection.
    let nar_r = nar_file(b"rejected");
    let err = c
        .add_to_store_nar(
            &info_for(sp("reject"), &nar_r, &[]),
            nar_r.as_slice(),
            false,
            false,
        )
        .await
        .unwrap_err();
    assert!(
        matches!(&err, ClientError::Remote(e) if e.msg.contains("rejected")),
        "{ctx}: {err:?}"
    );
    assert!(!c.is_broken(), "{ctx}");

    // AddMultipleToStore (native from 1.32, per-path below).
    let nar_b = nar_file(b"bbb");
    let nar_c = nar_file(&vec![b'c'; 70_000]);
    let items = vec![
        (info_for(b.clone(), &nar_b, &[&a]), nar_b.as_slice()),
        (info_for(cc.clone(), &nar_c, &[&a, &b]), nar_c.as_slice()),
    ];
    c.add_multiple_to_store(items, false, true).await.unwrap();
    let expected = if minor >= 32 {
        "add_multiple_to_store"
    } else {
        "add_to_store_nar"
    };
    assert_eq!(
        store.0.lock().unwrap().calls.last(),
        Some(&expected),
        "{ctx}"
    );
    assert!(store.valid(&b) && store.valid(&cc), "{ctx}");

    // QueryValidPaths, with and without substitution.
    let all: BTreeSet<_> = [a.clone(), b.clone(), cc.clone(), d.clone()].into();
    let valid = c.query_valid_paths(&all, false).await.unwrap();
    assert_eq!(valid, [a.clone(), b.clone(), cc.clone()].into(), "{ctx}");
    c.query_valid_paths(&all, true).await.unwrap();
    assert_eq!(
        store.0.lock().unwrap().calls.last(),
        Some(&if minor >= 27 {
            "query_valid_paths+subst"
        } else {
            "query_valid_paths"
        }),
        "{ctx}"
    );
    assert!(c.is_valid_path(&a).await.unwrap(), "{ctx}");
    assert!(!c.is_valid_path(&d).await.unwrap(), "{ctx}");

    // QueryPathInfo.
    let got = c.query_path_info(&cc).await.unwrap().unwrap();
    let want = info_for(cc.clone(), &nar_c, &[&a, &b]).info;
    assert_eq!(got, want, "{ctx}");
    assert_eq!(c.query_path_info(&d).await.unwrap(), None, "{ctx}");
    let err = c.query_path_info(&sp("boom")).await.unwrap_err();
    let remote = err.remote().unwrap();
    assert!(remote.msg.ends_with("boom"), "{ctx}: {}", remote.msg);
    if minor >= 26 {
        assert_eq!(remote.traces, vec!["while querying".to_owned()], "{ctx}");
    }

    // NarFromPath.
    let mut out = Vec::new();
    let n = c.nar_from_path(&a, &mut out).await.unwrap();
    assert_eq!((n, out == nar_a), (nar_a.len() as u64, true), "{ctx}");

    // AddTempRoot(s).
    c.add_temp_root(&a).await.unwrap();
    c.add_temp_roots(&[b.clone(), cc.clone()].into())
        .await
        .unwrap();
    {
        let st = store.0.lock().unwrap();
        assert_eq!(
            st.temp_roots,
            [a.clone(), b.clone(), cc.clone()].into(),
            "{ctx}"
        );
        let n_single = st.calls.iter().filter(|c| **c == "add_temp_root").count();
        assert_eq!(n_single, if minor >= 38 { 1 } else { 3 }, "{ctx}");
    }

    // AddSignatures; an error leaves the connection usable.
    let sig = Signature::parse("test-1:aGVsbG8=").unwrap();
    c.add_signatures(&a, &[sig.clone()].into()).await.unwrap();
    assert!(
        c.query_path_info(&a)
            .await
            .unwrap()
            .unwrap()
            .sigs
            .contains(&sig),
        "{ctx}"
    );
    let err = c.add_signatures(&d, &[sig].into()).await.unwrap_err();
    assert!(err.to_string().contains("is not valid"), "{ctx}: {err}");
    assert!(c.is_valid_path(&a).await.unwrap(), "{ctx}");

    // QueryRealisation: needs `realisation-with-path-not-hash`.
    let id = DrvOutput {
        drv_path: sp("x.drv"),
        output_name: "out".into(),
    };
    let r = c.query_realisation(&id).await.unwrap();
    assert_eq!(
        r.map(|r| r.out_path),
        c.version()
            .has_feature(FEATURE_REALISATION_WITH_PATH)
            .then(|| sp("realised")),
        "{ctx}"
    );

    // BuildDerivation: log messages reach the sink.
    let out_path = sp("out");
    let drv = BasicDerivation {
        outputs: [(
            "out".to_owned(),
            DerivationOutputRaw {
                path: StoreDir::default().display(&out_path),
                ..DerivationOutputRaw::default()
            },
        )]
        .into(),
        platform: "x86_64-linux".into(),
        builder: "/bin/sh".into(),
        args: vec!["-c".into(), "echo".into()],
        env: [("out".to_owned(), StoreDir::default().display(&out_path))].into(),
        ..BasicDerivation::default()
    };
    seen.lock().unwrap().clear();
    let res = c
        .build_derivation(&sp("x.drv"), &drv, BuildMode::Normal)
        .await
        .unwrap();
    match &res.outcome {
        BuildOutcome::Success(s) => {
            assert_eq!(s.status, BuildSuccessStatus::Built, "{ctx}");
            // Built outputs travel from 1.28.
            assert_eq!(
                s.built_outputs.get("out").map(|r| r.out_path.clone()),
                (minor >= 28).then(|| out_path.clone()),
                "{ctx}"
            );
        }
        other => panic!("{ctx}: {other:?}"),
    }
    assert_eq!(res.timings.times_built, u32::from(minor >= 29), "{ctx}");
    if minor < 20 {
        // Before 1.20 activities are plain log lines and results are dropped
        // (`daemon.cc`, `TunnelLogger`).
        let msgs = seen.lock().unwrap();
        assert!(
            msgs.iter()
                .any(|m| matches!(m, StderrMessage::Next(s) if s.starts_with("building"))),
            "{ctx}: {msgs:?}"
        );
    } else {
        let msgs = seen.lock().unwrap();
        assert!(
            msgs.iter()
                .any(|m| matches!(m, StderrMessage::Result { ty, fields, .. }
                if *ty == ResultType::BUILD_LOG_LINE
                    && fields == &vec![Field::String("hello from the build".into())])),
            "{ctx}: {msgs:?}"
        );
        assert!(
            msgs.iter()
                .any(|m| matches!(m, StderrMessage::StartActivity { ty, .. } if *ty == ActivityType::BUILD)),
            "{ctx}"
        );
        assert!(
            msgs.iter()
                .any(|m| matches!(m, StderrMessage::StopActivity(_))),
            "{ctx}"
        );
        assert!(
            msgs.iter()
                .any(|m| matches!(m, StderrMessage::Next(s) if s.contains("built it"))),
            "{ctx}: {msgs:?}"
        );
    }
    let mut failing = drv.clone();
    failing.env.insert("fail".into(), "1".into());
    let res = c
        .build_derivation(&sp("x.drv"), &failing, BuildMode::Normal)
        .await
        .unwrap();
    assert!(
        matches!(&res.outcome, BuildOutcome::Failure(f) if f.msg == "builder failed"),
        "{ctx}"
    );

    // BuildPaths / BuildPathsWithResults.
    c.build_paths(&[DerivedPath::Opaque(a.clone())], BuildMode::Normal)
        .await
        .unwrap();
    let err = c
        .build_paths(&[DerivedPath::Opaque(d.clone())], BuildMode::Normal)
        .await
        .unwrap_err();
    assert!(err.remote().is_some(), "{ctx}");
    let req = [
        DerivedPath::Opaque(a.clone()),
        DerivedPath::built(sp("y.drv"), OutputsSpec::All),
    ];
    match c.build_paths_with_results(&req, BuildMode::Normal).await {
        Ok(rs) => {
            assert!(minor >= 34, "{ctx}");
            assert_eq!(rs.len(), 2);
            assert!(matches!(rs[0].result.outcome, BuildOutcome::Success(_)));
            assert!(matches!(rs[1].result.outcome, BuildOutcome::Failure(_)));
        }
        Err(e) => {
            assert!(minor < 34, "{ctx}: {e}");
            assert!(matches!(e, ClientError::Unsupported { .. }));
            assert!(!c.is_broken());
        }
    }

    // QueryMissing (from 1.19).
    match c
        .query_missing(&[
            DerivedPath::Opaque(a.clone()),
            DerivedPath::Opaque(d.clone()),
        ])
        .await
    {
        Ok(m) => {
            assert!(minor >= 19, "{ctx}");
            assert_eq!(m.unknown, [d.clone()].into(), "{ctx}");
        }
        Err(e) => assert!(minor < 19 && e.is_recoverable(), "{ctx}: {e}"),
    }

    // A short NAR source breaks the connection.
    let nar_e = nar_file(b"eeeeeeee");
    let mut info_e = info_for(sp("e"), &nar_e, &[]);
    info_e.info.nar_size += 100;
    let err = c
        .add_multiple_to_store([(info_e, nar_e.as_slice())], false, true)
        .await
        .unwrap_err();
    assert!(matches!(err, ClientError::Local(_)), "{ctx}: {err:?}");
    assert!(c.is_broken(), "{ctx}");
    assert!(matches!(
        c.is_valid_path(&a).await.unwrap_err(),
        ClientError::Broken
    ));

    drop(c);
    server.await.unwrap();
}

#[tokio::test]
async fn add_multiple_error_mid_stream_keeps_the_connection() {
    for minor in [32, 38] {
        let store = MemStore::default();
        let (mut c, server) = connect(minor, store.clone()).await;
        let (n1, n2) = (nar_file(b"one"), nar_file(&vec![7; 300_000]));
        let items = vec![
            (info_for(sp("one"), &n1, &[]), n1.as_slice()),
            (info_for(sp("reject"), &n2, &[]), n2.as_slice()),
            (info_for(sp("three"), &n1, &[]), n1.as_slice()),
        ];
        let err = c
            .add_multiple_to_store(items, false, true)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("rejected mid-stream"), "{err}");
        assert!(!c.is_broken());
        assert!(c.is_valid_path(&sp("one")).await.unwrap());
        assert!(!c.is_valid_path(&sp("three")).await.unwrap());
        drop(c);
        server.await.unwrap();
    }
}

#[tokio::test]
async fn nar_from_path_sink_error_keeps_the_connection() {
    struct Failing;
    impl tokio::io::AsyncWrite for Failing {
        fn poll_write(
            self: std::pin::Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
            _: &[u8],
        ) -> std::task::Poll<std::io::Result<usize>> {
            std::task::Poll::Ready(Err(std::io::Error::other("disk full")))
        }
        fn poll_flush(
            self: std::pin::Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::task::Poll::Ready(Ok(()))
        }
        fn poll_shutdown(
            self: std::pin::Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::task::Poll::Ready(Ok(()))
        }
    }
    let store = MemStore::default();
    let nar = nar_file(&vec![1; 100_000]);
    store
        .add(info_for(sp("a"), &nar, &[]), nar.clone())
        .unwrap();
    let (mut c, server) = connect(38, store).await;
    let err = c.nar_from_path(&sp("a"), &mut Failing).await.unwrap_err();
    assert!(matches!(err, ClientError::Local(_)), "{err:?}");
    assert!(!c.is_broken());
    let mut out = Vec::new();
    c.nar_from_path(&sp("a"), &mut out).await.unwrap();
    assert_eq!(out, nar);
    drop(c);
    server.await.unwrap();
}

#[tokio::test]
async fn untrusted_repair_is_fatal() {
    // A fatal error before `startWork` closes the connection; the client
    // reports the daemon's message and is broken afterwards.
    let (cs, ss) = tokio::io::duplex(1 << 16);
    let server = tokio::spawn(async move {
        let (r, w) = split(ss);
        let conn = ServerConnection::handshake(r, w, ServerConfig::new(false))
            .await
            .unwrap();
        let _ = serve_connection(conn, &mut MemStore::default()).await;
    });
    let (r, w) = split(cs);
    let mut c = WorkerClient::handshake(r, w, WorkerClientConfig::default())
        .await
        .unwrap();
    assert_eq!(c.remote_trusts_us(), Some(TrustedFlag::NotTrusted));
    let nar = nar_file(&vec![3; 500_000]);
    let err = c
        .add_to_store_nar(&info_for(sp("a"), &nar, &[]), nar.as_slice(), true, false)
        .await
        .unwrap_err();
    assert!(err.to_string().contains("not privileged"), "{err}");
    assert!(c.is_valid_path(&sp("a")).await.is_err());
    assert!(c.is_broken());
    server.await.unwrap();
}

#[tokio::test]
async fn handshake_rejects_old_and_foreign_daemons() {
    // Daemon at 1.17: negotiated version below 1.18.
    let (cs, mut ss) = tokio::io::duplex(1 << 16);
    tokio::spawn(async move {
        let mut buf = [0u8; 16];
        ss.read_exact(&mut buf).await.unwrap();
        ss.write_all(&0x6478_696fu64.to_le_bytes()).await.unwrap();
        ss.write_all(&0x111u64.to_le_bytes()).await.unwrap();
        let mut rest = Vec::new();
        let _ = ss.read_to_end(&mut rest).await;
    });
    let (r, w) = split(cs);
    let err = WorkerClient::handshake(r, w, WorkerClientConfig::default())
        .await
        .unwrap_err();
    assert!(err.to_string().contains("too old"), "{err}");

    // Not a daemon at all.
    let (cs, mut ss) = tokio::io::duplex(1 << 16);
    tokio::spawn(async move {
        ss.write_all(b"HTTP/1.1 400 Bad Request\r\n\r\n")
            .await
            .unwrap();
    });
    let (r, w) = split(cs);
    let err = WorkerClient::handshake(r, w, WorkerClientConfig::default())
        .await
        .unwrap_err();
    assert!(err.to_string().contains("magic"), "{err}");
}
