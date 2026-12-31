//! In-process sessions: a fake client (our own encoders) talking to
//! `serve_connection` with a mock handler over `tokio::io::duplex`.
//!
//! Covers the error framing (`nix:src/libstore/daemon.cc:1234-1266`), the
//! logger messages, the streamed payloads, and unknown opcodes.

#![allow(clippy::unwrap_used)]

use std::collections::BTreeSet;
use std::sync::{Arc, Mutex};

use ekabuild_core::content_address::ContentAddressMethod;
use ekabuild_core::{DrvOutput, Realisation, SingleDerivedPath, UnkeyedRealisation};
use ekabuild_core::{Hash, HashAlgo, StorePath, UnkeyedValidPathInfo, ValidPathInfo};
use ekabuild_wire::aio::{self, ReadLimits, shapes};
use ekabuild_wire::daemon::{
    ActivityType, AddBuildLogRequest, AddMultipleToStoreReader, AddMultipleToStoreRequest,
    AddPermRootRequest, AddToStoreNarRequest, AddToStoreRequest, BuildPathsRequest, ClientSettings,
    DumpFormat, Field, GcOptions, GcPaths, GcResults, HangupWatch, NarSink, OpContext, OpError,
    OpHandler, OpResult, Payload, Recursion, Request, Response, ResultType, ServeError,
    ServerConfig, ServerConnection, StderrMessage, SubmitOutputRequest, Verbosity,
    VerifyStoreRequest, serve_connection,
};
use ekabuild_wire::primitives::{write_bytes, write_u64};
use ekabuild_wire::version::{FEATURE_QUERY_PATH_INFOS, FEATURE_REALISATION_WITH_PATH};
use ekabuild_wire::worker::{
    BuildMode, ClientHandshakeInfo, GcAction, Op, TrustedFlag, WORKER_MAGIC_1, WORKER_MAGIC_2,
};
use ekabuild_wire::{VersionNumber, WireContext, WireDecode, WorkerVersion};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader, split};
use tokio::task::JoinHandle;

const STORE: &str = "g1w7hy3qg1w7hy3qg1w7hy3qg1w7hy3q";

fn sp(name: &str) -> StorePath {
    StorePath::from_base_name(&format!("{STORE}-{name}")).unwrap()
}

/// What the mock saw.
#[derive(Debug, Default)]
struct Seen {
    calls: Vec<String>,
    data: Vec<Vec<u8>>,
    flags: Vec<(bool, bool)>,
    infos: Vec<ValidPathInfo>,
}

#[derive(Clone, Default)]
struct Mock {
    seen: Arc<Mutex<Seen>>,
}

impl Mock {
    fn call(&self, s: impl Into<String>) {
        self.seen.lock().unwrap().calls.push(s.into());
    }
}

fn info_for(path: StorePath, nar: &[u8]) -> ValidPathInfo {
    let mut i = UnkeyedValidPathInfo::new(Hash::compute(HashAlgo::Sha256, nar));
    i.nar_size = nar.len() as u64;
    ValidPathInfo { path, info: i }
}

impl OpHandler for Mock {
    async fn is_valid_path(&mut self, cx: &OpContext, path: StorePath) -> OpResult<bool> {
        self.call("is_valid_path");
        cx.logger.log(Verbosity::Info, "checking").await;
        cx.logger.log(Verbosity::Debug, "hidden").await;
        let act = cx
            .logger
            .start_activity(
                Verbosity::Info,
                ActivityType::QUERY_PATH_INFO,
                "querying",
                vec![Field::from(path.name())],
                0,
            )
            .await;
        cx.logger
            .result(act, ResultType::PROGRESS, vec![1.into(), 2.into()])
            .await;
        cx.logger.stop_activity(act).await;
        Ok(path.name() == "valid")
    }

    async fn query_path_info(
        &mut self,
        _: &OpContext,
        path: StorePath,
    ) -> OpResult<Option<UnkeyedValidPathInfo>> {
        self.call("query_path_info");
        if path.name() == "bad" {
            return Err(OpError::new("boom").with_trace("while querying"));
        }
        Ok(None)
    }

    async fn add_to_store(
        &mut self,
        _: &OpContext,
        req: AddToStoreRequest,
        payload: &mut Payload<'_>,
    ) -> OpResult<ValidPathInfo> {
        self.call(format!("add_to_store {:?}", req.dump));
        if req.name == "fail" {
            return Err(OpError::new("refusing without reading"));
        }
        let data = payload.read_to_end_bounded(1 << 20).await?;
        let info = info_for(sp(&req.name), &data);
        self.seen.lock().unwrap().data.push(data);
        Ok(info)
    }

    async fn add_to_store_nar(
        &mut self,
        _: &OpContext,
        req: AddToStoreNarRequest,
        payload: &mut Payload<'_>,
    ) -> OpResult<()> {
        self.call("add_to_store_nar");
        let data = payload.read_to_end_bounded(1 << 20).await?;
        let mut seen = self.seen.lock().unwrap();
        seen.data.push(data);
        seen.flags
            .push((req.dont_check_sigs, req.info.info.ultimate));
        Ok(())
    }

    async fn add_multiple_to_store(
        &mut self,
        cx: &OpContext,
        req: AddMultipleToStoreRequest,
        payload: &mut Payload<'_>,
    ) -> OpResult<()> {
        self.call("add_multiple_to_store");
        self.seen
            .lock()
            .unwrap()
            .flags
            .push((req.dont_check_sigs, req.repair));
        let mut reader =
            AddMultipleToStoreReader::new(payload, cx.store_dir().clone(), ReadLimits::default());
        let mut first = true;
        while let Some(info) = reader.next().await? {
            // Read the first NAR, skip the others (EnsureRead).
            if first {
                let mut nar = Vec::new();
                reader.nar().read_to_end(&mut nar).await?;
                self.seen.lock().unwrap().data.push(nar);
                first = false;
            }
            self.seen.lock().unwrap().infos.push(info);
        }
        Ok(())
    }

    async fn add_build_log(
        &mut self,
        _: &OpContext,
        req: AddBuildLogRequest,
        payload: &mut Payload<'_>,
    ) -> OpResult<()> {
        self.call(format!("add_build_log {}", req.drv_path));
        let data = payload.read_to_end_bounded(1 << 20).await?;
        self.seen.lock().unwrap().data.push(data);
        Ok(())
    }

    async fn nar_from_path(
        &mut self,
        _: &OpContext,
        path: StorePath,
        sink: &mut NarSink,
    ) -> OpResult<()> {
        self.call("nar_from_path");
        if path.name() == "missing" {
            return Err(OpError::new("path is not valid"));
        }
        sink.write_all(&sample_nar()).await?;
        Ok(())
    }

    async fn set_options(&mut self, _: &OpContext, s: ClientSettings) -> OpResult<()> {
        self.call(format!("set_options {:?}", s.verbosity));
        Ok(())
    }

    async fn query_path_infos(
        &mut self,
        _: &OpContext,
        paths: BTreeSet<StorePath>,
    ) -> OpResult<Vec<ValidPathInfo>> {
        Ok(paths.into_iter().map(|p| info_for(p, b"x")).collect())
    }

    async fn add_perm_root(&mut self, _: &OpContext, r: AddPermRootRequest) -> OpResult<String> {
        self.call("add_perm_root");
        Ok(r.gc_root)
    }

    async fn collect_garbage(&mut self, _: &OpContext, _: GcOptions) -> OpResult<GcResults> {
        self.call("collect_garbage");
        Ok(GcResults::default())
    }

    async fn verify_store(&mut self, _: &OpContext, _: VerifyStoreRequest) -> OpResult<bool> {
        self.call("verify_store");
        Ok(false)
    }

    async fn build_paths(&mut self, _: &OpContext, r: BuildPathsRequest) -> OpResult<()> {
        self.call("build_paths");
        if r.paths.is_empty() {
            return Err(OpError::new("building is not implemented yet (M3)"));
        }
        // A build that never ends: dropping it (the client hung up)
        // records "build_paths dropped".
        struct OnDrop(Mock);
        impl Drop for OnDrop {
            fn drop(&mut self) {
                self.0.call("build_paths dropped");
            }
        }
        let _guard = OnDrop(self.clone());
        std::future::pending::<()>().await;
        Ok(())
    }

    async fn register_drv_output(&mut self, _: &OpContext, _: Realisation) -> OpResult<()> {
        self.call("register_drv_output");
        Ok(())
    }

    async fn query_realisation(
        &mut self,
        _: &OpContext,
        id: DrvOutput,
    ) -> OpResult<Option<UnkeyedRealisation>> {
        Ok(Some(UnkeyedRealisation::new(sp(&id.output_name))))
    }

    async fn submit_output(&mut self, cx: &OpContext, req: SubmitOutputRequest) -> OpResult<()> {
        self.call(format!(
            "submit_output {} {}",
            req.path.render_with(cx.store_dir()),
            req.output
        ));
        Ok(())
    }
}

fn s(out: &mut Vec<u8>, x: &str) {
    write_bytes(out, x.as_bytes()).unwrap();
}

fn sample_nar() -> Vec<u8> {
    let mut v = Vec::new();
    for t in [
        "nix-archive-1",
        "(",
        "type",
        "regular",
        "contents",
        "hello world",
        ")",
    ] {
        s(&mut v, t);
    }
    v
}

// ---------------------------------------------------------------------------
// Fake client
// ---------------------------------------------------------------------------

struct Client {
    r: BufReader<Box<dyn AsyncRead + Unpin + Send>>,
    w: Box<dyn AsyncWrite + Unpin + Send>,
    version: WorkerVersion,
    ctx: WireContext,
    info: ClientHandshakeInfo,
    startup: Vec<StderrMessage>,
}

#[derive(Debug)]
struct Outcome {
    msgs: Vec<StderrMessage>,
    result: Result<Response, OpError>,
}

impl Client {
    async fn handshake<S>(stream: S, local: &WorkerVersion) -> Self
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let (r, w) = split(stream);
        let mut w: Box<dyn AsyncWrite + Unpin + Send> = Box::new(w);
        let mut r = BufReader::new(Box::new(r) as Box<dyn AsyncRead + Unpin + Send>);
        let mut out = Vec::new();
        write_u64(&mut out, WORKER_MAGIC_1).unwrap();
        write_u64(&mut out, local.number.to_wire()).unwrap();
        w.write_all(&out).await.unwrap();
        w.flush().await.unwrap();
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
            w.flush().await.unwrap();
            let daemon_features: BTreeSet<String> = aio::read_value(
                &mut r,
                &WireContext::common(),
                &shapes::STRS,
                ReadLimits::default(),
            )
            .await
            .unwrap();
            features = daemon_features
                .intersection(&local.features)
                .cloned()
                .collect();
        }
        let version = WorkerVersion { number, features };
        let ctx = WireContext::worker(version.clone());
        // Obsolete CPU affinity (with a CPU number, as old clients may) and
        // reserveSpace.
        let mut out = Vec::new();
        write_u64(&mut out, 1).unwrap();
        write_u64(&mut out, 3).unwrap();
        write_u64(&mut out, 0).unwrap();
        w.write_all(&out).await.unwrap();
        w.flush().await.unwrap();
        let mut info = ClientHandshakeInfo::default();
        if version.at_least(1, 33) {
            info.daemon_nix_version = Some(aio::read_string(&mut r, 1024).await.unwrap());
        }
        if version.at_least(1, 35) {
            let n = aio::read_u64(&mut r).await.unwrap();
            info = ClientHandshakeInfo {
                remote_trusts_us: Option::<TrustedFlag>::decode(&ctx, &mut &n.to_le_bytes()[..])
                    .unwrap(),
                ..info
            };
        }
        let mut c = Self {
            r,
            w,
            version,
            ctx,
            info,
            startup: Vec::new(),
        };
        let (msgs, err) = c.messages(None).await;
        assert!(err.is_none());
        c.startup = msgs;
        c
    }

    async fn msg(&mut self) -> StderrMessage {
        StderrMessage::read(&mut self.r, &self.version, 1 << 20)
            .await
            .unwrap()
    }

    /// Messages up to `STDERR_LAST` or `STDERR_ERROR`, answering
    /// `STDERR_READ` from `source`.
    async fn messages(
        &mut self,
        mut source: Option<&[u8]>,
    ) -> (Vec<StderrMessage>, Option<OpError>) {
        let mut msgs = Vec::new();
        loop {
            match self.msg().await {
                StderrMessage::Last => return (msgs, None),
                StderrMessage::Error(e) => return (msgs, Some(e)),
                StderrMessage::Read(n) => {
                    let src = source.as_mut().expect("no source");
                    let take = (n as usize).min(src.len());
                    let mut out = Vec::new();
                    write_bytes(&mut out, &src[..take]).unwrap();
                    *src = &src[take..];
                    self.w.write_all(&out).await.unwrap();
                    self.w.flush().await.unwrap();
                    msgs.push(StderrMessage::Read(n));
                }
                m => msgs.push(m),
            }
        }
    }

    async fn send(&mut self, req: &Request) {
        let mut out = Vec::new();
        req.write(&self.ctx, &mut out).unwrap();
        self.send_raw(&out).await;
    }

    async fn send_raw(&mut self, bytes: &[u8]) {
        self.w.write_all(bytes).await.unwrap();
        self.w.flush().await.unwrap();
    }

    async fn finish(&mut self, op: Op, source: Option<&[u8]>) -> Outcome {
        let (msgs, err) = self.messages(source).await;
        let result = match err {
            Some(e) => Err(e),
            None => Ok(
                Response::read(op, &self.ctx, &mut self.r, ReadLimits::default())
                    .await
                    .unwrap(),
            ),
        };
        Outcome { msgs, result }
    }

    async fn call(&mut self, req: &Request) -> Outcome {
        self.send(req).await;
        self.finish(req.op(), None).await
    }

    async fn call_framed(&mut self, req: &Request, data: &[u8]) -> Outcome {
        self.send(req).await;
        aio::write_framed(&mut self.w, data, 5).await.unwrap();
        self.w.flush().await.unwrap();
        self.finish(req.op(), None).await
    }

    /// After a fatal error: the second `STDERR_ERROR`, then end of file.
    async fn expect_fatal_tail(&mut self, msg: &str) {
        match self.msg().await {
            StderrMessage::Error(e) => assert!(e.msg.contains(msg), "{e:?}"),
            m => panic!("expected the second error, got {m:?}"),
        }
        self.expect_eof().await;
    }

    async fn expect_eof(&mut self) {
        let mut rest = Vec::new();
        self.r.read_to_end(&mut rest).await.unwrap();
        assert!(rest.is_empty(), "unexpected trailing bytes {rest:?}");
    }
}

type Server = JoinHandle<Result<(), ServeError>>;

async fn start_with(cfg: ServerConfig, client: &WorkerVersion) -> (Client, Server, Mock) {
    let (c, s) = tokio::io::duplex(1 << 20);
    let mock = Mock::default();
    let mut handler = mock.clone();
    let server = tokio::spawn(async move {
        let (sr, sw) = split(s);
        let conn = ServerConnection::handshake(sr, sw, cfg).await?;
        conn.logger().warn("startup warning").await;
        serve_connection(conn, &mut handler).await
    });
    let client = Client::handshake(c, client).await;
    (client, server, mock)
}

async fn start(trusted: bool, client: &WorkerVersion) -> (Client, Server, Mock) {
    start_with(ServerConfig::new(trusted), client).await
}

fn latest() -> WorkerVersion {
    WorkerVersion::latest()
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[tokio::test]
async fn handshake_and_clean_eof() {
    let client =
        WorkerVersion::new(1, 38).with_features([FEATURE_REALISATION_WITH_PATH, "something-else"]);
    let (mut c, server, _) = start(true, &client).await;
    assert_eq!(
        c.version,
        WorkerVersion::new(1, 38).with_features([FEATURE_REALISATION_WITH_PATH])
    );
    assert_eq!(c.info.daemon_nix_version.as_deref(), Some("2.37.0"));
    assert_eq!(c.info.remote_trusts_us, Some(TrustedFlag::Trusted));
    // The startup warning, queued during the handshake, precedes LAST.
    assert_eq!(
        c.startup,
        [StderrMessage::Next(
            "\x1b[35;1mwarning:\x1b[0m startup warning".into()
        )]
    );
    c.w.shutdown().await.unwrap();
    server.await.unwrap().unwrap();
}

#[tokio::test]
async fn handshake_old_versions() {
    for minor in [18u8, 25, 32, 34, 37] {
        let (c, server, _) = start(false, &WorkerVersion::new(1, minor)).await;
        assert_eq!(c.version, WorkerVersion::new(1, minor));
        assert_eq!(
            c.info.daemon_nix_version.is_some(),
            minor >= 33,
            "1.{minor}"
        );
        assert_eq!(
            c.info.remote_trusts_us,
            (minor >= 35).then_some(TrustedFlag::NotTrusted)
        );
        drop(c);
        server.await.unwrap().unwrap();
    }
}

#[tokio::test]
async fn client_too_old() {
    let (c, s) = tokio::io::duplex(1 << 16);
    let server = tokio::spawn(async move {
        let (sr, sw) = split(s);
        ServerConnection::handshake(sr, sw, ServerConfig::new(true)).await
    });
    let (mut r, mut w) = split(c);
    let mut out = Vec::new();
    write_u64(&mut out, WORKER_MAGIC_1).unwrap();
    write_u64(&mut out, 0x111).unwrap();
    w.write_all(&out).await.unwrap();
    assert!(matches!(
        server.await.unwrap(),
        Err(ServeError::ClientTooOld(v)) if v == VersionNumber::new(1, 17)
    ));
    // The greeting went out, then the connection closed with no message.
    let mut got = Vec::new();
    r.read_to_end(&mut got).await.unwrap();
    assert_eq!(got.len(), 16);

    let (c, s) = tokio::io::duplex(1 << 16);
    let server = tokio::spawn(async move {
        let (sr, sw) = split(s);
        ServerConnection::handshake(sr, sw, ServerConfig::new(true)).await
    });
    let (_r, mut w) = split(c);
    w.write_all(&0x1234u64.to_le_bytes()).await.unwrap();
    assert!(matches!(
        server.await.unwrap(),
        Err(ServeError::ProtocolMismatch)
    ));
}

#[tokio::test]
async fn logger_messages_and_success() {
    let (mut c, server, mock) = start(true, &latest()).await;
    let out = c.call(&Request::IsValidPath(sp("valid"))).await;
    assert_eq!(out.result.unwrap(), Response::Bool(true));
    // Info is logged, Debug filtered; activities forwarded regardless.
    assert_eq!(out.msgs[0], StderrMessage::Next("checking\n".into()));
    let StderrMessage::StartActivity {
        id,
        ty,
        text,
        fields,
        ..
    } = &out.msgs[1]
    else {
        panic!("{:?}", out.msgs)
    };
    assert_eq!(*ty, ActivityType::QUERY_PATH_INFO);
    assert_eq!(text, "querying");
    assert_eq!(fields, &[Field::String("valid".into())]);
    assert_eq!(id >> 32, u64::from(std::process::id()));
    assert_eq!(
        out.msgs[2],
        StderrMessage::Result {
            id: *id,
            ty: ResultType::PROGRESS,
            fields: vec![1.into(), 2.into()]
        }
    );
    assert_eq!(out.msgs[3], StderrMessage::StopActivity(*id));
    assert_eq!(out.msgs.len(), 4);

    // SetOptions lowers the verbosity: Info lines are now dropped.
    let settings = ClientSettings {
        verbosity: Verbosity::Error,
        ..ClientSettings::default()
    };
    let out = c.call(&Request::SetOptions(settings)).await;
    assert_eq!(out.result.unwrap(), Response::None);
    let out = c.call(&Request::IsValidPath(sp("other"))).await;
    assert_eq!(out.result.unwrap(), Response::Bool(false));
    assert!(matches!(out.msgs[0], StderrMessage::StartActivity { .. }));
    assert_eq!(out.msgs.len(), 3);
    assert_eq!(
        mock.seen.lock().unwrap().calls,
        ["is_valid_path", "set_options Error", "is_valid_path"]
    );
    drop(c);
    server.await.unwrap().unwrap();
}

#[tokio::test]
async fn old_protocol_logging_and_errors() {
    // < 1.20: activities become "text..." lines; stop and result dropped.
    // < 1.26: errors are `what()` + status.
    let (mut c, server, _) = start(true, &WorkerVersion::new(1, 19)).await;
    let out = c.call(&Request::IsValidPath(sp("valid"))).await;
    assert_eq!(
        out.msgs,
        [
            StderrMessage::Next("checking\n".into()),
            StderrMessage::Next("querying...\n".into())
        ]
    );
    let out = c.call(&Request::QueryPathInfo(sp("bad"))).await;
    let e = out.result.unwrap_err();
    assert_eq!(e.msg, "\x1b[31;1merror:\x1b[0m boom");
    assert_eq!(e.status, 1);
    drop(c);
    server.await.unwrap().unwrap();
}

#[tokio::test]
async fn recoverable_error_keeps_connection() {
    let (mut c, server, mock) = start(true, &latest()).await;
    let out = c.call(&Request::QueryPathInfo(sp("bad"))).await;
    let e = out.result.unwrap_err();
    assert_eq!(e.msg, "boom");
    assert_eq!(e.traces, ["while querying"]);
    // Exactly one error, then the connection is usable.
    let out = c.call(&Request::QueryPathInfo(sp("good"))).await;
    assert_eq!(out.result.unwrap(), Response::PathInfo(None));
    // Unimplemented ops are recoverable too.
    let out = c.call(&Request::QueryAllValidPaths).await;
    assert!(out.result.unwrap_err().msg.contains("not supported"));
    // A build failure from the handler.
    let out = c
        .call(&Request::BuildPaths(BuildPathsRequest {
            paths: vec![],
            mode: BuildMode::Normal,
        }))
        .await;
    assert!(out.result.unwrap_err().msg.contains("(M3)"));
    let out = c.call(&Request::SyncWithGc).await;
    assert_eq!(out.result.unwrap(), Response::Ack);
    assert_eq!(mock.seen.lock().unwrap().calls.len(), 3);
    drop(c);
    server.await.unwrap().unwrap();
}

#[tokio::test]
async fn unknown_op_is_fatal() {
    for (op, minor) in [
        (2u64, 38u8),
        (27, 38),
        (1000, 38),
        (50, 38),
        (48, 38),
        (99, 20),
    ] {
        let (mut c, server, _) = start(true, &WorkerVersion::new(1, minor)).await;
        c.send_raw(&op.to_le_bytes()).await;
        let (_, err) = c.messages(None).await;
        let want = format!("invalid operation \x1b[35;1m{op}\x1b[0m");
        let msg = err.unwrap().msg;
        if minor >= 26 {
            assert_eq!(msg, want);
        } else {
            // `what()`: prefixed by the level.
            assert_eq!(msg, format!("\x1b[31;1merror:\x1b[0m {want}"));
        }
        c.expect_fatal_tail(&want).await;
        assert!(matches!(server.await.unwrap(), Err(ServeError::Fatal(_))));
    }
}

#[tokio::test]
async fn op_above_u32_errors_once() {
    let (mut c, server, _) = start(true, &latest()).await;
    c.send_raw(&(1u64 << 32).to_le_bytes()).await;
    let (_, err) = c.messages(None).await;
    assert!(err.unwrap().msg.contains("too large"));
    c.expect_eof().await;
    assert!(matches!(server.await.unwrap(), Err(ServeError::Fatal(_))));
}

#[tokio::test]
async fn decode_error_is_fatal() {
    let (mut c, server, mock) = start(true, &latest()).await;
    let mut out = Vec::new();
    write_u64(&mut out, Op::IsValidPath as u64).unwrap();
    ekabuild_wire::primitives::write_string(&mut out, "/not/a/store/path").unwrap();
    c.send_raw(&out).await;
    let (msgs, err) = c.messages(None).await;
    assert!(msgs.is_empty());
    let msg = err.unwrap().msg;
    c.expect_fatal_tail(&msg).await;
    assert!(server.await.unwrap().is_err());
    assert!(mock.seen.lock().unwrap().calls.is_empty());
}

#[tokio::test]
async fn trust_checks() {
    // AddPermRoot: refused before reading the arguments, fatal.
    let (mut c, server, mock) = start(false, &latest()).await;
    c.send_raw(&(Op::AddPermRoot as u64).to_le_bytes()).await;
    let (_, err) = c.messages(None).await;
    assert!(
        err.unwrap()
            .msg
            .contains("not privileged to create perm roots")
    );
    c.expect_fatal_tail("perm roots").await;
    assert!(server.await.unwrap().is_err());
    assert!(mock.seen.lock().unwrap().calls.is_empty());

    // Trusted: allowed.
    let (mut c, server, _) = start(true, &latest()).await;
    let out = c
        .call(&Request::AddPermRoot(AddPermRootRequest {
            path: sp("a"),
            gc_root: "/r".into(),
        }))
        .await;
    assert_eq!(out.result.unwrap(), Response::String("/r".into()));
    drop(c);
    server.await.unwrap().unwrap();

    // Repair by an untrusted client: fatal.
    let (mut c, server, _) = start(false, &latest()).await;
    c.send(&Request::BuildPaths(BuildPathsRequest {
        paths: vec![],
        mode: BuildMode::Repair,
    }))
    .await;
    let (_, err) = c.messages(None).await;
    assert!(err.unwrap().msg.contains("trusted-users"));
    c.expect_fatal_tail("trusted-users").await;
    assert!(server.await.unwrap().is_err());

    // VerifyStore repair, GC ignoreLiveness: recoverable.
    let (mut c, server, mock) = start(false, &latest()).await;
    let out = c
        .call(&Request::VerifyStore(VerifyStoreRequest {
            check_contents: false,
            repair: true,
        }))
        .await;
    assert!(out.result.unwrap_err().msg.contains("repair paths"));
    let out = c
        .call(&Request::CollectGarbage(GcOptions {
            action: GcAction::ReturnDead,
            paths: GcPaths::WholeStore,
            ignore_liveness: true,
            max_freed: 0,
        }))
        .await;
    assert!(out.result.unwrap_err().msg.contains("ignore liveness"));
    let out = c
        .call(&Request::VerifyStore(VerifyStoreRequest {
            check_contents: false,
            repair: false,
        }))
        .await;
    assert_eq!(out.result.unwrap(), Response::Bool(false));
    // AddBuildLog: refused, but the log is consumed so the stream stays in
    // sync.
    let req = Request::AddBuildLog(AddBuildLogRequest {
        drv_path: sp("foo.drv"),
    });
    let out = c.call_framed(&req, b"some build log").await;
    assert!(out.result.unwrap_err().msg.contains("add logs"));
    let out = c.call(&Request::SyncWithGc).await;
    assert_eq!(out.result.unwrap(), Response::Ack);
    assert_eq!(mock.seen.lock().unwrap().calls, ["verify_store"]);
    drop(c);
    server.await.unwrap().unwrap();
}

#[tokio::test]
async fn gc_specific_without_feature_is_fatal() {
    let (mut c, server, _) = start(true, &WorkerVersion::new(1, 37)).await;
    c.send(&Request::CollectGarbage(GcOptions {
        action: GcAction::DeleteDead,
        paths: GcPaths::Specific {
            paths: [sp("a")].into(),
            delete_referrers: false,
        },
        ignore_liveness: false,
        max_freed: 0,
    }))
    .await;
    let (_, err) = c.messages(None).await;
    assert!(
        err.unwrap()
            .msg
            .contains("not supported by the negotiated protocol")
    );
    c.expect_fatal_tail("negotiated").await;
    assert!(server.await.unwrap().is_err());
}

fn add_to_store(name: &str) -> Request {
    Request::AddToStore(AddToStoreRequest {
        name: name.into(),
        method: ContentAddressMethod::Flat,
        hash_algo: HashAlgo::Sha256,
        references: BTreeSet::new(),
        repair: false,
        dump: DumpFormat::Flat,
        provenance: None,
    })
}

#[tokio::test]
async fn framed_add_to_store() {
    let (mut c, server, mock) = start(true, &latest()).await;
    let out = c.call_framed(&add_to_store("foo"), b"file contents").await;
    let Response::ValidPathInfo(info) = out.result.unwrap() else {
        panic!()
    };
    assert_eq!(info.path, sp("foo"));
    assert_eq!(info.info.nar_size, 13);
    // The handler fails without reading: the dump is skipped, one error,
    // and the connection continues.
    let out = c.call_framed(&add_to_store("fail"), &[7u8; 10_000]).await;
    assert!(out.result.unwrap_err().msg.contains("without reading"));
    // A method that doesn't parse: recoverable, dump consumed.
    let mut raw = Vec::new();
    write_u64(&mut raw, Op::AddToStore as u64).unwrap();
    for s in ["x", "fixed:nope"] {
        ekabuild_wire::primitives::write_string(&mut raw, s).unwrap();
    }
    write_u64(&mut raw, 0).unwrap();
    write_u64(&mut raw, 0).unwrap();
    c.send_raw(&raw).await;
    aio::write_framed(&mut c.w, b"ignored", 3).await.unwrap();
    let (_, err) = c.messages(None).await;
    assert!(err.is_some());
    let out = c.call(&Request::SyncWithGc).await;
    assert_eq!(out.result.unwrap(), Response::Ack);
    assert_eq!(mock.seen.lock().unwrap().data, [b"file contents".to_vec()]);
    drop(c);
    server.await.unwrap().unwrap();
}

#[tokio::test]
async fn broken_frame_closes_after_one_error() {
    let (mut c, server, _) = start(true, &latest()).await;
    c.send(&add_to_store("foo")).await;
    // A frame longer than what follows, then EOF.
    c.send_raw(&100u64.to_le_bytes()).await;
    c.send_raw(b"short").await;
    c.w.shutdown().await.unwrap();
    let (_, err) = c.messages(None).await;
    assert!(err.is_some());
    c.expect_eof().await;
    assert!(matches!(
        server.await.unwrap(),
        Err(ServeError::InputStream(_))
    ));
}

#[tokio::test]
async fn legacy_add_to_store_raw_nar() {
    let (mut c, server, mock) = start(true, &WorkerVersion::new(1, 24)).await;
    let req = Request::AddToStore(AddToStoreRequest {
        name: "foo".into(),
        method: ContentAddressMethod::NixArchive,
        hash_algo: HashAlgo::Sha256,
        references: BTreeSet::new(),
        repair: false,
        dump: DumpFormat::Nar,
        provenance: None,
    });
    c.send(&req).await;
    c.send_raw(&sample_nar()).await;
    let out = c.finish(Op::AddToStore, None).await;
    assert_eq!(out.result.unwrap(), Response::Path(sp("foo")));
    assert_eq!(mock.seen.lock().unwrap().data, [sample_nar()]);
    // The stream is still in sync.
    let out = c.call(&Request::SyncWithGc).await;
    assert_eq!(out.result.unwrap(), Response::Ack);
    drop(c);
    server.await.unwrap().unwrap();
}

fn nar_request(nar: &[u8], ultimate: bool) -> AddToStoreNarRequest {
    let mut info = info_for(sp("imported"), nar);
    info.info.ultimate = ultimate;
    AddToStoreNarRequest {
        info,
        repair: false,
        dont_check_sigs: true,
    }
}

#[tokio::test]
async fn add_to_store_nar_all_transports() {
    let nar = sample_nar();
    for (minor, trusted) in [
        (38u8, true),
        (38, false),
        (23, true),
        (22, true),
        (21, false),
        (20, true),
    ] {
        let (mut c, server, mock) = start(trusted, &WorkerVersion::new(1, minor)).await;
        let req = Request::AddToStoreNar(nar_request(&nar, true));
        c.send(&req).await;
        let out = if minor >= 23 {
            aio::write_framed(&mut c.w, &nar, 7).await.unwrap();
            c.finish(Op::AddToStoreNar, None).await
        } else if minor >= 21 {
            c.finish(Op::AddToStoreNar, Some(&nar)).await
        } else {
            c.send_raw(&nar).await;
            c.finish(Op::AddToStoreNar, None).await
        };
        assert_eq!(out.result.unwrap(), Response::None, "1.{minor}");
        if (21..23).contains(&minor) {
            assert!(out.msgs.contains(&StderrMessage::Read(nar.len() as u64)));
        }
        {
            let seen = mock.seen.lock().unwrap();
            assert_eq!(seen.data, std::slice::from_ref(&nar), "1.{minor}");
            // Untrusted: dontCheckSigs and ultimate forced off.
            assert_eq!(seen.flags, [(trusted, trusted)], "1.{minor}");
        }
        let out = c.call(&Request::SyncWithGc).await;
        assert_eq!(out.result.unwrap(), Response::Ack);
        drop(c);
        server.await.unwrap().unwrap();
    }
}

#[tokio::test]
async fn add_multiple_to_store() {
    let (mut c, server, mock) = start(false, &latest()).await;
    let nar = sample_nar();
    let ctx116 = WireContext::worker(WorkerVersion::new(1, 16));
    let mut payload = Vec::new();
    write_u64(&mut payload, 2).unwrap();
    for name in ["one", "two"] {
        let mut info = info_for(sp(name), &nar);
        info.info.ultimate = true;
        ekabuild_wire::WireEncode::encode(&info, &ctx116, &mut payload).unwrap();
        payload.extend_from_slice(&nar);
    }
    let req = Request::AddMultipleToStore(AddMultipleToStoreRequest {
        repair: false,
        dont_check_sigs: true,
    });
    let out = c.call_framed(&req, &payload).await;
    assert_eq!(out.result.unwrap(), Response::None);
    {
        let seen = mock.seen.lock().unwrap();
        assert_eq!(seen.flags, [(false, false)]);
        assert_eq!(seen.data, std::slice::from_ref(&nar));
        assert_eq!(seen.infos.len(), 2);
        assert!(seen.infos.iter().all(|i| !i.info.ultimate));
        assert_eq!(seen.infos[1].path, sp("two"));
    }
    // Repair from an untrusted client is fatal.
    c.send(&Request::AddMultipleToStore(AddMultipleToStoreRequest {
        repair: true,
        dont_check_sigs: false,
    }))
    .await;
    let (_, err) = c.messages(None).await;
    assert!(err.unwrap().msg.contains("repair store paths"));
    c.expect_fatal_tail("repair").await;
    assert!(server.await.unwrap().is_err());
}

#[tokio::test]
async fn nar_from_path() {
    let (mut c, server, _) = start(true, &latest()).await;
    c.send(&Request::NarFromPath(sp("a"))).await;
    let (msgs, err) = c.messages(None).await;
    assert!(msgs.is_empty() && err.is_none());
    let got = aio::read_raw_nar(&mut c.r, 1 << 20).await.unwrap();
    assert_eq!(got, sample_nar());
    let out = c.call(&Request::SyncWithGc).await;
    assert_eq!(out.result.unwrap(), Response::Ack);

    // An error after STDERR_LAST: two errors, then close.
    c.send(&Request::NarFromPath(sp("missing"))).await;
    let (_, err) = c.messages(None).await;
    assert!(err.is_none(), "LAST comes first");
    match c.msg().await {
        StderrMessage::Error(e) => assert!(e.msg.contains("not valid")),
        m => panic!("{m:?}"),
    }
    c.expect_fatal_tail("not valid").await;
    assert!(server.await.unwrap().is_err());
}

#[tokio::test]
async fn realisation_ops() {
    // Without the feature: decoded after startWork, so a single error (and,
    // as upstream, nothing is consumed).
    let (mut c, server, mock) = start(true, &WorkerVersion::new(1, 37)).await;
    c.send_raw(&(Op::QueryRealisation as u64).to_le_bytes())
        .await;
    let (_, err) = c.messages(None).await;
    assert!(err.is_some());
    let out = c.call(&Request::SyncWithGc).await;
    assert_eq!(out.result.unwrap(), Response::Ack);
    drop(c);
    server.await.unwrap().unwrap();
    assert!(mock.seen.lock().unwrap().calls.is_empty());

    // With it: a bad argument is a single, recoverable error.
    let (mut c, server, _) = start(true, &latest()).await;
    let mut raw = Vec::new();
    write_u64(&mut raw, Op::QueryRealisation as u64).unwrap();
    for s in ["garbage", "out"] {
        ekabuild_wire::primitives::write_string(&mut raw, s).unwrap();
    }
    c.send_raw(&raw).await;
    let (_, err) = c.messages(None).await;
    assert!(err.is_some());
    let id = DrvOutput {
        drv_path: sp("foo.drv"),
        output_name: "out".into(),
    };
    let out = c.call(&Request::QueryRealisation(id.clone())).await;
    assert_eq!(
        out.result.unwrap(),
        Response::Realisation(Some(UnkeyedRealisation::new(sp("out"))))
    );
    let out = c
        .call(&Request::RegisterDrvOutput(Realisation {
            id,
            value: UnkeyedRealisation::new(sp("foo")),
        }))
        .await;
    assert_eq!(out.result.unwrap(), Response::None);
    drop(c);
    server.await.unwrap().unwrap();
}

#[tokio::test]
async fn query_path_infos_needs_feature() {
    let mut cfg = ServerConfig::new(true);
    cfg.version.features.insert(FEATURE_QUERY_PATH_INFOS.into());
    let client = latest().with_features([FEATURE_QUERY_PATH_INFOS]);
    let (mut c, server, _) = start_with(cfg, &client).await;
    let out = c
        .call(&Request::QueryPathInfos([sp("a"), sp("b")].into()))
        .await;
    let Response::PathInfos(infos) = out.result.unwrap() else {
        panic!()
    };
    assert_eq!(infos.len(), 2);
    drop(c);
    server.await.unwrap().unwrap();
}

#[tokio::test]
async fn pipelined_requests() {
    // Requests sent back to back are answered in order.
    let (mut c, server, _) = start(true, &latest()).await;
    for _ in 0..50 {
        c.send(&Request::IsValidPath(sp("valid"))).await;
    }
    for _ in 0..50 {
        let out = c.finish(Op::IsValidPath, None).await;
        assert_eq!(out.result.unwrap(), Response::Bool(true));
    }
    drop(c);
    server.await.unwrap().unwrap();
}

/// A client that hangs up while a build runs cancels it: the operation's
/// future is dropped (upstream's `MonitorFdHup`), and the connection ends.
#[tokio::test]
async fn hangup_during_a_build_cancels_it() {
    let (mut c, server, mock) = start(true, &latest()).await;
    c.send(&Request::BuildPaths(BuildPathsRequest {
        paths: vec![ekabuild_core::DerivedPath::Opaque(sp("hang"))],
        mode: BuildMode::Normal,
    }))
    .await;
    for _ in 0..200 {
        if mock
            .seen
            .lock()
            .unwrap()
            .calls
            .iter()
            .any(|c| c == "build_paths")
        {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    drop(c);
    let r = tokio::time::timeout(std::time::Duration::from_secs(10), server)
        .await
        .expect("the server did not notice the hangup")
        .unwrap();
    assert!(r.is_err(), "{r:?}");
    let calls = mock.seen.lock().unwrap().calls.clone();
    assert!(
        calls.iter().any(|c| c == "build_paths dropped"),
        "{calls:?}"
    );
}

/// With a [`HangupWatch`] (a Unix socket, as ekabuildd's), only a real
/// hang-up cancels the build, as upstream's `POLLHUP`: a client that shuts
/// down its write side while it waits keeps its build (concern 238).
#[tokio::test]
async fn half_close_keeps_the_build_hangup_cancels_it() {
    use std::os::fd::AsFd as _;
    let (cs, ss) = tokio::net::UnixStream::pair().unwrap();
    let mock = Mock::default();
    let mut handler = mock.clone();
    let watch = HangupWatch::new(ss.as_fd());
    assert!(watch.is_some());
    let server: Server = tokio::spawn(async move {
        let (sr, sw) = split(ss);
        let conn = ServerConnection::handshake(sr, sw, ServerConfig::new(true))
            .await?
            .with_hangup(watch);
        serve_connection(conn, &mut handler).await
    });
    let mut c = Client::handshake(cs, &latest()).await;
    c.send(&Request::BuildPaths(BuildPathsRequest {
        paths: vec![ekabuild_core::DerivedPath::Opaque(sp("hang"))],
        mode: BuildMode::Normal,
    }))
    .await;
    let calls = |m: &Mock| m.seen.lock().unwrap().calls.clone();
    for _ in 0..200 {
        if calls(&mock).iter().any(|c| c == "build_paths") {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    c.w.shutdown().await.unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    assert!(!server.is_finished(), "a half-close cancelled the build");
    assert!(!calls(&mock).iter().any(|c| c == "build_paths dropped"));
    drop(c);
    let r = tokio::time::timeout(std::time::Duration::from_secs(10), server)
        .await
        .expect("the server did not notice the hangup")
        .unwrap();
    assert!(r.is_err(), "{r:?}");
    assert!(calls(&mock).iter().any(|c| c == "build_paths dropped"));
}

/// On a pipe (`--stdio`), the hang-up is its writer going away; data does
/// not count.
#[tokio::test]
async fn hangup_watch_on_a_pipe() {
    use std::os::fd::AsFd as _;
    let (mut tx, rx) = tokio::net::unix::pipe::pipe().unwrap();
    let watch = HangupWatch::new(rx.as_fd()).unwrap();
    tx.write_all(b"more requests").await.unwrap();
    let w = watch.clone();
    let waiting = tokio::spawn(async move { w.hung_up().await });
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    assert!(!waiting.is_finished());
    drop(tx);
    tokio::time::timeout(std::time::Duration::from_secs(10), waiting)
        .await
        .expect("no hang-up seen")
        .unwrap();
}

/// `builder-rpc-v0` sockets: the fixed version, `SubmitOutput` (with a
/// nested `SingleDerivedPath`), and the allowlist refusing anything else
/// before reading it (`daemon.cc:329-347`).
#[tokio::test]
async fn submitted_recursion_allowlist() {
    let mut cfg = ServerConfig::recursive(Recursion::Submitted);
    cfg.dynamic_derivations = true;
    let client = WorkerVersion::builder_rpc_v0().with_features(["add-temp-roots-not"]);
    let (mut c, _server, mock) = start_with(cfg, &client).await;
    assert_eq!(c.version, WorkerVersion::builder_rpc_v0());
    assert_eq!(c.info.remote_trusts_us, Some(TrustedFlag::NotTrusted));
    let nested = SingleDerivedPath::Built {
        drv_path: Box::new(SingleDerivedPath::Built {
            drv_path: Box::new(SingleDerivedPath::Opaque(sp("a.drv"))),
            output: "out".into(),
        }),
        output: "lib".into(),
    };
    let o = c
        .call(&Request::SubmitOutput(SubmitOutputRequest {
            path: nested,
            output: "out".into(),
        }))
        .await;
    assert!(matches!(o.result, Ok(Response::Ack)), "{o:?}");
    assert_eq!(
        mock.seen.lock().unwrap().calls.last().unwrap(),
        &format!("submit_output /nix/store/{STORE}-a.drv^out^lib out")
    );
    let o = c.call(&Request::QueryAllValidPaths).await;
    let e = o.result.unwrap_err();
    assert!(
        e.msg.contains("not allowed inside derivation") && e.msg.contains("23"),
        "{e:?}"
    );
    c.expect_fatal_tail("not allowed inside derivation").await;
}

/// `SubmitOutput` is an invalid operation on other sockets, and refused
/// without `dynamic-derivations` on `builder-rpc-v0` ones.
#[tokio::test]
async fn submit_output_elsewhere() {
    let client = WorkerVersion::latest().with_features(["submit-output", "add-to-store-scanning"]);
    for recursion in [Recursion::NotRecursive, Recursion::Recursive] {
        let (mut c, _server, _) = start_with(ServerConfig::recursive(recursion), &client).await;
        let o = c
            .call(&Request::SubmitOutput(SubmitOutputRequest {
                path: SingleDerivedPath::Opaque(sp("x")),
                output: "out".into(),
            }))
            .await;
        assert!(o.result.unwrap_err().msg.contains("invalid operation"));
        c.expect_fatal_tail("invalid operation").await;
    }
    let cfg = ServerConfig::recursive(Recursion::Submitted);
    let (mut c, _server, _) = start_with(cfg, &WorkerVersion::builder_rpc_v0()).await;
    let o = c
        .call(&Request::SubmitOutput(SubmitOutputRequest {
            path: SingleDerivedPath::Opaque(sp("x")),
            output: "out".into(),
        }))
        .await;
    assert!(
        o.result
            .unwrap_err()
            .msg
            .contains("'dynamic-derivations' is disabled")
    );
}
