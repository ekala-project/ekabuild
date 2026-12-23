//! Property tests for the async server side: truncated or garbage input
//! never panics or hangs, and always ends in a clean error.

#![allow(clippy::unwrap_used)]

use std::time::Duration;

use ekabuild_core::{StorePath, ValidPathInfo};
use ekabuild_wire::aio::{self, NarScanner, ReadLimits};
use ekabuild_wire::daemon::{
    AddBuildLogRequest, AddMultipleToStoreReader, AddMultipleToStoreRequest, AddToStoreNarRequest,
    AddToStoreRequest, NarSink, OpContext, OpHandler, OpResult, Payload, Request, Response,
    ServeError, ServerConfig, ServerConnection, StderrMessage, serve_connection,
};
use ekabuild_wire::primitives::write_u64;
use ekabuild_wire::version::{FEATURE_QUERY_PATH_INFOS, FEATURE_REALISATION_WITH_PATH};
use ekabuild_wire::worker::{Op, WORKER_MAGIC_1};
use ekabuild_wire::{WireContext, WorkerVersion};
use proptest::prelude::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt, split};

/// Reads every payload it is given; otherwise the defaults.
struct Reader;

impl OpHandler for Reader {
    async fn add_to_store(
        &mut self,
        _: &OpContext,
        _: AddToStoreRequest,
        p: &mut Payload<'_>,
    ) -> OpResult<ValidPathInfo> {
        p.read_to_end_bounded(1 << 16).await?;
        Err(ekabuild_wire::daemon::OpError::new("no"))
    }

    async fn add_to_store_nar(
        &mut self,
        _: &OpContext,
        _: AddToStoreNarRequest,
        p: &mut Payload<'_>,
    ) -> OpResult<()> {
        p.read_to_end_bounded(1 << 16).await?;
        Ok(())
    }

    async fn add_multiple_to_store(
        &mut self,
        cx: &OpContext,
        _: AddMultipleToStoreRequest,
        p: &mut Payload<'_>,
    ) -> OpResult<()> {
        let mut r = AddMultipleToStoreReader::new(p, cx.store_dir().clone(), ReadLimits::default());
        while r.next().await?.is_some() {
            let mut sink = Vec::new();
            r.nar().read_to_end(&mut sink).await?;
        }
        Ok(())
    }

    async fn add_build_log(
        &mut self,
        _: &OpContext,
        _: AddBuildLogRequest,
        p: &mut Payload<'_>,
    ) -> OpResult<()> {
        p.drain().await?;
        Ok(())
    }

    async fn nar_from_path(
        &mut self,
        _: &OpContext,
        _: StorePath,
        s: &mut NarSink,
    ) -> OpResult<()> {
        s.write_all(b"not really a nar").await?;
        Ok(())
    }

    async fn is_valid_path(&mut self, cx: &OpContext, _: StorePath) -> OpResult<bool> {
        cx.logger
            .log(ekabuild_wire::daemon::Verbosity::Error, "x")
            .await;
        Ok(true)
    }
}

fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
}

fn client_prefix(minor: u8) -> Vec<u8> {
    let mut v = Vec::new();
    write_u64(&mut v, WORKER_MAGIC_1).unwrap();
    write_u64(&mut v, 0x100 | u64::from(minor)).unwrap();
    if minor >= 38 {
        ekabuild_wire::primitives::write_strings(
            &mut v,
            [FEATURE_REALISATION_WITH_PATH, FEATURE_QUERY_PATH_INFOS],
        )
        .unwrap();
    }
    write_u64(&mut v, 0).unwrap();
    write_u64(&mut v, 0).unwrap();
    v
}

/// Run a whole session on `input` (client to server), draining the
/// server's output; it must end within a few seconds without panicking.
fn session(input: Vec<u8>) -> (Result<(), ServeError>, Vec<u8>) {
    runtime().block_on(async move {
        let (c, s) = tokio::io::duplex(1 << 16);
        let server = tokio::spawn(async move {
            let (sr, sw) = split(s);
            let mut cfg = ServerConfig::new(true);
            cfg.version.features.insert(FEATURE_QUERY_PATH_INFOS.into());
            cfg.limits.max_request = 1 << 20;
            let conn = ServerConnection::handshake(sr, sw, cfg).await?;
            serve_connection(conn, &mut Reader).await
        });
        let (mut cr, mut cw) = split(c);
        let writer = tokio::spawn(async move {
            // The server may stop reading early; ignore write errors.
            let _ = cw.write_all(&input).await;
            let _ = cw.shutdown().await;
            cw
        });
        let reader = tokio::spawn(async move {
            let mut out = Vec::new();
            let _ = cr.read_to_end(&mut out).await;
            (cr, out)
        });
        let res = tokio::time::timeout(Duration::from_secs(10), server)
            .await
            .expect("server hung")
            .expect("server panicked");
        // The server's end is gone, so the reader sees EOF.
        let (_, out) = tokio::time::timeout(Duration::from_secs(10), reader)
            .await
            .expect("reader hung")
            .unwrap();
        let _ = writer.await;
        (res, out)
    })
}

/// The unmodified session completes, so the properties below exercise the
/// operation loop and not only the handshake.
#[test]
fn valid_session_completes() {
    let (res, out) = session(valid_session());
    res.unwrap();
    let count = |code: u64| out.windows(8).filter(|w| *w == code.to_le_bytes()).count();
    // Startup, IsValidPath, NarFromPath, AddBuildLog succeed; the handler
    // doesn't implement QueryPathInfos and AddTempRoots.
    assert_eq!(count(0x616c_7473), 4);
    assert_eq!(count(0x6378_7470), 2);
}

fn ops() -> impl Strategy<Value = u64> {
    prop_oneof![
        proptest::sample::select(Op::ALL.iter().map(|o| *o as u64).collect::<Vec<_>>()),
        any::<u64>(),
    ]
}

/// A plausible session: handshake, then a few (op, garbage) pairs.
fn structured() -> impl Strategy<Value = Vec<u8>> {
    (
        prop_oneof![
            Just(18u8),
            Just(20),
            Just(22),
            Just(24),
            Just(26),
            Just(37),
            Just(38)
        ],
        proptest::collection::vec((ops(), proptest::collection::vec(any::<u8>(), 0..64)), 0..6),
    )
        .prop_map(|(minor, items)| {
            let mut v = client_prefix(minor);
            for (op, tail) in items {
                write_u64(&mut v, op).unwrap();
                v.extend_from_slice(&tail);
            }
            v
        })
}

fn sp(name: &str) -> StorePath {
    StorePath::from_base_name(&format!("g1w7hy3qg1w7hy3qg1w7hy3qg1w7hy3q-{name}")).unwrap()
}

/// Valid requests, to be truncated or corrupted.
fn valid_session() -> Vec<u8> {
    let ctx = WireContext::worker(
        WorkerVersion::new(1, 38).with_features([FEATURE_REALISATION_WITH_PATH]),
    );
    let mut v = client_prefix(38);
    for req in [
        Request::IsValidPath(sp("a")),
        Request::QueryPathInfos([sp("a")].into()),
        Request::AddTempRoots([sp("a"), sp("b")].into()),
        Request::NarFromPath(sp("a")),
    ] {
        req.write(&ctx, &mut v).unwrap();
    }
    Request::AddBuildLog(AddBuildLogRequest {
        drv_path: sp("x.drv"),
    })
    .write(&ctx, &mut v)
    .unwrap();
    ekabuild_wire::primitives::write_framed(&mut v, b"log data", 3).unwrap();
    v
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(96))]

    #[test]
    fn garbage_session(bytes in proptest::collection::vec(any::<u8>(), 0..512)) {
        let _ = session(bytes);
    }

    #[test]
    fn structured_session(input in structured()) {
        let _ = session(input);
    }

    #[test]
    fn truncated_or_corrupted_session(cut in 0usize..400, flip in any::<(usize, u8)>()) {
        let mut v = valid_session();
        let (idx, b) = flip;
        let i = idx % v.len();
        v[i] ^= b;
        v.truncate(cut.min(v.len()));
        let _ = session(v);
    }

    #[test]
    fn request_decoders(op in proptest::sample::select(Op::ALL.to_vec()),
                        minor in 18u8..=38,
                        bytes in proptest::collection::vec(any::<u8>(), 0..256)) {
        let v = WorkerVersion::new(1, minor).with_features([FEATURE_REALISATION_WITH_PATH]);
        let ctx = WireContext::worker(v.clone());
        runtime().block_on(async {
            let _ = Request::read(op, &ctx, &mut bytes.as_slice(), ReadLimits::default()).await;
            let _ = Response::read(op, &ctx, &mut bytes.as_slice(), ReadLimits::default()).await;
            let _ = StderrMessage::read(&mut bytes.as_slice(), &v, 1 << 20).await;
            let _ = aio::read_raw_nar(&mut bytes.as_slice(), 1 << 20).await;
        });
    }

    #[test]
    fn nar_scanner(bytes in proptest::collection::vec(any::<u8>(), 0..512)) {
        let mut sc = NarScanner::new();
        let mut rest = bytes.as_slice();
        while !rest.is_empty() && !sc.is_done() {
            let n = (sc.max_chunk() as usize).min(rest.len()).max(1);
            if sc.feed(&rest[..n]).is_err() {
                break;
            }
            rest = &rest[n..];
        }
    }
}
