//! The operation loop: [`serve_connection`].
//!
//! Mirrors `processConnection` and `performOp`
//! (`nix:src/libstore/daemon.cc:1135-1266`, `:317-1133`), in particular the
//! error framing (`daemon.cc:1234-1266`):
//!
//! - An error **before `startWork`** (argument decoding, trust pre-checks,
//!   unknown or unserved opcodes) is sent as `STDERR_ERROR` **twice**: once
//!   by the inner handler, which sees `canSendStderr == false` and
//!   rethrows, and once by the outer one, which then ends the session.
//!   The connection is closed.
//! - An error **after `startWork`** is sent once, and the next opcode is
//!   read.
//! - An opcode that doesn't fit in a `u32` fails in `readInt` outside
//!   `performOp`: one `STDERR_ERROR` from the outer handler, then close.
//! - End of file while reading an opcode ends the session cleanly
//!   (`daemon.cc:1218-1226`).
//! - The error encoding depends on the version ([`OpError::encode`]).
//!
//! Where upstream would leave the stream out of sync, this loop doesn't:
//! a payload is always consumed to its end before a recoverable error is
//! sent (upstream fails to for `AddBuildLog` from an untrusted client,
//! `daemon.cc:1064-1079`, and for an unparsable `AddToStore` method,
//! `:463-470`); response encoding errors are reported as recoverable errors
//! before `STDERR_LAST` rather than fatally after it; and if reading a
//! payload fails, the error is sent once and the connection is closed
//! instead of reading garbage as the next opcode.

use ekabuild_core::StorePath;
use tokio::io::AsyncWriteExt;
use tracing::Instrument as _;

use crate::aio;
use crate::codec::WireContext;
use crate::error::WireError;
use crate::trace::TraceParent;
use crate::version::{FEATURE_DELETE_DEAD_SPECIFIC_REFERRERS, FEATURE_OPEN_TELEMETRY};
use crate::worker::{BuildMode, GcAction, Op};

use super::conn::{MAX_TRACE_PARENT_LEN, Recursion, ServeError, ServerConnection};
use super::handler::{OpContext, OpHandler, OpResult};
use super::logger::{ConnReader, Logger, OpError, StderrMessage, magenta};
use super::ops::{GcPaths, Request, RequestError, Response, invalid_op, op_info};
use super::payload::{NarSink, Payload};

/// Send a fatal error: twice, as upstream's inner and outer handlers do.
async fn fatal(logger: &Logger, e: OpError) -> ServeError {
    let _ = logger.stop_work(Err(&e)).await;
    let mut buf = Vec::new();
    if StderrMessage::Error(e.clone())
        .encode(logger.version(), &mut buf)
        .is_ok()
    {
        let _ = logger.write_raw(&buf).await;
    }
    ServeError::Fatal(e)
}

/// What to do after an operation.
enum Next {
    Continue,
    Close(ServeError),
}

/// Serve operations until the client hangs up or a fatal error occurs.
///
/// Returns `Ok(())` on a clean end of file between operations, and an
/// error otherwise (after reporting it to the client where upstream does).
pub async fn serve_connection<H: OpHandler>(
    conn: ServerConnection,
    handler: &mut H,
) -> Result<(), ServeError> {
    let ServerConnection {
        mut reader,
        logger,
        config,
        version,
        hangup,
        trace_parent,
        ..
    } = conn;
    let open_telemetry = version.has_feature(FEATURE_OPEN_TELEMETRY);
    if let Some(t) = &trace_parent {
        tracing::debug!(
            trace_id = %t.trace_id_hex(),
            parent_span_id = %t.parent_id_hex(),
            "worker session joined the client's trace"
        );
    }
    let mut wire = WireContext::worker(version.clone()).with_store_dir(config.store_dir.clone());
    wire.max_string_len = config.limits.max_string;

    // Startup messages, then `STDERR_LAST` (`daemon.cc:1209-1215`).
    logger.start_work().await?;
    logger.stop_work(Ok(&[])).await?;

    loop {
        let n = match aio::read_u64(&mut reader).await {
            Ok(n) => n,
            Err(WireError::Truncated) => return Ok(()),
            Err(e) => return Err(e.into()),
        };
        if n > u64::from(u32::MAX) {
            // `readInt` throws outside `performOp`: the outer handler sends
            // the error once and returns.
            let e = OpError::new(format!(
                "serialised integer {} is too large for type '{}'",
                magenta(n),
                magenta("j")
            ));
            let _ = logger.stop_work(Err(&e)).await;
            return Err(ServeError::Fatal(e));
        }
        // Determinate's `open-telemetry`: the trace context of this
        // operation follows its opcode, before anything is checked
        // (`det:src/libstore/daemon.cc:1356`).
        let op_trace = if open_telemetry {
            match aio::read_string(&mut reader, MAX_TRACE_PARENT_LEN).await {
                Ok(s) => TraceParent::parse(&s),
                Err(WireError::Truncated) => return Ok(()),
                Err(e) => return Err(e.into()),
            }
        } else {
            None
        };
        if let Some(msg) = recursion_refusal(config.recursion, n) {
            return Err(fatal(&logger, OpError::new(msg)).await);
        }
        let op = Op::from_u64(n).filter(|op| {
            let info = op_info(*op);
            let served = info.served
                || match op {
                    Op::SubmitOutput => config.recursion == Recursion::Submitted,
                    Op::AddToStoreScanning => config.recursion != Recursion::NotRecursive,
                    _ => false,
                };
            served && info.feature.is_none_or(|f| version.has_feature(f))
        });
        let Some(op) = op else {
            return Err(fatal(&logger, OpError::new(invalid_op(n))).await);
        };
        let cx = OpContext {
            logger: logger.clone(),
            version: version.clone(),
            wire: wire.clone(),
            trusted: config.trusted,
            op,
            trace_parent: op_trace.or(trace_parent),
        };
        let started = std::time::Instant::now();
        let span = match &cx.trace_parent {
            Some(t) => tracing::debug_span!(
                "op",
                ?op,
                trace_id = %t.trace_id_hex(),
                parent_span_id = %t.parent_id_hex()
            ),
            None => tracing::Span::none(),
        };
        let next = perform_op(&cx, &config, &mut reader, handler, hangup.as_ref())
            .instrument(span)
            .await?;
        // Per-operation timings for profiling (`EKABUILD_LOG=debug`).
        tracing::debug!(
            "op {op:?} took {:.1} ms",
            started.elapsed().as_secs_f64() * 1000.0
        );
        match next {
            Next::Continue => {}
            Next::Close(e) => return Err(e),
        }
    }
}

fn err(msg: &str) -> OpError {
    OpError::new(msg)
}

/// The operations a `builder-rpc-v0` socket serves (`daemon.cc:329-347`).
const SUBMITTED_OPS: [Op; 7] = [
    Op::AddToStore,
    Op::AddMultipleToStore,
    Op::AddToStoreNar,
    Op::AddToStoreScanning,
    Op::SubmitOutput,
    Op::AddTempRoot,
    Op::IsValidPath,
];

/// The allowlist of a `builder-rpc-v0` socket, checked before anything
/// else (any other number, even an unknown one, is refused this way).
fn recursion_refusal(recursion: Recursion, n: u64) -> Option<String> {
    if recursion != Recursion::Submitted {
        return None;
    }
    if SUBMITTED_OPS.iter().any(|op| *op as u64 == n) {
        return None;
    }
    Some(format!(
        "Operation {} not allowed inside derivation",
        magenta(n)
    ))
}

/// One operation (`performOp`). `Err` is an I/O failure on the connection.
async fn perform_op<H: OpHandler>(
    cx: &OpContext,
    config: &super::ServerConfig,
    reader: &mut ConnReader,
    handler: &mut H,
    hangup: Option<&super::HangupWatch>,
) -> Result<Next, ServeError> {
    let logger = &cx.logger;
    let op = cx.op;
    let info = op_info(op);
    let trusted = cx.trusted;
    let limits = config.limits;
    let v = &cx.version;

    // Checked before reading the arguments (`daemon.cc:739-742`).
    if info.trust == super::TrustRequirement::TrustedFatal && !trusted {
        return Ok(Next::Close(
            fatal(
                logger,
                err("you are not privileged to create perm roots\n\n\
                     hint: you can just do this client-side without special privileges, \
                     and probably want to do that instead."),
            )
            .await,
        ));
    }

    // `SubmitOutput` requires `dynamic-derivations` before reading its
    // arguments (`daemon.cc:1114`).
    if op == Op::SubmitOutput && !config.dynamic_derivations {
        return Ok(Next::Close(
            fatal(logger, missing_dynamic_derivations()).await,
        ));
    }

    // Arguments, before `startWork` unless the op reads them after.
    let mut req = None;
    if !info.decode_after_start_work {
        match Request::read(op, &cx.wire, reader, limits.read_limits()).await {
            Ok(r) => req = Some(r),
            Err(RequestError {
                error,
                after_start_work: false,
            }) => return Ok(Next::Close(fatal(logger, error).await)),
            Err(RequestError {
                error,
                after_start_work: true,
            }) => {
                // `AddToStore` ≥ 1.25: the method is parsed inside the work
                // block; consume the framed dump, then report.
                logger.start_work().await?;
                let mut payload = Payload::framed(reader, limits.max_frame);
                let drained = payload.drain().await;
                logger.stop_work(Err(&error)).await?;
                return Ok(match drained {
                    Ok(_) => Next::Continue,
                    Err(_) => Next::Close(ServeError::InputStream(error)),
                });
            }
        }
    }

    // Trust and sanity pre-checks: fatal (`daemon.cc:458-461`, `:543-548`,
    // `:606-607`, `:624-625`, `:813-818`, `:986-993`).
    if let Some(r) = &mut req {
        let pre = match r {
            Request::AddToStore(a) if a.repair && !trusted => {
                Some("you are not privileged to repair paths")
            }
            Request::AddToStoreNar(a) => {
                if a.repair && !trusted {
                    Some("you are not privileged to repair store paths")
                } else {
                    if !trusted {
                        a.dont_check_sigs = false;
                        a.info.info.ultimate = false;
                    }
                    None
                }
            }
            Request::AddMultipleToStore(a) => {
                if a.repair && !trusted {
                    Some("you are not privileged to repair store paths")
                } else {
                    if !trusted {
                        a.dont_check_sigs = false;
                    }
                    None
                }
            }
            Request::BuildPaths(b) | Request::BuildPathsWithResults(b)
                if b.mode == BuildMode::Repair && !trusted =>
            {
                Some("repairing is not allowed because you are not in 'trusted-users'")
            }
            // After the name and method, before `startWork`
            // (`daemon.cc:1081-1093`).
            Request::AddToStoreScanning(_) if !config.dynamic_derivations => {
                return Ok(Next::Close(
                    fatal(logger, missing_dynamic_derivations()).await,
                ));
            }
            Request::CollectGarbage(o)
                if o.action == GcAction::DeleteDead
                    && matches!(o.paths, GcPaths::Specific { .. })
                    && !v.has_feature(FEATURE_DELETE_DEAD_SPECIFIC_REFERRERS) =>
            {
                Some(
                    "Garbage collecting specific paths requested but it is not supported by \
                     the negotiated protocol",
                )
            }
            _ => None,
        };
        if let Some(msg) = pre {
            return Ok(Next::Close(fatal(logger, err(msg)).await));
        }
    }

    // `AddToStoreNar` < 1.21: the raw NAR is read and buffered before
    // `startWork` (`daemon.cc:1007-1012`).
    let mut buffered_nar = None;
    if matches!(req, Some(Request::AddToStoreNar(_))) && !v.at_least(1, 21) {
        match aio::read_raw_nar(reader, limits.max_buffered_nar).await {
            Ok(nar) => buffered_nar = Some(nar),
            Err(e) => return Ok(Next::Close(fatal(logger, e.into()).await)),
        }
    }

    logger.start_work().await?;

    // The handler's own authorisation (peer sessions).
    let (private_ok, denied) = match handler.authorize(cx) {
        None => (false, None),
        Some(Ok(())) => (true, None),
        Some(Err(e)) => (false, Some(e)),
    };

    // `NarFromPath`: `STDERR_LAST`, then the NAR; any error is fatal (a
    // refusal comes before, so it is recoverable).
    if let (Some(Request::NarFromPath(_)), Some(e)) = (&req, &denied) {
        logger.stop_work(Err(e)).await?;
        return Ok(Next::Continue);
    }
    let req = match req {
        Some(Request::NarFromPath(path)) => {
            logger.stop_work(Ok(&[])).await?;
            return Ok(nar_from_path(cx, handler, path).await);
        }
        other => other,
    };

    // Arguments read after `startWork` (`daemon.cc:1039-1053`).
    let req = match req {
        Some(r) => r,
        None => match Request::read(op, &cx.wire, reader, limits.read_limits()).await {
            Ok(r) => r,
            Err(RequestError { error, .. }) => {
                logger.stop_work(Err(&error)).await?;
                return Ok(Next::Continue);
            }
        },
    };

    // With a [`HangupWatch`](super::HangupWatch) (sockets, `--stdio`), any
    // operation is cancelled when the client hangs up, as upstream's
    // `MonitorFdHup` interrupts it. Without one (other transports), the
    // builds, which read no payload, are watched for end of file instead
    // ([`hung_up`]).
    let builds = matches!(
        req,
        Request::BuildPaths(_) | Request::BuildPathsWithResults(_) | Request::BuildDerivation(_)
    );
    let (mut payload, watch) = if builds && hangup.is_none() {
        (Payload::empty(), Some(reader))
    } else {
        (
            open_payload(&req, reader, v, limits, logger, buffered_nar),
            None,
        )
    };

    // A private op with a streamed response: the request, `STDERR_LAST`,
    // then the record stream (`docs/m6-design.md` §6).
    if let Request::Private(op) = &req
        && crate::cas::streams_response(*op)
    {
        let refusal = denied.or_else(|| late_check(&req, trusted, private_ok));
        return private_stream(cx, handler, *op, payload, refusal).await;
    }

    let is_set_options = matches!(req, Request::SetOptions(_));
    let verbosity = match &req {
        Request::SetOptions(s) => Some(s.verbosity),
        _ => None,
    };

    let outcome = match (
        denied.or_else(|| late_check(&req, trusted, private_ok)),
        watch,
    ) {
        (Some(e), _) => Err(e),
        (None, Some(r)) => tokio::select! {
            o = dispatch(handler, cx, req, &mut payload) => o,
            () = hung_up(r) => {
                tracing::debug!("the client hung up during {op:?}: cancelled");
                return Ok(Next::Close(ServeError::Wire(WireError::Truncated)));
            }
        },
        (None, None) => match hangup {
            Some(h) => tokio::select! {
                o = dispatch(handler, cx, req, &mut payload) => o,
                () = h.hung_up() => {
                    tracing::debug!("the client hung up during {op:?}: cancelled");
                    return Ok(Next::Close(ServeError::Wire(WireError::Truncated)));
                }
            },
            None => dispatch(handler, cx, req, &mut payload).await,
        },
    };

    // Skip what the handler didn't read (`~FramedSource`, `EnsureRead`).
    let mut stream_error = None;
    if !payload.is_poisoned()
        && !payload.is_finished()
        && let Err(e) = payload.drain().await
    {
        stream_error = Some(OpError::from(e));
    }
    let poisoned = payload.is_poisoned();
    drop(payload);

    let outcome = match (outcome, stream_error) {
        (Ok(resp), None) => {
            let mut buf = Vec::new();
            match resp.encode(&cx.wire, &mut buf) {
                Ok(()) => Ok(buf),
                Err(e) => Err(OpError::from(e)),
            }
        }
        (Ok(_), Some(e)) | (Err(e), _) => Err(e),
    };

    match &outcome {
        Ok(buf) => {
            logger.stop_work(Ok(buf)).await?;
            if is_set_options
                && config.apply_client_verbosity
                && let Some(v) = verbosity
            {
                logger.set_verbosity(v);
            }
            Ok(Next::Continue)
        }
        Err(e) => {
            logger.stop_work(Err(e)).await?;
            if poisoned {
                Ok(Next::Close(ServeError::InputStream(e.clone())))
            } else {
                Ok(Next::Continue)
            }
        }
    }
}

/// The payload reader of `req` (none for most operations).
fn open_payload<'a>(
    req: &Request,
    reader: &'a mut ConnReader,
    v: &crate::version::WorkerVersion,
    limits: super::Limits,
    logger: &Logger,
    buffered_nar: Option<Vec<u8>>,
) -> Payload<'a> {
    match req {
        Request::AddToStore(_) if v.at_least(1, 25) => Payload::framed(reader, limits.max_frame),
        Request::AddToStore(_) => Payload::raw_nar(reader, limits.max_raw_nar),
        Request::AddToStoreNar(a) => match buffered_nar {
            Some(nar) => Payload::buffered(nar),
            None if v.at_least(1, 23) => Payload::framed(reader, limits.max_frame),
            None => Payload::tunnel(reader, logger.chan.clone(), a.info.info.nar_size),
        },
        Request::AddMultipleToStore(_)
        | Request::AddBuildLog(_)
        | Request::AddToStoreScanning(_)
        | Request::Private(_) => Payload::framed(reader, limits.max_frame),
        _ => Payload::empty(),
    }
}

/// Resolves when the client has hung up: end of file or an error on the
/// connection while an operation that reads nothing more from it runs.
/// The fallback for transports without a [`HangupWatch`](super::HangupWatch)
/// (iroh streams, in-process connections), where end of file is the
/// nearest thing to upstream's `POLLHUP` (`MonitorFdHup` in
/// `nix:src/libstore/daemon.cc`), so a client that only shuts down its
/// write side counts as gone too. Bytes the client sends meanwhile are
/// left for the next operation.
async fn hung_up(r: &mut ConnReader) {
    use tokio::io::AsyncBufReadExt;
    match r.fill_buf().await {
        Ok([]) | Err(_) => {}
        Ok(_) => std::future::pending().await,
    }
}

/// `experimentalFeatureSettings.require(Xp::DynamicDerivations)`.
fn missing_dynamic_derivations() -> OpError {
    OpError::new(
        "experimental Nix feature 'dynamic-derivations' is disabled; \
         add '--extra-experimental-features dynamic-derivations' to enable it",
    )
}

/// Checks upstream makes after `startWork`: recoverable errors.
/// `private_ok`: the handler authorised a private operation for an
/// untrusted client ([`OpHandler::authorize`]).
fn late_check(req: &Request, trusted: bool, private_ok: bool) -> Option<OpError> {
    match req {
        // `daemon.cc:825-826`: for everyone.
        Request::CollectGarbage(o) if o.ignore_liveness => {
            Some(err("you are not allowed to ignore liveness"))
        }
        // `daemon.cc:948-949`.
        Request::VerifyStore(r) if r.repair && !trusted => {
            Some(err("you are not privileged to repair paths"))
        }
        // `daemon.cc:1066-1067`.
        Request::AddBuildLog(_) if !trusted => Some(err("you are not privileged to add logs")),
        Request::QueryActiveBuilds if !trusted => {
            Some(err("you are not privileged to query active builds"))
        }
        Request::Private(op)
            if !trusted
                && !private_ok
                && super::ops::op_info(*op).trust != super::TrustRequirement::Any =>
        {
            Some(OpError::new(format!(
                "you are not privileged to use the ekabuild operation {}",
                op.name()
            )))
        }
        _ => None,
    }
}

async fn nar_from_path<H: OpHandler>(cx: &OpContext, handler: &mut H, path: StorePath) -> Next {
    let res = async {
        let mut sink = NarSink::new(&cx.logger.chan).await;
        handler.nar_from_path(cx, path, &mut sink).await?;
        sink.flush().await.map_err(OpError::from)?;
        Ok::<_, OpError>(())
    }
    .await;
    match res {
        Ok(()) => Next::Continue,
        Err(e) => Next::Close(fatal(&cx.logger, e).await),
    }
}

/// A private operation whose response is streamed
/// ([`crate::cas::streams_response`]): the request body is read and
/// checked first, so its errors are recoverable; after `STDERR_LAST`,
/// errors are fatal, as for `NarFromPath`.
async fn private_stream<H: OpHandler>(
    cx: &OpContext,
    handler: &mut H,
    op: Op,
    mut payload: Payload<'_>,
    refusal: Option<OpError>,
) -> Result<Next, ServeError> {
    let logger = &cx.logger;
    let body = match refusal {
        Some(e) => Err(e),
        None => payload
            .read_to_end_bounded(crate::cas::MAX_REQUEST)
            .await
            .map_err(OpError::from)
            .and_then(|b| {
                crate::cas::check_stream_request(op, &b)
                    .map(|()| b)
                    .map_err(OpError::from)
            }),
    };
    let mut stream_error = None;
    if !payload.is_poisoned()
        && !payload.is_finished()
        && let Err(e) = payload.drain().await
    {
        stream_error = Some(OpError::from(e));
    }
    let poisoned = payload.is_poisoned();
    drop(payload);
    let body = match (body, stream_error) {
        (Ok(b), None) => b,
        (Ok(_), Some(e)) | (Err(e), _) => {
            logger.stop_work(Err(&e)).await?;
            return Ok(if poisoned {
                Next::Close(ServeError::InputStream(e))
            } else {
                Next::Continue
            });
        }
    };
    logger.stop_work(Ok(&[])).await?;
    let res = async {
        let sink = NarSink::new(&logger.chan).await;
        let mut out = crate::cas::StreamWriter::new(sink);
        handler.private_stream(cx, op, body, &mut out).await?;
        out.finish().await.map_err(OpError::from)?;
        Ok::<_, OpError>(())
    }
    .await;
    Ok(match res {
        Ok(()) => Next::Continue,
        Err(e) => Next::Close(fatal(logger, e).await),
    })
}

/// Call the handler method for `req` and wrap its result.
async fn dispatch<H: OpHandler>(
    h: &mut H,
    cx: &OpContext,
    req: Request,
    payload: &mut Payload<'_>,
) -> OpResult<Response> {
    use Response as R;
    Ok(match req {
        Request::IsValidPath(p) => R::Bool(h.is_valid_path(cx, p).await?),
        Request::QueryReferrers(p) => R::PathSet(h.query_referrers(cx, p).await?),
        Request::AddToStore(r) => {
            let info = h.add_to_store(cx, r, payload).await?;
            if cx.version.at_least(1, 25) {
                R::ValidPathInfo(info)
            } else {
                R::Path(info.path)
            }
        }
        Request::AddTextToStore(r) => R::Path(h.add_text_to_store(cx, r).await?),
        Request::BuildPaths(r) => {
            h.build_paths(cx, r).await?;
            R::Ack
        }
        Request::EnsurePath(p) => {
            h.ensure_path(cx, p).await?;
            R::Ack
        }
        Request::AddTempRoot(p) => {
            h.add_temp_root(cx, p).await?;
            R::Ack
        }
        Request::AddIndirectRoot(p) => {
            h.add_indirect_root(cx, p).await?;
            R::Ack
        }
        Request::SyncWithGc => {
            h.sync_with_gc(cx).await?;
            R::Ack
        }
        Request::FindRoots => R::Roots(h.find_roots(cx).await?),
        Request::QueryDeriver(p) => R::OptPath(h.query_deriver(cx, p).await?),
        Request::SetOptions(s) => {
            h.set_options(cx, s).await?;
            R::None
        }
        Request::CollectGarbage(o) => R::Gc(h.collect_garbage(cx, o).await?),
        Request::QuerySubstitutablePathInfo(p) => {
            R::SubstitutablePathInfo(h.query_substitutable_path_info(cx, p).await?)
        }
        Request::QueryDerivationOutputs(p) => R::PathSet(h.query_derivation_outputs(cx, p).await?),
        Request::QueryAllValidPaths => R::PathSet(h.query_all_valid_paths(cx).await?),
        Request::QueryPathInfo(p) => R::PathInfo(h.query_path_info(cx, p).await?),
        Request::QueryDerivationOutputNames(p) => {
            R::StringSet(h.query_derivation_output_names(cx, p).await?)
        }
        Request::QueryPathFromHashPart(s) => R::OptPath(h.query_path_from_hash_part(cx, s).await?),
        Request::QuerySubstitutablePathInfos(m) => {
            R::SubstitutablePathInfos(h.query_substitutable_path_infos(cx, m).await?)
        }
        Request::QueryValidPaths(r) => R::PathSet(h.query_valid_paths(cx, r).await?),
        Request::QuerySubstitutablePaths(ps) => {
            R::PathSet(h.query_substitutable_paths(cx, ps).await?)
        }
        Request::QueryValidDerivers(p) => R::PathSet(h.query_valid_derivers(cx, p).await?),
        Request::OptimiseStore => {
            h.optimise_store(cx).await?;
            R::Ack
        }
        Request::VerifyStore(r) => R::Bool(h.verify_store(cx, r).await?),
        Request::BuildDerivation(r) => R::BuildResult(h.build_derivation(cx, r).await?),
        Request::AddSignatures(r) => {
            h.add_signatures(cx, r).await?;
            R::Ack
        }
        // Handled before dispatch; unreachable in practice.
        Request::NarFromPath(_) => return Err(OpError::unsupported(Op::NarFromPath)),
        Request::AddToStoreNar(r) => {
            h.add_to_store_nar(cx, r, payload).await?;
            R::None
        }
        Request::QueryMissing(t) => R::Missing(h.query_missing(cx, t).await?),
        Request::QueryDerivationOutputMap(p) => {
            R::OutputMap(h.query_derivation_output_map(cx, p).await?)
        }
        Request::RegisterDrvOutput(r) => {
            h.register_drv_output(cx, r).await?;
            R::None
        }
        Request::QueryRealisation(id) => R::Realisation(h.query_realisation(cx, id).await?),
        Request::AddMultipleToStore(r) => {
            h.add_multiple_to_store(cx, r, payload).await?;
            R::None
        }
        Request::AddBuildLog(r) => {
            h.add_build_log(cx, r, payload).await?;
            R::Ack
        }
        Request::BuildPathsWithResults(r) => {
            R::KeyedBuildResults(h.build_paths_with_results(cx, r).await?)
        }
        Request::AddPermRoot(r) => R::String(h.add_perm_root(cx, r).await?),
        Request::QueryActiveBuilds => R::String(h.query_active_builds(cx).await?),
        Request::AddTempRoots(ps) => {
            h.add_temp_roots(cx, ps).await?;
            R::Ack
        }
        Request::QueryPathInfos(ps) => R::PathInfos(h.query_path_infos(cx, ps).await?),
        Request::SubmitOutput(r) => {
            h.submit_output(cx, r).await?;
            R::Ack
        }
        Request::AddToStoreScanning(r) => {
            R::ValidPathInfo(h.add_to_store_scanning(cx, r, payload).await?)
        }
        Request::Private(op) => R::Framed(h.private_op(cx, op, payload).await?),
    })
}
