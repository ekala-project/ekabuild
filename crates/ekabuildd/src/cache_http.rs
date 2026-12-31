//! The opt-in HTTP cache endpoint (`docs/m4-design.md` §5.5, WP6): the
//! daemon's store served as an ekacas cache v1, so that another machine
//! (or another ekabuildd) can set `substituters = http://host:port`, and
//! the push endpoints of §3.2 item 4, so that `ekabuild push` can publish
//! into this store.
//!
//! Settings (daemon-wide, `ekabuild-config`):
//! - `cas-serve-listen = HOST:PORT`: off when empty (the default);
//! - `cas-serve-secret-key-file`: sign `Sig` and `CASSig` on serve;
//! - `cas-serve-push-token-file`: enables the push routes, which require
//!   `Authorization: Bearer <token>`;
//! - `cas-serve-delta-max-size`: caps the pushed delta packs' total size
//!   (least recently served go first; dead ones go with CAS compaction,
//!   [`crate::cache_deltas`]).
//!
//! Push routes: `POST cas/v1/push/missing`, `PUT cas/v1/push/pack`, `PUT
//! cas/v1/push/path/<hashpart>`, and (M7c WP10) `PUT
//! cas/v1/push/delta-pack` ([`crate::cache_deltas`]): its deltas are listed
//! in the served manifests and served from `cas/v1/d/<hex>.ekbp`.
//!
//! Trust model (§8):
//! - **Readers are not authenticated.** Like `nix-serve`, anyone who can
//!   connect may `GET`/`HEAD` the static layout synthesised by
//!   [`LayoutSource`]: `nix-cache-info`, `cas/v1/config.json`, the
//!   narinfo, manifest and NAR of every **valid** path, and the records
//!   of valid paths in the store's packs, by `Range`
//!   ([`PackScope::PerPath`]). A manifest names its path's packs as
//!   `cas/v1/local/<epoch>/<hashpart>/pack-NNNNNNNNNN.ekp`; a range of such
//!   a URL is served only if the path is still valid and the range starts
//!   and ends on its records in that pack, and every other byte of the
//!   range (the gaps of a coalesced run) is zeroed. So objects of no valid
//!   path (retained objects of deleted paths, the cold tier, pending
//!   ingests) are never served, as with `nix-serve`. `epoch` is the
//!   daemon's start time: after a restart (which may reuse a pack id) old
//!   URLs get a 404, and the client re-fetches the manifest. Bind to
//!   loopback or a trusted network all the same: readers are anonymous.
//! - **Push needs the token**, including `push/missing` (it reveals which
//!   objects the store has, §8 "Privacy"). With no token file configured
//!   the push routes answer 403. A pushed path is committed only through
//!   the same checks as a CAS substitution: its statement must be trusted
//!   under the daemon's `require-sigs`/`trusted-public-keys` exactly as a
//!   manifest from a cache, every object must be present, and the tree
//!   must render to the signed narHash (`DaemonTreeAdopt`); its
//!   references must already be valid.
//!
//! HTTP/1.1 only (hyper's server, already in the tree through reqwest).
//! A pack URL answers only a single `bytes=a-b` range of whole records of
//! its path (`206` with an exact `Content-Range`); anything else (no range,
//! several, one not starting and ending on the path's records, past the
//! end) is a `404`, as for a stale manifest.

// Handlers return an error *response*; its size does not matter here.
#![allow(clippy::result_large_err)]

use std::convert::Infallible;
use std::io::{self, Read, Seek, Write};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;

use bytes::Bytes;
use ekabuild_store::StoreRead;
use ekabuild_store::objects::RawRecord;
use ekabuild_subst::cas::local::{Item, LOCAL_PACK_PREFIX, LayoutSource, PackScope, PathPack};
use ekabuild_subst::cas::trust;
use ekabuild_subst::{PublicKeys, SecretKey, TrustPolicy, VerifiedTree};
use ekacas::pack::{ObjectKind, PackRecords};
use ekacas::{Digest, PathManifest};
use http_body_util::combinators::BoxBody;
use http_body_util::{BodyExt as _, Full, Limited, StreamBody};
use hyper::body::{Frame, Incoming};
use hyper::header::{self, HeaderValue};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Method, Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use tokio::net::TcpListener;
use tokio::sync::mpsc;

use crate::cache_deltas::{DELTA_PACK_PREFIX, DeltaPacks, Serving};
use crate::state::Daemon;

type Body = BoxBody<Bytes, io::Error>;

/// Largest `push/missing` body: 1M keys of 33 bytes (§3.2).
const MAX_MISSING_BODY: usize = (1 << 20) * 33;
/// Largest pushed pack (`ekabuild push` uploads 16–64 MiB packs).
const MAX_PACK_BODY: usize = 256 << 20;
/// Largest pushed manifest ([`ekacas::manifest::MAX_COMPRESSED_LEN`]).
const MAX_MANIFEST_BODY: usize = ekacas::manifest::MAX_COMPRESSED_LEN;
/// Chunk size of streamed bodies.
const CHUNK: usize = 256 << 10;

/// The daemon's store as a [`StoreRead`].
#[derive(Debug)]
struct DaemonStore(Arc<Daemon>);

impl StoreRead for DaemonStore {
    fn db(&self) -> &ekabuild_db::Db {
        self.0.store.db()
    }

    fn objects(&self) -> &ekabuild_store::objects::ObjectStore {
        self.0.store.objects()
    }
}

#[derive(Debug)]
struct Server {
    daemon: Arc<Daemon>,
    source: LayoutSource,
    push_token: Option<String>,
    deltas: Arc<DeltaPacks>,
}

fn read_secret(what: &str, file: &str) -> Result<String, String> {
    let text =
        std::fs::read_to_string(file).map_err(|e| format!("reading {what} '{file}': {e}"))?;
    let t = text.trim();
    if t.is_empty() {
        return Err(format!("{what} '{file}' is empty"));
    }
    Ok(t.to_owned())
}

/// Starts the endpoint if `cas-serve-listen` is set: binds it (a bind
/// failure stops the daemon from starting) and serves it on a task.
pub(crate) async fn start(
    daemon: &Arc<Daemon>,
) -> Result<Option<tokio::task::JoinHandle<()>>, String> {
    let s = &daemon.settings;
    if s.cas_serve_listen.is_empty() {
        return Ok(None);
    }
    let mut keys = Vec::new();
    if !s.cas_serve_secret_key_file.is_empty() {
        let text = read_secret("cas-serve-secret-key-file", &s.cas_serve_secret_key_file)?;
        keys.push(SecretKey::parse(&text).map_err(|e| {
            format!(
                "cas-serve-secret-key-file '{}': {e}",
                s.cas_serve_secret_key_file
            )
        })?);
    }
    let push_token = match s.cas_serve_push_token_file.as_str() {
        "" => None,
        f => Some(read_secret("cas-serve-push-token-file", f)?),
    };
    let listener = TcpListener::bind(&s.cas_serve_listen)
        .await
        .map_err(|e| format!("binding cas-serve-listen '{}': {e}", s.cas_serve_listen))?;
    let addr = listener.local_addr().map_err(|e| e.to_string())?;
    // Differs between runs (concern 122): nanoseconds since the epoch.
    let epoch = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or_default();
    let deltas = Arc::new(
        DeltaPacks::open(
            &daemon.store.state_dir().join("delta-packs"),
            s.cas_serve_delta_max_size,
        )
        .map_err(|e| format!("opening the delta packs: {e}"))?,
    );
    // Compaction collects the packs of dead blobs (concern 199).
    let _ = daemon.delta_packs.set(deltas.clone());
    let source = LayoutSource::new(
        Arc::new(DaemonStore(Arc::clone(daemon))),
        daemon.store_dir().clone(),
        Some(daemon.store_dir_path.clone()),
        keys,
    )
    .with_pack_scope(PackScope::PerPath { epoch })
    .with_deltas(deltas.clone());
    let server = Arc::new(Server {
        daemon: Arc::clone(daemon),
        source,
        push_token,
        deltas,
    });
    eprintln!(
        "ekabuildd: serving the store as a binary cache on http://{addr}{}",
        if server.push_token.is_some() {
            " (push enabled)"
        } else {
            ""
        }
    );
    Ok(Some(tokio::spawn(accept_loop(listener, server))))
}

async fn accept_loop(listener: TcpListener, server: Arc<Server>) {
    loop {
        let (stream, peer) = match listener.accept().await {
            Ok(c) => c,
            Err(e) => {
                tracing::warn!("cache endpoint: accept: {e}");
                tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                continue;
            }
        };
        let server = Arc::clone(&server);
        tokio::spawn(async move {
            let svc = service_fn(move |req| {
                let server = Arc::clone(&server);
                async move { Ok::<_, Infallible>(handle(&server, req, peer).await) }
            });
            if let Err(e) = http1::Builder::new()
                .serve_connection(TokioIo::new(stream), svc)
                .await
            {
                tracing::debug!("cache endpoint: connection from {peer}: {e}");
            }
        });
    }
}

fn full(b: impl Into<Bytes>) -> Body {
    Full::new(b.into()).map_err(|n| match n {}).boxed()
}

fn empty() -> Body {
    full(Bytes::new())
}

fn status(code: StatusCode, msg: &str) -> Response<Body> {
    let mut r = Response::new(if msg.is_empty() {
        empty()
    } else {
        full(format!("{msg}\n"))
    });
    *r.status_mut() = code;
    r.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    r
}

fn internal(e: impl std::fmt::Display) -> Response<Body> {
    tracing::warn!("cache endpoint: {e}");
    status(StatusCode::INTERNAL_SERVER_ERROR, "internal error")
}

async fn handle(server: &Arc<Server>, req: Request<Incoming>, peer: SocketAddr) -> Response<Body> {
    let path = req.uri().path().trim_start_matches('/').to_owned();
    tracing::debug!("cache endpoint: {peer} {} /{path}", req.method());
    if let Some(route) = path.strip_prefix("cas/v1/push/") {
        let route = route.to_owned();
        return push(server, req, &route).await;
    }
    match *req.method() {
        Method::GET | Method::HEAD => serve(server, req, path).await,
        _ => {
            let mut r = status(StatusCode::METHOD_NOT_ALLOWED, "method not allowed");
            r.headers_mut()
                .insert(header::ALLOW, HeaderValue::from_static("GET, HEAD"));
            r
        }
    }
}

/// A body streamed from a blocking producer writing into a channel.
fn channel_body() -> (ChanWriter, Body) {
    let (tx, rx) = mpsc::channel::<io::Result<Bytes>>(4);
    let stream = futures::stream::unfold(rx, |mut rx| async move {
        rx.recv().await.map(|r| (r.map(Frame::data), rx))
    });
    (ChanWriter(tx), StreamBody::new(stream).boxed())
}

/// A `Write` into a body channel. A failure after the headers were sent
/// is sent as a body error, which aborts the connection: the client sees
/// a short body, never a wrong complete one.
struct ChanWriter(mpsc::Sender<io::Result<Bytes>>);

impl Write for ChanWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0
            .blocking_send(Ok(Bytes::copy_from_slice(buf)))
            .map_err(|_| io::Error::from(io::ErrorKind::BrokenPipe))?;
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl ChanWriter {
    fn fail(self, e: impl std::fmt::Display) {
        let _ = self.0.blocking_send(Err(io::Error::other(e.to_string())));
    }
}

/// A single byte range `bytes=a-b`, `bytes=a-` or `bytes=-n` of a file of
/// `size` bytes: `None` to serve the whole file (no or unusable `Range`),
/// `Some(Err(()))` if unsatisfiable, else `(start, len)`.
fn parse_range(value: &str, size: u64) -> Option<Result<(u64, u64), ()>> {
    let spec = value.trim().strip_prefix("bytes=")?;
    if spec.contains(',') {
        return None;
    }
    let (a, b) = spec.split_once('-')?;
    let (a, b) = (a.trim(), b.trim());
    let num = |s: &str| -> Option<u64> {
        (!s.is_empty() && s.bytes().all(|c| c.is_ascii_digit()))
            .then(|| s.parse().ok())
            .flatten()
    };
    if a.is_empty() {
        let n = num(b)?;
        if n == 0 || size == 0 {
            return Some(Err(()));
        }
        let n = n.min(size);
        return Some(Ok((size - n, n)));
    }
    let start = num(a)?;
    let end = if b.is_empty() {
        size.saturating_sub(1)
    } else {
        let e = num(b)?;
        if e < start {
            return None;
        }
        e.min(size.saturating_sub(1))
    };
    if start >= size {
        return Some(Err(()));
    }
    Some(Ok((start, end - start + 1)))
}

async fn serve(server: &Arc<Server>, req: Request<Incoming>, path: String) -> Response<Body> {
    let head = req.method() == Method::HEAD;
    if path.starts_with(DELTA_PACK_PREFIX) {
        return match server.deltas.pack(&path) {
            Some((pack, guard)) => serve_pack(req, pack, head, Some(guard)).await,
            None => status(StatusCode::NOT_FOUND, "not found"),
        };
    }
    if path.starts_with(LOCAL_PACK_PREFIX) {
        let s = Arc::clone(server);
        return match tokio::task::spawn_blocking(move || s.source.path_pack(&path)).await {
            Ok(Ok(Some(pack))) => serve_pack(req, pack, head, None).await,
            Ok(Ok(None)) => status(StatusCode::NOT_FOUND, "not found"),
            Ok(Err(e)) => internal(e),
            Err(e) => internal(e),
        };
    }
    let s = Arc::clone(server);
    let item = match tokio::task::spawn_blocking(move || s.source.get(&path)).await {
        Ok(Ok(i)) => i,
        Ok(Err(e)) => return internal(e),
        Err(e) => return internal(e),
    };
    let Some(item) = item else {
        return status(StatusCode::NOT_FOUND, "not found");
    };
    match item {
        Item::Bytes {
            data,
            content_type,
            cache_control,
        } => {
            let len = data.len();
            let mut r = Response::new(if head { empty() } else { full(data) });
            let h = r.headers_mut();
            h.insert(header::CONTENT_TYPE, HeaderValue::from_static(content_type));
            h.insert(header::CONTENT_LENGTH, HeaderValue::from(len));
            if let Some(cc) = cache_control {
                h.insert(header::CACHE_CONTROL, HeaderValue::from_static(cc));
            }
            r
        }
        // Not under `PackScope::PerPath` (handled above).
        Item::Pack { .. } => status(StatusCode::NOT_FOUND, "not found"),
        Item::Nar { path, size } => {
            let mut r = if head {
                Response::new(empty())
            } else {
                let (w, body) = channel_body();
                let s = Arc::clone(server);
                tokio::task::spawn_blocking(move || {
                    let bw = io::BufWriter::with_capacity(CHUNK, w);
                    match s.source.write_nar(&path, bw) {
                        Ok(bw) => {
                            if let Err(e) = bw.into_inner().map(drop) {
                                tracing::debug!("cache endpoint: NAR of '{path}': {e}");
                            }
                        }
                        Err(e) => {
                            tracing::warn!("cache endpoint: rendering the NAR of '{path}': {e}");
                        }
                    }
                });
                Response::new(body)
            };
            let h = r.headers_mut();
            h.insert(
                header::CONTENT_TYPE,
                HeaderValue::from_static("application/x-nix-nar"),
            );
            h.insert(header::CONTENT_LENGTH, HeaderValue::from(size));
            r
        }
    }
}

/// A range of a pack URL: only whole records of its path
/// ([`PathPack::covers`]), with the bytes between them zeroed. `guard`
/// (a delta pack's) is held until the last byte is sent.
async fn serve_pack(
    req: Request<Incoming>,
    pack: PathPack,
    head: bool,
    guard: Option<Serving>,
) -> Response<Body> {
    let file = &pack.file;
    let size = match std::fs::metadata(file) {
        Ok(m) => m.len(),
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            return status(StatusCode::NOT_FOUND, "not found");
        }
        Err(e) => return internal(e),
    };
    let range = req
        .headers()
        .get(header::RANGE)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| parse_range(v, size));
    // `covers` also refuses a range clipped at the end of the file.
    let (start, len) = match range {
        Some(Ok((start, len))) if pack.covers(start, len).is_some() => (start, len),
        _ => {
            return status(
                StatusCode::NOT_FOUND,
                "no records of this path in that range",
            );
        }
    };
    let code = StatusCode::PARTIAL_CONTENT;
    let body = if head {
        empty()
    } else {
        let (mut w, body) = channel_body();
        let file: PathBuf = file.to_owned();
        tokio::task::spawn_blocking(move || {
            let _guard = guard;
            let r = (|| -> io::Result<()> {
                let mut f = std::fs::File::open(&file)?;
                f.seek(io::SeekFrom::Start(start))?;
                let mut f = f.take(len);
                let mut buf = vec![0u8; CHUNK];
                let mut sent = 0u64;
                loop {
                    let n = f.read(&mut buf)?;
                    if n == 0 {
                        break;
                    }
                    pack.redact(start + sent, &mut buf[..n]);
                    w.write_all(&buf[..n])?;
                    sent += n as u64;
                }
                if sent != len {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        format!("'{}' shrank while being served", file.display()),
                    ));
                }
                Ok(())
            })();
            if let Err(e) = r {
                tracing::debug!("cache endpoint: serving '{}': {e}", file.display());
                w.fail(e);
            }
        });
        body
    };
    let mut r = Response::new(body);
    *r.status_mut() = code;
    let h = r.headers_mut();
    h.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/octet-stream"),
    );
    h.insert(header::ACCEPT_RANGES, HeaderValue::from_static("bytes"));
    h.insert(header::CONTENT_LENGTH, HeaderValue::from(len));
    if let Ok(v) = HeaderValue::from_str(&format!(
        "bytes {start}-{}/{size}",
        start + len.saturating_sub(1)
    )) {
        h.insert(header::CONTENT_RANGE, v);
    }
    r
}

/// Constant-time comparison (the token is a secret).
fn same_secret(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

fn authorized(server: &Server, req: &Request<Incoming>) -> Result<(), Response<Body>> {
    let Some(token) = &server.push_token else {
        return Err(status(
            StatusCode::FORBIDDEN,
            "push is not enabled on this cache (cas-serve-push-token-file)",
        ));
    };
    let given = req
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .map(str::trim);
    match given {
        Some(g) if same_secret(g.as_bytes(), token.as_bytes()) => Ok(()),
        _ => {
            let mut r = status(StatusCode::UNAUTHORIZED, "a valid push token is required");
            r.headers_mut()
                .insert(header::WWW_AUTHENTICATE, HeaderValue::from_static("Bearer"));
            Err(r)
        }
    }
}

async fn read_body(req: Request<Incoming>, max: usize) -> Result<Bytes, Response<Body>> {
    match Limited::new(req.into_body(), max).collect().await {
        Ok(b) => Ok(b.to_bytes()),
        Err(e) => {
            if e.downcast_ref::<http_body_util::LengthLimitError>()
                .is_some()
            {
                Err(status(
                    StatusCode::PAYLOAD_TOO_LARGE,
                    "request body too large",
                ))
            } else {
                Err(status(
                    StatusCode::BAD_REQUEST,
                    &format!("reading body: {e}"),
                ))
            }
        }
    }
}

/// Runs `f` on a blocking thread; its `Err` is the response.
async fn blocking(
    f: impl FnOnce() -> Result<Response<Body>, Response<Body>> + Send + 'static,
) -> Response<Body> {
    match tokio::task::spawn_blocking(f).await {
        Ok(Ok(r) | Err(r)) => r,
        Err(e) => internal(e),
    }
}

async fn push(server: &Arc<Server>, req: Request<Incoming>, route: &str) -> Response<Body> {
    if let Err(r) = authorized(server, &req) {
        return r;
    }
    let method = req.method().clone();
    match (method, route) {
        (Method::POST, "missing") => {
            let body = match read_body(req, MAX_MISSING_BODY).await {
                Ok(b) => b,
                Err(r) => return r,
            };
            let s = Arc::clone(server);
            blocking(move || missing(&s, &body)).await
        }
        (Method::PUT, "pack") => {
            let body = match read_body(req, MAX_PACK_BODY).await {
                Ok(b) => b,
                Err(r) => return r,
            };
            let s = Arc::clone(server);
            blocking(move || ingest_pack(&s, &body)).await
        }
        (Method::PUT, "delta-pack") => {
            let body = match read_body(req, MAX_PACK_BODY).await {
                Ok(b) => b,
                Err(r) => return r,
            };
            let s = Arc::clone(server);
            blocking(move || match s.deltas.ingest(&body) {
                Ok(url) => Ok(status(StatusCode::OK, &url)),
                Err(e) => Err(bad_request(format!("bad delta pack: {e}"))),
            })
            .await
        }
        (Method::PUT, r) if r.starts_with("path/") => {
            let hp = r.trim_start_matches("path/").to_owned();
            let body = match read_body(req, MAX_MANIFEST_BODY).await {
                Ok(b) => b,
                Err(r) => return r,
            };
            let s = Arc::clone(server);
            blocking(move || commit_path(&s, &hp, &body)).await
        }
        (_, "missing" | "pack" | "delta-pack") => {
            status(StatusCode::METHOD_NOT_ALLOWED, "method not allowed")
        }
        (_, r) if r.starts_with("path/") => {
            status(StatusCode::METHOD_NOT_ALLOWED, "method not allowed")
        }
        _ => status(StatusCode::NOT_FOUND, "not found"),
    }
}

fn bad_request(msg: impl std::fmt::Display) -> Response<Body> {
    status(StatusCode::BAD_REQUEST, &msg.to_string())
}

/// `POST cas/v1/push/missing`: the asked `(kind, digest)` keys the store
/// lacks (committed or pending objects count as present).
fn missing(server: &Server, body: &[u8]) -> Result<Response<Body>, Response<Body>> {
    let (keys, rest) = body.as_chunks::<33>();
    if !rest.is_empty() {
        return Err(bad_request("the body is not a list of (kind, digest) keys"));
    }
    let objects = server.daemon.store.objects();
    let mut out = Vec::new();
    for k in keys {
        let kind = ObjectKind::from_u8(k[0])
            .ok_or_else(|| bad_request(format!("unknown object kind {}", k[0])))?;
        let mut d = [0u8; 32];
        d.copy_from_slice(&k[1..]);
        if !objects
            .contains(Digest::from_bytes(d), kind)
            .map_err(internal)?
        {
            out.extend_from_slice(k);
        }
    }
    let mut r = Response::new(full(out));
    r.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/octet-stream"),
    );
    Ok(r)
}

/// `PUT cas/v1/push/pack`: every record of a published pack is verified
/// and appended; the objects stay pending until a pushed path commits
/// them (or the daemon exits, concern log).
fn ingest_pack(server: &Server, body: &[u8]) -> Result<Response<Body>, Response<Body>> {
    let records = PackRecords::published(body)
        .map_err(|e| bad_request(format!("bad pack: {e}")))?
        .map(|r| r.map(|r| r.bytes))
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| bad_request(format!("bad pack: {e}")))?;
    let raw: Vec<RawRecord<'_>> = records.into_iter().map(RawRecord).collect();
    server
        .daemon
        .store
        .objects()
        .ingest_records(&raw)
        .map_err(|e| bad_request(format!("bad pack: {e}")))?;
    Ok(status(StatusCode::OK, ""))
}

/// `PUT cas/v1/push/path/<hashpart>`: commits a path from a manifest with
/// an empty layout whose objects were pushed (or are present).
fn commit_path(server: &Server, hp: &str, body: &[u8]) -> Result<Response<Body>, Response<Body>> {
    let d = &server.daemon;
    let m = PathManifest::decode(body).map_err(|e| bad_request(format!("bad manifest: {e}")))?;
    let st = &m.statement;
    if st.hash_part().map_err(bad_request)? != hp {
        return Err(bad_request(format!(
            "the manifest is for '{}', not for hash part '{hp}'",
            st.store_path
        )));
    }
    if !m.layout.is_empty() {
        return Err(bad_request("a pushed manifest must have an empty layout"));
    }
    let s = &d.settings;
    let policy = TrustPolicy {
        require_sigs: s.require_sigs,
        keys: PublicKeys::from_settings(&s.trusted_public_keys, &s.secret_key_files),
    };
    let assessed = trust::assess(d.store_dir(), &policy, false, &m).map_err(|e| match e {
        ekabuild_subst::CasError::Untrusted(_) | ekabuild_subst::CasError::CaNotVerifiable(_) => {
            status(StatusCode::FORBIDDEN, &e.to_string())
        }
        e => bad_request(e),
    })?;
    let roots = Arc::new(d.temp_roots.session("cas-push"));
    let session = crate::subst::push_session(d, roots);
    let shown = d.print(&assessed.path.info.path);
    let Some(mut adopt) = session.begin_adopt(&assessed.path).map_err(internal)? else {
        // Already valid.
        return Ok(status(StatusCode::OK, ""));
    };
    let rendered = adopt.prepare().map_err(|e| {
        status(
            StatusCode::CONFLICT,
            &format!("cannot stage '{shown}': {e}"),
        )
    })?;
    let info = &assessed.path.info.info;
    if rendered.nar_hash != info.nar_hash || rendered.nar_size != info.nar_size {
        return Err(status(
            StatusCode::CONFLICT,
            &format!("the objects of '{shown}' do not render to its narHash"),
        ));
    }
    adopt
        .commit(&VerifiedTree {
            nar_hash: rendered.nar_hash,
            nar_size: rendered.nar_size,
            ca_verified: assessed.ca_verified,
        })
        .map_err(|e| status(StatusCode::CONFLICT, &format!("cannot add '{shown}': {e}")))?;
    tracing::info!("cache endpoint: '{shown}' was pushed");
    Ok(status(StatusCode::OK, ""))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ranges() {
        assert_eq!(parse_range("bytes=0-9", 100), Some(Ok((0, 10))));
        assert_eq!(parse_range("bytes=90-", 100), Some(Ok((90, 10))));
        assert_eq!(parse_range("bytes=90-200", 100), Some(Ok((90, 10))));
        assert_eq!(parse_range("bytes=-10", 100), Some(Ok((90, 10))));
        assert_eq!(parse_range("bytes=-200", 100), Some(Ok((0, 100))));
        assert_eq!(parse_range("bytes=100-", 100), Some(Err(())));
        assert_eq!(parse_range("bytes=-0", 100), Some(Err(())));
        assert_eq!(parse_range("bytes=0-1,5-6", 100), None);
        assert_eq!(parse_range("bytes=5-1", 100), None);
        assert_eq!(parse_range("items=0-1", 100), None);
        assert_eq!(parse_range("bytes=x-1", 100), None);
    }

    #[test]
    fn secrets() {
        assert!(same_secret(b"abc", b"abc"));
        assert!(!same_secret(b"abc", b"abd"));
        assert!(!same_secret(b"abc", b"abcd"));
    }
}
