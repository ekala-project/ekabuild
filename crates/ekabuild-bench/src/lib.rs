//! A static HTTP server for binary caches that **counts what it sends**:
//! the measuring instrument of the update-delta benchmark
//! (`conformance/bench/update-delta/`, `docs/m4-design.md` §1 and WP7).
//!
//! It serves one directory (a `file://` cache: stock narinfos and NARs,
//! and the ekacas cache v1 layout of §2.4) with `GET`/`HEAD` and a single
//! `bytes=` `Range` per request (`206` with an exact `Content-Range`, as S3
//! does), and counts requests and response **body bytes actually handed
//! to the connection** per class of path ([`Class`]). Two control routes:
//!
//! - `GET /_stats`: the counters as JSON;
//! - `POST /_reset`: zero them (returns the counters before the reset).
//!
//! HTTP/1.1, no TLS, no compression: what a static host or CDN would send.

use std::convert::Infallible;
use std::io::{self, Read, Seek};
use std::net::SocketAddr;
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use bytes::Bytes;
use http_body_util::{BodyExt as _, Full, StreamBody, combinators::BoxBody};
use hyper::body::{Frame, Incoming};
use hyper::header::{self, HeaderValue};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Method, Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use tokio::net::TcpListener;
use tokio::sync::mpsc;

type Body = BoxBody<Bytes, io::Error>;

/// Read size for file bodies.
const CHUNK: usize = 256 << 10;

/// What a request was for, by path (`docs/m4-design.md` §2.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Class {
    /// `nix-cache-info` and `cas/v1/config.json`.
    Info,
    /// `<hashpart>.narinfo`.
    Narinfo,
    /// `cas/v1/m/<hashpart>.ekm`, and `ekm.v2` under `cas/v1/m2/` (M7c).
    Manifest,
    /// `cas/v1/r/<hashpart>.ekc`.
    Listing,
    /// `cas/v1/p/…` (and an ekabuildd's `cas/v1/local/…`).
    Pack,
    /// `nar/…`.
    Nar,
    /// Anything else.
    Other,
}

impl Class {
    pub const ALL: [Class; 7] = [
        Class::Info,
        Class::Narinfo,
        Class::Manifest,
        Class::Listing,
        Class::Pack,
        Class::Nar,
        Class::Other,
    ];

    pub fn of(path: &str) -> Self {
        if path == "nix-cache-info" || path == "cas/v1/config.json" {
            Class::Info
        } else if path.ends_with(".narinfo") && !path.contains('/') {
            Class::Narinfo
        } else if path.starts_with("cas/v1/m/") || path.starts_with("cas/v1/m2/") {
            Class::Manifest
        } else if path.starts_with("cas/v1/r/") {
            Class::Listing
        } else if path.starts_with("cas/v1/p/") || path.starts_with("cas/v1/local/") {
            Class::Pack
        } else if path.starts_with("nar/") {
            Class::Nar
        } else {
            Class::Other
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Class::Info => "info",
            Class::Narinfo => "narinfo",
            Class::Manifest => "manifest",
            Class::Listing => "listing",
            Class::Pack => "pack",
            Class::Nar => "nar",
            Class::Other => "other",
        }
    }

    fn index(self) -> usize {
        self as usize
    }
}

/// Counters of one class.
#[derive(Debug, Default)]
struct Counter {
    /// Requests answered (any status).
    requests: AtomicU64,
    /// Of which `404`.
    not_found: AtomicU64,
    /// Of which `206`.
    ranges: AtomicU64,
    /// Body bytes handed to the connection.
    bytes: AtomicU64,
}

/// The counters of a server.
#[derive(Debug, Default)]
pub struct Stats {
    by_class: [Counter; 7],
}

impl Stats {
    fn get(&self, c: Class) -> &Counter {
        &self.by_class[c.index()]
    }

    /// The counters as JSON: `{"<class>": {"requests", "not_found",
    /// "ranges", "bytes"}, …, "total": {…}}`.
    pub fn to_json(&self) -> serde_json::Value {
        let mut m = serde_json::Map::new();
        let mut total = [0u64; 4];
        for c in Class::ALL {
            let k = self.get(c);
            let v = [
                k.requests.load(Ordering::Relaxed),
                k.not_found.load(Ordering::Relaxed),
                k.ranges.load(Ordering::Relaxed),
                k.bytes.load(Ordering::Relaxed),
            ];
            for (t, x) in total.iter_mut().zip(v) {
                *t += x;
            }
            m.insert(c.name().to_owned(), counter_json(v));
        }
        m.insert("total".to_owned(), counter_json(total));
        serde_json::Value::Object(m)
    }

    /// Zero every counter.
    pub fn reset(&self) {
        for k in &self.by_class {
            k.requests.store(0, Ordering::Relaxed);
            k.not_found.store(0, Ordering::Relaxed);
            k.ranges.store(0, Ordering::Relaxed);
            k.bytes.store(0, Ordering::Relaxed);
        }
    }

    /// Body bytes sent for `c` so far.
    pub fn bytes(&self, c: Class) -> u64 {
        self.get(c).bytes.load(Ordering::Relaxed)
    }

    /// Requests answered for `c` so far.
    pub fn requests(&self, c: Class) -> u64 {
        self.get(c).requests.load(Ordering::Relaxed)
    }
}

fn counter_json(v: [u64; 4]) -> serde_json::Value {
    serde_json::json!({
        "requests": v[0],
        "not_found": v[1],
        "ranges": v[2],
        "bytes": v[3],
    })
}

/// A running server.
#[derive(Debug)]
pub struct Server {
    root: PathBuf,
    pub stats: Arc<Stats>,
}

impl Server {
    pub fn new(root: PathBuf) -> Arc<Self> {
        Arc::new(Self {
            root,
            stats: Arc::new(Stats::default()),
        })
    }

    /// Accept connections on `listener` forever.
    pub async fn run(self: Arc<Self>, listener: TcpListener) {
        loop {
            let Ok((stream, _peer)) = listener.accept().await else {
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                continue;
            };
            let server = Arc::clone(&self);
            tokio::spawn(async move {
                let svc = service_fn(move |req| {
                    let server = Arc::clone(&server);
                    async move { Ok::<_, Infallible>(server.handle(req).await) }
                });
                let _ = http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), svc)
                    .await;
            });
        }
    }

    async fn handle(&self, req: Request<Incoming>) -> Response<Body> {
        let path = req.uri().path().trim_start_matches('/').to_owned();
        match (req.method(), path.as_str()) {
            (&Method::GET, "_stats") => return json(&self.stats.to_json()),
            (&Method::POST, "_reset") => {
                let before = self.stats.to_json();
                self.stats.reset();
                return json(&before);
            }
            (&Method::GET | &Method::HEAD, _) => {}
            _ => return status(StatusCode::METHOD_NOT_ALLOWED),
        }
        let class = Class::of(&path);
        let counter = self.stats.get(class);
        counter.requests.fetch_add(1, Ordering::Relaxed);
        let Some(file) = safe_join(&self.root, &path) else {
            counter.not_found.fetch_add(1, Ordering::Relaxed);
            return status(StatusCode::NOT_FOUND);
        };
        let size = match std::fs::metadata(&file) {
            Ok(m) if m.is_file() => m.len(),
            _ => {
                counter.not_found.fetch_add(1, Ordering::Relaxed);
                return status(StatusCode::NOT_FOUND);
            }
        };
        let head = req.method() == Method::HEAD;
        let range = req
            .headers()
            .get(header::RANGE)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| parse_range(v, size));
        let (code, start, len) = match range {
            None => (StatusCode::OK, 0, size),
            Some(Ok((s, l))) => (StatusCode::PARTIAL_CONTENT, s, l),
            Some(Err(())) => {
                let mut r = status(StatusCode::RANGE_NOT_SATISFIABLE);
                if let Ok(v) = HeaderValue::from_str(&format!("bytes */{size}")) {
                    r.headers_mut().insert(header::CONTENT_RANGE, v);
                }
                return r;
            }
        };
        if code == StatusCode::PARTIAL_CONTENT {
            counter.ranges.fetch_add(1, Ordering::Relaxed);
        }
        let body = if head {
            empty()
        } else {
            file_body(file, start, len, Arc::clone(&self.stats), class)
        };
        let mut r = Response::new(body);
        *r.status_mut() = code;
        let h = r.headers_mut();
        h.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static(match class {
                Class::Narinfo => "text/x-nix-narinfo",
                Class::Info => "text/plain",
                _ => "application/octet-stream",
            }),
        );
        h.insert(header::ACCEPT_RANGES, HeaderValue::from_static("bytes"));
        h.insert(header::CONTENT_LENGTH, HeaderValue::from(len));
        if code == StatusCode::PARTIAL_CONTENT
            && let Ok(v) = HeaderValue::from_str(&format!(
                "bytes {start}-{}/{size}",
                start + len.saturating_sub(1)
            ))
        {
            h.insert(header::CONTENT_RANGE, v);
        }
        r
    }
}

/// `root/path` if `path` is a plain relative path (no `..`, no absolute
/// components).
fn safe_join(root: &Path, path: &str) -> Option<PathBuf> {
    let rel = Path::new(path);
    if path.is_empty() || !rel.components().all(|c| matches!(c, Component::Normal(_))) {
        return None;
    }
    Some(root.join(rel))
}

fn empty() -> Body {
    Full::new(Bytes::new()).map_err(|n| match n {}).boxed()
}

fn status(code: StatusCode) -> Response<Body> {
    let mut r = Response::new(empty());
    *r.status_mut() = code;
    r
}

fn json(v: &serde_json::Value) -> Response<Body> {
    let mut r = Response::new(
        Full::new(Bytes::from(v.to_string()))
            .map_err(|n| match n {})
            .boxed(),
    );
    r.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    r
}

/// `len` bytes of `file` from `start`, counted into `stats` as each piece
/// is handed to the connection.
fn file_body(file: PathBuf, start: u64, len: u64, stats: Arc<Stats>, class: Class) -> Body {
    let (tx, rx) = mpsc::channel::<io::Result<Bytes>>(4);
    tokio::task::spawn_blocking(move || {
        let r = (|| -> io::Result<()> {
            let mut f = std::fs::File::open(&file)?;
            f.seek(io::SeekFrom::Start(start))?;
            let mut f = f.take(len);
            let mut left = len;
            while left > 0 {
                let mut buf = vec![0u8; CHUNK.min(usize::try_from(left).unwrap_or(CHUNK))];
                let n = f.read(&mut buf)?;
                if n == 0 {
                    return Err(io::Error::from(io::ErrorKind::UnexpectedEof));
                }
                buf.truncate(n);
                if tx.blocking_send(Ok(Bytes::from(buf))).is_err() {
                    return Ok(());
                }
                left -= n as u64;
            }
            Ok(())
        })();
        if let Err(e) = r {
            let _ = tx.blocking_send(Err(e));
        }
    });
    let stream = futures::stream::unfold((rx, stats), move |(mut rx, stats)| async move {
        let item = rx.recv().await?;
        if let Ok(b) = &item {
            stats
                .get(class)
                .bytes
                .fetch_add(b.len() as u64, Ordering::Relaxed);
        }
        Some((item.map(Frame::data), (rx, stats)))
    });
    StreamBody::new(stream).boxed()
}

/// A single byte range `bytes=a-b`, `bytes=a-` or `bytes=-n` of a file of
/// `size` bytes: `None` to serve the whole file (no, multiple or unusable
/// ranges), `Some(Err(()))` if unsatisfiable, else `(start, len)`.
pub fn parse_range(value: &str, size: u64) -> Option<Result<(u64, u64), ()>> {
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

/// Bind `listen` and serve `root` in the background; returns the bound
/// address and the server.
pub async fn spawn(root: PathBuf, listen: &str) -> io::Result<(SocketAddr, Arc<Server>)> {
    let listener = TcpListener::bind(listen).await?;
    let addr = listener.local_addr()?;
    let server = Server::new(root);
    tokio::spawn(Arc::clone(&server).run(listener));
    Ok((addr, server))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classes() {
        assert_eq!(Class::of("nix-cache-info"), Class::Info);
        assert_eq!(Class::of("cas/v1/config.json"), Class::Info);
        assert_eq!(Class::of("abc.narinfo"), Class::Narinfo);
        assert_eq!(Class::of("cas/v1/m/abc.ekm"), Class::Manifest);
        assert_eq!(Class::of("cas/v1/m2/abc-def.ekm"), Class::Manifest);
        assert_eq!(Class::of("cas/v1/r/abc.ekc"), Class::Listing);
        assert_eq!(Class::of("cas/v1/p/abc.ekbp"), Class::Pack);
        assert_eq!(Class::of("nar/abc.nar.zst"), Class::Nar);
        assert_eq!(Class::of("x/y.narinfo"), Class::Other);
    }

    #[test]
    fn ranges() {
        assert_eq!(parse_range("bytes=0-9", 100), Some(Ok((0, 10))));
        assert_eq!(parse_range("bytes=90-", 100), Some(Ok((90, 10))));
        assert_eq!(parse_range("bytes=-5", 100), Some(Ok((95, 5))));
        assert_eq!(parse_range("bytes=95-200", 100), Some(Ok((95, 5))));
        assert_eq!(parse_range("bytes=100-", 100), Some(Err(())));
        assert_eq!(parse_range("bytes=0-1,4-5", 100), None);
        assert_eq!(parse_range("items=0-1", 100), None);
    }

    #[test]
    fn no_escape() {
        let root = Path::new("/srv");
        assert!(safe_join(root, "../etc/passwd").is_none());
        assert!(safe_join(root, "a/../../b").is_none());
        assert!(safe_join(root, "").is_none());
        assert_eq!(safe_join(root, "nar/x"), Some(PathBuf::from("/srv/nar/x")));
    }
}
