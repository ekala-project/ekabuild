//! End-to-end HTTP substitution against a tiny in-test server (tokio
//! `TcpListener`, hand-written HTTP/1.1 responses, one request per
//! connection).

#![allow(clippy::unwrap_used)]

mod common;

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use common::*;
use ekabuild_subst::transfer::TransferErrorKind;
use ekabuild_subst::{Compression, SubstError, SubstituteOutcome, Substituter};
use parking_lot::Mutex;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

/// How the server answers a request.
#[derive(Clone)]
enum Reply {
    Status(u16),
    Ok(Vec<u8>),
    /// 200 with extra headers.
    OkWith(Vec<(&'static str, String)>, Vec<u8>),
    /// 206 with extra headers.
    Partial(Vec<(&'static str, String)>, Vec<u8>),
    /// Send headers and `sent` bytes of `body`, then go silent.
    Stall {
        body: Vec<u8>,
        sent: usize,
    },
    /// Send headers and `sent` bytes of `body`, then close the connection.
    Cut {
        body: Vec<u8>,
        sent: usize,
    },
}

struct Req {
    headers: HashMap<String, String>,
}

type Handler = Arc<dyn Fn(&Req, usize) -> Reply + Send + Sync>;

/// A route table: path -> handler(request, how many times this path was
/// requested before).
#[derive(Clone, Default)]
struct Server {
    routes: Arc<Mutex<HashMap<String, Handler>>>,
    hits: Arc<Mutex<HashMap<String, usize>>>,
}

impl Server {
    fn route(&self, path: &str, h: impl Fn(&Req, usize) -> Reply + Send + Sync + 'static) {
        self.routes.lock().insert(path.to_owned(), Arc::new(h));
    }

    fn file(&self, path: &str, body: Vec<u8>) {
        self.route(path, move |_, _| Reply::Ok(body.clone()));
    }

    fn hits(&self, path: &str) -> usize {
        self.hits.lock().get(path).copied().unwrap_or(0)
    }

    async fn start(&self) -> SocketAddr {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        let this = self.clone();
        tokio::spawn(async move {
            loop {
                let Ok((s, _)) = l.accept().await else { return };
                let this = this.clone();
                tokio::spawn(async move { this.handle(s).await });
            }
        });
        addr
    }

    async fn handle(&self, mut s: TcpStream) {
        let mut buf = Vec::new();
        let mut tmp = [0u8; 4096];
        while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
            match s.read(&mut tmp).await {
                Ok(0) | Err(_) => return,
                Ok(n) => buf.extend_from_slice(&tmp[..n]),
            }
        }
        let text = String::from_utf8_lossy(&buf).into_owned();
        let mut lines = text.split("\r\n");
        let path = lines
            .next()
            .and_then(|l| l.split(' ').nth(1))
            .unwrap_or("/")
            .to_owned();
        let headers = lines
            .filter_map(|l| l.split_once(':'))
            .map(|(k, v)| (k.trim().to_ascii_lowercase(), v.trim().to_owned()))
            .collect();
        let req = Req { headers };
        let n = {
            let mut h = self.hits.lock();
            let e = h.entry(path.clone()).or_default();
            *e += 1;
            *e - 1
        };
        let handler = self.routes.lock().get(&path).cloned();
        let reply = handler.map_or(Reply::Status(404), |h| h(&req, n));
        let head = |status: &str, len: usize, extra: &[(&str, String)]| {
            let mut h =
                format!("HTTP/1.1 {status}\r\nContent-Length: {len}\r\nConnection: close\r\n");
            for (k, v) in extra {
                h.push_str(&format!("{k}: {v}\r\n"));
            }
            h.push_str("\r\n");
            h.into_bytes()
        };
        let mut out;
        match reply {
            Reply::Status(code) => {
                out = head(&format!("{code} X"), 0, &[]);
            }
            Reply::Ok(body) => {
                out = head("200 OK", body.len(), &[]);
                out.extend(body);
            }
            Reply::OkWith(extra, body) => {
                out = head("200 OK", body.len(), &extra);
                out.extend(body);
            }
            Reply::Partial(extra, body) => {
                out = head("206 Partial Content", body.len(), &extra);
                out.extend(body);
            }
            Reply::Stall { body, sent } => {
                out = head("200 OK", body.len(), &[]);
                out.extend_from_slice(&body[..sent]);
                let _ = s.write_all(&out).await;
                tokio::time::sleep(Duration::from_secs(30)).await;
                return;
            }
            Reply::Cut { body, sent } => {
                out = head("200 OK", body.len(), &[("Accept-Ranges", "bytes".into())]);
                out.extend_from_slice(&body[..sent]);
            }
        }
        let _ = s.write_all(&out).await;
        let _ = s.shutdown().await;
    }
}

const INFO: &str = "StoreDir: /nix/store\nWantMassQuery: 1\nPriority: 40\n";

/// Publish `e` on `srv`; returns the narinfo and NAR file bytes.
fn publish(srv: &Server, e: &Entry) -> (ekabuild_subst::NarInfo, Vec<u8>) {
    let (ni, file) = render(e);
    srv.file(
        &format!("/{}.narinfo", ni.path.hash_part()),
        ni.to_string(&dir()).into_bytes(),
    );
    (ni, file)
}

fn uri(addr: SocketAddr) -> String {
    format!("http://{addr}")
}

fn big_nar(tag: &str) -> Vec<u8> {
    let mut data = Vec::new();
    let mut x: u64 = tag.len() as u64;
    while data.len() < 600_000 {
        x = x
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        data.extend_from_slice(&x.to_le_bytes());
    }
    nar_dir(&[("data", &data), ("tag", tag.as_bytes())])
}

#[tokio::test(flavor = "multi_thread")]
async fn basic_404_and_retry() {
    let srv = Server::default();
    srv.file("/nix-cache-info", INFO.into());
    let p = path(1, "retry");
    let nar = big_nar("retry");
    let (ni, file) = publish(&srv, &Entry::new(info_for(&p, &nar, &[]), nar.clone()));
    // The NAR fails twice with 500/503, then works (attempts = 3).
    srv.route(&format!("/{}", ni.url), move |_, n| match n {
        0 => Reply::Status(500),
        1 => Reply::Status(503),
        _ => Reply::Ok(file.clone()),
    });
    let addr = srv.start().await;
    let sub = Substituter::new(&config(vec![uri(addr)])).unwrap();
    let sink = MemSink::default();

    // 404 narinfo -> absent.
    let missing = path(2, "missing");
    assert!(
        sub.query_path_infos([missing.clone()])
            .await
            .unwrap()
            .is_empty()
    );
    assert_eq!(srv.hits(&format!("/{}.narinfo", missing.hash_part())), 1);
    // Cached negatively: no second request.
    assert!(
        sub.query_path_infos([missing.clone()])
            .await
            .unwrap()
            .is_empty()
    );
    assert_eq!(srv.hits(&format!("/{}.narinfo", missing.hash_part())), 1);
    let err = sub.substitute(&missing, sink.arc()).await.unwrap_err();
    assert!(err.is_no_substituters());

    let out = sub.substitute(&p, sink.arc()).await.unwrap();
    assert!(matches!(out, SubstituteOutcome::Substituted(_)));
    assert_eq!(sink.0.lock().valid[&p].1, nar);
    assert_eq!(srv.hits(&format!("/{}", ni.url)), 3);
    assert_eq!(srv.hits("/nix-cache-info"), 1);
}

/// Concerns 26/95: with the persistent layer, a second process (a fresh
/// substituter on the same file, as a `--stdio` session) asks the cache
/// for neither `nix-cache-info` nor narinfos it already knows.
#[tokio::test(flavor = "multi_thread")]
async fn narinfo_disk_cache_spans_processes() {
    let srv = Server::default();
    srv.file("/nix-cache-info", INFO.into());
    let p = path(1, "disk");
    let nar = big_nar("disk");
    let (ni, _) = publish(&srv, &Entry::new(info_for(&p, &nar, &[]), nar));
    let missing = path(2, "missing");
    let addr = srv.start().await;
    let t = tempfile::tempdir().unwrap();
    let file = t.path().join("narinfo-cache-v1.sqlite");
    let session = || {
        let cfg = config(vec![uri(addr)]);
        let shared = ekabuild_subst::SubstShared::new(&cfg).unwrap();
        shared.attach_narinfo_disk_cache(&file).unwrap();
        Substituter::new_shared(&cfg, &shared)
    };
    for _ in 0..2 {
        let sub = session();
        let infos = sub
            .query_path_infos([p.clone(), missing.clone()])
            .await
            .unwrap();
        assert_eq!(infos.len(), 1);
        assert_eq!(infos[&p].nar_size, ni.nar_size);
        assert_eq!(sub.caches()[0].priority(), 40);
    }
    assert_eq!(srv.hits("/nix-cache-info"), 1);
    assert_eq!(srv.hits(&format!("/{}.narinfo", p.hash_part())), 1);
    assert_eq!(srv.hits(&format!("/{}.narinfo", missing.hash_part())), 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn retries_are_bounded() {
    let srv = Server::default();
    srv.file("/nix-cache-info", INFO.into());
    let p = path(1, "always-500");
    let nar = nar_file(b"x");
    let (ni, _) = publish(&srv, &Entry::new(info_for(&p, &nar, &[]), nar));
    srv.route(&format!("/{}", ni.url), |_, _| Reply::Status(500));
    // 401 on a narinfo is not "missing".
    let q = path(2, "auth");
    srv.route(&format!("/{}.narinfo", q.hash_part()), |_, _| {
        Reply::Status(401)
    });
    // 403 is (S3 says that for missing keys).
    let r = path(3, "forbidden");
    srv.route(&format!("/{}.narinfo", r.hash_part()), |_, _| {
        Reply::Status(403)
    });
    let addr = srv.start().await;
    let sub = Substituter::new(&config(vec![uri(addr)])).unwrap();

    let err = sub
        .substitute(&p, MemSink::default().arc())
        .await
        .unwrap_err();
    assert!(
        matches!(err.inner(), SubstError::SubstitutersFailed(_)),
        "{err}"
    );
    assert_eq!(srv.hits(&format!("/{}", ni.url)), 3);

    let err = sub.query_path_infos([q.clone()]).await.unwrap_err();
    match err {
        SubstError::Transfer(e) => {
            assert_eq!(e.kind, TransferErrorKind::Unauthorized);
            assert_eq!(e.status, Some(401));
        }
        e => panic!("{e}"),
    }
    // 401 is not retried.
    assert_eq!(srv.hits(&format!("/{}.narinfo", q.hash_part())), 1);
    assert!(sub.query_path_infos([r]).await.unwrap().is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn stalled_transfer_falls_back_to_next_cache() {
    let (slow, good) = (Server::default(), Server::default());
    let p = path(1, "stall");
    let nar = big_nar("stall");
    let e = Entry::new(info_for(&p, &nar, &[]), nar.clone());
    slow.file(
        "/nix-cache-info",
        "StoreDir: /nix/store\nPriority: 10\n".into(),
    );
    good.file("/nix-cache-info", INFO.into());
    let (ni, file) = publish(&slow, &e);
    publish(&good, &e);
    let f2 = file.clone();
    slow.route(&format!("/{}", ni.url), move |_, _| Reply::Stall {
        body: f2.clone(),
        sent: f2.len() / 3,
    });
    good.file(&format!("/{}", ni.url), file);
    let (sa, ga) = (slow.start().await, good.start().await);
    let sub = Substituter::new(&config(vec![uri(ga), uri(sa)])).unwrap();
    let sink = MemSink::default();

    let t = Instant::now();
    let out = sub.substitute(&p, sink.arc()).await.unwrap();
    match out {
        SubstituteOutcome::Substituted(s) => assert_eq!(s.cache, uri(ga)),
        o => panic!("{o:?}"),
    }
    // Stalls are not retried (as upstream): one request, ~one timeout.
    assert_eq!(slow.hits(&format!("/{}", ni.url)), 1);
    assert!(t.elapsed() < Duration::from_secs(10));
    let st = sink.0.lock();
    assert_eq!(st.valid[&p].1, nar);
    // The partial download from the slow cache was aborted.
    assert_eq!(st.aborted.len(), 1);
    assert!(
        st.aborted[0].2.contains("incomplete"),
        "{}",
        st.aborted[0].2
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn interrupted_transfer_resumes_with_range() {
    let srv = Server::default();
    srv.file("/nix-cache-info", INFO.into());
    let p = path(1, "resume");
    let nar = big_nar("resume");
    let (ni, file) = publish(
        &srv,
        &Entry {
            compression: Compression::Zstd,
            ..Entry::new(info_for(&p, &nar, &[]), nar.clone())
        },
    );
    let ranges = Arc::new(Mutex::new(Vec::new()));
    let r2 = ranges.clone();
    srv.route(&format!("/{}", ni.url), move |req, n| {
        r2.lock().push(req.headers.get("range").cloned());
        match n {
            // Cut after a third.
            0 => Reply::Cut {
                body: file.clone(),
                sent: file.len() / 3,
            },
            // Second try: ignore the Range header and send it all (the
            // client must discard what it has).
            1 => Reply::Cut {
                body: file.clone(),
                sent: file.len() / 2,
            },
            // Third: honour the range.
            _ => {
                let range = req.headers.get("range").cloned().unwrap_or_default();
                let start: usize = range
                    .trim_start_matches("bytes=")
                    .trim_end_matches('-')
                    .parse()
                    .unwrap_or(0);
                let body = file[start..].to_vec();
                Reply::Partial(
                    vec![(
                        "Content-Range",
                        format!("bytes {start}-{}/{}", file.len() - 1, file.len()),
                    )],
                    body,
                )
            }
        }
    });
    let addr = srv.start().await;
    let sub = Substituter::new(&config(vec![uri(addr)])).unwrap();
    let sink = MemSink::default();
    sub.substitute(&p, sink.arc()).await.unwrap();
    assert_eq!(sink.0.lock().valid[&p].1, nar);
    let ranges = ranges.lock().clone();
    assert_eq!(ranges.len(), 3);
    assert_eq!(ranges[0], None);
    assert!(ranges[1].is_some() && ranges[2].is_some());
}

#[tokio::test(flavor = "multi_thread")]
async fn compressed_narinfo_and_disable() {
    let srv = Server::default();
    srv.file("/nix-cache-info", INFO.into());
    let p = path(1, "gz-narinfo");
    let nar = nar_file(b"hello");
    let (ni, file) = publish(&srv, &Entry::new(info_for(&p, &nar, &[]), nar.clone()));
    let gz = compress(Compression::Gzip, ni.to_string(&dir()).as_bytes());
    srv.route(&format!("/{}.narinfo", p.hash_part()), move |req, _| {
        assert!(req.headers["accept-encoding"].contains("gzip"));
        Reply::OkWith(vec![("Content-Encoding", "gzip".into())], gz.clone())
    });
    srv.file(&format!("/{}", ni.url), file);
    // An always-failing narinfo to trigger disabling.
    let q = path(2, "broken");
    srv.route(&format!("/{}.narinfo", q.hash_part()), |_, _| {
        Reply::Status(502)
    });
    let addr = srv.start().await;

    let mut c = config(vec![uri(addr)]);
    c.disable_after_error = Duration::from_secs(60);
    let sub = Substituter::new(&c).unwrap();
    let sink = MemSink::default();
    sub.substitute(&p, sink.arc()).await.unwrap();
    assert!(sink.has(&p));

    // After the failure the cache is disabled: further lookups fail fast
    // without touching the server.
    assert!(sub.query_path_infos([q.clone()]).await.is_err());
    let hits = srv.hits(&format!("/{}.narinfo", q.hash_part()));
    assert_eq!(hits, 3);
    let r = path(3, "other");
    let _ = sub.query_path_infos([r.clone()]).await;
    assert_eq!(srv.hits(&format!("/{}.narinfo", r.hash_part())), 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn not_a_binary_cache() {
    let srv = Server::default();
    let addr = srv.start().await;
    let sub = Substituter::new(&config(vec![uri(addr)])).unwrap();
    assert!(sub.active_caches().await.is_empty());
    let err = sub
        .substitute(&path(1, "x"), MemSink::default().arc())
        .await
        .unwrap_err();
    assert!(err.is_no_substituters());
}

/// Against the real cache.nixos.org; needs network, so ignored.
#[tokio::test(flavor = "multi_thread")]
#[ignore]
async fn cache_nixos_org() {
    // hello-2.12.1 for x86_64-linux from nixos-23.05 (any small, long-lived
    // path works; its narinfo is signed by cache.nixos.org-1).
    let p =
        ekabuild_core::StorePath::from_base_name("sbldylj3clbkc0aqvjjzfa6slp4zdvlj-hello-2.12.1")
            .unwrap();
    let sub = Substituter::new(&ekabuild_subst::SubstConfig::default()).unwrap();
    let infos = sub.query_path_infos([p.clone()]).await.unwrap();
    if infos.contains_key(&p) {
        let sink = MemSink::default();
        sink.mark_valid(&info_for(&p, b"", &[])); // don't download the closure
        let _ = sub.substitute(&p, sink.arc()).await.unwrap();
    }
}
