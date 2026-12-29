//! `builtin:fetchurl` from `file://` and a local HTTP server
//! (`nix:tests/functional/fetchurl.sh` cases where they apply).

#![allow(clippy::unwrap_used)]

mod common;

use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Write};
use std::net::TcpListener;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use common::{env, run};
use ekabuild_builtins::{Context, FixedOutput};

/// A canned response.
#[derive(Clone)]
struct Resp {
    status: u16,
    headers: Vec<(&'static str, String)>,
    body: Vec<u8>,
}

fn ok(body: &[u8]) -> Resp {
    Resp {
        status: 200,
        headers: vec![],
        body: body.to_vec(),
    }
}

fn status(code: u16) -> Resp {
    Resp {
        status: code,
        headers: vec![],
        body: b"nope".to_vec(),
    }
}

/// A request as the server saw it.
#[derive(Debug, Clone)]
struct Seen {
    path: String,
    headers: BTreeMap<String, String>,
}

/// A tiny HTTP/1.1 server: `routes[path]` is a queue of responses (the
/// last one repeats); unknown paths are 404.
struct Server {
    base: String,
    seen: Arc<Mutex<Vec<Seen>>>,
}

impl Server {
    fn start(routes: Vec<(&str, Vec<Resp>)>) -> Self {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let base = format!("http://{}", l.local_addr().unwrap());
        let seen = Arc::new(Mutex::new(Vec::new()));
        let routes: Arc<Mutex<BTreeMap<String, Vec<Resp>>>> = Arc::new(Mutex::new(
            routes.into_iter().map(|(p, r)| (p.to_owned(), r)).collect(),
        ));
        let seen2 = seen.clone();
        std::thread::spawn(move || {
            for stream in l.incoming() {
                let Ok(mut s) = stream else { return };
                let routes = routes.clone();
                let seen = seen2.clone();
                std::thread::spawn(move || {
                    let mut r = BufReader::new(s.try_clone().unwrap());
                    loop {
                        let mut line = String::new();
                        if r.read_line(&mut line).unwrap_or(0) == 0 {
                            return;
                        }
                        let path = line.split(' ').nth(1).unwrap_or("").to_owned();
                        let mut headers = BTreeMap::new();
                        loop {
                            let mut h = String::new();
                            r.read_line(&mut h).unwrap();
                            let h = h.trim_end();
                            if h.is_empty() {
                                break;
                            }
                            if let Some((k, v)) = h.split_once(':') {
                                headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_owned());
                            }
                        }
                        seen.lock().unwrap().push(Seen {
                            path: path.clone(),
                            headers,
                        });
                        let resp = {
                            let mut routes = routes.lock().unwrap();
                            match routes.get_mut(&path) {
                                Some(q) if q.len() > 1 => q.remove(0),
                                Some(q) => q[0].clone(),
                                None => status(404),
                            }
                        };
                        let mut out = format!(
                            "HTTP/1.1 {} X\r\nContent-Length: {}\r\n",
                            resp.status,
                            resp.body.len()
                        );
                        for (k, v) in &resp.headers {
                            out.push_str(&format!("{k}: {v}\r\n"));
                        }
                        out.push_str("\r\n");
                        if s.write_all(out.as_bytes()).is_err() || s.write_all(&resp.body).is_err()
                        {
                            return;
                        }
                    }
                });
            }
        });
        Self { base, seen }
    }

    fn url(&self, path: &str) -> String {
        format!("{}{path}", self.base)
    }

    fn paths(&self) -> Vec<String> {
        self.seen
            .lock()
            .unwrap()
            .iter()
            .map(|s| s.path.clone())
            .collect()
    }
}

struct Fx {
    dir: tempfile::TempDir,
}

impl Fx {
    fn new() -> Self {
        Self {
            dir: tempfile::tempdir().unwrap(),
        }
    }

    fn root(&self) -> &Path {
        self.dir.path()
    }

    fn out(&self) -> PathBuf {
        self.root().join("out")
    }

    /// Run fetchurl with `attrs` (plus `out` and `outputHash`) and an
    /// optional context.
    fn fetch(&self, attrs: &[(&str, &str)], ctx: Option<&Context>) -> common::Run {
        let out = self.out();
        let mut e = env(attrs);
        e.insert("out".into(), out.to_str().unwrap().into());
        let mut args = vec![];
        let ctx_path = self.root().join(".ctx.json");
        if let Some(c) = ctx {
            std::fs::write(&ctx_path, c.to_line()).unwrap();
            args = vec!["--context", ctx_path.to_str().unwrap()];
        }
        let r = run("fetchurl", &args, &e, self.root());
        // The context (it may hold netrc data) never survives the run.
        assert!(!ctx_path.exists());
        r
    }
}

const FOD: (&str, &str) = (
    "outputHash",
    "sha256-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
);

fn fixed_ctx(flat: bool) -> Context {
    Context {
        fixed_output: Some(FixedOutput {
            flat,
            algo: "sha256".into(),
            base16: "ab".repeat(32),
        }),
        ..Context::new()
    }
}

#[test]
fn file_url_flat() {
    let fx = Fx::new();
    let src = fx.root().join("src.txt");
    std::fs::write(&src, "hello\n").unwrap();
    let url = format!("file://{}", src.display());
    let r = fx.fetch(&[("url", &url), FOD], None);
    assert!(r.ok(), "{}", r.stderr);
    assert_eq!(std::fs::read(fx.out()).unwrap(), b"hello\n");
    let mode = std::fs::metadata(fx.out()).unwrap().permissions().mode();
    assert_eq!(mode & 0o111, 0);
}

#[test]
fn executable() {
    let fx = Fx::new();
    let src = fx.root().join("src.sh");
    std::fs::write(&src, "#!/bin/sh\n").unwrap();
    let url = format!("file://{}", src.display());
    let r = fx.fetch(
        &[("url", &url), ("executable", "1"), FOD],
        Some(&fixed_ctx(false)),
    );
    assert!(r.ok(), "{}", r.stderr);
    let mode = std::fs::metadata(fx.out()).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o755);
}

#[test]
fn file_url_missing() {
    let fx = Fx::new();
    let r = fx.fetch(
        &[
            (
                "url",
                "file:///does-not-exist/must-remain-unused/fetchurl.sh",
            ),
            FOD,
        ],
        None,
    );
    assert_eq!(r.code, Some(1));
    assert_eq!(
        r.plain_stderr(),
        "error: unable to download 'file:///does-not-exist/must-remain-unused/fetchurl.sh': \
         Couldn't read a file:// file (37)\n"
    );
    assert!(!fx.out().exists());
}

fn make_nar(fx: &Fx) -> Vec<u8> {
    let tree = fx.root().join("archive");
    std::fs::create_dir(&tree).unwrap();
    std::fs::write(tree.join("fetchurl.sh"), "echo hi\n").unwrap();
    std::fs::set_permissions(
        tree.join("fetchurl.sh"),
        std::fs::Permissions::from_mode(0o755),
    )
    .unwrap();
    std::os::unix::fs::symlink("foo", tree.join("symlink")).unwrap();
    std::fs::create_dir(tree.join("sub")).unwrap();
    std::fs::write(tree.join("sub/data"), "d").unwrap();
    ekabuild_nar::dump_path(&tree, Vec::new()).unwrap()
}

fn check_unpacked(out: &Path) {
    let m = std::fs::metadata(out.join("fetchurl.sh")).unwrap();
    assert_ne!(m.permissions().mode() & 0o100, 0);
    assert_eq!(
        std::fs::read_link(out.join("symlink")).unwrap(),
        Path::new("foo")
    );
    assert_eq!(std::fs::read(out.join("sub/data")).unwrap(), b"d");
}

#[test]
fn unpack_nar_and_nar_xz() {
    let fx = Fx::new();
    let nar = make_nar(&fx);
    let nar_path = fx.root().join("archive.nar");
    std::fs::write(&nar_path, &nar).unwrap();
    let url = format!("file://{}", nar_path.display());
    let r = fx.fetch(
        &[("url", &url), ("unpack", "1"), FOD],
        Some(&fixed_ctx(false)),
    );
    assert!(r.ok(), "{}", r.stderr);
    check_unpacked(&fx.out());

    std::fs::remove_dir_all(fx.out()).unwrap();
    let xz_path = fx.root().join("archive.nar.xz");
    std::fs::write(&xz_path, common::xz(&nar)).unwrap();
    let url = format!("file://{}", xz_path.display());
    let r = fx.fetch(
        &[("url", &url), ("unpack", "1"), FOD],
        Some(&fixed_ctx(false)),
    );
    assert!(r.ok(), "{}", r.stderr);
    check_unpacked(&fx.out());
}

#[test]
fn xz_without_unpack_is_written_verbatim() {
    let fx = Fx::new();
    let p = fx.root().join("x.xz");
    std::fs::write(&p, common::xz(b"payload")).unwrap();
    let url = format!("file://{}", p.display());
    let r = fx.fetch(&[("url", &url), FOD], None);
    assert!(r.ok(), "{}", r.stderr);
    assert_eq!(std::fs::read(fx.out()).unwrap(), std::fs::read(&p).unwrap());
}

#[test]
fn must_be_fixed_output_or_impure() {
    let fx = Fx::new();
    let r = fx.fetch(&[("url", "file:///x"), ("outputHashMode", "flat")], None);
    assert_eq!(r.code, Some(1));
    assert_eq!(
        r.plain_stderr(),
        "error: 'builtin:fetchurl' must be a fixed-output or impure derivation\n"
    );
    // The context is authoritative over the env.
    let r = fx.fetch(&[("url", "file:///x"), FOD], Some(&Context::new()));
    assert!(
        r.plain_stderr()
            .contains("must be a fixed-output or impure")
    );
    // Impure is fine.
    let src = fx.root().join("i");
    std::fs::write(&src, "i").unwrap();
    let url = format!("file://{}", src.display());
    let r = fx.fetch(&[("url", &url), ("__impure", "1")], None);
    assert!(r.ok(), "{}", r.stderr);
    std::fs::remove_file(fx.out()).unwrap();
    let ctx = Context {
        impure: true,
        ..Context::new()
    };
    let r = fx.fetch(&[("url", &url)], Some(&ctx));
    assert!(r.ok(), "{}", r.stderr);
}

#[test]
fn requires_out_and_url() {
    let fx = Fx::new();
    let r = run("fetchurl", &[], &env(&[FOD]), fx.root());
    assert_eq!(
        r.plain_stderr(),
        "error: 'builtin:fetchurl' requires an 'out' output\n"
    );
    let r = fx.fetch(&[FOD], None);
    assert_eq!(r.plain_stderr(), "error: attribute 'url' missing\n");
}

#[test]
fn http_plain_and_errors() {
    let srv = Server::start(vec![
        ("/f", vec![ok(b"over http")]),
        ("/forbidden", vec![status(403)]),
    ]);
    let fx = Fx::new();
    let r = fx.fetch(&[("url", &srv.url("/f")), FOD], None);
    assert!(r.ok(), "{}", r.stderr);
    assert_eq!(std::fs::read(fx.out()).unwrap(), b"over http");
    std::fs::remove_file(fx.out()).unwrap();

    let r = fx.fetch(&[("url", &srv.url("/missing")), FOD], None);
    assert_eq!(r.code, Some(1));
    assert_eq!(
        r.plain_stderr(),
        format!(
            "error: unable to download '{}': HTTP error 404\n",
            srv.url("/missing")
        )
    );
    let r = fx.fetch(&[("url", &srv.url("/forbidden")), FOD], None);
    assert!(r.plain_stderr().contains("HTTP error 403"));
    // Not retried.
    assert_eq!(srv.paths().iter().filter(|p| *p == "/forbidden").count(), 1);
    // The user agent.
    let ua = srv.seen.lock().unwrap()[0].headers["user-agent"].clone();
    assert!(ua.starts_with("ekabuild/"), "{ua}");
}

#[test]
fn http_transient_errors_are_retried() {
    let srv = Server::start(vec![(
        "/flaky",
        vec![status(500), status(503), ok(b"third")],
    )]);
    let fx = Fx::new();
    let r = fx.fetch(&[("url", &srv.url("/flaky")), FOD], None);
    assert!(r.ok(), "{}", r.stderr);
    assert_eq!(std::fs::read(fx.out()).unwrap(), b"third");
    assert_eq!(srv.paths().len(), 3);

    let srv = Server::start(vec![("/down", vec![status(500)])]);
    let ctx = Context {
        download_attempts: 2,
        ..fixed_ctx(false)
    };
    std::fs::remove_file(fx.out()).unwrap();
    let r = fx.fetch(&[("url", &srv.url("/down")), FOD], Some(&ctx));
    assert_eq!(r.code, Some(1));
    assert!(r.plain_stderr().contains("HTTP error 500"), "{}", r.stderr);
    assert_eq!(srv.paths().len(), 2);

    // 0 is a single attempt, as upstream (`attempt >= tries`), not the default.
    let srv = Server::start(vec![("/down", vec![status(500)])]);
    let ctx = Context {
        download_attempts: 0,
        ..fixed_ctx(false)
    };
    let r = fx.fetch(&[("url", &srv.url("/down")), FOD], Some(&ctx));
    assert_eq!(r.code, Some(1));
    assert_eq!(srv.paths().len(), 1);
}

#[test]
fn http_content_encoding_is_decoded() {
    let gz = Resp {
        status: 200,
        headers: vec![("Content-Encoding", "gzip".into())],
        body: common::gzip(b"decoded body"),
    };
    let srv = Server::start(vec![("/gz", vec![gz])]);
    let fx = Fx::new();
    let r = fx.fetch(&[("url", &srv.url("/gz")), FOD], None);
    assert!(r.ok(), "{}", r.stderr);
    assert_eq!(std::fs::read(fx.out()).unwrap(), b"decoded body");
}

#[test]
fn http_unpack_xz_nar() {
    let fx = Fx::new();
    let nar = make_nar(&fx);
    let srv = Server::start(vec![("/a.nar.xz", vec![ok(&common::xz(&nar))])]);
    let r = fx.fetch(
        &[("url", &srv.url("/a.nar.xz")), ("unpack", "1"), FOD],
        Some(&fixed_ctx(false)),
    );
    assert!(r.ok(), "{}", r.stderr);
    check_unpacked(&fx.out());
}

#[test]
fn hashed_mirrors_first_for_flat_outputs() {
    let hash = "ab".repeat(32);
    let mirror_path = format!("/m/sha256/{hash}");
    let srv = Server::start(vec![
        (mirror_path.as_str(), vec![ok(b"from mirror")]),
        ("/main", vec![ok(b"from main")]),
    ]);
    let fx = Fx::new();
    let ctx = Context {
        hashed_mirrors: vec![srv.url("/broken/"), srv.url("/m")],
        ..fixed_ctx(true)
    };
    let r = fx.fetch(&[("url", &srv.url("/main")), FOD], Some(&ctx));
    assert!(r.ok(), "{}", r.stderr);
    assert_eq!(std::fs::read(fx.out()).unwrap(), b"from mirror");
    assert_eq!(
        srv.paths(),
        [format!("/broken/sha256/{hash}"), mirror_path.clone()]
    );

    // All mirrors failing falls back to the URL.
    std::fs::remove_file(fx.out()).unwrap();
    let ctx = Context {
        hashed_mirrors: vec![srv.url("/nothing")],
        ..fixed_ctx(true)
    };
    let r = fx.fetch(&[("url", &srv.url("/main")), FOD], Some(&ctx));
    assert!(r.ok(), "{}", r.stderr);
    assert_eq!(std::fs::read(fx.out()).unwrap(), b"from main");

    // Recursive outputs never use hashed mirrors.
    std::fs::remove_file(fx.out()).unwrap();
    let before = srv.paths().len();
    let ctx = Context {
        hashed_mirrors: vec![srv.url("/m")],
        ..fixed_ctx(false)
    };
    let r = fx.fetch(&[("url", &srv.url("/main")), FOD], Some(&ctx));
    assert!(r.ok(), "{}", r.stderr);
    assert_eq!(srv.paths()[before..], ["/main".to_owned()]);
}

#[test]
fn netrc_is_never_sent_over_plain_http() {
    let srv = Server::start(vec![("/secret", vec![ok(b"s")])]);
    let fx = Fx::new();
    let ctx = Context {
        netrc: Some(
            "machine 127.0.0.1 login user password pw\ndefault login d password d\n".into(),
        ),
        ..fixed_ctx(false)
    };
    let r = fx.fetch(&[("url", &srv.url("/secret")), FOD], Some(&ctx));
    assert!(r.ok(), "{}", r.stderr);
    let seen = srv.seen.lock().unwrap();
    assert!(
        !seen[0].headers.contains_key("authorization"),
        "{:?}",
        seen[0]
    );
}

/// `s3://` URLs: rewritten to the endpoint (path-style), signed with the
/// context's credentials for the URL's region, anonymous without.
#[test]
fn s3_urls() {
    use ekabuild_subst::s3::sigv4;
    let srv = Server::start(vec![("/bucket/dir/obj.txt", vec![ok(b"from s3")])]);
    let fx = Fx::new();
    let url = format!(
        "s3://bucket/dir/obj.txt?endpoint={}&region=eu-central-1",
        srv.base
    );
    let ctx = Context {
        aws_credentials: Some(ekabuild_builtins::AwsCredentials {
            access_key_id: "AKID".into(),
            secret_access_key: "SECRET".into(),
            session_token: Some("TOK".into()),
        }),
        ..fixed_ctx(false)
    };
    let r = fx.fetch(&[("url", &url), FOD], Some(&ctx));
    assert!(r.ok(), "{}", r.stderr);
    assert_eq!(std::fs::read(fx.out()).unwrap(), b"from s3");
    let seen = srv.seen.lock().unwrap()[0].clone();
    assert_eq!(seen.path, "/bucket/dir/obj.txt");
    let h = &seen.headers;
    assert_eq!(h["x-amz-security-token"], "TOK");
    assert_eq!(h["x-amz-content-sha256"], sigv4::EMPTY_SHA256);
    // The signature, recomputed from what the server received.
    let target = reqwest::Url::parse(&format!("http://{}{}", h["host"], seen.path)).unwrap();
    let signed: Vec<(String, String)> =
        ["x-amz-content-sha256", "x-amz-date", "x-amz-security-token"]
            .iter()
            .map(|k| ((*k).to_owned(), h[*k].clone()))
            .collect();
    let expected = sigv4::authorization(
        &sigv4::SignedRequest {
            method: "GET",
            url: &target,
            headers: &signed,
            payload_hash: sigv4::EMPTY_SHA256,
        },
        "AKID",
        "SECRET",
        "eu-central-1",
        "s3",
        &h["x-amz-date"],
    );
    assert_eq!(h["authorization"], expected);
    std::fs::remove_file(fx.out()).unwrap();

    // No credentials: anonymous.
    let r = fx.fetch(&[("url", &url), FOD], Some(&fixed_ctx(false)));
    assert!(r.ok(), "{}", r.stderr);
    assert!(
        !srv.seen.lock().unwrap()[1]
            .headers
            .contains_key("authorization")
    );

    // A bucket without a key is not an object.
    let r = fx.fetch(&[("url", "s3://bucket"), FOD], None);
    assert_eq!(r.code, Some(1));
    assert!(
        r.plain_stderr().contains("missing or invalid key"),
        "{}",
        r.stderr
    );
}

#[test]
fn unsupported_schemes() {
    let fx = Fx::new();
    let r = fx.fetch(
        &[("url", "mirror://gnu/hello/hello-2.12.tar.gz"), FOD],
        None,
    );
    assert_eq!(r.code, Some(1));
    assert!(
        r.plain_stderr()
            .contains("Protocol \"mirror\" not supported"),
        "{}",
        r.stderr
    );
}

#[test]
fn structured_attrs() {
    let fx = Fx::new();
    let src = fx.root().join("s");
    std::fs::write(&src, "structured").unwrap();
    let attrs = fx.root().join(".attrs.json");
    let json = serde_json_line(&src, &fx.out());
    std::fs::write(&attrs, json).unwrap();
    let r = run(
        "fetchurl",
        &[],
        &env(&[("NIX_ATTRS_JSON_FILE", attrs.to_str().unwrap())]),
        fx.root(),
    );
    assert!(r.ok(), "{}", r.stderr);
    assert_eq!(std::fs::read(fx.out()).unwrap(), b"structured");
    let mode = std::fs::metadata(fx.out()).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o755);
}

fn serde_json_line(src: &Path, out: &Path) -> String {
    format!(
        r#"{{"executable":true,"outputHash":"sha256-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=","outputs":{{"out":"{}"}},"unpack":false,"url":"file://{}"}}"#,
        out.display(),
        src.display()
    )
}

#[test]
fn bad_context_fails_and_is_removed() {
    let fx = Fx::new();
    let p = fx.root().join("ctx");
    std::fs::write(&p, "{\"version\": 9}").unwrap();
    let r = run(
        "fetchurl",
        &["--context", p.to_str().unwrap()],
        &env(&[]),
        fx.root(),
    );
    assert_eq!(r.code, Some(1));
    assert!(
        r.plain_stderr()
            .contains("unsupported builtin context version 9")
    );
    assert!(!p.exists());
}
