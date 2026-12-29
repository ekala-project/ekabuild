//! Transfer settings that reach the network: `netrc-file` credentials,
//! proxies from the environment (as libcurl reads them), `ssl-cert-file`
//! roots and `tls-certificate`/`tls-private-key` client certificates
//! (concerns 25, 246; `nix:src/libstore/filetransfer.cc`).

#![allow(clippy::unwrap_used)]

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::Duration;

use ekabuild_subst::transfer::{
    ClientCert, ProxyEnv, RetryOverrides, Transfer, TransferErrorKind, TransferSettings,
};
use parking_lot::Mutex;
use reqwest::Url;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

/// What a test server saw: the request target and the headers (lower-case
/// names).
#[derive(Debug, Clone)]
struct Seen {
    target: String,
    headers: Vec<(String, String)>,
}

impl Seen {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.as_str())
    }
}

type Reply = Arc<dyn Fn(&Seen) -> (u16, Vec<u8>) + Send + Sync>;

/// A plain HTTP/1.1 server answering every request with `reply`.
async fn serve(reply: Reply) -> (SocketAddr, Arc<Mutex<Vec<Seen>>>) {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let log = seen.clone();
    tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = l.accept().await else {
                return;
            };
            let reply = reply.clone();
            let log = log.clone();
            tokio::spawn(async move {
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
                let target = lines
                    .next()
                    .and_then(|l| l.split(' ').nth(1))
                    .unwrap_or("")
                    .to_owned();
                let headers = lines
                    .filter_map(|l| l.split_once(':'))
                    .map(|(k, v)| (k.trim().to_ascii_lowercase(), v.trim().to_owned()))
                    .collect();
                let seen = Seen { target, headers };
                let (code, body) = reply(&seen);
                log.lock().push(seen);
                let mut out = format!(
                    "HTTP/1.1 {code} X\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                )
                .into_bytes();
                out.extend(body);
                let _ = s.write_all(&out).await;
                let _ = s.shutdown().await;
            });
        }
    });
    (addr, seen)
}

fn settings() -> TransferSettings {
    TransferSettings {
        attempts: 1,
        connect_timeout: Duration::from_secs(5),
        stalled_download_timeout: Duration::from_secs(10),
        ..TransferSettings::default()
    }
}

/// `Basic` for `user:pass`.
fn basic(user: &str, pass: &str) -> String {
    // Tiny base64 (standard alphabet, padded) to avoid a dev-dependency.
    const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let data = format!("{user}:{pass}").into_bytes();
    let mut out = String::new();
    for c in data.chunks(3) {
        let n = (u32::from(c[0]) << 16)
            | (u32::from(*c.get(1).unwrap_or(&0)) << 8)
            | u32::from(*c.get(2).unwrap_or(&0));
        for i in 0..4 {
            if i <= c.len() {
                out.push(A[((n >> (18 - 6 * i)) & 63) as usize] as char);
            } else {
                out.push('=');
            }
        }
    }
    format!("Basic {out}")
}

#[tokio::test(flavor = "multi_thread")]
async fn netrc_credentials_are_sent_over_http() {
    let want = basic("alice", "s3cret");
    let (addr, seen) = serve(Arc::new(move |s: &Seen| {
        if s.header("authorization") == Some(want.as_str()) {
            (200, b"ok".to_vec())
        } else {
            (401, Vec::new())
        }
    }))
    .await;
    let url = Url::parse(&format!("http://{addr}/nix-cache-info")).unwrap();
    let o = RetryOverrides::default();

    // No netrc file (or a missing one): 401, never "missing".
    let t = Transfer::new(TransferSettings {
        netrc_file: Some(PathBuf::from("/nonexistent/netrc")),
        ..settings()
    })
    .unwrap();
    let e = t.get(&url, &o, 1 << 20).await.unwrap_err();
    assert_eq!(e.kind, TransferErrorKind::Unauthorized);
    assert!(!e.is_missing());

    let dir = tempfile::tempdir().unwrap();
    let netrc = dir.path().join("netrc");
    std::fs::write(
        &netrc,
        "machine other.example login bob password x\n\
         machine 127.0.0.1 login alice password s3cret\n",
    )
    .unwrap();
    let t = Transfer::new(TransferSettings {
        netrc_file: Some(netrc.clone()),
        ..settings()
    })
    .unwrap();
    assert_eq!(t.get(&url, &o, 1 << 20).await.unwrap(), b"ok");

    // The file is read for every request, as curl does.
    std::fs::write(&netrc, "default login alice password wrong\n").unwrap();
    let e = t.get(&url, &o, 1 << 20).await.unwrap_err();
    assert_eq!(e.kind, TransferErrorKind::Unauthorized);
    assert_eq!(seen.lock().len(), 3);
}

#[tokio::test(flavor = "multi_thread")]
async fn proxies_from_the_environment() {
    // The "proxy" answers absolute-form requests for a host that does not
    // resolve.
    let (proxy, seen) = serve(Arc::new(|s: &Seen| {
        if s.target == "http://cache.invalid/nix-cache-info" {
            (200, b"via proxy".to_vec())
        } else {
            (502, Vec::new())
        }
    }))
    .await;
    let url = Url::parse("http://cache.invalid/nix-cache-info").unwrap();
    let o = RetryOverrides::default();
    let env = |vars: &'static [(&'static str, String)]| {
        ProxyEnv::from_vars(move |k| vars.iter().find(|(n, _)| *n == k).map(|(_, v)| v.clone()))
    };
    let p = format!("http://{proxy}");
    let leak = |v: Vec<(&'static str, String)>| -> &'static [(&'static str, String)] {
        Box::leak(v.into_boxed_slice())
    };

    // `http_proxy` and `all_proxy` are used; `HTTP_PROXY` is not (libcurl).
    for (vars, via) in [
        (leak(vec![("http_proxy", p.clone())]), true),
        (leak(vec![("all_proxy", p.clone())]), true),
        (leak(vec![("HTTP_PROXY", p.clone())]), false),
        (leak(vec![("https_proxy", p.clone())]), false),
        (
            leak(vec![
                ("http_proxy", p.clone()),
                ("no_proxy", "example.org,cache.invalid".to_owned()),
            ]),
            false,
        ),
    ] {
        let proxies = env(vars);
        let t = Transfer::new(TransferSettings {
            proxies: proxies.clone(),
            ..settings()
        })
        .unwrap();
        let before = seen.lock().len();
        let r = t.get(&url, &o, 1 << 20).await;
        if via {
            assert_eq!(r.unwrap(), b"via proxy", "{proxies:?}");
            assert_eq!(seen.lock().len(), before + 1);
        } else {
            assert!(r.is_err(), "{proxies:?}");
            assert_eq!(seen.lock().len(), before, "{proxies:?}");
        }
    }
}

fn openssl() -> Option<PathBuf> {
    std::env::var_os("PATH")?
        .to_str()?
        .split(':')
        .map(|d| Path::new(d).join("openssl"))
        .find(|p| p.is_file())
}

fn run(cmd: &mut Command) {
    let out = cmd.output().unwrap();
    assert!(out.status.success(), "{cmd:?}: {out:?}");
}

/// A CA, a server certificate for `localhost` and a client certificate,
/// made with the `openssl` CLI.
fn make_pki(openssl: &Path, dir: &Path) {
    let o = |args: &[&str]| {
        run(Command::new(openssl).current_dir(dir).args(args));
    };
    o(&[
        "req",
        "-x509",
        "-newkey",
        "ec",
        "-pkeyopt",
        "ec_paramgen_curve:P-256",
        "-nodes",
        "-keyout",
        "ca.key",
        "-out",
        "ca.pem",
        "-days",
        "2",
        "-subj",
        "/CN=test ca",
    ]);
    std::fs::write(
        dir.join("ext"),
        "subjectAltName=DNS:localhost\nbasicConstraints=CA:FALSE\n",
    )
    .unwrap();
    for name in ["server", "client"] {
        o(&[
            "req",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:P-256",
            "-nodes",
            "-keyout",
            &format!("{name}.key"),
            "-out",
            &format!("{name}.csr"),
            "-subj",
            &format!("/CN={name}"),
        ]);
        o(&[
            "x509",
            "-req",
            "-in",
            &format!("{name}.csr"),
            "-CA",
            "ca.pem",
            "-CAkey",
            "ca.key",
            "-CAcreateserial",
            "-out",
            &format!("{name}.pem"),
            "-days",
            "2",
            "-extfile",
            "ext",
        ]);
    }
}

/// `ssl-cert-file` replaces the roots, and `tls-certificate`/
/// `tls-private-key` present a client certificate to a server that requires
/// one (`openssl s_server -WWW -Verify`).
#[tokio::test(flavor = "multi_thread")]
async fn ssl_cert_file_and_client_certificates() {
    let Some(openssl) = openssl() else {
        eprintln!("skipping: no openssl on PATH");
        return;
    };
    let dir = tempfile::tempdir().unwrap();
    let d = dir.path();
    make_pki(&openssl, d);
    std::fs::write(d.join("nix-cache-info"), "StoreDir: /nix/store\n").unwrap();
    let port = {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap().port()
    };
    struct Kill(std::process::Child);
    impl Drop for Kill {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
    let _server = Kill(
        Command::new(&openssl)
            .current_dir(d)
            .args([
                "s_server",
                "-WWW",
                "-accept",
                &port.to_string(),
                "-cert",
                "server.pem",
                "-key",
                "server.key",
                "-CAfile",
                "ca.pem",
                "-Verify",
                "1",
                "-quiet",
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    );
    for _ in 0..100 {
        if std::net::TcpStream::connect(("127.0.0.1", port)).is_ok() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let url = Url::parse(&format!("https://localhost:{port}/nix-cache-info")).unwrap();
    let with_cert = RetryOverrides {
        client_cert: ClientCert {
            cert: Some(d.join("client.pem")),
            key: Some(d.join("client.key")),
        },
        ..RetryOverrides::default()
    };

    // The test CA is not a native root.
    let t = Transfer::new(settings()).unwrap();
    assert!(t.get(&url, &with_cert, 1 << 20).await.is_err());

    let t = Transfer::new(TransferSettings {
        ca_file: Some(d.join("ca.pem")),
        ..settings()
    })
    .unwrap();
    // Trusted server, but no client certificate: refused.
    assert!(
        t.get(&url, &RetryOverrides::default(), 1 << 20)
            .await
            .is_err()
    );
    assert_eq!(
        t.get(&url, &with_cert, 1 << 20).await.unwrap(),
        b"StoreDir: /nix/store\n"
    );
    // The key may be in the certificate file, as with curl.
    let both = d.join("both.pem");
    let mut pem = std::fs::read(d.join("client.pem")).unwrap();
    pem.extend(std::fs::read(d.join("client.key")).unwrap());
    std::fs::write(&both, pem).unwrap();
    let one_file = RetryOverrides {
        client_cert: ClientCert {
            cert: Some(both),
            key: None,
        },
        ..RetryOverrides::default()
    };
    assert_eq!(
        t.get(&url, &one_file, 1 << 20).await.unwrap(),
        b"StoreDir: /nix/store\n"
    );
    // An unreadable certificate is an error of the transfer.
    let missing = RetryOverrides {
        client_cert: ClientCert {
            cert: Some(d.join("nope.pem")),
            key: None,
        },
        ..RetryOverrides::default()
    };
    let e = t.get(&url, &missing, 1 << 20).await.unwrap_err();
    assert!(e.message.contains("nope.pem"), "{e}");

    // An unreadable `ssl-cert-file` leaves no roots.
    let t = Transfer::new(TransferSettings {
        ca_file: Some(d.join("missing-ca.pem")),
        ..settings()
    })
    .unwrap();
    assert!(t.get(&url, &with_cert, 1 << 20).await.is_err());
}
