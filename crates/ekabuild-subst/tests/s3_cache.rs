//! `s3://` substitution end to end against an in-test S3 fake: path-style
//! objects from a binary cache directory, SigV4 verified from the request
//! as received (recomputed from the signed headers it names), S3 XML
//! errors. `s3_minio.rs` runs the same against a real MinIO when one is
//! available.

#![allow(clippy::unwrap_used)]

mod common;

use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;

use common::*;
use ekabuild_subst::s3::creds::{CredentialProvider, Endpoints, EnvFn};
use ekabuild_subst::s3::sigv4;
use ekabuild_subst::{SubstError, SubstituteOutcome, Substituter};
use parking_lot::Mutex;
use reqwest::Url;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

const BUCKET: &str = "cache";

/// What the fake saw of one request.
#[derive(Debug, Clone)]
struct Seen {
    path: String,
    /// The access key it was signed with, if any.
    signed_by: Option<String>,
    region: Option<String>,
}

#[derive(Clone)]
struct FakeS3 {
    root: PathBuf,
    /// Access key -> (secret, session token).
    keys: HashMap<String, (String, Option<String>)>,
    /// Anonymous reads allowed.
    public: bool,
    /// Paths that fail once with this (status, S3 error code).
    fail_once: Arc<Mutex<HashMap<String, (u16, &'static str)>>>,
    seen: Arc<Mutex<Vec<Seen>>>,
}

fn xml_error(code: &str) -> Vec<u8> {
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<Error><Code>{code}</Code>\
         <Message>m</Message></Error>"
    )
    .into_bytes()
}

impl FakeS3 {
    fn new(root: PathBuf) -> Self {
        Self {
            root,
            keys: HashMap::new(),
            public: false,
            fail_once: Arc::default(),
            seen: Arc::default(),
        }
    }

    async fn start(self) -> SocketAddr {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let Ok((s, _)) = l.accept().await else { return };
                let this = self.clone();
                tokio::spawn(async move { this.handle(s).await });
            }
        });
        addr
    }

    /// Verify the request's SigV4 `Authorization`: `Ok(Some(key))` if
    /// signed correctly, `Ok(None)` if unsigned, `Err(code)` otherwise.
    fn verify(
        &self,
        method: &str,
        target: &str,
        headers: &HashMap<String, String>,
    ) -> Result<(Option<String>, Option<String>), &'static str> {
        let Some(auth) = headers.get("authorization") else {
            return Ok((None, None));
        };
        let rest = auth
            .strip_prefix("AWS4-HMAC-SHA256 Credential=")
            .ok_or("InvalidRequest")?;
        let (cred, rest) = rest
            .split_once(", SignedHeaders=")
            .ok_or("InvalidRequest")?;
        let (signed, _sig) = rest.split_once(", Signature=").ok_or("InvalidRequest")?;
        let parts: Vec<&str> = cred.split('/').collect();
        let [key, date, region, service, "aws4_request"] = parts[..] else {
            return Err("AuthorizationHeaderMalformed");
        };
        if service != "s3" {
            return Err("AuthorizationHeaderMalformed");
        }
        let (secret, token) = self.keys.get(key).ok_or("InvalidAccessKeyId")?;
        let amz_date = headers.get("x-amz-date").ok_or("AccessDenied")?;
        if !amz_date.starts_with(date) {
            return Err("SignatureDoesNotMatch");
        }
        if headers.get("x-amz-security-token") != token.as_ref() {
            return Err("InvalidToken");
        }
        let payload = headers
            .get("x-amz-content-sha256")
            .ok_or("InvalidRequest")?;
        let names: Vec<&str> = signed.split(';').collect();
        for required in ["host", "x-amz-date", "x-amz-content-sha256"] {
            if !names.contains(&required) {
                return Err("AccessDenied");
            }
        }
        let signed_headers: Vec<(String, String)> = names
            .iter()
            .filter(|n| **n != "host")
            .map(|n| {
                (
                    (*n).to_owned(),
                    headers.get(*n).cloned().unwrap_or_default(),
                )
            })
            .collect();
        let host = headers.get("host").ok_or("InvalidRequest")?;
        let url = Url::parse(&format!("http://{host}{target}")).map_err(|_| "InvalidURI")?;
        let expected = sigv4::authorization(
            &sigv4::SignedRequest {
                method,
                url: &url,
                headers: &signed_headers,
                payload_hash: payload,
            },
            key,
            secret,
            region,
            "s3",
            amz_date,
        );
        if &expected != auth {
            return Err("SignatureDoesNotMatch");
        }
        Ok((Some(key.to_owned()), Some(region.to_owned())))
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
        let mut first = lines.next().unwrap_or("").split(' ');
        let method = first.next().unwrap_or("").to_owned();
        let target = first.next().unwrap_or("/").to_owned();
        let headers: HashMap<String, String> = lines
            .filter_map(|l| l.split_once(':'))
            .map(|(k, v)| (k.trim().to_ascii_lowercase(), v.trim().to_owned()))
            .collect();
        let path = target.split('?').next().unwrap_or("").to_owned();
        let reply = |code: u16, body: Vec<u8>| {
            let mut out = format!(
                "HTTP/1.1 {code} X\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            )
            .into_bytes();
            out.extend(body);
            out
        };
        let out = match self.verify(&method, &target, &headers) {
            Err(code) => {
                self.seen.lock().push(Seen {
                    path: path.clone(),
                    signed_by: Some("<bad>".into()),
                    region: None,
                });
                reply(403, xml_error(code))
            }
            Ok((signed_by, region)) => {
                self.seen.lock().push(Seen {
                    path: path.clone(),
                    signed_by: signed_by.clone(),
                    region,
                });
                let failing = self.fail_once.lock().remove(&path);
                if let Some((status, code)) = failing {
                    reply(status, xml_error(code))
                } else if signed_by.is_none() && !self.public {
                    reply(403, xml_error("AccessDenied"))
                } else {
                    let key = path
                        .strip_prefix(&format!("/{BUCKET}/"))
                        .map(|k| String::from_utf8_lossy(&sigv4::percent_decode(k)).into_owned());
                    match key.and_then(|k| std::fs::read(self.root.join(k)).ok()) {
                        Some(body) => reply(200, body),
                        // A private bucket says 403 for missing keys.
                        None if !self.public => reply(403, xml_error("AccessDenied")),
                        None => reply(404, xml_error("NoSuchKey")),
                    }
                }
            }
        };
        let _ = s.write_all(&out).await;
        let _ = s.shutdown().await;
    }
}

fn env(vars: &[(&str, &str)]) -> EnvFn {
    let m: HashMap<String, String> = vars
        .iter()
        .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
        .chain([("AWS_EC2_METADATA_DISABLED".to_owned(), "true".to_owned())])
        .collect();
    Arc::new(move |k| m.get(k).cloned())
}

fn substituter(uri: String, vars: &[(&str, &str)]) -> Substituter {
    let mut cfg = config(vec![uri]);
    cfg.transfer.aws = Some(Arc::new(CredentialProvider::new(
        env(vars),
        Endpoints::default(),
    )));
    Substituter::new(&cfg).unwrap()
}

const INFO: &str = "StoreDir: /nix/store\nWantMassQuery: 1\nPriority: 40\n";

/// A cache with one path; returns (dir, path, nar, narinfo).
fn cache() -> (
    tempfile::TempDir,
    ekabuild_core::StorePath,
    Vec<u8>,
    ekabuild_subst::NarInfo,
) {
    let t = tempfile::tempdir().unwrap();
    let p = path(1, "s3-hello");
    let nar = nar_dir(&[("hello", b"hello from s3")]);
    let ni = write_cache(
        t.path(),
        INFO,
        &[Entry::new(info_for(&p, &nar, &[]), nar.clone())],
    );
    (t, p, nar, ni.into_iter().next().unwrap())
}

#[tokio::test(flavor = "multi_thread")]
async fn signed_with_env_credentials() {
    let (t, p, nar, ni) = cache();
    let mut fake = FakeS3::new(t.path().to_owned());
    fake.keys
        .insert("AKID".into(), ("SECRET/+key".into(), Some("TOKEN".into())));
    let seen = fake.seen.clone();
    let fails = fake.fail_once.clone();
    // Throttling answered as S3 does (400/503 with an XML code) is retried.
    fails.lock().insert(
        format!("/{BUCKET}/{}.narinfo", p.hash_part()),
        (400, "RequestTimeout"),
    );
    fails
        .lock()
        .insert(format!("/{BUCKET}/{}", ni.url), (503, "SlowDown"));
    let addr = fake.start().await;
    let uri = format!("s3://{BUCKET}?endpoint=http://{addr}&region=eu-west-1&priority=5");
    let sub = substituter(
        uri,
        &[
            ("AWS_ACCESS_KEY_ID", "AKID"),
            ("AWS_SECRET_ACCESS_KEY", "SECRET/+key"),
            ("AWS_SESSION_TOKEN", "TOKEN"),
        ],
    );
    let sink = MemSink::default();
    let out = sub.substitute(&p, sink.arc()).await.unwrap();
    assert!(matches!(out, SubstituteOutcome::Substituted(_)));
    assert_eq!(sink.0.lock().valid[&p].1, nar);
    assert_eq!(sub.caches()[0].uri(), format!("s3://{BUCKET}"));
    assert_eq!(sub.caches()[0].priority(), 5);
    let seen = seen.lock().clone();
    assert!(seen.len() >= 5, "{seen:?}");
    for s in &seen {
        assert_eq!(s.signed_by.as_deref(), Some("AKID"), "{s:?}");
        assert_eq!(s.region.as_deref(), Some("eu-west-1"), "{s:?}");
    }
    let paths: Vec<&str> = seen.iter().map(|s| s.path.as_str()).collect();
    assert!(paths.contains(&format!("/{BUCKET}/nix-cache-info").as_str()));
    assert_eq!(
        paths
            .iter()
            .filter(|x| x.ends_with(&format!("{}.narinfo", p.hash_part())))
            .count(),
        2
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn profile_credentials_and_anonymous() {
    let (t, p, nar, _) = cache();
    let home = tempfile::tempdir().unwrap();
    std::fs::create_dir(home.path().join(".aws")).unwrap();
    std::fs::write(
        home.path().join(".aws/credentials"),
        "[default]\naws_access_key_id = WRONG\naws_secret_access_key = WRONG\n\
         [ci]\naws_access_key_id = CIKEY\naws_secret_access_key = cisecret\n",
    )
    .unwrap();
    let mut fake = FakeS3::new(t.path().to_owned());
    fake.keys.insert("CIKEY".into(), ("cisecret".into(), None));
    let addr = fake.clone().start().await;
    let h = home.path().to_str().unwrap();

    // The URL's profile.
    let sub = substituter(
        format!("s3://{BUCKET}?profile=ci&endpoint=http://{addr}"),
        &[("HOME", h)],
    );
    let sink = MemSink::default();
    sub.substitute(&p, sink.arc()).await.unwrap();
    assert_eq!(sink.0.lock().valid[&p].1, nar);
    assert!(fake.seen.lock().iter().all(|s| {
        s.signed_by.as_deref() == Some("CIKEY") && s.region.as_deref() == Some("us-east-1")
    }));

    // `AWS_PROFILE` when the URL names none.
    let sub = substituter(
        format!("s3://{BUCKET}?endpoint=http://{addr}"),
        &[("HOME", h), ("AWS_PROFILE", "ci")],
    );
    assert_eq!(sub.query_path_infos([p.clone()]).await.unwrap().len(), 1);

    // The default profile's (wrong) key: 403, so no binary cache.
    let sub = substituter(
        format!("s3://{BUCKET}?endpoint=http://{addr}"),
        &[("HOME", h)],
    );
    assert!(sub.query_path_infos([p.clone()]).await.unwrap().is_empty());
    let err = sub.caches()[0]
        .ensure_init(&dir(), std::time::Duration::ZERO, None)
        .await
        .unwrap_err();
    assert!(
        matches!(err, SubstError::NotABinaryCache(ref u) if u == "s3://cache"),
        "{err}"
    );
    assert!(
        fake.seen
            .lock()
            .iter()
            .any(|s| s.signed_by.as_deref() == Some("<bad>"))
    );

    // No credentials at all: anonymous requests, refused by a private
    // bucket, served by a public one.
    let n = fake.seen.lock().len();
    let sub = substituter(format!("s3://{BUCKET}?endpoint=http://{addr}"), &[]);
    assert!(sub.query_path_infos([p.clone()]).await.unwrap().is_empty());
    let after = fake.seen.lock()[n..].to_vec();
    assert!(!after.is_empty() && after.iter().all(|s| s.signed_by.is_none()));
    let mut public = FakeS3::new(t.path().to_owned());
    public.public = true;
    let seen = public.seen.clone();
    let addr = public.start().await;
    let sub = substituter(format!("s3://{BUCKET}?endpoint={addr}&scheme=http"), &[]);
    let sink = MemSink::default();
    sub.substitute(&p, sink.arc()).await.unwrap();
    assert_eq!(sink.0.lock().valid[&p].1, nar);
    assert!(seen.lock().iter().all(|s| s.signed_by.is_none()));
    // A missing narinfo of a public bucket is a 404.
    assert!(
        sub.query_path_infos([path(9, "missing")])
            .await
            .unwrap()
            .is_empty()
    );
}

#[test]
fn bad_s3_uris() {
    let t = Arc::new(
        ekabuild_subst::transfer::Transfer::new(ekabuild_subst::TransferSettings::default())
            .unwrap(),
    );
    let parse = |u: &str| {
        ekabuild_subst::BinaryCache::parse(u, t.clone(), std::time::Duration::ZERO).map(|c| {
            (
                c.uri().to_owned(),
                c.params().retry.s3.as_ref().map(|s| s.base.to_string()),
            )
        })
    };
    assert_eq!(
        parse("s3://my-cache?region=eu-west-2&profile=p&multipart-upload=true").unwrap(),
        (
            "s3://my-cache".to_owned(),
            Some("https://my-cache.s3.eu-west-2.amazonaws.com/".to_owned())
        )
    );
    assert_eq!(
        parse("s3://my.cache").unwrap().1.as_deref(),
        Some("https://s3.us-east-1.amazonaws.com/my.cache/")
    );
    assert!(parse("s3://my.cache?addressing-style=virtual").is_err());
    assert!(parse("s3://cache?addressing-style=sideways").is_err());
    assert!(parse("s3://").is_err());
}
