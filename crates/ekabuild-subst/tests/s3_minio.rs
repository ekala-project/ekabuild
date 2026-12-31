//! `s3://` substitution against a real MinIO (an independent SigV4
//! implementation). Skipped unless a `minio` binary is found:
//! `$EKABUILD_MINIO`, else `minio` on `PATH`, else
//! `/nix/store/*-minio-*/bin/minio` (e.g. from
//! `NIXPKGS_ALLOW_INSECURE=1 nix build --impure --inputs-from . nixpkgs#minio`).

#![allow(clippy::unwrap_used)]

mod common;

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};

use common::*;
use ekabuild_subst::s3::creds::{CredentialProvider, Endpoints};
use ekabuild_subst::s3::sigv4;
use ekabuild_subst::{SubstituteOutcome, Substituter};
use reqwest::Url;

const USER: &str = "ekabuildtest";
const PASSWORD: &str = "ekabuild-secret-123";

fn find_minio() -> Option<PathBuf> {
    if let Ok(p) = std::env::var("EKABUILD_MINIO") {
        return Some(PathBuf::from(p)).filter(|p| p.is_file());
    }
    if let Some(path) = std::env::var_os("PATH") {
        for d in std::env::split_paths(&path) {
            let c = d.join("minio");
            if c.is_file() {
                return Some(c);
            }
        }
    }
    let mut found: Vec<PathBuf> = std::fs::read_dir("/nix/store")
        .ok()?
        .filter_map(|e| e.ok())
        .filter(|e| {
            let n = e.file_name();
            let n = n.to_string_lossy();
            n.contains("-minio-") && !n.ends_with(".drv") && !n.contains("go-modules")
        })
        .map(|e| e.path().join("bin/minio"))
        .filter(|p| p.is_file())
        .collect();
    found.sort();
    found.pop()
}

struct Minio {
    child: Child,
    endpoint: String,
    _dir: tempfile::TempDir,
}

impl Drop for Minio {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

async fn start_minio(bin: &Path) -> Minio {
    let dir = tempfile::tempdir().unwrap();
    let data = dir.path().join("data");
    std::fs::create_dir(&data).unwrap();
    let (port, console) = (free_port(), free_port());
    let child = Command::new(bin)
        .args(["server", "--quiet", "--address"])
        .arg(format!("127.0.0.1:{port}"))
        .arg("--console-address")
        .arg(format!("127.0.0.1:{console}"))
        .arg(&data)
        .env_clear()
        .env("HOME", dir.path())
        .env("MINIO_ROOT_USER", USER)
        .env("MINIO_ROOT_PASSWORD", PASSWORD)
        .env("MINIO_BROWSER", "off")
        .env("MINIO_UPDATE", "off")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let m = Minio {
        child,
        endpoint: format!("http://127.0.0.1:{port}"),
        _dir: dir,
    };
    let client = reqwest::Client::new();
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        let ok = client
            .get(format!("{}/minio/health/ready", m.endpoint))
            .send()
            .await
            .is_ok_and(|r| r.status().is_success());
        if ok {
            return m;
        }
        assert!(Instant::now() < deadline, "minio did not start");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

/// A signed PUT (bucket creation or object upload) with our signer.
///
/// MinIO's `/minio/health/ready` can answer before its object layer is up:
/// the first PUT then gets 503 `XMinioServerNotInitialized` (concern 392).
/// A 503 is retried, re-signed, for up to 30 s.
async fn put(client: &reqwest::Client, url: &str, body: Vec<u8>) {
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        match try_put(client, url, body.clone()).await {
            Ok(()) => return,
            Err(e)
                if e.0 == reqwest::StatusCode::SERVICE_UNAVAILABLE && Instant::now() < deadline =>
            {
                tokio::time::sleep(Duration::from_millis(200)).await;
            }
            Err(e) => panic!("PUT {url}: {}: {:?}", e.0, e.1),
        }
    }
}

async fn try_put(
    client: &reqwest::Client,
    url: &str,
    body: Vec<u8>,
) -> Result<(), (reqwest::StatusCode, String)> {
    let url = Url::parse(url).unwrap();
    let date = sigv4::amz_date(SystemTime::now());
    let hash = sigv4::sha256_hex(&body);
    let headers = vec![
        ("x-amz-content-sha256".to_owned(), hash.clone()),
        ("x-amz-date".to_owned(), date.clone()),
    ];
    let auth = sigv4::authorization(
        &sigv4::SignedRequest {
            method: "PUT",
            url: &url,
            headers: &headers,
            payload_hash: &hash,
        },
        USER,
        PASSWORD,
        "us-east-1",
        "s3",
        &date,
    );
    let mut req = client
        .put(url.clone())
        .header("authorization", auth)
        .body(body);
    for (k, v) in headers {
        req = req.header(k, v);
    }
    let resp = req.send().await.unwrap();
    let status = resp.status();
    if status.is_success() {
        Ok(())
    } else {
        Err((status, resp.text().await.unwrap_or_default()))
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn minio_binary_cache() {
    let Some(bin) = find_minio() else {
        eprintln!("skipping: no minio binary (set EKABUILD_MINIO)");
        return;
    };
    let minio = start_minio(&bin).await;
    let client = reqwest::Client::new();
    let bucket = "nix-cache";
    put(&client, &format!("{}/{bucket}", minio.endpoint), Vec::new()).await;

    // Publish a binary cache.
    let t = tempfile::tempdir().unwrap();
    let p = path(1, "minio-hello");
    let nar = nar_dir(&[("hello", b"hello from minio")]);
    let ni = write_cache(
        t.path(),
        "StoreDir: /nix/store\nPriority: 30\n",
        &[Entry::new(info_for(&p, &nar, &[]), nar.clone())],
    )
    .remove(0);
    for rel in [
        "nix-cache-info".to_owned(),
        format!("{}.narinfo", p.hash_part()),
        ni.url.clone(),
    ] {
        let body = std::fs::read(t.path().join(&rel)).unwrap();
        put(&client, &format!("{}/{bucket}/{rel}", minio.endpoint), body).await;
    }

    let sub = |vars: &[(&str, &str)], params: &str| {
        let m: HashMap<String, String> = vars
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .chain([("AWS_EC2_METADATA_DISABLED".to_owned(), "true".to_owned())])
            .collect();
        let mut cfg = config(vec![format!(
            "s3://{bucket}?endpoint={}{params}",
            minio.endpoint
        )]);
        cfg.transfer.aws = Some(Arc::new(CredentialProvider::new(
            Arc::new(move |k| m.get(k).cloned()),
            Endpoints::default(),
        )));
        Substituter::new(&cfg).unwrap()
    };

    // Signed with the environment's credentials.
    let s = sub(
        &[
            ("AWS_ACCESS_KEY_ID", USER),
            ("AWS_SECRET_ACCESS_KEY", PASSWORD),
        ],
        "&region=us-east-1",
    );
    let sink = MemSink::default();
    let out = s.substitute(&p, sink.arc()).await.unwrap();
    assert!(matches!(out, SubstituteOutcome::Substituted(_)));
    assert_eq!(sink.0.lock().valid[&p].1, nar);
    assert_eq!(s.caches()[0].priority(), 30);
    // A missing narinfo is absent (MinIO: 404 with credentials).
    assert!(
        s.query_path_infos([path(2, "absent")])
            .await
            .unwrap()
            .is_empty()
    );

    // A profile from the shared credentials file.
    let home = tempfile::tempdir().unwrap();
    std::fs::create_dir(home.path().join(".aws")).unwrap();
    std::fs::write(
        home.path().join(".aws/credentials"),
        format!("[minio]\naws_access_key_id = {USER}\naws_secret_access_key = {PASSWORD}\n"),
    )
    .unwrap();
    let s = sub(&[("HOME", home.path().to_str().unwrap())], "&profile=minio");
    assert_eq!(s.query_path_infos([p.clone()]).await.unwrap().len(), 1);

    // A wrong secret or no credentials: MinIO refuses (403), so the
    // bucket is not a binary cache for us.
    for vars in [
        &[
            ("AWS_ACCESS_KEY_ID", USER),
            ("AWS_SECRET_ACCESS_KEY", "wrong-secret-000"),
        ][..],
        &[][..],
    ] {
        let s = sub(vars, "");
        assert!(s.query_path_infos([p.clone()]).await.unwrap().is_empty());
        assert!(
            s.caches()[0]
                .ensure_init(&dir(), Duration::ZERO, None)
                .await
                .is_err()
        );
    }
}
