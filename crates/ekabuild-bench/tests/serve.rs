//! The counting server: ranges, 404s and the byte counters.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use ekabuild_bench::{Class, spawn};

#[tokio::test]
async fn counts_bodies_by_class() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    std::fs::create_dir_all(root.join("cas/v1/p")).unwrap();
    std::fs::write(root.join("nix-cache-info"), "StoreDir: /nix/store\n").unwrap();
    let pack: Vec<u8> = (0..100_000u32).map(|i| (i % 251) as u8).collect();
    std::fs::write(root.join("cas/v1/p/x.ekbp"), &pack).unwrap();
    let (addr, server) = spawn(root.to_owned(), "127.0.0.1:0").await.unwrap();
    let base = format!("http://{addr}");
    let c = reqwest::Client::new();

    let r = c
        .get(format!("{base}/cas/v1/p/x.ekbp"))
        .header("Range", "bytes=10-19")
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 206);
    assert_eq!(
        r.headers()["content-range"].to_str().unwrap(),
        "bytes 10-19/100000"
    );
    assert_eq!(r.bytes().await.unwrap().as_ref(), &pack[10..20]);

    let whole = c
        .get(format!("{base}/cas/v1/p/x.ekbp"))
        .send()
        .await
        .unwrap();
    assert_eq!(whole.bytes().await.unwrap().len(), pack.len());

    let r = c.get(format!("{base}/abc.narinfo")).send().await.unwrap();
    assert_eq!(r.status(), 404);
    let r = c.get(format!("{base}/../etc/passwd")).send().await.unwrap();
    assert_eq!(r.status(), 404);
    let r = c
        .head(format!("{base}/nix-cache-info"))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);

    assert_eq!(server.stats.bytes(Class::Pack), 10 + pack.len() as u64);
    assert_eq!(server.stats.requests(Class::Pack), 2);
    assert_eq!(server.stats.bytes(Class::Info), 0, "HEAD has no body");
    let s: serde_json::Value = c
        .get(format!("{base}/_stats"))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .map(|t| serde_json::from_str(&t).unwrap())
        .unwrap();
    assert_eq!(s["pack"]["ranges"], 1);
    assert_eq!(s["narinfo"]["not_found"], 1);
    assert_eq!(s["total"]["bytes"], 100_010);

    let before: serde_json::Value = c
        .post(format!("{base}/_reset"))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .map(|t| serde_json::from_str(&t).unwrap())
        .unwrap();
    assert_eq!(before["pack"]["bytes"], 100_010);
    assert_eq!(server.stats.bytes(Class::Pack), 0);
}
