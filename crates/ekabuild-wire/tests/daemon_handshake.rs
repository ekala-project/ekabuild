//! The async server handshake against upstream's handshake vectors
//! (`nix:src/libstore-tests/data/worker-protocol/`): `handshake-to-client.bin`
//! (the daemon's greeting at 1.10) and `client-handshake-info_1_{30,33,35}.bin`
//! (what the daemon sends after the version exchange).
//!
//! The data files are LGPL and are read at test time, never copied.

#![allow(clippy::unwrap_used)]

use std::path::PathBuf;

use ekabuild_wire::WorkerVersion;
use ekabuild_wire::daemon::{ServeError, ServerConfig, ServerConnection};
use ekabuild_wire::primitives::write_u64;
use ekabuild_wire::worker::{TrustedFlag, WORKER_MAGIC_1};
use tokio::io::{AsyncReadExt, AsyncWriteExt, split};

fn vector(name: &str) -> Vec<u8> {
    let root = std::env::var_os("EKABUILD_NIX_SRC")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../../nix"));
    let path = root
        .join("src/libstore-tests/data/worker-protocol")
        .join(format!("{name}.bin"));
    std::fs::read(&path).unwrap_or_else(|e| {
        panic!(
            "reading {}: {e}. Set EKABUILD_NIX_SRC to a checkout of Nix 2.37.0 (2984107c).",
            path.display()
        )
    })
}

/// Run the server handshake on `client_bytes`; return everything the server
/// wrote (until it closed the connection) and the negotiated version.
async fn run(
    cfg: ServerConfig,
    client_bytes: Vec<u8>,
) -> (Vec<u8>, Result<WorkerVersion, ServeError>) {
    let (c, s) = tokio::io::duplex(1 << 16);
    let server = tokio::spawn(async move {
        let (sr, sw) = split(s);
        // Dropping the connection closes the server's side.
        ServerConnection::handshake(sr, sw, cfg)
            .await
            .map(|conn| conn.version().clone())
    });
    let (mut cr, mut cw) = split(c);
    cw.write_all(&client_bytes).await.unwrap();
    cw.shutdown().await.unwrap();
    let res = server.await.unwrap();
    let mut out = Vec::new();
    cr.read_to_end(&mut out).await.unwrap();
    (out, res)
}

fn greeting(version: u64) -> Vec<u8> {
    let mut v = Vec::new();
    write_u64(&mut v, WORKER_MAGIC_1).unwrap();
    write_u64(&mut v, version).unwrap();
    v
}

/// `handshake_log`: a daemon at 1.10 greeting a 1.10 client writes exactly
/// the vector, then refuses the version (below 1.18) without a message.
#[tokio::test]
async fn handshake_to_client() {
    let to_client = vector("handshake-to-client");
    let mut cfg = ServerConfig::new(true);
    cfg.version = WorkerVersion::new(1, 10);
    let (out, res) = run(cfg.clone(), greeting(0x10a)).await;
    assert_eq!(out, to_client);
    assert!(matches!(res, Err(ServeError::ClientTooOld(_))));

    // Truncated client input fails cleanly; the greeting goes out once the
    // magic is in.
    let full = greeting(0x10a);
    for len in 0..full.len() {
        let (out, res) = run(cfg.clone(), full[..len].to_vec()).await;
        assert!(matches!(res, Err(ServeError::Wire(_))), "len {len}");
        assert_eq!(out.is_empty(), len < 8, "len {len}");
    }
}

/// `client-handshake-info_*`: each vector is two `ClientHandshakeInfo`s, as
/// upstream's test writes a pair. Our server writes one per handshake;
/// concatenated, the post-greeting bytes must match.
#[tokio::test]
async fn client_handshake_info() {
    type Info = (&'static str, Option<TrustedFlag>);
    let cases: [(u8, [Info; 2]); 3] = [
        (30, [("foo", None), ("bar", None)]),
        (33, [("foo", None), ("bar", None)]),
        (
            35,
            [
                ("foo", Some(TrustedFlag::NotTrusted)),
                ("bar", Some(TrustedFlag::Trusted)),
            ],
        ),
    ];
    for (minor, infos) in cases {
        let want = vector(&format!("client-handshake-info_1_{minor}"));
        let mut got = Vec::new();
        for (nix_version, trust) in infos {
            let mut cfg = ServerConfig::new(true);
            cfg.daemon_nix_version = nix_version.into();
            cfg.remote_trusts_us = trust;
            let mut client = greeting(0x100 | u64::from(minor));
            write_u64(&mut client, 0).unwrap(); // CPU affinity
            write_u64(&mut client, 0).unwrap(); // reserveSpace
            let (out, version) = run(cfg, client).await;
            let version = version.unwrap();
            assert_eq!(version, WorkerVersion::new(1, minor));
            // Greeting: magic 2 and our version (1.38).
            assert_eq!(&out[..8], &0x6478_696fu64.to_le_bytes());
            assert_eq!(&out[8..16], &0x126u64.to_le_bytes());
            got.extend_from_slice(&out[16..]);
        }
        assert_eq!(got, want, "client-handshake-info_1_{minor}");
    }
}
