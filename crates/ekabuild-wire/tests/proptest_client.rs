//! The async clients on garbage: whatever the peer sends, every call ends
//! (with an error, almost always) without panicking or hanging.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::BTreeSet;
use std::time::Duration;

use ekabuild_core::{
    DerivedPath, DrvOutput, Hash, HashAlgo, StoreDir, StorePath, UnkeyedValidPathInfo,
    ValidPathInfo,
};
use ekabuild_wire::WorkerVersion;
use ekabuild_wire::client::{ServeClient, ServeClientConfig, WorkerClient, WorkerClientConfig};
use ekabuild_wire::daemon::{BasicDerivation, ClientSettings};
use ekabuild_wire::primitives::{write_bytes, write_strings, write_u64};
use ekabuild_wire::serve::{BuildOptions, SERVE_MAGIC_2};
use ekabuild_wire::worker::{BuildMode, StderrCode, WORKER_MAGIC_2};
use proptest::prelude::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt, split};

fn sp(name: &str) -> StorePath {
    StorePath::from_base_name(&format!("g1w7hy3qg1w7hy3qg1w7hy3qg1w7hy3q-{name}")).unwrap()
}

/// Pieces that look like protocol data, so garbage reaches past the first
/// read.
fn token() -> impl Strategy<Value = Vec<u8>> {
    prop_oneof![
        any::<u64>().prop_map(|n| n.to_le_bytes().to_vec()),
        (0u64..4).prop_map(|n| n.to_le_bytes().to_vec()),
        prop::sample::select(StderrCode::ALL.to_vec())
            .prop_map(|c| (c as u64).to_le_bytes().to_vec()),
        "[a-z/0-9.-]{0,40}".prop_map(|s| {
            let mut v = Vec::new();
            write_bytes(&mut v, s.as_bytes()).unwrap();
            v
        }),
        prop::collection::vec(any::<u8>(), 0..24),
    ]
}

fn garbage() -> impl Strategy<Value = Vec<u8>> {
    prop::collection::vec(token(), 0..40).prop_map(|ts| ts.concat())
}

/// A 1.38 daemon greeting up to and including the startup `STDERR_LAST`.
fn worker_greeting(minor: u8) -> Vec<u8> {
    let mut v = Vec::new();
    write_u64(&mut v, WORKER_MAGIC_2).unwrap();
    write_u64(&mut v, 0x100 | u64::from(minor)).unwrap();
    if minor >= 38 {
        write_strings(&mut v, ["realisation-with-path-not-hash", "addTempRoots"]).unwrap();
    }
    if minor >= 33 {
        write_bytes(&mut v, b"2.37.0").unwrap();
    }
    if minor >= 35 {
        write_u64(&mut v, 1).unwrap();
    }
    write_u64(&mut v, StderrCode::Last as u64).unwrap();
    v
}

/// Run `f` against a peer that sends `script` and then closes, draining
/// whatever the client sends.
fn with_peer<F, Fut>(script: Vec<u8>, f: F)
where
    F: FnOnce(
        tokio::io::ReadHalf<tokio::io::DuplexStream>,
        tokio::io::WriteHalf<tokio::io::DuplexStream>,
    ) -> Fut,
    Fut: std::future::Future<Output = ()>,
{
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async move {
        let (c, s) = tokio::io::duplex(1 << 16);
        let peer = tokio::spawn(async move {
            let (mut r, mut w) = split(s);
            let _ = w.write_all(&script).await;
            let _ = w.shutdown().await;
            drop(w);
            let mut sink = Vec::new();
            let _ = r.read_to_end(&mut sink).await;
        });
        let (r, w) = split(c);
        tokio::time::timeout(Duration::from_secs(20), f(r, w))
            .await
            .expect("client hung on garbage");
        peer.abort();
    });
}

fn nar() -> Vec<u8> {
    let mut v = Vec::new();
    for t in [
        "nix-archive-1",
        "(",
        "type",
        "regular",
        "contents",
        "x",
        ")",
    ] {
        write_bytes(&mut v, t.as_bytes()).unwrap();
    }
    v
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(96))]

    #[test]
    fn worker_handshake_on_garbage(g in garbage()) {
        with_peer(g, |r, w| async move {
            let _ = WorkerClient::handshake(r, w, WorkerClientConfig::default()).await;
        });
    }

    #[test]
    fn worker_ops_on_garbage(minor in prop::sample::select(vec![18u8, 21, 25, 30, 34, 37, 38]), g in garbage()) {
        let mut script = worker_greeting(minor);
        script.extend_from_slice(&g);
        with_peer(script, |r, w| async move {
            let version = if minor >= 38 {
                WorkerClientConfig::default().version
            } else {
                WorkerVersion::new(1, minor)
            };
            let cfg = WorkerClientConfig::default().with_version(version);
            let Ok(mut c) = WorkerClient::handshake(r, w, cfg).await else {
                panic!("valid greeting refused");
            };
            let p = sp("a");
            let n = nar();
            let mut info = UnkeyedValidPathInfo::new(Hash::compute(HashAlgo::Sha256, &n));
            info.nar_size = n.len() as u64;
            let info = ValidPathInfo { path: p.clone(), info };
            // Each call ends; once the stream is exhausted they all fail.
            let _ = c.set_options(&ClientSettings::default()).await;
            let _ = c.query_path_info(&p).await;
            let _ = c.query_valid_paths(&BTreeSet::from([p.clone()]), true).await;
            let _ = c.nar_from_path(&p, &mut Vec::new()).await;
            let _ = c.add_to_store_nar(&info, n.as_slice(), false, false).await;
            let _ = c.add_multiple_to_store([(info.clone(), n.as_slice())], false, false).await;
            let _ = c.build_derivation(&sp("x.drv"), &BasicDerivation::default(), BuildMode::Normal).await;
            let _ = c.build_paths_with_results(&[DerivedPath::Opaque(p.clone())], BuildMode::Normal).await;
            let _ = c.query_realisation(&DrvOutput { drv_path: sp("x.drv"), output_name: "out".into() }).await;
            let _ = c.add_temp_roots(&BTreeSet::from([p.clone()])).await;
            let _ = c.query_missing(&[DerivedPath::Opaque(p)]).await;
        });
    }

    #[test]
    fn serve_on_garbage(minor in 5u8..=8, g in garbage(), prefix in any::<bool>()) {
        let mut script = Vec::new();
        if prefix {
            write_u64(&mut script, SERVE_MAGIC_2).unwrap();
            write_u64(&mut script, 0x200 | u64::from(minor)).unwrap();
        }
        script.extend_from_slice(&g);
        with_peer(script, |r, w| async move {
            let Ok(mut c) = ServeClient::handshake(r, w, ServeClientConfig::new(StoreDir::default())).await else {
                return;
            };
            let p = sp("a");
            let n = nar();
            let mut info = UnkeyedValidPathInfo::new(Hash::compute(HashAlgo::Sha256, &n));
            info.nar_size = n.len() as u64;
            let info = ValidPathInfo { path: p.clone(), info };
            let set = BTreeSet::from([p.clone()]);
            let _ = c.query_valid_paths(&set, false, false).await;
            let _ = c.query_path_infos(&set).await;
            let _ = c.nar_from_path(&p, &mut Vec::new()).await;
            let _ = c.add_to_store_nar(&info, n.as_slice()).await;
            let _ = c.import_paths([(info, n.as_slice())]).await;
            let _ = c.build_derivation(&sp("x.drv"), &BasicDerivation::default(), &BuildOptions::default()).await;
        });
    }
}
