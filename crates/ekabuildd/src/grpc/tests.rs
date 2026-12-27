//! The `NixRemote` front-end with a generated client over its Unix socket
//! (M7f WP16): trust from peer credentials, the batch RPCs against the
//! worker session they map onto, and `Connect` as a worker tunnel.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::BTreeSet;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use ekabuild_core::{Hash, HashAlgo, StorePath, UnkeyedValidPathInfo, ValidPathInfo};
use ekabuild_nar::NarWriter;
use ekabuild_wire::client::{WorkerClient, WorkerClientConfig};
use ekabuild_wire::{WireContext, WorkerVersion};
use futures::StreamExt;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::mpsc;
use tonic::transport::Channel;

use super::pb::{self, nix_remote_client::NixRemoteClient};
use super::zstd_stream::{Compressor, Decompressor};
use super::{Listen, parse_listen};
use crate::state::Daemon;
use crate::trees::tests::{daemon_with, pseudo};

/// A daemon serving gRPC on `<dir>/grpc.sock`; every local user trusted
/// with `trusted`.
async fn grpc_daemon(dir: &Path, trusted: bool) -> (Arc<Daemon>, PathBuf) {
    let sock = dir.join("grpc.sock");
    let s = sock.clone();
    let d = daemon_with(dir, "nix-command", move |set| {
        set.grpc_listen = format!("unix:{}", s.display());
        if trusted {
            set.set("trusted-users", "*").unwrap();
        }
    });
    let (_task, shown) = super::start(&d).await.unwrap().unwrap();
    assert_eq!(shown, format!("unix:{}", sock.display()));
    (d, sock)
}

async fn client(sock: &Path) -> NixRemoteClient<Channel> {
    let p = sock.to_path_buf();
    let ch = tonic::transport::Endpoint::try_from("http://[::]:50051")
        .unwrap()
        .connect_with_connector(tower::service_fn(move |_: tonic::transport::Uri| {
            let p = p.clone();
            async move {
                Ok::<_, std::io::Error>(hyper_util::rt::TokioIo::new(
                    tokio::net::UnixStream::connect(p).await?,
                ))
            }
        }))
        .await
        .unwrap();
    NixRemoteClient::new(ch)
}

/// An input-addressed path (`a…-foo`) holding a 200 kB file.
fn sample() -> (ValidPathInfo, Vec<u8>) {
    let data = pseudo(200_000, 11);
    let mut w = NarWriter::new(Vec::new()).unwrap();
    w.file(false, data.len() as u64).unwrap();
    w.write_all(&data).unwrap();
    let nar = w.finish().unwrap();
    let mut info = UnkeyedValidPathInfo::new(Hash::compute(HashAlgo::Sha256, &nar));
    info.nar_size = nar.len() as u64;
    (
        ValidPathInfo {
            path: StorePath::from_base_name(&format!("{}-foo", "a".repeat(32))).unwrap(),
            info,
        },
        nar,
    )
}

fn ctx16(d: &Daemon) -> WireContext {
    WireContext::worker(WorkerVersion::new(1, 16)).with_store_dir(d.store_dir().clone())
}

/// `AddMultipleToStore`'s zstd stream for one path, in two messages.
fn add_multiple(
    d: &Daemon,
    info: &ValidPathInfo,
    nar: &[u8],
    check_sigs: bool,
) -> Vec<pb::AddMultipleChunk> {
    let mut raw = 1u64.to_le_bytes().to_vec();
    raw.extend(ctx16(d).encode_to_vec(info).unwrap());
    raw.extend_from_slice(nar);
    let mut enc = Compressor::new().unwrap();
    let (a, b) = raw.split_at(raw.len() / 2);
    vec![
        pb::AddMultipleChunk {
            repair: false,
            check_sigs,
            data: enc.chunk(a).unwrap(),
        },
        pb::AddMultipleChunk {
            repair: false,
            check_sigs,
            data: [enc.chunk(b).unwrap(), enc.finish().unwrap()].concat(),
        },
    ]
}

#[test]
fn listen_addresses() {
    assert_eq!(
        parse_listen("unix:/run/x.sock").unwrap(),
        Listen::Unix("/run/x.sock".into())
    );
    assert_eq!(
        parse_listen("/run/x.sock").unwrap(),
        Listen::Unix("/run/x.sock".into())
    );
    assert!(matches!(parse_listen("127.0.0.1:7000"), Ok(Listen::Tcp(_))));
    assert!(matches!(parse_listen("[::1]:7000"), Ok(Listen::Tcp(_))));
    let e = parse_listen("0.0.0.0:7000").unwrap_err();
    assert!(e.contains("loopback"), "{e}");
    assert!(parse_listen("nonsense").is_err());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn untrusted_unix_client() {
    let dir = tempfile::tempdir().unwrap();
    let (d, sock) = grpc_daemon(dir.path(), false).await;
    let mut c = client(&sock).await;
    let info = c
        .store_info(pb::StoreInfoRequest {})
        .await
        .unwrap()
        .into_inner();
    assert_eq!(info.trusted, Some(false));

    // An unsigned input-addressed path is refused, as on the socket.
    let (pi, nar) = sample();
    let e = c
        .add_multiple_to_store(futures::stream::iter(add_multiple(&d, &pi, &nar, false)))
        .await
        .unwrap_err();
    assert!(e.message().contains("signature"), "{e:?}");
    assert!(!d.is_valid(&pi.path).unwrap());

    // No build log: NOT_FOUND.
    let e = c
        .get_build_log(pb::GetBuildLogRequest {
            drv_path: format!("{}-x.drv", "b".repeat(32)),
        })
        .await
        .unwrap_err();
    assert_eq!(e.code(), tonic::Code::NotFound);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn trusted_client_round_trip() {
    let dir = tempfile::tempdir().unwrap();
    let (d, sock) = grpc_daemon(dir.path(), true).await;
    let mut c = client(&sock).await;
    let info = c
        .store_info(pb::StoreInfoRequest {})
        .await
        .unwrap()
        .into_inner();
    assert_eq!(info.trusted, Some(true));

    let (pi, nar) = sample();
    let base = pi.path.base_name().to_owned();
    c.add_multiple_to_store(futures::stream::iter(add_multiple(&d, &pi, &nar, false)))
        .await
        .unwrap();
    assert!(d.is_valid(&pi.path).unwrap());

    let v = c
        .query_valid_paths(pb::QueryValidPathsRequest {
            paths: vec![base.clone(), format!("{}-nope", "c".repeat(32))],
            substitute: false,
        })
        .await
        .unwrap()
        .into_inner();
    assert_eq!(v.paths, vec![base.clone()]);

    let infos = c
        .query_path_infos(pb::QueryPathInfosRequest {
            paths: vec![base.clone(), format!("{}-nope", "c".repeat(32))],
        })
        .await
        .unwrap()
        .into_inner()
        .infos;
    assert_eq!(infos.len(), 1);
    let got: UnkeyedValidPathInfo = ctx16(&d).decode_exact(&infos[0].info).unwrap();
    assert_eq!(got.nar_hash, pi.info.nar_hash);
    assert_eq!(got.nar_size, pi.info.nar_size);

    // Two paths' NARs (the same one twice) through one zstd stream.
    let mut frames = c
        .fetch_nars(pb::FetchNarsRequest {
            paths: vec![base.clone(), base.clone()],
        })
        .await
        .unwrap()
        .into_inner();
    let mut dec = Decompressor::new().unwrap();
    let mut nars = [Vec::new(), Vec::new()];
    let mut eofs = [false, false];
    while let Some(f) = frames.next().await {
        let f = f.unwrap();
        let i = f.path_index as usize;
        assert!(!eofs[i], "a frame after eof");
        let mut pos = 0;
        while let Some(p) = dec.piece(&f.data, &mut pos).unwrap() {
            nars[i].extend_from_slice(&p);
        }
        eofs[i] = f.eof;
    }
    assert_eq!(eofs, [true, true]);
    assert!(nars.iter().all(|n| *n == nar));

    let m = c
        .query_missing(pb::QueryMissingRequest {
            targets: vec![base.clone()],
        })
        .await
        .unwrap()
        .into_inner();
    assert!(m.will_build.is_empty() && m.unknown.is_empty() && m.will_substitute.is_empty());

    // A bad derivation is refused before anything runs.
    let e = c
        .build_derivation(pb::BuildDerivationRequest {
            drv_path: format!("{}-x.drv", "d".repeat(32)),
            drv: vec![1, 2, 3],
            build_mode: 0,
            protocol: (1 << 8) | 37,
            assign_id: 0,
            build_timeout: 0,
            max_silent_time: 0,
        })
        .await
        .unwrap_err();
    assert_eq!(e.code(), tonic::Code::InvalidArgument);

    // `Connect`: a worker session tunnelled through zstd streams.
    let (x, y) = tokio::io::duplex(1 << 20);
    let (mut yr, mut yw) = tokio::io::split(y);
    let (tx, rx) = mpsc::channel::<pb::Chunk>(16);
    tokio::spawn(async move {
        let mut enc = Compressor::new().unwrap();
        let mut buf = vec![0u8; 64 << 10];
        loop {
            let n = yr.read(&mut buf).await.unwrap();
            if n == 0 {
                break;
            }
            let data = enc.chunk(&buf[..n]).unwrap();
            if tx.send(pb::Chunk { data }).await.is_err() {
                break;
            }
        }
    });
    let out = futures::stream::unfold(rx, |mut rx| async move { rx.recv().await.map(|c| (c, rx)) });
    let mut resp = c.connect(out).await.unwrap().into_inner();
    tokio::spawn(async move {
        let mut dec = Decompressor::new().unwrap();
        while let Some(Ok(ch)) = resp.next().await {
            let mut pos = 0;
            while let Some(p) = dec.piece(&ch.data, &mut pos).unwrap() {
                if yw.write_all(&p).await.is_err() {
                    return;
                }
            }
        }
    });
    let (xr, xw) = tokio::io::split(x);
    let mut w = WorkerClient::handshake(xr, xw, WorkerClientConfig::new(d.store_dir().clone()))
        .await
        .unwrap();
    assert!(w.is_valid_path(&pi.path).await.unwrap());
    let set: BTreeSet<_> = [pi.path.clone()].into();
    assert_eq!(w.query_valid_paths(&set, false).await.unwrap(), set);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn loopback_tcp_is_untrusted() {
    let dir = tempfile::tempdir().unwrap();
    let d = daemon_with(dir.path(), "nix-command", |s| {
        s.grpc_listen = "127.0.0.1:0".into();
        s.set("trusted-users", "*").unwrap();
    });
    let (_t, addr) = super::start(&d).await.unwrap().unwrap();
    let mut c = NixRemoteClient::connect_with(format!("http://{addr}")).await;
    let info = c
        .store_info(pb::StoreInfoRequest {})
        .await
        .unwrap()
        .into_inner();
    assert_eq!(info.trusted, Some(false), "TCP is never trusted");
}

trait ConnectWith: Sized {
    async fn connect_with(uri: String) -> Self;
}

impl ConnectWith for NixRemoteClient<Channel> {
    async fn connect_with(uri: String) -> Self {
        let ch = tonic::transport::Endpoint::try_from(uri)
            .unwrap()
            .connect()
            .await
            .unwrap();
        NixRemoteClient::new(ch)
    }
}
