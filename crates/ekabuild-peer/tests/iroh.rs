//! Two (or three) in-process iroh endpoints on loopback, relays off
//! (`docs/m6-design.md` §2.2, §8.1): streams through [`IrohConnector`],
//! one QUIC connection per peer, and node ids outside `peer-allow`
//! refused before any stream is served.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use ekabuild_peer::iroh::{
    AllowList, Endpoint, EndpointConfig, IrohConnector, PeerStream, PeerTarget, SecretKey,
    StreamHandler, accept_loop, bind,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// A listening endpoint on loopback admitting `allow`, echoing every
/// stream back with the peer's node id in front; counts streams served.
async fn echo_server(allow: AllowList) -> (Endpoint, Arc<AtomicUsize>) {
    let cfg = EndpointConfig {
        listen: vec!["127.0.0.1:0".parse().unwrap()],
        ..EndpointConfig::dial_only(SecretKey::generate())
    };
    let ep = bind(&cfg, Some(allow.clone())).await.unwrap();
    let served = Arc::new(AtomicUsize::new(0));
    let n = Arc::clone(&served);
    let handler: StreamHandler = Arc::new(move |s: PeerStream| {
        let n = Arc::clone(&n);
        Box::pin(async move {
            n.fetch_add(1, Ordering::SeqCst);
            let PeerStream {
                node,
                mut recv,
                mut send,
                ..
            } = s;
            let mut buf = Vec::new();
            AsyncReadExt::read_to_end(&mut recv, &mut buf)
                .await
                .unwrap();
            send.write_all(node.to_string().as_bytes()).await.unwrap();
            send.write_all(b":").await.unwrap();
            send.write_all(&buf).await.unwrap();
            send.shutdown().await.unwrap();
            // Let the peer read before the stream is dropped.
            let _ = send.stopped().await;
        })
    });
    tokio::spawn(accept_loop(ep.clone(), allow, handler));
    (ep, served)
}

fn target(ep: &Endpoint) -> PeerTarget {
    PeerTarget {
        node: ep.id(),
        addrs: ep.bound_sockets(),
        relay: None,
    }
}

async fn round_trip(c: &IrohConnector, t: &PeerTarget, msg: &[u8]) -> std::io::Result<Vec<u8>> {
    let (mut send, mut recv, _conn) = c.open(t).await?;
    send.write_all(msg).await?;
    send.shutdown().await?;
    let mut out = Vec::new();
    AsyncReadExt::read_to_end(&mut recv, &mut out).await?;
    Ok(out)
}

#[tokio::test(flavor = "multi_thread")]
async fn streams_between_two_endpoints() {
    let client_key = SecretKey::generate();
    let client_id = client_key.public();
    let (server, served) = echo_server(AllowList::new([client_id])).await;
    let t = target(&server);
    // Dial-only: binds an endpoint on first use.
    let c = IrohConnector::new(EndpointConfig::dial_only(client_key));
    let got = tokio::time::timeout(Duration::from_secs(30), round_trip(&c, &t, b"hello"))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(got, format!("{client_id}:hello").into_bytes());
    assert_eq!(c.endpoint().await.unwrap().id(), client_id);

    // Many sessions at once share the connection.
    let first = c.connection(&t).await.unwrap().stable_id();
    let all = futures::future::join_all((0..8).map(|i| {
        let (c, t) = (c.clone(), t.clone());
        async move { round_trip(&c, &t, format!("s{i}").as_bytes()).await }
    }))
    .await;
    for (i, r) in all.into_iter().enumerate() {
        assert_eq!(r.unwrap(), format!("{client_id}:s{i}").into_bytes());
    }
    assert_eq!(c.connection(&t).await.unwrap().stable_id(), first);
    assert_eq!(served.load(Ordering::SeqCst), 9);

    // A closed connection is replaced on the next open.
    c.close_all();
    tokio::time::sleep(Duration::from_millis(100)).await;
    let got = round_trip(&c, &t, b"again").await.unwrap();
    assert_eq!(got, format!("{client_id}:again").into_bytes());
    assert_ne!(c.connection(&t).await.unwrap().stable_id(), first);
}

#[tokio::test(flavor = "multi_thread")]
async fn unknown_node_ids_are_refused() {
    let friend = SecretKey::generate();
    let allow = AllowList::new([friend.public()]);
    let (server, served) = echo_server(allow.clone()).await;
    let t = target(&server);

    let stranger = IrohConnector::new(EndpointConfig::dial_only(SecretKey::generate()));
    let r = tokio::time::timeout(Duration::from_secs(30), round_trip(&stranger, &t, b"hi"))
        .await
        .unwrap();
    assert!(r.is_err(), "{r:?}");
    assert_eq!(served.load(Ordering::SeqCst), 0);

    // The friend gets through; the list is live.
    let ok = IrohConnector::new(EndpointConfig::dial_only(friend));
    assert!(round_trip(&ok, &t, b"hi").await.is_ok());
    assert_eq!(served.load(Ordering::SeqCst), 1);
    let ep = stranger.endpoint().await.unwrap();
    allow.insert(ep.id());
    let fresh = IrohConnector::with_endpoint(ep);
    assert!(round_trip(&fresh, &t, b"hi").await.is_ok());
    assert_eq!(served.load(Ordering::SeqCst), 2);
}

#[tokio::test(flavor = "multi_thread")]
async fn handshakes_are_rate_limited_per_source() {
    let keys: Vec<SecretKey> = (0..3).map(|_| SecretKey::generate()).collect();
    let allow = AllowList::new(keys.iter().map(SecretKey::public));
    // Two at once from one source (all of these are 127.0.0.1), then one
    // a minute.
    allow.limit_handshakes(1, 2);
    let (server, served) = echo_server(allow.clone()).await;
    let t = target(&server);
    for k in &keys[..2] {
        let c = IrohConnector::new(EndpointConfig::dial_only(k.clone()));
        assert!(round_trip(&c, &t, b"hi").await.is_ok());
    }
    // The third node is allowed, but its source is over the limit.
    let c = IrohConnector::new(EndpointConfig::dial_only(keys[2].clone()));
    let r = tokio::time::timeout(Duration::from_secs(30), round_trip(&c, &t, b"hi"))
        .await
        .unwrap();
    assert!(r.is_err(), "{r:?}");
    assert_eq!(served.load(Ordering::SeqCst), 2);
    // Unlimited again: admitted.
    allow.limit_handshakes(0, 1);
    let c = IrohConnector::new(EndpointConfig::dial_only(keys[2].clone()));
    assert!(round_trip(&c, &t, b"hi").await.is_ok());
    assert_eq!(served.load(Ordering::SeqCst), 3);
}
