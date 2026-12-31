//! Determinate Nix's provenance in ekabuildd (Decision 42 (i)): carried by
//! adds (`AddToStoreNar`, `AddMultipleToStore` with
//! `versionedAddToStoreMultiple`), served with path infos, kept by a copy
//! to another daemon and across a restart; only with
//! `experimental-features = provenance`, and never seen by a stock client.

#![allow(clippy::unwrap_used)]

mod common;

use common::*;
use ekabuild_core::ValidPathInfo;
use ekabuild_wire::daemon::{AddMultipleToStoreRequest, Request, Response};
use ekabuild_wire::primitives::write_u64;
use ekabuild_wire::version::{FEATURE_PROVENANCE, FEATURE_VERSIONED_ADD_TO_STORE_MULTIPLE};
use ekabuild_wire::{WireEncode, WorkerVersion};

const CONF: &str = "experimental-features = provenance\n";
const P1: &str = r#"{"type":"tree","attrs":{"lastModified":1}}"#;
const P2: &str = r#"{"type":"derivation","meta":{},"next":{"type":"zz-unknown","x":1}}"#;

fn det_client() -> WorkerVersion {
    WorkerVersion::latest()
        .with_features([FEATURE_PROVENANCE, FEATURE_VERSIONED_ADD_TO_STORE_MULTIPLE])
}

async fn provenance_of(c: &mut Client, p: &ekabuild_core::StorePath) -> Option<String> {
    let Response::PathInfo(Some(info)) = c.call(&Request::QueryPathInfo(p.clone())).await.unwrap()
    else {
        panic!("{p} is not valid")
    };
    info.provenance
}

/// `AddMultipleToStore` of one path, its info at the session's version
/// (`versionedAddToStoreMultiple`).
async fn add_multiple(c: &mut Client, info: &ValidPathInfo, nar: &[u8]) {
    let mut body = Vec::new();
    write_u64(&mut body, 1).unwrap();
    info.encode(&c.ctx, &mut body).unwrap();
    body.extend_from_slice(nar);
    let req = Request::AddMultipleToStore(AddMultipleToStoreRequest {
        repair: false,
        dont_check_sigs: true,
    });
    c.call_framed(&req, &body).await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn provenance_survives_add_copy_and_restart() {
    let mut a = Daemon::start(&["--force-trusted"], CONF);
    let b = Daemon::start(&["--force-trusted"], CONF);
    let mut ca = a.connect_with(&det_client()).await;
    assert!(ca.version.has_feature(FEATURE_PROVENANCE));
    assert!(
        ca.version
            .has_feature(FEATURE_VERSIONED_ADD_TO_STORE_MULTIPLE)
    );

    // `AddToStoreNar` with a provenance.
    let nar1 = file_nar(b"one", false);
    let p1 = input_addressed("one");
    let mut i1 = info_for(p1.clone(), &nar1);
    i1.info.provenance = Some(P1.to_owned());
    ca.call_framed(&nar_req(i1.clone()), &nar1).await.unwrap();
    assert_eq!(provenance_of(&mut ca, &p1).await.as_deref(), Some(P1));

    // `AddMultipleToStore` with the versioned framing.
    let nar2 = file_nar(b"two", false);
    let p2 = input_addressed("two");
    let mut i2 = info_for(p2.clone(), &nar2);
    i2.info.provenance = Some(P2.to_owned());
    add_multiple(&mut ca, &i2, &nar2).await;
    assert_eq!(provenance_of(&mut ca, &p2).await.as_deref(), Some(P2));

    // A path added without one has none.
    let nar3 = file_nar(b"three", false);
    let p3 = input_addressed("three");
    ca.call_framed(&nar_req(info_for(p3.clone(), &nar3)), &nar3)
        .await
        .unwrap();
    assert_eq!(provenance_of(&mut ca, &p3).await, None);

    // A copy to another daemon (`nix copy`: path info and NAR from one,
    // `AddToStoreNar` to the other) keeps it.
    let Response::PathInfo(Some(info)) =
        ca.call(&Request::QueryPathInfo(p1.clone())).await.unwrap()
    else {
        panic!()
    };
    let nar = ca.nar_from_path(&p1).await;
    let mut cb = b.connect_with(&det_client()).await;
    cb.call_framed(
        &nar_req(ValidPathInfo {
            path: p1.clone(),
            info,
        }),
        &nar,
    )
    .await
    .unwrap();
    assert_eq!(provenance_of(&mut cb, &p1).await.as_deref(), Some(P1));

    // A stock client sees the same path infos, without provenance.
    let mut stock = a.connect().await;
    assert!(!stock.version.has_feature(FEATURE_PROVENANCE));
    assert_eq!(provenance_of(&mut stock, &p1).await, None);
    drop(stock);

    // A restart keeps it.
    drop(ca);
    a.restart(&["--force-trusted"]);
    let mut ca = a.connect_with(&det_client()).await;
    assert_eq!(provenance_of(&mut ca, &p1).await.as_deref(), Some(P1));
    assert_eq!(provenance_of(&mut ca, &p2).await.as_deref(), Some(P2));
    // `QueryPathInfos`-style re-reads see the same.
    assert_eq!(provenance_of(&mut ca, &p3).await, None);
}

/// Determinate's features are advertised to a client that offers them
/// (so `nix ps` reaches `QueryActiveBuilds`), and to no other (concern
/// 450).
#[tokio::test(flavor = "multi_thread")]
async fn determinate_features_are_advertised_on_request() {
    use ekabuild_wire::version::FEATURE_QUERY_ACTIVE_BUILDS;
    let d = Daemon::start(&["--force-trusted"], CONF);
    let v = WorkerVersion::latest().with_features([FEATURE_QUERY_ACTIVE_BUILDS]);
    let mut c = d.connect_with(&v).await;
    assert!(c.version.has_feature(FEATURE_QUERY_ACTIVE_BUILDS));
    let Response::String(json) = c.call(&Request::QueryActiveBuilds).await.unwrap() else {
        panic!()
    };
    assert!(
        serde_json::from_str::<serde_json::Value>(&json)
            .unwrap()
            .is_array()
    );
    let stock = d.connect().await;
    assert_eq!(stock.version, WorkerVersion::latest());
}

#[tokio::test(flavor = "multi_thread")]
async fn without_the_experimental_feature_it_is_not_offered() {
    let d = Daemon::start(&["--force-trusted"], "");
    let mut c = d.connect_with(&det_client()).await;
    assert!(!c.version.has_feature(FEATURE_PROVENANCE));
    // `versionedAddToStoreMultiple` is still negotiated: the inner infos
    // are at 1.38 without provenance, which is 1.16's layout.
    assert!(
        c.version
            .has_feature(FEATURE_VERSIONED_ADD_TO_STORE_MULTIPLE)
    );
    let nar = file_nar(b"x", false);
    let p = input_addressed("x");
    add_multiple(&mut c, &info_for(p.clone(), &nar), &nar).await;
    assert!(c.is_valid(&p).await);
    assert_eq!(provenance_of(&mut c, &p).await, None);
}
