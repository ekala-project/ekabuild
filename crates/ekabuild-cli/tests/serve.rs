//! ekabuildd's opt-in HTTP cache endpoint and the `ekacas+file://` local
//! source (`docs/m4-design.md` §5.5, WP6): one ekabuildd as the substituter
//! of another (object by object, through `Range` reads of its packs), the
//! served layout read the stock way, range semantics, push authentication,
//! and another instance's state dir read in place.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::path::Path;

use common::{Daemon, key, seeded_with, write_key};
use ekabuild_core::{HashAlgo, StorePath};
use ekabuild_store::testutil::TestDir;
use ekabuild_subst::{NarInfo, PublicKeys};
use ekabuild_wire::daemon::Request;
use ekacas::PathManifest;
use ekacas::layout::{manifest_path, narinfo_path};
use ekacas::pack::parse_record_raw;
use reqwest::StatusCode;
use reqwest::header::{AUTHORIZATION, CONTENT_RANGE, RANGE, WWW_AUTHENTICATE};
use sha2::{Digest as _, Sha256};

/// The configuration of a serving daemon that signs on serve.
fn serving_conf(home: &Path, token: Option<&str>) -> String {
    format!(
        "{}cas-serve-secret-key-file = {}\n",
        Daemon::serve_conf(home, token),
        write_key(home).display()
    )
}

/// The `range requests` counter of a daemon's CAS substitutions.
fn range_requests(d: &Daemon) -> u64 {
    let (_, line) = ekabuild_store::read_cas_substitution(&d.ekabuild_state())
        .unwrap()
        .expect("CAS substitution counters");
    let n = line
        .split(" range requests")
        .next()
        .and_then(|s| s.rsplit(' ').next())
        .unwrap_or_else(|| panic!("no range count in '{line}'"));
    n.parse().unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn ekabuildd_substitutes_from_another_ekabuildd() {
    let home = TestDir::new().unwrap();
    let (a, paths) = seeded_with(300 << 10, &serving_conf(home.path(), None)).await;
    let url = a.cache_url.clone().unwrap();
    let (lib, app) = (&paths[0].0, &paths[1].0);
    let pk = key().to_public_key().unwrap().to_string_repr();

    // B shares A's logical store dir; it has A as its only substituter.
    let b = Daemon::start_relocated(&a.store_dir, "");
    let mut c = b.connect().await;
    c.set_options(&[("substituters", &url), ("trusted-public-keys", &pk)])
        .await;
    c.call(&Request::EnsurePath(app.clone())).await.unwrap();
    assert_eq!(c.nar_from_path(app).await, paths[1].1);
    assert_eq!(c.nar_from_path(lib).await, paths[0].1);
    // Object by object, through ranges of A's packs (not NARs).
    assert!(range_requests(&b) > 0);
    let script = b.real_store_dir().join(app.base_name()).join("bin/app");
    assert!(
        std::fs::read_to_string(script)
            .unwrap()
            .contains("exec cat")
    );

    // Without A's key, B refuses A's (signed-on-serve) paths.
    let b2 = Daemon::start_relocated(&a.store_dir, "");
    let mut c2 = b2.connect().await;
    c2.set_options(&[("substituters", &url), ("trusted-public-keys", "")])
        .await;
    assert!(c2.call(&Request::EnsurePath(lib.clone())).await.is_err());
    assert!(!c2.is_valid(lib).await);
}

#[tokio::test(flavor = "multi_thread")]
async fn serves_the_static_layout_with_ranges() {
    let home = TestDir::new().unwrap();
    let (a, paths) = seeded_with(300 << 10, &serving_conf(home.path(), None)).await;
    let url = a.cache_url.clone().unwrap();
    let http = reqwest::Client::new();
    let get = |rel: String| http.get(format!("{url}/{rel}"));

    let info = get("nix-cache-info".into()).send().await.unwrap();
    assert_eq!(info.status(), StatusCode::OK);
    let info = info.text().await.unwrap();
    assert!(info.contains(&format!("StoreDir: {}\n", a.store_dir.as_str())));
    assert!(info.contains("CASLayout: v1\n"));

    let mut trusted = PublicKeys::new();
    trusted.insert(key().to_public_key().unwrap());
    let (lib, lib_nar) = &paths[0];
    let hp = lib.hash_part();

    // The narinfo: stock fields signed on serve, plus the CAS fields; its
    // NAR is the path's.
    let text = get(narinfo_path(hp).unwrap())
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    let ni = NarInfo::parse(&a.store_dir, &text, "test").unwrap();
    assert_eq!(&ni.path, lib);
    assert_eq!(
        ekabuild_subst::signing::check_signatures(&a.store_dir, &ni.to_path_info(), &trusted),
        1
    );
    assert!(text.contains(&format!("CASManifest: {}\n", manifest_path(hp).unwrap())));
    assert!(text.contains("CASSig: cache.test-1:"));
    let nar = get(ni.url.clone()).send().await.unwrap();
    assert_eq!(nar.status(), StatusCode::OK);
    assert_eq!(&nar.bytes().await.unwrap()[..], &lib_nar[..]);
    assert_eq!(ni.nar_hash.algo(), HashAlgo::Sha256);
    assert_eq!(ni.nar_hash.digest(), Sha256::digest(lib_nar).as_slice());

    // The manifest: CASSig by the key, every object located in A's packs.
    let mbytes = get(manifest_path(hp).unwrap()).send().await.unwrap();
    assert_eq!(mbytes.status(), StatusCode::OK);
    let m = PathManifest::decode(&mbytes.bytes().await.unwrap()).unwrap();
    let pk = key().to_public_key().unwrap();
    assert_eq!(
        m.statement
            .count_valid_cas_sigs(&m.cas_sigs, |n| (n == pk.name).then_some(&pk)),
        1
    );
    assert!(m.layout.len() > 5);
    for ((kind, digest), loc) in m.layout.locations() {
        assert!(loc.pack.starts_with("cas/v1/local/pack-"), "{}", loc.pack);
        let end = loc.offset + u64::from(loc.record_len) - 1;
        let r = get(loc.pack.to_string())
            .header(RANGE, format!("bytes={}-{end}", loc.offset))
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::PARTIAL_CONTENT);
        let cr = r.headers()[CONTENT_RANGE].to_str().unwrap().to_owned();
        assert!(
            cr.starts_with(&format!("bytes {}-{end}/", loc.offset)),
            "{cr}"
        );
        let rec = r.bytes().await.unwrap();
        assert_eq!(rec.len(), loc.record_len as usize);
        let (h, n, _) = parse_record_raw(&rec).unwrap();
        assert_eq!((h.kind, h.digest, n), (*kind, *digest, rec.len()));
    }

    // Range edge cases on a pack: suffix, open-ended, past the end, none.
    let pack = m.layout.pack_urls().into_iter().next().unwrap().to_string();
    let whole = get(pack.clone()).send().await.unwrap();
    assert_eq!(whole.status(), StatusCode::OK);
    assert_eq!(whole.headers()["accept-ranges"], "bytes");
    let whole = whole.bytes().await.unwrap();
    let size = whole.len();
    let tail = get(pack.clone())
        .header(RANGE, "bytes=-10")
        .send()
        .await
        .unwrap();
    assert_eq!(tail.status(), StatusCode::PARTIAL_CONTENT);
    assert_eq!(
        tail.headers()[CONTENT_RANGE],
        format!("bytes {}-{}/{size}", size - 10, size - 1).as_str()
    );
    assert_eq!(tail.bytes().await.unwrap(), whole[size - 10..]);
    let open = get(pack.clone())
        .header(RANGE, "bytes=8-")
        .send()
        .await
        .unwrap();
    assert_eq!(open.status(), StatusCode::PARTIAL_CONTENT);
    assert_eq!(open.bytes().await.unwrap(), whole[8..]);
    let past = get(pack.clone())
        .header(RANGE, format!("bytes={size}-"))
        .send()
        .await
        .unwrap();
    assert_eq!(past.status(), StatusCode::RANGE_NOT_SATISFIABLE);
    assert_eq!(
        past.headers()[CONTENT_RANGE],
        format!("bytes */{size}").as_str()
    );

    // HEAD, absent files, and paths outside the layout.
    let head = http
        .head(format!("{url}/{}", manifest_path(hp).unwrap()))
        .send()
        .await
        .unwrap();
    assert_eq!(head.status(), StatusCode::OK);
    let absent = StorePath::from_base_name("00000000000000000000000000000000-absent").unwrap();
    for rel in [
        narinfo_path(absent.hash_part()).unwrap(),
        manifest_path(absent.hash_part()).unwrap(),
        format!("nar/{}.nar", absent.hash_part()),
        "cas/v1/local/pack-9999999999.ekp".to_owned(),
        "cas/v1/local/../../etc/passwd".to_owned(),
        "db/ekabuild.sqlite".to_owned(),
    ] {
        let r = get(rel.clone()).send().await.unwrap();
        assert_eq!(r.status(), StatusCode::NOT_FOUND, "{rel}");
    }
    // Push is off without a token file.
    let r = http
        .post(format!("{url}/cas/v1/push/missing"))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::FORBIDDEN);
}

#[tokio::test(flavor = "multi_thread")]
async fn push_endpoints_require_the_token() {
    let home = TestDir::new().unwrap();
    let (a, paths) = seeded_with(1 << 10, &serving_conf(home.path(), Some("s3cret"))).await;
    let url = a.cache_url.clone().unwrap();
    let http = reqwest::Client::new();
    let post = |rel: &str| http.post(format!("{url}/cas/v1/push/{rel}"));
    let put = |rel: &str| http.put(format!("{url}/cas/v1/push/{rel}"));

    // No token, a wrong one, another scheme: 401 with a challenge.
    for auth in [None, Some("Bearer wrong"), Some("Basic czNjcmV0")] {
        let mut req = post("missing").body(vec![0u8; 33]);
        if let Some(a) = auth {
            req = req.header(AUTHORIZATION, a);
        }
        let r = req.send().await.unwrap();
        assert_eq!(r.status(), StatusCode::UNAUTHORIZED, "{auth:?}");
        assert_eq!(r.headers()[WWW_AUTHENTICATE], "Bearer");
    }
    for rel in ["pack", "path/00000000000000000000000000000000"] {
        let r = put(rel).body(vec![1, 2, 3]).send().await.unwrap();
        assert_eq!(r.status(), StatusCode::UNAUTHORIZED, "{rel}");
    }

    // With the token: an absent key is reported missing; bad bodies are
    // refused.
    let ok = |r: reqwest::RequestBuilder| r.bearer_auth("s3cret");
    let mut key = vec![1u8];
    key.extend_from_slice(&[0xab; 32]);
    let r = ok(post("missing")).body(key.clone()).send().await.unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    assert_eq!(r.bytes().await.unwrap(), key);
    let r = ok(post("missing")).body(vec![0u8; 5]).send().await.unwrap();
    assert_eq!(r.status(), StatusCode::BAD_REQUEST);
    let r = ok(put("pack"))
        .body(b"not a pack".to_vec())
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::BAD_REQUEST);
    let (lib, _) = &paths[0];
    let r = ok(put(&format!("path/{}", lib.hash_part())))
        .body(b"not a manifest".to_vec())
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::BAD_REQUEST);
    // A valid manifest under another hash part.
    let m = http
        .get(format!("{url}/{}", manifest_path(lib.hash_part()).unwrap()))
        .send()
        .await
        .unwrap()
        .bytes()
        .await
        .unwrap();
    let mut m = PathManifest::decode(&m).unwrap();
    m.layout = ekacas::Layout::new();
    let r = ok(put(&format!("path/{}", paths[1].0.hash_part())))
        .body(m.encode().unwrap())
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::BAD_REQUEST);
    let r = ok(http.get(format!("{url}/cas/v1/push/missing")))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::METHOD_NOT_ALLOWED);
}

/// `ekacas+file://<state dir>`: another (running) instance's store read in
/// place, as a binary cache: its signatures are checked unless the URI
/// says `trusted=1`.
#[tokio::test(flavor = "multi_thread")]
async fn substitutes_from_a_local_state_dir() {
    let (a, paths) = seeded_with(300 << 10, "").await;
    let (lib, app) = (&paths[0].0, &paths[1].0);
    let uri = format!("ekacas+file://{}", a.ekabuild_state().display());

    // A's paths are unsigned: refused as an ordinary cache.
    let b = Daemon::start_relocated(&a.store_dir, "");
    let mut c = b.connect().await;
    c.set_options(&[("substituters", &uri)]).await;
    assert!(c.call(&Request::EnsurePath(lib.clone())).await.is_err());
    assert!(!c.is_valid(lib).await);

    // Trusted: substituted object by object from A's packs.
    let trusted = format!("{uri}?trusted=1");
    c.set_options(&[("substituters", &trusted)]).await;
    c.call(&Request::EnsurePath(app.clone())).await.unwrap();
    assert_eq!(c.nar_from_path(app).await, paths[1].1);
    assert_eq!(c.nar_from_path(lib).await, paths[0].1);
    assert!(range_requests(&b) > 0);
}
