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
    let scoped = format!("/{hp}/pack-");
    for ((kind, digest), loc) in m.layout.locations() {
        assert!(
            loc.pack.starts_with("cas/v1/local/") && loc.pack.contains(&scoped),
            "{}",
            loc.pack
        );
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

    // A run of the path's records (as a client coalesces them): served,
    // with its records intact. Anything not starting and ending on the
    // path's records is a 404: no range, a suffix, the pack header, half a
    // record, past the end.
    let (pack, first, last) = {
        let mut by_pack: std::collections::BTreeMap<&str, Vec<(u64, u64)>> = Default::default();
        for loc in m.layout.locations().values() {
            by_pack
                .entry(&loc.pack)
                .or_default()
                .push((loc.offset, u64::from(loc.record_len)));
        }
        let (pack, mut recs) = by_pack.into_iter().max_by_key(|(_, v)| v.len()).unwrap();
        recs.sort_unstable();
        (pack.to_owned(), recs[0], recs[recs.len() - 1])
    };
    let run_end = last.0 + last.1 - 1;
    let run = get(pack.clone())
        .header(RANGE, format!("bytes={}-{run_end}", first.0))
        .send()
        .await
        .unwrap();
    assert_eq!(run.status(), StatusCode::PARTIAL_CONTENT);
    assert_eq!(run.headers()["accept-ranges"], "bytes");
    let run = run.bytes().await.unwrap();
    assert_eq!(run.len() as u64, run_end + 1 - first.0);
    let (h, n, _) = parse_record_raw(&run).unwrap();
    assert_eq!(n as u64, first.1);
    assert!(m.layout.locations().contains_key(&(h.kind, h.digest)));
    for range in [
        None,
        Some("bytes=-10".to_owned()),
        Some("bytes=0-15".to_owned()),
        Some(format!("bytes={}-{}", first.0, first.0 + first.1 - 2)),
        Some(format!("bytes={}-{}", first.0 + 1, first.0 + first.1 - 1)),
        Some(format!("bytes={}-", run_end + 1 + (1 << 30))),
    ] {
        let mut req = get(pack.clone());
        if let Some(r) = &range {
            req = req.header(RANGE, r);
        }
        let r = req.send().await.unwrap();
        assert_eq!(r.status(), StatusCode::NOT_FOUND, "{range:?}");
    }
    // The raw pack names and other epochs are not served.
    let name = pack.rsplit('/').next().unwrap();
    let epoch = pack.split('/').nth(3).unwrap();
    for rel in [
        format!("cas/v1/local/{name}"),
        format!("cas/v1/local/0000000000000000/{hp}/{name}"),
        format!("cas/v1/local/{epoch}/{}/{name}", paths[1].0.hash_part()),
    ] {
        let r = get(rel.clone())
            .header(RANGE, format!("bytes={}-{run_end}", first.0))
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::NOT_FOUND, "{rel}");
    }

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

/// A serving daemon with a closure: `n` libs whose `big.bin` is
/// `noise(len, seed(i))`, and an app referencing all of them.
async fn closure_daemon(
    conf: &str,
    n: u8,
    len: usize,
    seed: impl Fn(u8) -> u64,
) -> (Daemon, Vec<StorePath>, StorePath) {
    let d = Daemon::start(conf);
    let mut c = d.connect().await;
    let mut libs = Vec::new();
    for i in 0..n {
        let lib = common::store_path(3 + i, &format!("lib{i}-1.0"));
        let nar = common::lib_nar(&common::noise(len, seed(i)));
        c.add(common::info(&lib, &nar, &[]), &nar).await;
        libs.push(lib);
    }
    let app = common::store_path(3 + n, "app-1.0");
    let nar = common::app_nar(&d.store_dir.display(&libs[0]));
    let refs: Vec<&StorePath> = libs.iter().collect();
    c.add(common::info(&app, &nar, &refs), &nar).await;
    (d, libs, app)
}

/// Substitutes `app`'s closure from `url` into a fresh daemon; returns it
/// and the time taken.
async fn substitute_closure(
    store_dir: &ekabuild_core::StoreDir,
    url: &str,
    app: &StorePath,
) -> (Daemon, std::time::Duration) {
    let pk = key().to_public_key().unwrap().to_string_repr();
    let b = Daemon::start_relocated(store_dir, "");
    let mut c = b.connect().await;
    c.set_options(&[("substituters", url), ("trusted-public-keys", &pk)])
        .await;
    let t = std::time::Instant::now();
    c.call(&Request::EnsurePath(app.clone())).await.unwrap();
    let dt = t.elapsed();
    assert!(c.is_valid(app).await);
    (b, dt)
}

/// Closure substitution through the endpoint, timed (run with
/// `--ignored --nocapture`; `EKABUILD_PERF_MIB` sets the size per lib).
#[tokio::test(flavor = "multi_thread")]
#[ignore = "benchmark"]
async fn perf_closure_substitution() {
    let mib: usize = std::env::var("EKABUILD_PERF_MIB")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(4);
    let home = TestDir::new().unwrap();
    let (a, _, app) = closure_daemon(&serving_conf(home.path(), None), 24, mib << 20, |i| {
        u64::from(i) + 100
    })
    .await;
    let url = a.cache_url.clone().unwrap();
    for _ in 0..3 {
        let (b, dt) = substitute_closure(&a.store_dir, &url, &app).await;
        tokio::time::sleep(std::time::Duration::from_millis(1100)).await;
        let line = ekabuild_store::read_cas_substitution(&b.ekabuild_state())
            .unwrap()
            .map(|(_, l)| l)
            .unwrap_or_default();
        eprintln!("PERF 24 x {mib} MiB: {dt:?}: {line}");
    }
}

/// The `bytes` counter of a daemon's CAS substitutions.
fn fetched_bytes(d: &Daemon) -> u64 {
    let (_, line) = ekabuild_store::read_cas_substitution(&d.ekabuild_state())
        .unwrap()
        .expect("CAS substitution counters");
    let n = line
        .split(" bytes in ")
        .next()
        .and_then(|s| s.rsplit(' ').next())
        .unwrap_or_else(|| panic!("no byte count in '{line}'"));
    n.parse().unwrap()
}

/// A manifest's locations as `(kind, digest) -> (pack url, offset, len)`.
type Locs =
    std::collections::BTreeMap<(ekacas::pack::ObjectKind, ekacas::Digest), (String, u64, u64)>;

async fn locations(http: &reqwest::Client, url: &str, p: &StorePath) -> Locs {
    let r = http
        .get(format!("{url}/{}", manifest_path(p.hash_part()).unwrap()))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    let m = PathManifest::decode(&r.bytes().await.unwrap()).unwrap();
    m.layout
        .locations()
        .iter()
        .map(|((k, d), l)| {
            (
                (*k, *d),
                (l.pack.to_string(), l.offset, u64::from(l.record_len)),
            )
        })
        .collect()
}

async fn range(
    http: &reqwest::Client,
    url: &str,
    pack: &str,
    from: u64,
    to: u64,
) -> reqwest::Response {
    http.get(format!("{url}/{pack}"))
        .header(RANGE, format!("bytes={from}-{to}"))
        .send()
        .await
        .unwrap()
}

/// Only records of valid paths are served (concern 123): once a path is
/// deleted, its objects (still in the packs, retained) are refused under
/// any path's URL and zeroed inside another path's runs; substitution of
/// valid paths still works, coalesces across the dead bytes, and dedups.
#[tokio::test(flavor = "multi_thread")]
async fn serves_only_records_of_valid_paths() {
    let home = TestDir::new().unwrap();
    let a = Daemon::start(&serving_conf(home.path(), None));
    let url = a.cache_url.clone().unwrap();
    // lib2's file extends lib0's: it shares lib0's chunks and has new ones
    // after lib1's (small) records.
    let libs: Vec<(StorePath, Vec<u8>)> = [(300 << 10, 200), (20 << 10, 202), (600 << 10, 200)]
        .into_iter()
        .enumerate()
        .map(|(i, (len, seed))| {
            let p = common::store_path(3 + i as u8, &format!("lib{i}-1.0"));
            (p, common::lib_nar(&common::noise(len, seed)))
        })
        .collect();
    {
        let mut c = a.connect().await;
        for (p, nar) in &libs {
            c.add(common::info(p, nar, &[]), nar).await;
        }
    }
    let http = reqwest::Client::new();
    let (l0, l1, l2) = (
        locations(&http, &url, &libs[0].0).await,
        locations(&http, &url, &libs[1].0).await,
        locations(&http, &url, &libs[2].0).await,
    );
    // A record of lib1 alone, readable while lib1 is valid.
    let (dead_key, (dead_url, dead_off, dead_len)) = l1
        .iter()
        .find(|(k, _)| !l0.contains_key(k) && !l2.contains_key(k))
        .map(|(k, v)| (*k, v.clone()))
        .unwrap();
    let r = range(&http, &url, &dead_url, dead_off, dead_off + dead_len - 1).await;
    assert_eq!(r.status(), StatusCode::PARTIAL_CONTENT);
    assert_eq!(
        parse_record_raw(&r.bytes().await.unwrap())
            .unwrap()
            .0
            .digest,
        dead_key.1
    );

    // Delete lib1 (its objects stay in the pack, retained).
    {
        let mut c = a.connect().await;
        c.call(&Request::CollectGarbage(ekabuild_wire::daemon::GcOptions {
            action: ekabuild_wire::worker::GcAction::DeleteSpecific,
            paths: ekabuild_wire::daemon::GcPaths::Specific {
                paths: [libs[1].0.clone()].into(),
                delete_referrers: false,
            },
            ignore_liveness: false,
            max_freed: u64::MAX,
        }))
        .await
        .unwrap();
        assert!(!c.is_valid(&libs[1].0).await);
    }
    let pack_name = dead_url.rsplit('/').next().unwrap().to_owned();
    let raw = std::fs::read(a.ekabuild_state().join("cas/packs").join(&pack_name)).unwrap();
    let dead = (dead_off as usize)..(dead_off + dead_len) as usize;
    assert!(raw[dead.clone()].iter().any(|b| *b != 0), "retained");

    // Refused under its own URL and any other path's.
    let get = |rel: String| http.get(format!("{url}/{rel}"));
    for rel in [
        narinfo_path(libs[1].0.hash_part()).unwrap(),
        manifest_path(libs[1].0.hash_part()).unwrap(),
    ] {
        assert_eq!(
            get(rel).send().await.unwrap().status(),
            StatusCode::NOT_FOUND
        );
    }
    let mut urls = vec![dead_url.clone()];
    for p in [&libs[0].0, &libs[2].0] {
        urls.push(dead_url.replace(libs[1].0.hash_part(), p.hash_part()));
    }
    for u in &urls {
        let r = range(&http, &url, u, dead_off, dead_off + dead_len - 1).await;
        assert_eq!(r.status(), StatusCode::NOT_FOUND, "{u}");
    }

    // A run of lib2's records around them: served, the dead bytes zeroed.
    let mut recs: Vec<(u64, u64)> = l2
        .values()
        .filter(|(u, ..)| u.ends_with(&pack_name))
        .map(|(_, o, l)| (*o, *l))
        .collect();
    recs.sort_unstable();
    let (first, last) = (recs[0], recs[recs.len() - 1]);
    assert!(
        first.0 < dead_off && dead_off < last.0,
        "{recs:?} {dead_off}"
    );
    let u2 = &urls[2];
    let r = range(&http, &url, u2, first.0, last.0 + last.1 - 1).await;
    assert_eq!(r.status(), StatusCode::PARTIAL_CONTENT);
    let body = r.bytes().await.unwrap();
    let at = |o: u64| (o - first.0) as usize;
    assert!(
        body[at(dead_off)..at(dead_off + dead_len)]
            .iter()
            .all(|b| *b == 0)
    );
    for (o, l) in &recs {
        assert_eq!(body[at(*o)..at(o + l)], raw[*o as usize..(o + l) as usize]);
    }

    // Substitution: lib2 (coalescing across the dead bytes), then lib0,
    // which dedups against lib2.
    let (b, _) = substitute_closure(&a.store_dir, &url, &libs[2].0).await;
    let mut c = b.connect().await;
    assert_eq!(c.nar_from_path(&libs[2].0).await, libs[2].1);
    let pk = key().to_public_key().unwrap().to_string_repr();
    c.set_options(&[("substituters", &url), ("trusted-public-keys", &pk)])
        .await;
    tokio::time::sleep(std::time::Duration::from_millis(1100)).await;
    let before = fetched_bytes(&b);
    c.call(&Request::EnsurePath(libs[0].0.clone()))
        .await
        .unwrap();
    assert_eq!(c.nar_from_path(&libs[0].0).await, libs[0].1);
    let delta = fetched_bytes(&b) - before;
    assert!(
        delta * 4 < before,
        "lib0 fetched {delta} bytes after lib2's {before}"
    );
}
