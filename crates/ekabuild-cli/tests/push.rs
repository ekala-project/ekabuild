//! `ekabuild push` end to end: a temporary ekabuildd, a directory cache,
//! an in-test HTTP push endpoint, and stock readers of the result.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::io::{BufRead, BufReader, Read, Write as _};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::SystemTime;

use common::{
    Daemon, PAUSE_ENV, PushSummary, app_nar, info, key, lib_nar, noise, seeded, store_path,
    write_key,
};
use ekabuild_core::{HashAlgo, StoreDir, StorePath};
use ekabuild_nar::NarWriter;
use ekabuild_store::manifest::{object_keys, render_manifest};
use ekabuild_store::objects::{MemoryIndex, ObjectKey, ObjectStore, RawRecord};
use ekabuild_store::testutil::{KillOnDrop, TestDir};
use ekabuild_subst::{Compression, NarInfo, PublicKeys};
use ekabuild_wire::daemon::{ClientSettings, Request};
use ekacas::fingerprint::cas_root;
use ekacas::layout;
use ekacas::layout::{config_json, listing_path, manifest_path, narinfo_path, parse_pack_path};
use ekacas::pack::{PackRecords, parse_record_raw};
use ekacas::{Listing, ManifestV2, PathManifest};
use sha2::{Digest as _, Sha256};

fn sha256(b: &[u8]) -> Vec<u8> {
    Sha256::digest(b).to_vec()
}

/// Every file of the cache with its contents and mtime.
fn snapshot(dir: &Path) -> BTreeMap<PathBuf, (Vec<u8>, SystemTime)> {
    let mut out = BTreeMap::new();
    let mut todo = vec![dir.to_owned()];
    while let Some(d) = todo.pop() {
        for e in std::fs::read_dir(&d).unwrap() {
            let e = e.unwrap();
            let m = e.metadata().unwrap();
            if m.is_dir() {
                todo.push(e.path());
            } else {
                out.insert(
                    e.path(),
                    (std::fs::read(e.path()).unwrap(), m.modified().unwrap()),
                );
            }
        }
    }
    out
}

/// Reads every pack of the cache strictly, checks its name, and loads its
/// records into an object store. Returns how often each object occurs.
fn load_packs(cache: &Path, objects: &ObjectStore) -> HashMap<ObjectKey, usize> {
    let mut seen = HashMap::new();
    let dir = cache.join("cas/v1/p");
    for e in std::fs::read_dir(&dir).unwrap() {
        let e = e.unwrap();
        let name = e.file_name().into_string().unwrap();
        let bytes = std::fs::read(e.path()).unwrap();
        let digest = parse_pack_path(&format!("cas/v1/p/{name}")).expect("pack name");
        assert_eq!(digest, ekacas::Digest::of(&bytes), "pack {name} misnamed");
        let mut records = Vec::new();
        for r in PackRecords::published(&bytes).unwrap() {
            let r = r.unwrap();
            *seen
                .entry(ObjectKey {
                    kind: r.header.kind,
                    digest: r.header.digest,
                })
                .or_insert(0) += 1;
            records.push(r.bytes.to_vec());
        }
        let raw: Vec<RawRecord<'_>> = records.iter().map(|r| RawRecord(r)).collect();
        objects.ingest_records(&raw).unwrap();
    }
    seen
}

/// Checks the whole cache: layout files, packs, manifests (against the
/// key, the NAR and their own layout), narinfos and NARs read the stock
/// way, and listings.
fn verify_cache(
    cache: &Path,
    store_dir: &StoreDir,
    paths: &[(StorePath, Vec<u8>)],
    roots: &[&StorePath],
) {
    let info = std::fs::read_to_string(cache.join("nix-cache-info")).unwrap();
    assert!(info.contains(&format!("StoreDir: {}\n", store_dir.as_str())));
    assert!(info.contains("CASLayout: v1\n"));
    assert_eq!(
        std::fs::read_to_string(cache.join("cas/v1/config.json")).unwrap(),
        config_json()
    );

    let scratch = TestDir::new().unwrap();
    let objects = ObjectStore::open(scratch.path(), Arc::new(MemoryIndex::new())).unwrap();
    let seen = load_packs(cache, &objects);
    assert!(
        seen.values().all(|n| *n == 1),
        "an object was uploaded twice"
    );

    let pk = key().to_public_key().unwrap();
    let mut trusted = PublicKeys::new();
    trusted.insert(pk.clone());
    for (p, nar) in paths {
        let hp = p.hash_part();
        // The manifest.
        let m =
            PathManifest::decode(&std::fs::read(cache.join(manifest_path(hp).unwrap())).unwrap())
                .unwrap();
        let st = &m.statement;
        assert_eq!(st.store_path, store_dir.display(p));
        assert_eq!(st.nar_hash.as_slice(), sha256(nar));
        assert_eq!(st.nar_size, nar.len() as u64);
        assert_eq!(
            st.count_valid_nix_sigs(&m.sigs, |n| (n == pk.name).then_some(&pk)),
            1
        );
        assert_eq!(
            st.count_valid_cas_sigs(&m.cas_sigs, |n| (n == pk.name).then_some(&pk)),
            1
        );
        let keys = object_keys(&m.tree, &st.root).unwrap();
        assert_eq!(m.layout.len(), keys.len());
        for k in &keys {
            let loc = m.layout.get(k.kind, k.digest).expect("located");
            let pack = std::fs::read(cache.join(&*loc.pack)).unwrap();
            let rec = &pack[loc.offset as usize..][..loc.record_len as usize];
            let (h, n, _) = parse_record_raw(rec).unwrap();
            assert_eq!((h.kind, h.digest, n), (k.kind, k.digest, rec.len()));
            assert_eq!(seen.get(k), Some(&1));
        }
        let rendered = render_manifest(&objects, &m, Vec::new()).unwrap();
        assert_eq!(&rendered, nar, "rendered NAR of {p}");

        // The narinfo and NAR, read the stock way.
        let text = std::fs::read_to_string(cache.join(narinfo_path(hp).unwrap())).unwrap();
        let ni = NarInfo::parse(store_dir, &text, "test").unwrap();
        assert_eq!(&ni.path, p);
        assert_eq!(ni.nar_hash.digest(), sha256(nar).as_slice());
        assert_eq!(ni.nar_size, nar.len() as u64);
        assert_eq!(ni.compression, Compression::Zstd);
        assert_eq!(
            ekabuild_subst::signing::check_signatures(store_dir, &ni.to_path_info(), &trusted),
            1
        );
        let extra: BTreeMap<&str, Vec<&str>> =
            ni.extra.iter().fold(BTreeMap::new(), |mut acc, (k, v)| {
                acc.entry(k.as_str()).or_default().push(v.as_str());
                acc
            });
        assert_eq!(extra["CASRoot"], [cas_root(&st.root).as_str()]);
        assert_eq!(extra["CASManifest"], [manifest_path(hp).unwrap().as_str()]);
        let cas_sigs: Vec<String> = m.cas_sigs.iter().map(ToString::to_string).collect();
        assert_eq!(extra["CASSig"], cas_sigs);
        assert!(ni.url.starts_with("nar/") && ni.url.ends_with(".nar.zst"));
        let file = std::fs::read(cache.join(&ni.url)).unwrap();
        assert_eq!(ni.file_size, file.len() as u64);
        let fh = ni.file_hash.as_ref().unwrap();
        assert_eq!(fh.algo(), HashAlgo::Sha256);
        assert_eq!(fh.digest(), sha256(&file).as_slice());
        let mut decoded = Vec::new();
        Compression::Zstd
            .decoder(&file[..])
            .unwrap()
            .read_to_end(&mut decoded)
            .unwrap();
        assert_eq!(&decoded, nar);
    }

    for r in roots {
        let l = Listing::decode(
            &std::fs::read(cache.join(listing_path(r.hash_part()).unwrap())).unwrap(),
        )
        .unwrap();
        assert!(l.base_names().contains(r.base_name()));
    }
}

fn settings(overrides: &[(&str, &str)]) -> Request {
    Request::SetOptions(ClientSettings {
        use_substitutes: true,
        max_build_jobs: 1,
        overrides: overrides
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect(),
        ..ClientSettings::default()
    })
}

#[tokio::test(flavor = "multi_thread")]
async fn pushes_a_closure_to_a_directory_cache() {
    let (mut d, paths) = seeded(300 << 10).await;
    let home = TestDir::new().unwrap();
    let cache = home.path().join("cache");
    let key_file = write_key(home.path());
    let (lib, app) = (&paths[0].0, &paths[1].0);
    let to = format!("file://{}", cache.display());
    let app_full = d.store_dir.display(app);
    let args = ["--to", &to, "--key", key_file.to_str().unwrap(), &app_full];

    let first = d.push(home.path(), &args);
    assert_eq!((first.pushed, first.closure, first.packs), (2, 2, 1));
    assert!(first.objects > 5, "{first:?}");
    verify_cache(&cache, &d.store_dir, &paths, &[app]);
    let listing = Listing::decode(
        &std::fs::read(cache.join(listing_path(app.hash_part()).unwrap())).unwrap(),
    )
    .unwrap();
    assert_eq!(
        listing.base_names(),
        &BTreeSet::from([lib.base_name().to_owned(), app.base_name().to_owned()])
    );

    // A second push uploads nothing and rewrites nothing.
    let before = snapshot(&cache);
    let second = d.push(home.path(), &args);
    assert_eq!(
        second,
        PushSummary {
            pushed: 0,
            closure: 2,
            objects: 0,
            packs: 0
        }
    );
    assert_eq!(snapshot(&cache), before);

    // A symlink to a store path (like ./result) names it too.
    let result = home.path().join("result");
    std::os::unix::fs::symlink(&app_full, &result).unwrap();
    let third = d.push(home.path(), &["--to", &to, result.to_str().unwrap()]);
    assert_eq!((third.pushed, third.objects), (0, 0));

    // A path published before the cache advertised `CASLayout: v1` has a
    // narinfo but no manifest: clients fall back to its NAR, per path.
    std::fs::remove_file(cache.join(manifest_path(lib.hash_part()).unwrap())).unwrap();

    // ekabuildd substitutes from it (`app` object by object, `lib` as a
    // NAR).
    d.wipe_and_restart();
    let mut c = d.connect().await;
    let pk = key().to_public_key().unwrap().to_string_repr();
    c.call(&settings(&[
        ("substituters", &to),
        ("trusted-public-keys", &pk),
    ]))
    .await
    .unwrap();
    c.call(&Request::EnsurePath(app.clone())).await.unwrap();
    assert_eq!(c.nar_from_path(app).await, paths[1].1);
    assert_eq!(c.nar_from_path(lib).await, paths[0].1);

    nix_copy_check(&cache, &d.store_dir, app, &pk, home.path());
}

fn which(name: &str) -> Option<PathBuf> {
    std::env::split_paths(&std::env::var_os("PATH")?)
        .map(|d| d.join(name))
        .find(|p| p.is_file())
}

/// If the C++ `nix` is on `PATH`, `nix copy --from file://…` the closure
/// into a fresh chroot store, checking `Sig` against the key.
fn nix_copy_check(cache: &Path, store_dir: &StoreDir, app: &StorePath, pk: &str, home: &Path) {
    let Some(nix) = which("nix") else {
        eprintln!("skipping the nix copy check: no `nix` on PATH");
        return;
    };
    let root = home.join("nix-root");
    let conf = home.join("nix-conf");
    std::fs::create_dir_all(&conf).unwrap();
    let out = Command::new(nix)
        .args(["--extra-experimental-features", "nix-command", "copy"])
        .args(["--option", "substituters", ""])
        .args(["--option", "trusted-public-keys", pk])
        .arg("--from")
        .arg(format!(
            "file://{}?store={}",
            cache.display(),
            store_dir.as_str()
        ))
        .arg("--to")
        .arg(format!(
            "local?root={}&store={}",
            root.display(),
            store_dir.as_str()
        ))
        .arg(store_dir.display(app))
        .env("HOME", home)
        .env("XDG_CACHE_HOME", home.join("nix-xdg"))
        .env("NIX_CONF_DIR", &conf)
        .env("NIX_USER_CONF_FILES", "")
        .env_remove("NIX_REMOTE")
        .env_remove("NIX_STORE_DIR")
        .env_remove("NIX_CONFIG")
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "nix copy failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    // Nix 2.37 puts a chroot store's paths in `<root>/nix/store` whatever
    // its logical store dir; older ones in `<root><store dir>`.
    let script = [
        root.join("nix/store"),
        root.join(store_dir.as_str().trim_start_matches('/')),
    ]
    .iter()
    .map(|d| d.join(app.base_name()).join("bin/app"))
    .find(|p| p.exists())
    .expect("nix copy wrote the app");
    assert!(
        std::fs::read_to_string(script)
            .unwrap()
            .contains("exec cat")
    );
}

fn pack_files(cache: &Path) -> usize {
    match std::fs::read_dir(cache.join("cas/v1/p")) {
        Ok(rd) => rd
            .filter(|e| {
                !e.as_ref()
                    .unwrap()
                    .file_name()
                    .to_string_lossy()
                    .starts_with('.')
            })
            .count(),
        Err(_) => 0,
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn resumes_after_a_kill() {
    let (d, paths) = seeded(1 << 20).await;
    let home = TestDir::new().unwrap();
    let cache = home.path().join("cache");
    let key_file = write_key(home.path());
    let to = cache.to_str().unwrap().to_owned();
    let app_full = d.store_dir.display(&paths[1].0);
    let args = [
        "--to",
        &to,
        "--key",
        key_file.to_str().unwrap(),
        "--pack-size",
        "65536",
        &app_full,
    ];

    let mut child = KillOnDrop(
        d.push_cmd(home.path(), &args)
            .env(PAUSE_ENV, "3")
            .stderr(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    let mut lines = BufReader::new(child.stderr.take().unwrap()).lines();
    let mut seen = String::new();
    loop {
        let line = lines
            .next()
            .unwrap_or_else(|| panic!("push ended before pausing: {seen}"))
            .unwrap();
        if line.contains("paused after 3 packs") {
            break;
        }
        seen.push_str(&line);
    }
    child.kill().unwrap();
    child.wait().unwrap();

    // Killed after three packs: nothing names them yet.
    assert_eq!(pack_files(&cache), 3);
    assert!(!cache.join("cas/v1/m").exists());
    assert!(
        !cache
            .join(narinfo_path(paths[1].0.hash_part()).unwrap())
            .exists()
    );
    let scratch = TestDir::new().unwrap();
    let done = load_packs(
        &cache,
        &ObjectStore::open(scratch.path(), Arc::new(MemoryIndex::new())).unwrap(),
    )
    .len();

    // The rerun uploads only the rest.
    let resumed = d.push(home.path(), &args);
    assert_eq!(resumed.pushed, 2);
    let scratch = TestDir::new().unwrap();
    let all = load_packs(
        &cache,
        &ObjectStore::open(scratch.path(), Arc::new(MemoryIndex::new())).unwrap(),
    );
    assert!(
        all.values().all(|n| *n == 1),
        "an object was uploaded twice"
    );
    assert_eq!(resumed.objects + done, all.len());
    assert_eq!(resumed.packs + 3, pack_files(&cache));
    assert!(resumed.packs > 3, "{resumed:?}");
    verify_cache(&cache, &d.store_dir, &paths, &[&paths[1].0]);
}

/// `ekabuild push` to the push endpoints of another ekabuildd
/// (`cas-serve-*`, WP6): `push/missing` dedup, the commit checks, and
/// authentication. The target is relocated so that it shares the source's
/// logical store dir.
#[tokio::test(flavor = "multi_thread")]
async fn pushes_to_an_ekabuildd_endpoint() {
    let (d, paths) = seeded(300 << 10).await;
    let home = TestDir::new().unwrap();
    let key_file = write_key(home.path());
    let token = home.path().join("token");
    std::fs::write(&token, "s3cret\n").unwrap();
    let pk = key().to_public_key().unwrap().to_string_repr();
    let conf = format!(
        "{}trusted-public-keys = {pk}\n",
        Daemon::serve_conf(home.path(), Some("s3cret"))
    );
    let t = Daemon::start_relocated(&d.store_dir, &conf);
    let url = t.cache_url.clone().unwrap();
    let (lib, app) = (&paths[0].0, &paths[1].0);
    let push = |p: &StorePath, extra: &[&str]| {
        let full = d.store_dir.display(p);
        let mut args = vec!["--to", &url, "--token-file", token.to_str().unwrap()];
        args.extend_from_slice(extra);
        args.push(&full);
        d.push_cmd(home.path(), &args).output().unwrap()
    };
    let signed = ["--key", key_file.to_str().unwrap()];

    // Unsigned: the target requires signatures by its trusted keys.
    let out = push(lib, &[]);
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success(), "{err}");
    assert!(err.contains("403"), "{err}");

    // A wrong token is refused (`push/missing` needs it too).
    std::fs::write(&token, "wrong\n").unwrap();
    let out = push(lib, &signed);
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success(), "{err}");
    assert!(err.contains("401"), "{err}");
    std::fs::write(&token, "s3cret\n").unwrap();

    // The objects of the refused push were kept (pending): the signed
    // push uploads none again.
    let first = PushSummary::of(&push(lib, &signed));
    assert_eq!(
        (first.pushed, first.closure, first.packs, first.objects),
        (1, 1, 0, 0)
    );
    // `push/missing` leaves out what the target has: `app` adds its root
    // directory, `bin/` and the script.
    let second = PushSummary::of(&push(app, &signed));
    assert_eq!((second.pushed, second.closure, second.objects), (1, 2, 3));
    let third = PushSummary::of(&push(app, &signed));
    assert_eq!((third.pushed, third.objects, third.packs), (0, 0, 0));

    // The target has both paths, byte for byte.
    let mut c = t.connect().await;
    for (p, nar) in &paths {
        assert_eq!(&c.nar_from_path(p).await, nar);
    }
}

/// `--store-root`: a relocated store (`local?root=DIR`, as the
/// update-delta benchmark's fixture daemon) is read under DIR while the
/// published paths keep the logical store dir.
#[tokio::test(flavor = "multi_thread")]
async fn pushes_from_a_relocated_store() {
    let logical = StoreDir::new("/ekabuild-test-nonexistent/store");
    let d = Daemon::start_relocated(&logical, "");
    let lib = store_path(1, "lib-1.0");
    let app = store_path(2, "app-1.0");
    let lib_nar = lib_nar(&noise(200 << 10, 7));
    let app_nar = app_nar(&logical.display(&lib));
    let mut c = d.connect().await;
    c.add(info(&lib, &lib_nar, &[]), &lib_nar).await;
    c.add(info(&app, &app_nar, &[&lib]), &app_nar).await;
    drop(c);
    let paths = vec![(lib.clone(), lib_nar), (app.clone(), app_nar)];

    let home = TestDir::new().unwrap();
    let cache = home.path().join("cache");
    let to = format!("file://{}", cache.display());
    let key_file = write_key(home.path());
    let app_full = logical.display(&app);
    let args = ["--to", &to, "--key", key_file.to_str().unwrap(), &app_full];

    // Without it the contents are looked for at the logical store dir.
    let out = d.push_cmd(home.path(), &args).output().unwrap();
    assert!(!out.status.success());

    let root = d.root().join("chroot");
    let mut with_root = vec!["--store-root", root.to_str().unwrap()];
    with_root.extend(args);
    let s = d.push(home.path(), &with_root);
    assert_eq!((s.pushed, s.closure), (2, 2));
    verify_cache(&cache, &logical, &paths, &[&app]);
}

/// A `--no-nar` cache has manifests but no narinfos: `QueryMissing` must
/// still report its paths as substitutable (by manifest), as `EnsurePath`
/// substitutes them, with the deduplicated download size (D11).
#[tokio::test(flavor = "multi_thread")]
async fn query_missing_sees_a_manifest_only_cache() {
    use ekabuild_core::DerivedPath;
    use ekabuild_wire::daemon::Response;

    let (mut d, paths) = seeded(300 << 10).await;
    let home = TestDir::new().unwrap();
    let cache = home.path().join("cache");
    let key_file = write_key(home.path());
    let (lib, app) = (&paths[0].0, &paths[1].0);
    let to = format!("file://{}", cache.display());
    let app_full = d.store_dir.display(app);
    d.push(
        home.path(),
        &[
            "--to",
            &to,
            "--key",
            key_file.to_str().unwrap(),
            "--no-nar",
            &app_full,
        ],
    );
    assert!(!cache.join(narinfo_path(app.hash_part()).unwrap()).exists());

    d.wipe_and_restart();
    let mut c = d.connect().await;
    let pk = key().to_public_key().unwrap().to_string_repr();
    c.call(&settings(&[
        ("substituters", &to),
        ("trusted-public-keys", &pk),
    ]))
    .await
    .unwrap();
    let Response::Missing(m) = c
        .call(&Request::QueryMissing(vec![DerivedPath::Opaque(
            app.clone(),
        )]))
        .await
        .unwrap()
    else {
        panic!("not a QueryMissing response")
    };
    assert_eq!(
        m.will_substitute,
        BTreeSet::from([lib.clone(), app.clone()])
    );
    assert!(m.unknown.is_empty(), "{m:?}");
    assert_eq!(m.nar_size, (paths[0].1.len() + paths[1].1.len()) as u64);
    assert!(m.download_size > 0 && m.download_size < m.nar_size, "{m:?}");
    c.call(&Request::EnsurePath(app.clone())).await.unwrap();
    assert_eq!(c.nar_from_path(app).await, paths[1].1);
}

/// Total bytes of the cache's packs and manifests.
fn published_bytes(cache: &Path) -> u64 {
    ["cas/v1/p", "cas/v1/m"]
        .iter()
        .flat_map(|d| std::fs::read_dir(cache.join(d)).unwrap())
        .map(|e| e.unwrap().metadata().unwrap().len())
        .sum()
}

/// Records and manifests are published at `--zstd-level` (19 by default):
/// the same objects and statements as at the store's level 3, fewer bytes.
#[tokio::test(flavor = "multi_thread")]
async fn publishes_at_a_higher_zstd_level() {
    let d = Daemon::start("");
    // Compressible content: text-like lines, large enough to be chunked.
    let text: Vec<u8> = (0..60_000u32)
        .flat_map(|i| format!("line {i}: the quick brown fox {}\n", i % 97).into_bytes())
        .collect();
    let lib = store_path(1, "lib-1.0");
    let app = store_path(2, "app-1.0");
    let lib_nar = lib_nar(&text);
    let app_nar = app_nar(&d.store_dir.display(&lib));
    let mut c = d.connect().await;
    c.add(info(&lib, &lib_nar, &[]), &lib_nar).await;
    c.add(info(&app, &app_nar, &[&lib]), &app_nar).await;
    drop(c);
    let paths = vec![(lib.clone(), lib_nar), (app.clone(), app_nar)];

    let home = TestDir::new().unwrap();
    let key_file = write_key(home.path());
    let app_full = d.store_dir.display(&app);
    let mut sizes = Vec::new();
    for level in [None, Some("3")] {
        let cache = home
            .path()
            .join(format!("cache-{}", level.unwrap_or("default")));
        let to = format!("file://{}", cache.display());
        let mut args = vec!["--to", &to, "--key", key_file.to_str().unwrap()];
        if let Some(l) = level {
            args.extend(["--zstd-level", l]);
        }
        args.push(&app_full);
        let s = d.push(home.path(), &args);
        assert_eq!(s.pushed, 2);
        verify_cache(&cache, &d.store_dir, &paths, &[&app]);
        sizes.push(published_bytes(&cache));
    }
    assert!(
        sizes[0] < sizes[1],
        "level 19 {} vs level 3 {}",
        sizes[0],
        sizes[1]
    );
}

/// `--delta-base` (M4b): a rebuilt path gets a byte delta from the same
/// file of the previous generation; a client holding that generation
/// substitutes the new one.
#[tokio::test(flavor = "multi_thread")]
async fn publishes_byte_deltas_from_a_previous_generation() {
    let mut d = Daemon::start("");
    let old = store_path(1, "lib-1.0");
    let new = store_path(3, "lib-1.0");
    let big = noise(300 << 10, 42);
    let mut big2 = big.clone();
    big2[1000..1024].copy_from_slice(b"/nix/store/a-new-hash-xx");
    big2[200_000..200_032].copy_from_slice(&[9; 32]);
    let (old_nar, new_nar) = (lib_nar(&big), lib_nar(&big2));
    let mut c = d.connect().await;
    c.add(info(&old, &old_nar, &[]), &old_nar).await;
    c.add(info(&new, &new_nar, &[]), &new_nar).await;
    drop(c);

    let home = TestDir::new().unwrap();
    let cache = home.path().join("cache");
    let to = format!("file://{}", cache.display());
    let key_file = write_key(home.path());
    let k = key_file.to_str().unwrap();
    let (old_full, new_full) = (d.store_dir.display(&old), d.store_dir.display(&new));
    d.push(
        home.path(),
        &["--to", &to, "--key", k, "--no-nar", &old_full],
    );
    let out = d
        .push_cmd(
            home.path(),
            &[
                "--to",
                &to,
                "--key",
                k,
                "--no-nar",
                "--delta-base",
                &old_full,
                &new_full,
            ],
        )
        .output()
        .unwrap();
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "{err}");
    assert!(err.contains("deltas: tried 1, published 1 "), "{err}");

    // The manifest names the delta; its record turns the old file into the
    // new one.
    let m = PathManifest::decode(
        &std::fs::read(cache.join(manifest_path(new.hash_part()).unwrap())).unwrap(),
    )
    .unwrap();
    let deltas: Vec<_> = m.layout.deltas().iter().collect();
    assert_eq!(deltas.len(), 1);
    let ((target, base), loc) = deltas[0];
    assert_eq!(
        (*target, *base),
        (ekacas::BlobDigest::of(&big2), ekacas::BlobDigest::of(&big))
    );
    let pack = std::fs::read(cache.join(&*loc.pack)).unwrap();
    let rec = &pack[loc.offset as usize..][..loc.record_len as usize];
    let (delta, _, _) = ekacas::delta::parse_record(rec).unwrap();
    assert_eq!(delta.apply(&big).unwrap(), big2);
    assert!(loc.record_len < 1024, "{}", loc.record_len);

    // ekm.v2 (M7c): complete, and relative to the old generation's path,
    // carrying only the new root directory and the delta.
    let info_text = std::fs::read_to_string(cache.join("nix-cache-info")).unwrap();
    assert!(info_text.contains("CASManifests: v1 v2\n"), "{info_text}");
    let v1_file = cache.join(manifest_path(new.hash_part()).unwrap());
    let complete = cache.join(layout::manifest_v2_path(new.hash_part()).unwrap());
    let based_file =
        cache.join(layout::manifest_v2_based_path(new.hash_part(), old.hash_part()).unwrap());
    let based = ManifestV2::decode(&std::fs::read(&based_file).unwrap()).unwrap();
    assert_eq!(based.base.as_deref(), Some(old_full.as_str()));
    assert_eq!(based.directories.len(), 1);
    assert!(based.blob_indexes.is_empty());
    assert_eq!(based.layout.deltas().len(), 1);
    let full = ManifestV2::decode(&std::fs::read(&complete).unwrap()).unwrap();
    assert_eq!(full.into_manifest().unwrap().tree, m.tree);
    // Both v2 forms are smaller than the v1 manifest.
    let len = |p: &Path| std::fs::metadata(p).unwrap().len();
    assert!(len(&based_file) < len(&complete) && len(&complete) < len(&v1_file));

    // A rerun that publishes the path again takes the delta from the
    // journal (concern 160 (b)).
    std::fs::remove_file(&v1_file).unwrap();
    let out = d
        .push_cmd(
            home.path(),
            &[
                "--to",
                &to,
                "--key",
                k,
                "--no-nar",
                "--delta-base",
                &old_full,
                &new_full,
            ],
        )
        .output()
        .unwrap();
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "{err}");
    assert!(
        err.contains("published 1 ") && err.contains("1 from the journal"),
        "{err}"
    );

    // A client with the old generation substitutes the new one through
    // the based manifest alone (the others are removed).
    std::fs::remove_file(&v1_file).unwrap();
    std::fs::remove_file(&complete).unwrap();
    d.wipe_and_restart();
    let mut c = d.connect().await;
    let pk = key().to_public_key().unwrap().to_string_repr();
    c.call(&settings(&[
        ("substituters", &to),
        ("trusted-public-keys", &pk),
    ]))
    .await
    .unwrap();
    c.call(&Request::EnsurePath(old.clone())).await.unwrap();
    c.call(&Request::EnsurePath(new.clone())).await.unwrap();
    assert_eq!(c.nar_from_path(&new).await, new_nar);
}

fn file_nar(content: &[u8]) -> Vec<u8> {
    let mut w = NarWriter::new(Vec::new()).unwrap();
    w.file(true, content.len() as u64).unwrap();
    w.write_all(content).unwrap();
    w.finish().unwrap()
}

/// `--delta-base` for store paths that are a single file (M7c WP10), and
/// a client updating through the based ekm.v2 manifest.
#[tokio::test(flavor = "multi_thread")]
async fn publishes_byte_deltas_for_single_file_paths() {
    let mut d = Daemon::start("");
    let old = store_path(1, "tool");
    let new = store_path(3, "tool");
    let big = noise(200 << 10, 7);
    let mut big2 = big.clone();
    big2[500..524].copy_from_slice(b"/nix/store/b-new-hash-yy");
    let (old_nar, new_nar) = (file_nar(&big), file_nar(&big2));
    let mut c = d.connect().await;
    c.add(info(&old, &old_nar, &[]), &old_nar).await;
    c.add(info(&new, &new_nar, &[]), &new_nar).await;
    drop(c);
    let home = TestDir::new().unwrap();
    let cache = home.path().join("cache");
    let to = format!("file://{}", cache.display());
    let key_file = write_key(home.path());
    let k = key_file.to_str().unwrap();
    let (old_full, new_full) = (d.store_dir.display(&old), d.store_dir.display(&new));
    d.push(
        home.path(),
        &["--to", &to, "--key", k, "--no-nar", &old_full],
    );
    let out = d
        .push_cmd(
            home.path(),
            &[
                "--to",
                &to,
                "--key",
                k,
                "--no-nar",
                "--delta-base",
                &old_full,
                &new_full,
            ],
        )
        .output()
        .unwrap();
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "{err}");
    assert!(err.contains("deltas: tried 1, published 1 "), "{err}");
    let based_file =
        cache.join(layout::manifest_v2_based_path(new.hash_part(), old.hash_part()).unwrap());
    let based = ManifestV2::decode(&std::fs::read(&based_file).unwrap()).unwrap();
    assert!(based.directories.is_empty() && based.blob_indexes.is_empty());
    assert_eq!(based.layout.deltas().len(), 1);

    std::fs::remove_file(cache.join(manifest_path(new.hash_part()).unwrap())).unwrap();
    std::fs::remove_file(cache.join(layout::manifest_v2_path(new.hash_part()).unwrap())).unwrap();
    d.wipe_and_restart();
    let mut c = d.connect().await;
    let pk = key().to_public_key().unwrap().to_string_repr();
    c.call(&settings(&[
        ("substituters", &to),
        ("trusted-public-keys", &pk),
    ]))
    .await
    .unwrap();
    c.call(&Request::EnsurePath(old.clone())).await.unwrap();
    c.call(&Request::EnsurePath(new.clone())).await.unwrap();
    assert_eq!(c.nar_from_path(&new).await, new_nar);
}

/// `--delta-base` to an ekabuildd endpoint (M7c WP10): the delta pack goes
/// to `push/delta-pack`, the endpoint's manifests list the delta, and its
/// record is served by range; a client holding the old generation
/// substitutes the new one from the endpoint through the delta.
#[tokio::test(flavor = "multi_thread")]
async fn pushes_byte_deltas_to_an_ekabuildd_endpoint() {
    let d = Daemon::start("");
    let old = store_path(1, "lib-1.0");
    let new = store_path(3, "lib-1.0");
    let big = noise(300 << 10, 43);
    let mut big2 = big.clone();
    big2[1000..1024].copy_from_slice(b"/nix/store/c-new-hash-zz");
    let (old_nar, new_nar) = (lib_nar(&big), lib_nar(&big2));
    let mut c = d.connect().await;
    c.add(info(&old, &old_nar, &[]), &old_nar).await;
    c.add(info(&new, &new_nar, &[]), &new_nar).await;
    drop(c);

    let home = TestDir::new().unwrap();
    let key_file = write_key(home.path());
    let token = home.path().join("token");
    std::fs::write(&token, "s3cret\n").unwrap();
    let pk = key().to_public_key().unwrap().to_string_repr();
    let conf = format!(
        "{}trusted-public-keys = {pk}\n",
        Daemon::serve_conf(home.path(), Some("s3cret"))
    );
    let t = Daemon::start_relocated(&d.store_dir, &conf);
    let url = t.cache_url.clone().unwrap();
    let (old_full, new_full) = (d.store_dir.display(&old), d.store_dir.display(&new));
    let base = [
        "--to",
        &url,
        "--token-file",
        token.to_str().unwrap(),
        "--key",
        key_file.to_str().unwrap(),
    ];
    let out = d
        .push_cmd(home.path(), &[&base[..], &[old_full.as_str()]].concat())
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let out = d
        .push_cmd(
            home.path(),
            &[&base[..], &["--delta-base", &old_full, &new_full]].concat(),
        )
        .output()
        .unwrap();
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "{err}");
    assert!(err.contains("deltas: tried 1, published 1 "), "{err}");

    // The served manifest lists the delta; its record is served.
    let http = reqwest::Client::new();
    let m = http
        .get(format!("{url}/{}", manifest_path(new.hash_part()).unwrap()))
        .send()
        .await
        .unwrap()
        .bytes()
        .await
        .unwrap();
    let m = PathManifest::decode(&m).unwrap();
    let ((target, b), loc) = m.layout.deltas().iter().next().unwrap();
    assert_eq!(*target, ekacas::BlobDigest::of(&big2));
    assert_eq!(*b, ekacas::BlobDigest::of(&big));
    assert!(loc.pack.starts_with("cas/v1/d/"), "{}", loc.pack);
    let r = http
        .get(format!("{url}/{}", loc.pack))
        .header(
            "range",
            format!(
                "bytes={}-{}",
                loc.offset,
                loc.offset + u64::from(loc.record_len) - 1
            ),
        )
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), reqwest::StatusCode::PARTIAL_CONTENT);
    let rec = r.bytes().await.unwrap();
    let (delta, _, _) = ekacas::delta::parse_record(&rec).unwrap();
    assert_eq!(delta.apply(&big).unwrap(), big2);
    // Only whole records: half a record is refused.
    let r = http
        .get(format!("{url}/{}", loc.pack))
        .header("range", format!("bytes={}-{}", loc.offset, loc.offset + 10))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), reqwest::StatusCode::NOT_FOUND);
    // Without the token, no delta pack is accepted.
    let r = http
        .put(format!("{url}/cas/v1/push/delta-pack"))
        .body(vec![0u8; 20])
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), reqwest::StatusCode::UNAUTHORIZED);

    // A client holding the old generation substitutes the new one from
    // the endpoint.
    let pk = key().to_public_key().unwrap().to_string_repr();
    let client = Daemon::start_relocated(&d.store_dir, &format!("trusted-public-keys = {pk}\n"));
    let mut c = client.connect().await;
    c.call(&settings(&[
        ("substituters", &url),
        ("trusted-public-keys", &pk),
    ]))
    .await
    .unwrap();
    c.call(&Request::EnsurePath(old.clone())).await.unwrap();
    c.call(&Request::EnsurePath(new.clone())).await.unwrap();
    assert_eq!(c.nar_from_path(&new).await, new_nar);
}

/// Every file of the cache by its path below it, with its contents.
fn contents(cache: &Path) -> BTreeMap<PathBuf, Vec<u8>> {
    snapshot(cache)
        .into_iter()
        .map(|(p, (b, _))| (p.strip_prefix(cache).unwrap().to_owned(), b))
        .collect()
}

/// A chain of `n` paths, each with its own noise and referring to the
/// previous one. Returns them root last, with their NARs.
async fn seed_chain(d: &Daemon, n: u8) -> Vec<(StorePath, Vec<u8>)> {
    let mut c = d.connect().await;
    let mut out: Vec<(StorePath, Vec<u8>)> = Vec::new();
    for i in 0..n {
        let p = store_path(10 + i, &format!("chain-{i}"));
        let nar = lib_nar(&noise(40 << 10, u64::from(i) + 100));
        let refs: Vec<&StorePath> = out.last().map(|(q, _)| q).into_iter().collect();
        c.add(info(&p, &nar, &refs), &nar).await;
        out.push((p, nar));
    }
    out
}

/// `-j N`: decomposing in parallel (and uploading packs concurrently to an
/// HTTP cache) publishes exactly what `-j 1` does.
#[tokio::test(flavor = "multi_thread")]
async fn parallel_jobs_publish_the_same_result() {
    let d = Daemon::start("");
    let chain = seed_chain(&d, 8).await;
    let root_path = chain.last().unwrap().0.clone();
    let root = d.store_dir.display(&root_path);
    let home = TestDir::new().unwrap();
    let key_file = write_key(home.path());
    let key_arg = key_file.to_str().unwrap();
    let push = |cache: &str, jobs: &str| {
        let h = home.path().join(format!("home-{cache}"));
        std::fs::create_dir_all(&h).unwrap();
        let to = format!("file://{}", home.path().join(cache).display());
        let args = [
            "--to",
            &to,
            "--key",
            key_arg,
            "--pack-size",
            "65536",
            "-j",
            jobs,
            &root,
        ];
        d.push(&h, &args)
    };
    let serial = push("serial", "1");
    let parallel = push("parallel", "4");
    let auto = push("auto", "auto");
    assert_eq!((serial.pushed, serial.closure), (8, 8));
    assert!(serial.packs > 1, "{serial:?}");
    assert_eq!(serial, parallel);
    assert_eq!(serial, auto);
    let a = contents(&home.path().join("serial"));
    assert_eq!(a, contents(&home.path().join("parallel")));
    assert_eq!(a, contents(&home.path().join("auto")));
    verify_cache(
        &home.path().join("parallel"),
        &d.store_dir,
        &chain,
        &[&root_path],
    );

    // `-j` takes a positive number or `auto`.
    for bad in ["0", "many"] {
        let to = format!("file://{}", home.path().join("bad").display());
        let out = d
            .push_cmd(home.path(), &["--to", &to, "-j", bad, &root])
            .output()
            .unwrap();
        assert!(!out.status.success());
        assert!(!home.path().join("bad").exists());
    }

    // To an ekabuildd endpoint, with several packs in flight.
    let pk = key().to_public_key().unwrap().to_string_repr();
    let conf = format!(
        "{}trusted-public-keys = {pk}\n",
        Daemon::serve_conf(home.path(), Some("s3cret"))
    );
    let t = Daemon::start_relocated(&d.store_dir, &conf);
    let token = home.path().join("token");
    std::fs::write(&token, "s3cret\n").unwrap();
    let url = t.cache_url.clone().unwrap();
    let s = d.push(
        home.path(),
        &[
            "--to",
            &url,
            "--token-file",
            token.to_str().unwrap(),
            "--key",
            key_arg,
            "--pack-size",
            "65536",
            "-j",
            "4",
            &root,
        ],
    );
    assert_eq!((s.pushed, s.closure, s.packs), (8, 8, serial.packs));
    let mut c = t.connect().await;
    for (p, nar) in &chain {
        assert_eq!(&c.nar_from_path(p).await, nar);
    }
}

/// A derivation with outputs `out` and `dev` (`dev` refers to `out`),
/// added to `d`, with both outputs valid if `built`. Returns the `.drv`
/// path and the outputs with their NARs.
async fn seed_drv(
    d: &Daemon,
    name: &str,
    seed: u64,
    built: bool,
) -> (StorePath, Vec<(StorePath, Vec<u8>)>) {
    use ekabuild_core::derivation::{
        Derivation, DerivationError, DerivationInputs, DerivationOutput, ExperimentalFeatures,
        MaskedHashCache, Masker,
    };
    use ekabuild_wire::daemon::{AddTextToStoreRequest, Response};
    let sd = &d.store_dir;
    let outputs = ["out", "dev"];
    let mut env: BTreeMap<_, _> = [("builder", "/bin/sh"), ("name", name), ("system", "x")]
        .into_iter()
        .map(|(k, v)| (k.as_bytes().into(), v.as_bytes().into()))
        .collect();
    for o in outputs {
        env.insert(o.as_bytes().into(), b"".as_slice().into());
    }
    let mut drv = Derivation {
        name: name.to_owned(),
        outputs: outputs
            .iter()
            .map(|o| ((*o).to_owned(), DerivationOutput::Deferred))
            .collect(),
        inputs: DerivationInputs::default(),
        platform: b"x".as_slice().into(),
        builder: b"/bin/sh".as_slice().into(),
        args: vec![],
        env,
        structured_attrs: None,
    };
    let read = |p: &StorePath| -> Result<Derivation, DerivationError> {
        Err(DerivationError::Read(p.to_string()))
    };
    let cache = MaskedHashCache::default();
    Masker {
        store_dir: sd,
        read: &read,
        cache: &cache,
        xp: ExperimentalFeatures::default(),
    }
    .fill_in_output_paths(&mut drv)
    .unwrap();
    let paths = drv.outputs_and_opt_paths(sd).unwrap();
    let out = paths["out"].1.clone().unwrap();
    let dev = paths["dev"].1.clone().unwrap();
    let mut c = d.connect().await;
    let Response::Path(drv_path) = c
        .call(&Request::AddTextToStore(AddTextToStoreRequest {
            name: format!("{name}.drv"),
            text: String::from_utf8(drv.to_aterm(sd).unwrap()).unwrap(),
            references: drv.inputs.references(),
        }))
        .await
        .unwrap()
    else {
        panic!("AddTextToStore")
    };
    assert_eq!(drv_path, drv.store_path(sd).unwrap());
    let out_nar = lib_nar(&noise(100 << 10, seed));
    let dev_nar = app_nar(&sd.display(&out));
    if built {
        let mut i = info(&out, &out_nar, &[]);
        i.info.deriver = Some(drv_path.clone());
        c.add(i, &out_nar).await;
        let mut i = info(&dev, &dev_nar, &[&out]);
        i.info.deriver = Some(drv_path.clone());
        c.add(i, &dev_nar).await;
    }
    (drv_path, vec![(out, out_nar), (dev, dev_nar)])
}

/// Installables: `DRV^OUTPUTS` is resolved to the outputs (`^*`, names),
/// a bare `.drv` is the derivation file, and flake references are refused.
#[tokio::test(flavor = "multi_thread")]
async fn pushes_derivation_outputs() {
    let d = Daemon::start("");
    let (drv, outs) = seed_drv(&d, "two", 5, true).await;
    let (out, dev) = (&outs[0].0, &outs[1].0);
    let home = TestDir::new().unwrap();
    let key_file = write_key(home.path());
    let cache = home.path().join("cache");
    let to = format!("file://{}", cache.display());
    let drv_full = d.store_dir.display(&drv);
    let push = |what: &str| {
        let args = ["--to", &to, "--key", key_file.to_str().unwrap(), what];
        d.push_cmd(home.path(), &args).output().unwrap()
    };
    let fails = |what: &str, msg: &str| {
        let out = push(what);
        let err = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(1), "{what}: {err}");
        assert!(err.contains(msg), "{what}: {err}");
    };

    let s = PushSummary::of(&push(&format!("{drv_full}^out")));
    assert_eq!((s.pushed, s.closure), (1, 1));
    assert!(cache.join(manifest_path(out.hash_part()).unwrap()).exists());
    assert!(!cache.join(manifest_path(dev.hash_part()).unwrap()).exists());
    assert!(!cache.join(manifest_path(drv.hash_part()).unwrap()).exists());
    let s = PushSummary::of(&push(&format!("{drv_full}^*")));
    assert_eq!((s.pushed, s.closure), (1, 2));
    verify_cache(&cache, &d.store_dir, &outs, &[out, dev]);

    // Named outputs and `^*`, each in a fresh cache: the same files.
    let fresh = |name: &str, what: &str| {
        let dir = home.path().join(name);
        let to = format!("file://{}", dir.display());
        let s = d.push(
            home.path(),
            &["--to", &to, "--key", key_file.to_str().unwrap(), what],
        );
        assert_eq!((s.pushed, s.closure), (2, 2));
        contents(&dir)
    };
    assert_eq!(
        fresh("all", &format!("{drv_full}^*")),
        fresh("named", &format!("{drv_full}^dev,out"))
    );

    // A bare `.drv` is the derivation file itself (`nix copy` does the
    // same), not its outputs.
    let s = PushSummary::of(&push(&drv_full));
    assert_eq!((s.pushed, s.closure), (1, 1));
    assert!(cache.join(manifest_path(drv.hash_part()).unwrap()).exists());

    let before = contents(&cache);
    fails(
        &format!("{drv_full}^lib"),
        &format!("derivation '{drv_full}' does not have an output named 'lib'"),
    );
    fails(
        &format!("{}^out", d.store_dir.display(out)),
        "is not a derivation",
    );
    fails(&format!("{drv_full}^out^bin"), "dynamic derivations");
    for flake in [
        "nixpkgs#hello",
        ".#hello",
        "github:NixOS/nixpkgs#hello",
        "hello",
    ] {
        fails(flake, "is a flake reference or attribute path");
    }
    // Outputs that are not valid: nothing is built.
    let (unbuilt, unbuilt_outs) = seed_drv(&d, "unbuilt", 9, false).await;
    fails(
        &format!("{}^out", d.store_dir.display(&unbuilt)),
        &format!(
            "path '{}' is not valid",
            d.store_dir.display(&unbuilt_outs[0].0)
        ),
    );
    assert_eq!(contents(&cache), before);
}

/// `--store`: a relocated local store read in-process (no daemon socket),
/// a daemon socket named in the URI, and refused store types.
#[tokio::test(flavor = "multi_thread")]
async fn pushes_from_a_store_uri() {
    let logical = StoreDir::new("/ekabuild-test-nonexistent/store");
    let d = Daemon::start_relocated(&logical, "");
    let lib = store_path(1, "lib-1.0");
    let app = store_path(2, "app-1.0");
    let lib_nar = lib_nar(&noise(200 << 10, 7));
    let app_nar = app_nar(&logical.display(&lib));
    let mut c = d.connect().await;
    c.add(info(&lib, &lib_nar, &[]), &lib_nar).await;
    c.add(info(&app, &app_nar, &[&lib]), &app_nar).await;
    drop(c);
    let (drv, outs) = seed_drv(&d, "two", 3, true).await;
    let mut all = vec![(lib.clone(), lib_nar), (app.clone(), app_nar)];
    all.extend(outs.iter().cloned());

    let home = TestDir::new().unwrap();
    let key_file = write_key(home.path());
    let chroot = d.root().join("chroot");
    let app_full = logical.display(&app);
    let drv_out = format!("{}^*", logical.display(&drv));
    let push = |cache: &str, store: &str, what: &[&str]| {
        let to = format!("file://{}", home.path().join(cache).display());
        let mut args = vec![
            "--to",
            &to,
            "--key",
            key_file.to_str().unwrap(),
            "--store",
            store,
        ];
        args.extend_from_slice(what);
        // No daemon at the default socket: only `--store` names one.
        d.push_cmd(home.path(), &args)
            .env("NIX_DAEMON_SOCKET_PATH", home.path().join("no-socket"))
            .env_remove("NIX_STATE_DIR")
            .env_remove("EKABUILD_STATE_DIR")
            .output()
            .unwrap()
    };

    // The local store, read-only while its daemon runs.
    let local = format!("local?root={}", chroot.display());
    let s = PushSummary::of(&push("local", &local, &[&app_full, &drv_out]));
    assert_eq!((s.pushed, s.closure), (4, 4));
    verify_cache(
        &home.path().join("local"),
        &logical,
        &all,
        &[&app, &outs[0].0, &outs[1].0],
    );
    // A path is `local?root=PATH`.
    let s = PushSummary::of(&push(
        "path",
        chroot.to_str().unwrap(),
        &[&app_full, &drv_out],
    ));
    assert_eq!((s.pushed, s.closure), (4, 4));
    // The daemon by its socket, with the root for the contents.
    let unix = format!("unix://{}?root={}", d.socket.display(), chroot.display());
    let s = PushSummary::of(&push("unix", &unix, &[&app_full, &drv_out]));
    assert_eq!((s.pushed, s.closure), (4, 4));
    let a = contents(&home.path().join("local"));
    assert_eq!(a, contents(&home.path().join("path")));
    assert_eq!(a, contents(&home.path().join("unix")));

    // Without the root the contents are looked for at the logical dir.
    let out = push(
        "bad",
        &format!("unix://{}", d.socket.display()),
        &[&app_full],
    );
    assert_eq!(out.status.code(), Some(1));
    for (store, msg) in [
        ("ssh://host", "unsupported store 'ssh://host'"),
        ("https://cache.example", "unsupported store"),
        ("file:///srv/cache", "unsupported store"),
        ("local?root=relative", "must be an absolute path"),
    ] {
        let out = push("bad", store, &[&app_full]);
        let err = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(1), "{store}: {err}");
        assert!(err.contains(msg), "{store}: {err}");
    }
    let out = push(
        "bad",
        &local,
        &["--store-root", chroot.to_str().unwrap(), &app_full],
    );
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("--store-root conflicts"), "{err}");
    // A local store without a database.
    let empty = home.path().join("empty");
    std::fs::create_dir_all(&empty).unwrap();
    let out = push("bad", empty.to_str().unwrap(), &[&app_full]);
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("has no database"), "{err}");
}

/// `--store local` reads the store at `$NIX_STATE_DIR` (here a test
/// daemon's, never the host's).
#[tokio::test(flavor = "multi_thread")]
async fn pushes_from_the_local_store_of_the_environment() {
    let (d, paths) = seeded(100 << 10).await;
    let home = TestDir::new().unwrap();
    let key_file = write_key(home.path());
    let cache = home.path().join("cache");
    let to = format!("file://{}", cache.display());
    let app_full = d.store_dir.display(&paths[1].0);
    let args = [
        "--to",
        &to,
        "--key",
        key_file.to_str().unwrap(),
        "--store",
        "local",
        &app_full,
    ];
    let out = d
        .push_cmd(home.path(), &args)
        .env("NIX_DAEMON_SOCKET_PATH", home.path().join("no-socket"))
        .env("NIX_STATE_DIR", d.root().join("var/nix"))
        .env_remove("EKABUILD_STATE_DIR")
        .output()
        .unwrap();
    let s = PushSummary::of(&out);
    assert_eq!((s.pushed, s.closure), (2, 2));
    verify_cache(&cache, &d.store_dir, &paths, &[&paths[1].0]);
}
