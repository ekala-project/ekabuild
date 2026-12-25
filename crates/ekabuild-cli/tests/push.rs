//! `ekabuild push` end to end: a temporary ekabuildd, a directory cache,
//! an in-test HTTP push endpoint, and stock readers of the result.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::io::{BufRead, BufReader, Read};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::SystemTime;

use common::{Daemon, PAUSE_ENV, PushSummary, key, seeded, write_key};
use ekabuild_core::{HashAlgo, StoreDir, StorePath};
use ekabuild_store::manifest::{object_keys, render_manifest};
use ekabuild_store::objects::{MemoryIndex, ObjectKey, ObjectStore, RawRecord};
use ekabuild_store::testutil::{KillOnDrop, TestDir};
use ekabuild_subst::{Compression, NarInfo, PublicKeys};
use ekabuild_wire::daemon::{ClientSettings, Request};
use ekacas::fingerprint::cas_root;
use ekacas::layout::{config_json, listing_path, manifest_path, narinfo_path, parse_pack_path};
use ekacas::pack::{PackRecords, parse_record_raw};
use ekacas::{Listing, PathManifest};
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
