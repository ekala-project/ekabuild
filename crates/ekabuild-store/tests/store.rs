//! Ingest, render, materialise and import on synthetic trees.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::ffi::OsStr;
use std::fs;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
use std::path::{Path, PathBuf};

use ekabuild_core::{Hash, HashAlgo, HashFormat, StoreDir, StorePath, UnkeyedValidPathInfo, nix32};
use ekabuild_db::PathState;
use ekabuild_nar::dump_path;
use ekabuild_store::check::check_invariants;
use ekabuild_store::objects::{ObjectKind, list_packs};
use ekabuild_store::{
    AddNar, AddOutcome, ImportOptions, NarDigest, Store, StoreConfig, StoreError, dump_digest,
    make_tree_writable,
};
use ekacas::Node;
use sha2::Digest as _;

/// A temp dir that can be deleted even with read-only store trees inside.
struct Tmp(ekabuild_store::testutil::TestDir);

impl Tmp {
    fn new() -> Self {
        Self(ekabuild_store::testutil::TestDir::new().unwrap())
    }
    fn path(&self) -> &Path {
        self.0.path()
    }
}

impl Drop for Tmp {
    fn drop(&mut self) {
        let _ = make_tree_writable(self.0.path());
    }
}

fn sp(seed: u32, name: &str) -> StorePath {
    let mut h = [0u8; 20];
    h[..4].copy_from_slice(&seed.to_be_bytes());
    h[19] = 0x11;
    StorePath::from_base_name(&format!("{}-{name}", nix32::encode(&h))).unwrap()
}

fn pseudo(len: usize, seed: u64) -> Vec<u8> {
    let mut out = vec![0u8; len];
    let mut h = blake3::Hasher::new();
    h.update(&seed.to_le_bytes());
    h.finalize_xof().fill(&mut out);
    out
}

fn chmod(p: &Path, mode: u32) {
    fs::set_permissions(p, fs::Permissions::from_mode(mode)).unwrap();
}

/// A tree with every NAR feature: nested and empty directories, empty,
/// executable and large (chunked) files, symlinks (relative, absolute,
/// dangling, to a directory) and non-UTF-8 names.
fn build_tree(root: &Path, seed: u64) {
    fs::create_dir_all(root.join("bin")).unwrap();
    fs::create_dir_all(root.join("share/empty-dir")).unwrap();
    fs::create_dir_all(root.join("lib/deep/er/still")).unwrap();
    fs::write(root.join("bin/tool"), b"#!/bin/sh\necho hi\n").unwrap();
    chmod(&root.join("bin/tool"), 0o755);
    fs::write(root.join("empty"), b"").unwrap();
    fs::write(root.join("lib/deep/er/still/data"), pseudo(5000, seed)).unwrap();
    fs::write(root.join("lib/big.so"), pseudo(3 << 20, seed + 1)).unwrap();
    chmod(&root.join("lib/big.so"), 0o555);
    fs::write(root.join("lib/zeros"), vec![0u8; 300_000]).unwrap();
    let weird = OsStr::from_bytes(b"caf\xe9-\xff\xfe name");
    fs::write(root.join("share").join(weird), b"latin-1 name").unwrap();
    symlink("../lib/big.so", root.join("bin/link")).unwrap();
    symlink("/nonexistent/abs/target", root.join("dangling")).unwrap();
    symlink("lib", root.join("libdir")).unwrap();
    symlink(
        OsStr::from_bytes(b"t\xc3\xa4rget\x80"),
        root.join("share/nonutf8-link"),
    )
    .unwrap();
    fs::write(root.join("share/A"), b"upper").unwrap();
    fs::write(root.join("share/a"), b"lower").unwrap();
}

fn nar_of(path: &Path) -> Vec<u8> {
    dump_path(path, Vec::new()).unwrap()
}

fn digest_of(nar: &[u8]) -> NarDigest {
    NarDigest {
        hash: Hash::from_digest(HashAlgo::Sha256, &sha2::Sha256::digest(nar)).unwrap(),
        size: nar.len() as u64,
    }
}

fn new_info() -> Option<UnkeyedValidPathInfo> {
    Some(UnkeyedValidPathInfo::new(UnkeyedValidPathInfo::dummy_hash()))
}

fn open(state: &Path) -> Store {
    // Small packs, so rotation happens in tests too.
    Store::open(
        state,
        StoreConfig::isolated().with_pack_target_size(1 << 20),
    )
    .unwrap()
}

fn add(store: &Store, path: &StorePath, nar: &[u8], expected: bool) -> AddOutcome {
    store
        .add_nar(
            nar,
            &AddNar {
                path: path.clone(),
                expected: expected.then(|| digest_of(nar)),
                info: new_info(),
            },
        )
        .unwrap()
}

fn pack_bytes(store: &Store) -> u64 {
    list_packs(store.objects().packs_dir())
        .unwrap()
        .iter()
        .map(|(_, p)| fs::metadata(p).unwrap().len())
        .sum()
}

fn assert_canonical(root: &Path) {
    let meta = fs::symlink_metadata(root).unwrap();
    if meta.file_type().is_symlink() {
        assert_eq!(meta.mtime(), 1, "{}", root.display());
        return;
    }
    assert_eq!(meta.mtime(), 1, "{}", root.display());
    let mode = meta.permissions().mode() & 0o7777;
    if meta.is_dir() {
        assert_eq!(mode, 0o555, "{}", root.display());
        for e in fs::read_dir(root).unwrap() {
            assert_canonical(&e.unwrap().path());
        }
    } else {
        assert!(
            mode == 0o444 || mode == 0o555,
            "{}: {mode:o}",
            root.display()
        );
    }
}

#[test]
fn ingest_render_materialise_roundtrip() {
    let tmp = Tmp::new();
    let src = tmp.path().join("src/tree");
    build_tree(&src, 1);
    let nar = nar_of(&src);
    let store = open(&tmp.path().join("state"));
    let p = sp(1, "tree");

    let out = add(&store, &p, &nar, true);
    let AddOutcome::Added {
        root,
        nar: d,
        files,
        ..
    } = &out
    else {
        panic!("not added: {out:?}");
    };
    assert_eq!(*d, digest_of(&nar));
    assert_eq!(*files, 8);
    assert!(matches!(root, Node::Directory { .. }));
    assert_eq!(store.objects().pending_len(), 0);

    // Render: byte-identical.
    let rendered = store.write_nar(&p, Vec::new()).unwrap();
    assert_eq!(rendered, nar);
    assert_eq!(store.nar_digest(&p).unwrap(), digest_of(&nar));

    // Registered with the computed narHash, cas-only.
    let rec = store.path_record(&p).unwrap().unwrap();
    assert_eq!(rec.state, PathState::CasOnly);
    assert_eq!(rec.info.info.nar_hash, digest_of(&nar).hash);
    assert_eq!(rec.info.info.nar_size, nar.len() as u64);

    // Materialise and compare.
    let sdir = tmp.path().join("store");
    fs::create_dir(&sdir).unwrap();
    let r = store.materialise(std::slice::from_ref(&p), &sdir).unwrap();
    assert!(r.failed.is_empty(), "{:?}", r.failed);
    assert_eq!(r.materialised, vec![p.clone()]);
    assert_eq!(r.files, 8);
    assert_eq!(r.symlinks, 4);
    let target = sdir.join(p.base_name());
    assert_eq!(nar_of(&target), nar);
    assert_canonical(&target);
    assert_eq!(
        fs::symlink_metadata(target.join("bin/tool"))
            .unwrap()
            .permissions()
            .mode()
            & 0o7777,
        0o555
    );
    assert_eq!(
        fs::read_link(target.join("share/nonutf8-link"))
            .unwrap()
            .as_os_str()
            .as_bytes(),
        b"t\xc3\xa4rget\x80"
    );
    assert_eq!(
        store.path_record(&p).unwrap().unwrap().state,
        PathState::Materialised
    );
    assert_eq!(fs::read_dir(store.staging_dir()).unwrap().count(), 0);

    // Materialising again is a no-op.
    let r = store.materialise(std::slice::from_ref(&p), &sdir).unwrap();
    assert_eq!(r.already, vec![p.clone()]);

    let c = check_invariants(&store, Some(&sdir)).unwrap();
    assert!(c.is_clean(), "{:?}", c.problems);
    assert_eq!(c.paths_rendered, 1);
    assert_eq!(c.materialised_checked, 1);
    assert!(c.objects_read > 10);

    // Everything survives a reopen (the index is in SQLite).
    drop(store);
    let store = open(&tmp.path().join("state"));
    assert_eq!(store.write_nar(&p, Vec::new()).unwrap(), nar);
}

#[test]
fn top_level_symlink_and_file() {
    let tmp = Tmp::new();
    let src = tmp.path().join("src");
    fs::create_dir(&src).unwrap();
    symlink("/some/where else", src.join("link")).unwrap();
    fs::write(src.join("exe"), pseudo(200_000, 9)).unwrap();
    chmod(&src.join("exe"), 0o755);
    fs::write(src.join("empty"), b"").unwrap();

    let store = open(&tmp.path().join("state"));
    let sdir = tmp.path().join("store");
    fs::create_dir(&sdir).unwrap();
    let mut paths = Vec::new();
    for (i, name) in ["link", "exe", "empty"].iter().enumerate() {
        let nar = nar_of(&src.join(name));
        let p = sp(10 + i as u32, name);
        let out = add(&store, &p, &nar, true);
        match (*name, out.root()) {
            ("link", Node::Symlink { target }) => {
                assert_eq!(target.as_bytes(), b"/some/where else")
            }
            (
                "exe",
                Node::File {
                    executable, size, ..
                },
            ) => {
                assert!(executable);
                assert_eq!(*size, 200_000);
            }
            (
                "empty",
                Node::File {
                    executable, size, ..
                },
            ) => {
                assert!(!executable);
                assert_eq!(*size, 0);
            }
            other => panic!("unexpected {other:?}"),
        }
        assert_eq!(store.write_nar(&p, Vec::new()).unwrap(), nar);
        paths.push((p, nar));
    }
    let list: Vec<StorePath> = paths.iter().map(|(p, _)| p.clone()).collect();
    let r = store.materialise(&list, &sdir).unwrap();
    assert!(r.failed.is_empty(), "{:?}", r.failed);
    assert_eq!(r.materialised.len(), 3);
    for (p, nar) in &paths {
        let t = sdir.join(p.base_name());
        assert_eq!(&nar_of(&t), nar);
        assert_canonical(&t);
    }
    assert_eq!(
        fs::read_link(sdir.join(paths[0].0.base_name())).unwrap(),
        PathBuf::from("/some/where else")
    );
}

#[test]
fn re_add_writes_nothing() {
    let tmp = Tmp::new();
    let src = tmp.path().join("tree");
    build_tree(&src, 2);
    let nar = nar_of(&src);
    let store = open(&tmp.path().join("state"));
    let p = sp(2, "tree");
    add(&store, &p, &nar, true);
    let bytes = pack_bytes(&store);
    let objects = store.indexed_objects().unwrap().len();
    let db_writes = store.db().stats().batches;

    let out = add(&store, &p, &nar, true);
    assert!(matches!(out, AddOutcome::AlreadyPresent { .. }));
    assert_eq!(pack_bytes(&store), bytes);
    assert_eq!(store.indexed_objects().unwrap().len(), objects);
    assert_eq!(store.db().stats().batches, db_writes);

    // A different path with the same content dedups to (almost) nothing:
    // only the path row is new.
    let q = sp(3, "tree-copy");
    let AddOutcome::Added { new_objects, .. } = add(&store, &q, &nar, false) else {
        panic!("not added");
    };
    assert_eq!(new_objects, 0);
    assert_eq!(pack_bytes(&store), bytes);
}

#[test]
fn shared_large_file_is_deduplicated_by_chunks() {
    let tmp = Tmp::new();
    let store = open(&tmp.path().join("state"));
    let a = tmp.path().join("a");
    let b = tmp.path().join("b");
    fs::create_dir(&a).unwrap();
    fs::create_dir(&b).unwrap();
    let mut big = pseudo(4 << 20, 77);
    fs::write(a.join("f"), &big).unwrap();
    // Same file with a small edit in the middle.
    big[2 << 20] ^= 0xff;
    fs::write(b.join("f"), &big).unwrap();
    add(&store, &sp(20, "a"), &nar_of(&a), true);
    let before = pack_bytes(&store);
    let AddOutcome::Added { new_bytes, .. } = add(&store, &sp(21, "b"), &nar_of(&b), true) else {
        panic!()
    };
    // One or two changed chunks (≤ 64 KiB each) plus a blob index and a
    // directory; far below the 4 MiB file.
    assert!(new_bytes < 300_000, "{new_bytes}");
    assert!(pack_bytes(&store) - before < 300_000);
    assert_eq!(
        store.write_nar(&sp(21, "b"), Vec::new()).unwrap(),
        nar_of(&b)
    );
}

#[test]
fn nar_hash_mismatch_is_rejected() {
    let tmp = Tmp::new();
    let src = tmp.path().join("tree");
    build_tree(&src, 3);
    let nar = nar_of(&src);
    let store = open(&tmp.path().join("state"));
    let p = sp(4, "tree");

    // Wrong expected hash.
    let mut wrong = digest_of(&nar);
    wrong.hash = Hash::compute(HashAlgo::Sha256, b"something else");
    let err = store
        .add_nar(
            &nar[..],
            &AddNar {
                path: p.clone(),
                expected: Some(wrong.clone()),
                info: new_info(),
            },
        )
        .unwrap_err();
    match err {
        StoreError::NarMismatch {
            expected, actual, ..
        } => {
            assert_eq!(expected, wrong);
            assert_eq!(actual, digest_of(&nar));
        }
        other => panic!("{other}"),
    }
    assert!(store.path_record(&p).unwrap().is_none());

    // Wrong size only.
    let mut wrong = digest_of(&nar);
    wrong.size += 8;
    assert!(matches!(
        store.add_nar(
            &nar[..],
            &AddNar {
                path: p.clone(),
                expected: Some(wrong),
                info: new_info(),
            },
        ),
        Err(StoreError::NarMismatch { .. })
    ));
    assert!(store.path_record(&p).unwrap().is_none());

    // A path registered (metadata only) with another narHash: the stream
    // must match the registered value even without `expected`.
    let other = tmp.path().join("other");
    fs::create_dir(&other).unwrap();
    fs::write(other.join("x"), b"x").unwrap();
    let q = sp(5, "registered");
    let mut info = UnkeyedValidPathInfo::new(digest_of(&nar_of(&other)).hash);
    info.nar_size = nar_of(&other).len() as u64;
    store
        .db()
        .register_valid_paths(
            vec![ekabuild_db::NewPath::new(
                ekabuild_core::ValidPathInfo {
                    path: q.clone(),
                    info,
                },
                PathState::CasOnly,
            )],
            ekabuild_db::Durability::Relaxed,
        )
        .unwrap();
    let err = store
        .add_nar(
            &nar[..],
            &AddNar {
                path: q.clone(),
                expected: None,
                info: None,
            },
        )
        .unwrap_err();
    assert!(matches!(err, StoreError::NarMismatch { .. }), "{err}");
    assert!(store.path_record(&q).unwrap().unwrap().root.is_none());
    // The right content is accepted.
    let ok = store
        .add_nar(
            &nar_of(&other)[..],
            &AddNar {
                path: q.clone(),
                expected: None,
                info: None,
            },
        )
        .unwrap();
    assert!(matches!(ok, AddOutcome::Added { .. }));

    // An unregistered path without metadata is refused.
    assert!(matches!(
        store.add_nar(
            &nar[..],
            &AddNar {
                path: sp(6, "nope"),
                expected: None,
                info: None,
            },
        ),
        Err(StoreError::NotRegistered(_))
    ));
    // A truncated stream is an error and registers nothing.
    assert!(
        store
            .add_nar(
                &nar[..nar.len() - 9],
                &AddNar {
                    path: sp(7, "short"),
                    expected: None,
                    info: new_info(),
                },
            )
            .is_err()
    );
    assert!(store.path_record(&sp(7, "short")).unwrap().is_none());

    let c = check_invariants(&store, None).unwrap();
    assert!(c.is_clean(), "{:?}", c.problems);
}

#[test]
fn materialise_never_replaces_and_adopts_identical() {
    let tmp = Tmp::new();
    let src = tmp.path().join("tree");
    build_tree(&src, 4);
    let nar = nar_of(&src);
    let store = open(&tmp.path().join("state"));
    let sdir = tmp.path().join("store");
    fs::create_dir(&sdir).unwrap();

    // Something else is in the way: never replaced.
    let p = sp(30, "tree");
    add(&store, &p, &nar, true);
    fs::write(sdir.join(p.base_name()), b"not mine").unwrap();
    let r = store.materialise(std::slice::from_ref(&p), &sdir).unwrap();
    assert_eq!(r.failed.len(), 1);
    assert!(r.materialised.is_empty());
    assert_eq!(fs::read(sdir.join(p.base_name())).unwrap(), b"not mine");
    assert_eq!(
        store.path_record(&p).unwrap().unwrap().state,
        PathState::CasOnly
    );

    // An identical tree (e.g. published before a crash, or by Nix) is
    // verified and adopted.
    let q = sp(31, "tree");
    add(&store, &q, &nar, true);
    let copy = sdir.join(q.base_name());
    build_tree(&copy, 4);
    let r = store.materialise(std::slice::from_ref(&q), &sdir).unwrap();
    assert_eq!(r.adopted, vec![q.clone()]);
    assert_eq!(
        store.path_record(&q).unwrap().unwrap().state,
        PathState::Materialised
    );
    assert_eq!(fs::read_dir(store.staging_dir()).unwrap().count(), 0);

    // Paths without content fail individually.
    let r = store.materialise(&[sp(32, "unknown")], &sdir).unwrap();
    assert_eq!(r.failed.len(), 1);
}

#[test]
fn rename_noreplace_semantics() {
    // The primitive the materialiser relies on.
    use rustix::fs::{CWD, RenameFlags, renameat_with};
    let tmp = Tmp::new();
    let a = tmp.path().join("a");
    let b = tmp.path().join("b");
    fs::create_dir(&a).unwrap();
    fs::write(&b, b"existing").unwrap();
    let e = renameat_with(CWD, &a, CWD, &b, RenameFlags::NOREPLACE).unwrap_err();
    assert_eq!(e, rustix::io::Errno::EXIST);
    assert_eq!(fs::read(&b).unwrap(), b"existing");
    assert!(a.is_dir());
}

#[test]
fn staging_is_cleaned_on_open_and_state_is_locked() {
    let tmp = Tmp::new();
    let state = tmp.path().join("state");
    let store = open(&state);
    assert!(matches!(
        Store::open(&state, StoreConfig::isolated()),
        Err(StoreError::Locked(_))
    ));
    // Simulate a crash mid-materialisation: a read-only half-built tree
    // with a symlink pointing out of it.
    let junk = store.staging_dir().join("batch-1-0/abc-x");
    fs::create_dir_all(junk.join("sub")).unwrap();
    fs::write(junk.join("sub/f"), b"x").unwrap();
    let outside = tmp.path().join("outside");
    fs::create_dir(&outside).unwrap();
    fs::write(outside.join("keep"), b"keep").unwrap();
    symlink(&outside, junk.join("escape")).unwrap();
    chmod(&junk.join("sub/f"), 0o444);
    chmod(&junk.join("sub"), 0o555);
    chmod(&junk, 0o555);
    drop(store);

    let store = open(&state);
    assert_eq!(store.staging_cleaned_on_open(), 1);
    assert_eq!(fs::read_dir(store.staging_dir()).unwrap().count(), 0);
    // The symlink was removed, not followed.
    assert_eq!(fs::read(outside.join("keep")).unwrap(), b"keep");
}

#[test]
fn sqlite_index_lookup_and_insert() {
    let tmp = Tmp::new();
    let store = open(&tmp.path().join("state"));
    let (d, new) = store.objects().put_chunk(b"hello").unwrap();
    assert!(new);
    let key = ekabuild_store::objects::ObjectKey {
        kind: ObjectKind::Chunk,
        digest: d.digest(),
    };
    assert!(store.objects().index().lookup(&key).unwrap().is_none());
    assert_eq!(store.objects().commit().unwrap(), 1);
    let loc = store.objects().index().lookup(&key).unwrap().unwrap();
    assert_eq!(loc.raw_len, 5);
    assert_eq!(
        store.objects().get(d.digest(), ObjectKind::Chunk).unwrap(),
        b"hello"
    );
    // Re-insert is ignored.
    let entries = store.indexed_objects().unwrap();
    store.objects().index().insert_batch(&entries).unwrap();
    assert_eq!(store.indexed_objects().unwrap(), entries);
    let missing = ekabuild_store::objects::ObjectKey {
        kind: ObjectKind::Directory,
        digest: d.digest(),
    };
    assert_eq!(
        store
            .objects()
            .index()
            .contains_batch(&[key, missing])
            .unwrap(),
        vec![true, false]
    );
}

/// A minimal Nix DB from upstream's schema.sql (read at test time).
fn fake_nix_db(dir: &Path, store_dir: &Path, paths: &[(StorePath, NarDigest)]) -> PathBuf {
    let nix_src = std::env::var_os("EKABUILD_NIX_SRC")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../../nix"));
    let schema = fs::read_to_string(nix_src.join("src/libstore/schema.sql"))
        .expect("upstream Nix source (EKABUILD_NIX_SRC) with src/libstore/schema.sql");
    let db = dir.join("db.sqlite");
    let conn = rusqlite::Connection::open(&db).unwrap();
    let _: String = conn
        .query_row("pragma journal_mode = wal", [], |r| r.get(0))
        .unwrap();
    conn.execute_batch(&schema).unwrap();
    for (p, d) in paths {
        conn.execute(
            "insert into ValidPaths (path, hash, registrationTime, narSize, ultimate) \
             values (?1, ?2, 1700000000, ?3, 0)",
            rusqlite::params![
                format!("{}/{}", store_dir.display(), p.base_name()),
                d.hash.to_string_as(HashFormat::Base16, true),
                d.size as i64
            ],
        )
        .unwrap();
    }
    fs::write(dir.join("schema"), "10").unwrap();
    db
}

#[test]
fn import_from_nix_store_with_a_modified_path() {
    let tmp = Tmp::new();
    let nix_store = tmp.path().join("nix-store");
    fs::create_dir(&nix_store).unwrap();
    let mut rows = Vec::new();
    for i in 0..6u32 {
        let p = sp(100 + i, &format!("pkg{i}"));
        let t = nix_store.join(p.base_name());
        if i == 5 {
            // A top-level file path.
            fs::write(&t, pseudo(70_000, 5)).unwrap();
        } else {
            build_tree(&t, u64::from(i % 3));
        }
        rows.push((p, dump_digest(&t).unwrap()));
    }
    // Path 2 is modified on disk after registration.
    fs::write(
        nix_store.join(rows[2].0.base_name()).join("empty"),
        b"now not",
    )
    .unwrap();

    let nixdir = tmp.path().join("nixdb");
    fs::create_dir(&nixdir).unwrap();
    let db = fake_nix_db(&nixdir, &nix_store, &rows);
    let nix = ekabuild_db::nixdb::NixDb::open(
        &db,
        ekabuild_db::nixdb::NixDbOptions {
            store_dir: StoreDir::new(nix_store.to_str().unwrap()),
            ..Default::default()
        },
    )
    .unwrap();

    let store = open(&tmp.path().join("state"));
    let mut wanted: Vec<StorePath> = rows.iter().map(|r| r.0.clone()).collect();
    wanted.push(sp(999, "not-in-nix-db"));
    let opts = ImportOptions {
        jobs: 3,
        ..ImportOptions::default()
    };
    let r = store
        .import_from_nix(&nix, &nix_store, &wanted, &opts)
        .unwrap();
    assert_eq!(r.metadata_imported, 6);
    assert_eq!(r.ingested, 5);
    assert_eq!(r.failed.len(), 2, "{:?}", r.failed);
    let modified = r.failed.iter().find(|f| f.path == rows[2].0).unwrap();
    assert_eq!(modified.expected.as_ref(), Some(&rows[2].1));
    assert!(modified.actual.is_some());
    assert!(modified.reason.contains("mismatch"));
    let failures = store.ingest_failures().unwrap();
    assert_eq!(failures.len(), 2);
    assert!(
        store
            .path_record(&rows[2].0)
            .unwrap()
            .unwrap()
            .root
            .is_none()
    );

    // Every ingested path re-renders its exact narHash.
    for (p, d) in &rows {
        if *p != rows[2].0 {
            assert_eq!(store.nar_digest(p).unwrap(), *d, "{p}");
        }
    }

    // Idempotent.
    let r2 = store
        .import_from_nix(&nix, &nix_store, &wanted, &opts)
        .unwrap();
    assert_eq!(r2.ingested, 0);
    assert_eq!(r2.already_present, 5);
    assert_eq!(r2.metadata_imported, 0);

    // The source store was only read.
    for (i, (p, d)) in rows.iter().enumerate() {
        if i != 2 {
            assert_eq!(dump_digest(&nix_store.join(p.base_name())).unwrap(), *d);
        }
    }
    let c = check_invariants(&store, None).unwrap();
    assert!(c.is_clean(), "{:?}", c.problems);
}

#[test]
fn deep_nesting_and_many_entries() {
    let tmp = Tmp::new();
    let src = tmp.path().join("deep");
    let mut d = src.clone();
    for i in 0..40 {
        d = d.join(format!("d{i}"));
    }
    fs::create_dir_all(&d).unwrap();
    fs::write(d.join("leaf"), b"leaf").unwrap();
    for i in 0..500 {
        fs::write(src.join(format!("f{i:04}")), format!("{i}")).unwrap();
    }
    let nar = nar_of(&src);
    let store = open(&tmp.path().join("state"));
    let p = sp(50, "deep");
    add(&store, &p, &nar, true);
    assert_eq!(store.write_nar(&p, Vec::new()).unwrap(), nar);
    let sdir = tmp.path().join("store");
    fs::create_dir(&sdir).unwrap();
    let r = store.materialise(std::slice::from_ref(&p), &sdir).unwrap();
    assert!(r.failed.is_empty(), "{:?}", r.failed);
    assert_eq!(nar_of(&sdir.join(p.base_name())), nar);
}

#[test]
fn commit_set_includes_dependencies_written_by_others() {
    use ekabuild_store::objects::{CommitSet, ObjectKey};
    let tmp = Tmp::new();
    let store = open(&tmp.path().join("state"));
    let objects = store.objects();
    let data = pseudo(200_000, 42);
    // "Ingest A" writes the file; "ingest B" only dedups against A's
    // still-pending objects.
    let mut a = CommitSet::new();
    let fa = objects
        .put_file_tracked(&data[..], data.len() as u64, &mut a)
        .unwrap();
    assert!(fa.new_objects > 1);
    let mut b = CommitSet::new();
    let fb = objects
        .put_file_tracked(&data[..], data.len() as u64, &mut b)
        .unwrap();
    assert_eq!(fb.new_objects, 0);
    // An unrelated pending object is not part of B's set.
    objects.put_chunk(b"unrelated").unwrap();

    // B commits first, alone: its set covers A's objects it depends on.
    let rows = objects.prepare_commit_set(&b).unwrap();
    assert_eq!(rows.len(), fa.new_objects);
    objects.index().insert_batch(&rows).unwrap();
    objects.mark_committed(&rows);
    let blob_key = ObjectKey {
        kind: ObjectKind::BlobIndex,
        digest: fa.digest.digest(),
    };
    assert!(objects.index().lookup(&blob_key).unwrap().is_some());
    assert_eq!(
        objects.read_file(fb.digest).unwrap().read_all().unwrap(),
        data
    );

    // A then has nothing left to commit; only the unrelated chunk is pending.
    assert!(objects.prepare_commit_set(&a).unwrap().is_empty());
    assert_eq!(objects.pending_len(), 1);

    // Committed objects are not tracked at all.
    let mut c = CommitSet::new();
    objects
        .put_file_tracked(&data[..], data.len() as u64, &mut c)
        .unwrap();
    assert!(c.is_empty());
}

/// The two-phase add: nothing is registered by `ingest_nar`, so a caller
/// can veto; a cas-only row left by a failed materialisation is overwritten
/// by the next registration, or rolled back.
#[test]
fn ingest_then_register_and_cas_only_rows() {
    use ekabuild_core::Signature;
    use ekabuild_store::Registration;
    let tmp = Tmp::new();
    let store = open(&tmp.path().join("state"));
    let src = tmp.path().join("src");
    fs::create_dir_all(&src).unwrap();
    fs::write(src.join("f"), b"two-phase").unwrap();
    let nar = nar_of(&src);
    let p = sp(900, "two-phase");

    // Ingest alone registers nothing; dropping the result is a veto.
    let ing = store.ingest_nar(&nar[..], None).unwrap();
    assert_eq!(*ing.nar(), digest_of(&nar));
    assert!(ing.verify(&p, &digest_of(b"other")).is_err());
    drop(ing);
    assert!(store.path_record(&p).unwrap().is_none());

    // Register with drv outputs in the same write.
    let drv = sp(901, "x.drv");
    let out = sp(902, "x");
    let ing = store.ingest_nar(&nar[..], Some(nar.len() as u64)).unwrap();
    let mut reg = Registration::new(drv.clone(), new_info());
    reg.drv_outputs.insert("out".into(), out.clone());
    assert!(matches!(
        store.register_ingested(ing, &reg).unwrap(),
        AddOutcome::Added { .. }
    ));
    let rec = store.path_record(&drv).unwrap().unwrap();
    assert_eq!(rec.state, PathState::CasOnly);
    assert_eq!(rec.info.info.nar_hash, digest_of(&nar).hash);
    assert_eq!(
        store.db().read(|r| r.derivation_outputs(&drv)).unwrap(),
        [("out".to_owned(), out.clone())].into()
    );

    // A cas-only row is overwritten by a later registration with other
    // metadata (here: a signature and no outputs).
    let mut info = UnkeyedValidPathInfo::new(UnkeyedValidPathInfo::dummy_hash());
    info.sigs
        .insert(Signature::parse("k:c2lnbmF0dXJl").unwrap());
    let ing = store.ingest_nar(&nar[..], None).unwrap();
    store
        .register_ingested(ing, &Registration::new(drv.clone(), Some(info)))
        .unwrap();
    let rec = store.path_record(&drv).unwrap().unwrap();
    assert_eq!(rec.info.info.sigs.len(), 1);
    assert!(
        store
            .db()
            .read(|r| r.derivation_outputs(&drv))
            .unwrap()
            .is_empty()
    );

    // Once valid, the metadata stays; a different NAR is refused.
    let target = tmp.path().join("store");
    fs::create_dir_all(&target).unwrap();
    assert!(
        store
            .materialise(std::slice::from_ref(&drv), &target)
            .unwrap()
            .failed
            .is_empty()
    );
    fs::write(src.join("f"), b"different").unwrap();
    let other = nar_of(&src);
    let ing = store.ingest_nar(&other[..], None).unwrap();
    assert!(matches!(
        store.register_ingested(ing, &Registration::new(drv.clone(), new_info())),
        Err(StoreError::NarMismatch { .. })
    ));
    let ing = store.ingest_nar(&nar[..], None).unwrap();
    assert!(matches!(
        store
            .register_ingested(ing, &Registration::new(drv.clone(), new_info()))
            .unwrap(),
        AddOutcome::AlreadyPresent { .. }
    ));
    assert_eq!(
        store
            .path_record(&drv)
            .unwrap()
            .unwrap()
            .info
            .info
            .sigs
            .len(),
        1
    );

    // Rolling back: only cas-only rows go.
    assert!(!store.unregister_cas_only(&drv).unwrap());
    let q = sp(903, "rolled-back");
    let ing = store.ingest_nar(&other[..], None).unwrap();
    store
        .register_ingested(ing, &Registration::new(q.clone(), new_info()))
        .unwrap();
    assert!(store.unregister_cas_only(&q).unwrap());
    assert!(store.path_record(&q).unwrap().is_none());
    let c = check_invariants(&store, Some(&target)).unwrap();
    assert!(c.is_clean(), "{:?}", c.problems);
}
