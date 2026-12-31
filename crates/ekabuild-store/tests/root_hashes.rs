//! The persistent `(root → hash)` tier (concern 204): it survives a
//! restart and is used, it holds rows only for roots of registered paths
//! (deleted with the last such path, by GC or otherwise), damaged rows are
//! rejected and deleted, an older DB is migrated, and concurrent deletes
//! never leave a row behind.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::io::Write as _;
use std::path::Path;
use std::sync::Arc;

use ekabuild_core::{Hash, HashAlgo, StorePath, UnkeyedValidPathInfo, nix32};
use ekabuild_db::{Db, DbOptions, Durability, RootNode};
use ekabuild_nar::NarWriter;
use ekabuild_store::check::check_invariants;
use ekabuild_store::manifest::RootHashKind;
use ekabuild_store::testutil::TestDir;
use ekabuild_store::{
    AddOutcome, Registration, STORE_MIGRATIONS, Store, StoreConfig, delete_paths_to_cold,
};
use ekacas::Node;

fn sp(n: u64) -> StorePath {
    let mut h = [0u8; 20];
    h[..8].copy_from_slice(&n.to_be_bytes());
    h[19] = 0x77;
    StorePath::from_base_name(&format!("{}-rh{n}", nix32::encode(&h))).unwrap()
}

/// The NAR of a directory with one `len`-byte file and a symlink.
fn nar(len: usize, seed: u8) -> Vec<u8> {
    let mut w = NarWriter::new(Vec::new()).unwrap();
    w.directory().unwrap();
    w.entry(b"f").unwrap();
    w.file(false, len as u64).unwrap();
    let data: Vec<u8> = (0..len)
        .map(|i| (i as u8).wrapping_mul(31) ^ seed)
        .collect();
    w.write_all(&data).unwrap();
    w.entry(b"l").unwrap();
    w.symlink(b"f").unwrap();
    w.end_directory().unwrap();
    w.finish().unwrap()
}

fn open(state: &Path) -> Store {
    Store::open(state, StoreConfig::isolated()).unwrap()
}

/// Ingests `bytes` and registers it as `path` (cas-only); returns the root.
fn add(store: &Store, path: &StorePath, bytes: &[u8]) -> Node {
    let ing = store.ingest_nar(bytes, None).unwrap();
    let root = ing.root().clone();
    let info = UnkeyedValidPathInfo::new(UnkeyedValidPathInfo::dummy_hash());
    let out = store
        .register_ingested(ing, &Registration::new(path.clone(), Some(info)))
        .unwrap();
    assert!(matches!(out, AddOutcome::Added { .. }), "{out:?}");
    root
}

fn rows(store: &Store) -> i64 {
    store
        .db()
        .read(|r| {
            Ok(r.conn()
                .query_row("select count(*) from root_hashes", [], |row| row.get(0))?)
        })
        .unwrap()
}

/// Rows whose root no registered path has (must always be 0).
fn orphans(store: &Store) -> i64 {
    store
        .db()
        .read(|r| {
            Ok(r.conn().query_row(
                "select count(*) from root_hashes h where not exists (select 1 from paths p \
                 where p.root_digest = h.root_digest and p.root_kind = h.root_kind \
                 and p.root_size = h.root_size \
                 and coalesce(p.root_executable, 0) = h.root_executable)",
                [],
                |row| row.get(0),
            )?)
        })
        .unwrap()
}

fn delete(store: &Store, p: &StorePath) {
    let p = p.clone();
    store
        .db()
        .write(Durability::Durable, move |t| t.delete_paths(&[p]))
        .unwrap();
}

#[test]
fn survives_a_restart_and_is_used() {
    let tmp = TestDir::new().unwrap();
    let state = tmp.path().join("state");
    let a = sp(1);
    let bytes = nar(300 * 1024, 1);
    let want = Hash::compute(HashAlgo::Sha256, &bytes);
    let git = Hash::compute(HashAlgo::Sha1, b"a git tree hash the daemon computed");
    let root = {
        let store = open(&state);
        let root = add(&store, &a, &bytes);
        // The registration wrote the ingest's narHash.
        assert_eq!(rows(&store), 1);
        // A hash computed after registration is written at once.
        store.note_root_hash(&root, RootHashKind::Git(HashAlgo::Sha1), git.clone());
        assert_eq!(rows(&store), 2);
        root
    };
    let store = open(&state);
    assert_eq!(store.root_hash_stats().entries, 0, "memory starts empty");
    let nar = store.cached_root_nar(&root).expect("persistent hit");
    assert_eq!(nar.hash, want);
    assert_eq!(nar.size, bytes.len() as u64);
    assert_eq!(
        store.cached_root_hash(&root, RootHashKind::Git(HashAlgo::Sha1)),
        Some(git)
    );
    let st = store.root_hash_stats();
    assert_eq!((st.db_hits, st.rejected, st.entries), (2, 0, 2), "{st:?}");
    // Now from memory.
    assert_eq!(store.root_nar_digest(&root).unwrap(), nar);
    assert_eq!(store.root_hash_stats().db_hits, 2);
    assert!(store.root_is_registered(&root));
    let ch = check_invariants(&store, None).unwrap();
    assert!(ch.is_clean(), "{:?}", ch.problems);
}

#[test]
fn small_trees_and_unregistered_roots_get_no_rows() {
    let tmp = TestDir::new().unwrap();
    let store = open(tmp.path());
    add(&store, &sp(2), &nar(1000, 2));
    assert_eq!(rows(&store), 0);
    // Ingested but never registered: memory only.
    let ing = store.ingest_nar(&nar(300 * 1024, 3)[..], None).unwrap();
    assert!(!store.root_is_registered(ing.root()));
    store.note_root_hash(
        ing.root(),
        RootHashKind::Git(HashAlgo::Sha1),
        Hash::compute(HashAlgo::Sha1, b"x"),
    );
    assert_eq!(store.root_nar_digest(ing.root()).unwrap(), *ing.nar());
    assert_eq!(rows(&store), 0);
}

#[test]
fn rows_go_with_the_last_path_of_their_root() {
    let tmp = TestDir::new().unwrap();
    let state = tmp.path().join("state");
    let (a, b, c) = (sp(3), sp(4), sp(5));
    let bytes = nar(300 * 1024, 4);
    let store = open(&state);
    let root = add(&store, &a, &bytes);
    // The same tree under a second name.
    assert_eq!(add(&store, &b, &bytes), root);
    store.note_root_hash(
        &root,
        RootHashKind::Git(HashAlgo::Sha1),
        Hash::compute(HashAlgo::Sha1, b"g"),
    );
    assert_eq!(rows(&store), 2);
    delete(&store, &a);
    assert_eq!(rows(&store), 2, "b still has the root");
    // Garbage collection by liveness (the cold tier's deletion).
    let x = b.clone();
    store
        .db()
        .write(Durability::Durable, move |t| delete_paths_to_cold(t, &[x]))
        .unwrap();
    assert_eq!(rows(&store), 0);
    drop(store);
    let store = open(&state);
    assert_eq!(store.cached_root_nar(&root), None);

    // A root replaced on the row (a repair) takes its rows along.
    let root_c = add(&store, &c, &bytes);
    assert_eq!(rows(&store), 1);
    let other = store.ingest_nar(&nar(300 * 1024, 5)[..], None).unwrap();
    let Node::Directory { digest, size } = other.root() else {
        panic!()
    };
    let new_root = RootNode::Directory {
        digest: *digest.as_bytes(),
        size: *size,
    };
    let x = c.clone();
    store
        .db()
        .write(Durability::Durable, move |t| {
            t.set_root(&x, Some(&new_root))
        })
        .unwrap();
    assert_eq!(rows(&store), 0);
    drop(store);
    let store = open(&state);
    assert_eq!(store.cached_root_nar(&root_c), None);
    assert_eq!(orphans(&store), 0);
}

#[test]
fn damaged_rows_are_rejected_and_deleted() {
    let a = sp(6);
    let bytes = nar(300 * 1024, 6);
    let want = Hash::compute(HashAlgo::Sha256, &bytes);
    let git = RootHashKind::Git(HashAlgo::Sha1);
    for damage in [
        // The narHash zeroed.
        "update root_hashes set hash = zeroblob(length(hash)) where method = 0",
        // The narSize.
        "update root_hashes set nar_size = nar_size + 1 where method = 0",
        // The checksum itself.
        "update root_hashes set checksum = zeroblob(32) where method = 0",
        // A Git row's hash.
        "update root_hashes set hash = zeroblob(20) where method = 1",
        // A Git row relabelled as another algorithm.
        "update root_hashes set algo = 'sha256', hash = zeroblob(32) where method = 1",
    ] {
        let tmp = TestDir::new().unwrap();
        let state = tmp.path().join("state");
        let root = {
            let store = open(&state);
            let root = add(&store, &a, &bytes);
            store.note_root_hash(&root, git, Hash::compute(HashAlgo::Sha1, b"g"));
            assert_eq!(rows(&store), 2, "{damage}");
            let d = damage.to_owned();
            store
                .db()
                .write(Durability::Durable, move |t| {
                    t.conn().execute(&d, [])?;
                    Ok(())
                })
                .unwrap();
            root
        };
        let store = open(&state);
        let nar = store.cached_root_nar(&root);
        let g = store.cached_root_hash(&root, git);
        // Where the relabelled row now claims to be.
        let relabelled = RootHashKind::Git(HashAlgo::Sha256);
        assert_eq!(store.cached_root_hash(&root, relabelled), None);
        let st = store.root_hash_stats();
        assert_eq!(st.rejected, 1, "{damage}: {st:?}");
        if damage.ends_with("method = 0") {
            assert_eq!(nar, None, "{damage}");
            assert_eq!(g, Some(Hash::compute(HashAlgo::Sha1, b"g")));
        } else {
            assert_eq!(nar.map(|n| n.hash), Some(want.clone()), "{damage}");
            assert_eq!(g, None, "{damage}");
        }
        assert_eq!(rows(&store), 1, "{damage}: the damaged row was deleted");
        // A render brings back the right answer.
        assert_eq!(store.root_nar_digest(&root).unwrap().hash, want);
    }
}

#[test]
fn migrates_a_v7_db() {
    let tmp = TestDir::new().unwrap();
    let state = tmp.path().join("state");
    std::fs::create_dir_all(state.join("db")).unwrap();
    let a = sp(7);
    {
        // A store DB as the previous release left it (ekabuild-store v7).
        let db = Db::open(
            state.join("db/ekabuild.sqlite"),
            DbOptions {
                migrations: vec![
                    &STORE_MIGRATIONS[..7],
                    ekabuild_store::lease::LEASE_MIGRATIONS,
                ],
                ..DbOptions::default()
            },
        )
        .unwrap();
        let has: bool = db
            .read(|r| {
                Ok(r.conn().query_row(
                    "select exists (select 1 from sqlite_master where name = 'root_hashes')",
                    [],
                    |row| row.get(0),
                )?)
            })
            .unwrap();
        assert!(!has);
        db.checkpoint().unwrap();
    }
    // Paths registered by the old schema (no rows), then the upgrade.
    let bytes = nar(300 * 1024, 7);
    let store = open(&state);
    let v: u32 = store
        .db()
        .read(|r| {
            Ok(r.conn().query_row(
                "select max(version) from schema_migrations where domain = 'ekabuild-store'",
                [],
                |row| row.get(0),
            )?)
        })
        .unwrap();
    assert_eq!(v as usize, STORE_MIGRATIONS.len());
    // v8 (root hashes), v9 (provenance), v10 (build-history memory).
    assert!(v >= 8, "{v}");
    let root = add(&store, &a, &bytes);
    assert_eq!(rows(&store), 1);
    // The triggers are in place.
    delete(&store, &a);
    assert_eq!(rows(&store), 0);
    assert!(!store.root_is_registered(&root));
}

/// A root deleted while another thread writes its hash: the guarded insert
/// and the triggers run in the writer, so no row outlives the paths.
#[test]
fn concurrent_deletes_leave_no_rows() {
    let tmp = TestDir::new().unwrap();
    let store = Arc::new(open(tmp.path()));
    let bytes = nar(300 * 1024, 8);
    for i in 0..40u64 {
        let p = sp(100 + i);
        let root = add(&store, &p, &bytes);
        std::thread::scope(|s| {
            let st = Arc::clone(&store);
            let r = root.clone();
            s.spawn(move || {
                for k in 0..4u8 {
                    st.note_root_hash(
                        &r,
                        RootHashKind::Git(HashAlgo::Sha1),
                        Hash::compute(HashAlgo::Sha1, &[k]),
                    );
                    let _ = st.root_nar_digest(&r);
                }
            });
            let st = Arc::clone(&store);
            s.spawn(move || delete(&st, &p));
        });
        assert_eq!(orphans(&store), 0, "round {i}");
        assert_eq!(rows(&store), 0, "round {i}");
    }
}
