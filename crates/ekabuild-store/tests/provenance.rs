//! Determinate Nix's provenance per path (store migration 9,
//! `ekabuild_store::provenance`).

#![allow(clippy::unwrap_used)]

use std::fs;

use ekabuild_core::{StorePath, UnkeyedValidPathInfo, ValidPathInfo};
use ekabuild_db::{Db, DbOptions, Durability, NewPath, PathState};
use ekabuild_store::check::check_invariants;
use ekabuild_store::{STORE_MIGRATIONS, Store, StoreConfig};

fn sp(name: &str) -> StorePath {
    StorePath::from_base_name(&format!("g1w7hy3qg1w7hy3qg1w7hy3qg1w7hy3q-{name}")).unwrap()
}

fn store_version(db: &Db) -> u32 {
    db.read(|r| {
        Ok(r.conn().query_row(
            "select max(version) from schema_migrations where domain = 'ekabuild-store'",
            [],
            |row| row.get(0),
        )?)
    })
    .unwrap()
}

fn register(db: &Db, p: &StorePath) {
    let mut info = UnkeyedValidPathInfo::new(UnkeyedValidPathInfo::dummy_hash());
    info.nar_size = 1;
    let np = NewPath::new(
        ValidPathInfo {
            path: p.clone(),
            info,
        },
        PathState::CasOnly,
    );
    db.register_valid_paths(vec![np], Durability::Durable)
        .unwrap();
}

const A: &str = r#"{"from":"https://cache.example.org","next":null,"type":"copied"}"#;
const B: &str = r#"{"type":"build","next":{"type":"zz-unknown","x":[1]}}"#;

/// A DB at store schema v8 (root hashes) gets the provenance table on
/// open; its paths are kept; provenance survives a restart and goes with
/// its path.
#[test]
fn migrates_a_v8_db_and_keeps_provenance() {
    let tmp = ekabuild_store::testutil::TestDir::new().unwrap();
    let state = tmp.path().join("state");
    fs::create_dir_all(state.join("db")).unwrap();
    let (a, b, c) = (sp("a"), sp("b"), sp("c"));
    {
        let db = Db::open(
            state.join("db/ekabuild.sqlite"),
            DbOptions {
                migrations: vec![&STORE_MIGRATIONS[..8]],
                ..DbOptions::default()
            },
        )
        .unwrap();
        register(&db, &a);
        register(&db, &b);
        assert_eq!(store_version(&db), 8);
        db.checkpoint().unwrap();
    }
    let store = Store::open(&state, StoreConfig::isolated()).unwrap();
    assert_eq!(store_version(store.db()) as usize, STORE_MIGRATIONS.len());
    // v9 is provenance (later migrations, e.g. v10's build-history
    // memory, come after it).
    assert_eq!(STORE_MIGRATIONS[8].version, 9);
    assert_eq!(STORE_MIGRATIONS[8].name, "provenance");
    assert!(store.path_record(&a).unwrap().is_some());
    assert_eq!(store.path_provenance(&a).unwrap(), None);

    // `c` is not registered: skipped.
    let n = store
        .record_provenance(&[
            (a.clone(), A.to_owned()),
            (b.clone(), B.to_owned()),
            (c.clone(), A.to_owned()),
        ])
        .unwrap();
    assert_eq!(n, 2);
    assert_eq!(store.path_provenance(&c).unwrap(), None);
    // The first record stays.
    assert_eq!(
        store
            .record_provenance(&[(a.clone(), B.to_owned())])
            .unwrap(),
        0
    );
    assert_eq!(store.path_provenance(&a).unwrap().as_deref(), Some(A));
    let ch = check_invariants(&store, None).unwrap();
    assert!(ch.is_clean(), "{:?}", ch.problems);
    drop(store);

    // A restart keeps it.
    let store = Store::open(&state, StoreConfig::isolated()).unwrap();
    assert_eq!(store.path_provenance(&a).unwrap().as_deref(), Some(A));
    let all = ekabuild_store::provenance::paths_provenance_in(
        store.db(),
        &[a.clone(), b.clone(), c.clone()],
    )
    .unwrap();
    assert_eq!(all.len(), 2);
    assert_eq!(all[&b], B);

    // Re-registering the path (e.g. `AddSignatures`) keeps it; deleting
    // the path deletes it.
    let rec = store.path_record(&a).unwrap().unwrap();
    store
        .db()
        .register_valid_paths(vec![NewPath::new(rec.info, rec.state)], Durability::Relaxed)
        .unwrap();
    assert_eq!(store.path_provenance(&a).unwrap().as_deref(), Some(A));
    store
        .db()
        .delete_paths(vec![a.clone()], Durability::Durable)
        .unwrap();
    assert_eq!(store.path_provenance(&a).unwrap(), None);
    register(store.db(), &a);
    assert_eq!(store.path_provenance(&a).unwrap(), None);
}
