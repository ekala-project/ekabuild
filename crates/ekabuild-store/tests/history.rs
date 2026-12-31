//! Build history (`ekabuild_store::history`, M7d WP12): migration v6 on an
//! existing v5 DB, recording and reading runs per key, the bounds, and
//! persisted machine speeds.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::fs;

use ekabuild_db::{Db, DbOptions};
use ekabuild_store::history::{BuildRun, MAX_RUNS, PNAME_RUNS};
use ekabuild_store::{STORE_MIGRATIONS, Store, StoreConfig};

fn run(drv: &str, pname: &str, family: &str, machine: &str, norm: f64, bytes: u64) -> BuildRun {
    BuildRun {
        drv: drv.into(),
        pname: pname.into(),
        family: family.into(),
        system: "x86_64-linux".into(),
        machine: machine.into(),
        secs: norm,
        norm,
        input_bytes: bytes,
        speed: 1.0,
        speed_samples: 0,
        peak_mem: 0,
    }
}

fn version(store: &Store) -> u32 {
    store
        .db()
        .read(|r| {
            Ok(r.conn().query_row(
                "select max(version) from schema_migrations where domain = 'ekabuild-store'",
                [],
                |row| row.get(0),
            )?)
        })
        .unwrap()
}

#[test]
fn migrates_a_v5_db_to_v6() {
    let tmp = ekabuild_store::testutil::TestDir::new().unwrap();
    let state = tmp.path().join("state");
    fs::create_dir_all(state.join("db")).unwrap();
    {
        let db = Db::open(
            state.join("db/ekabuild.sqlite"),
            DbOptions {
                migrations: vec![&STORE_MIGRATIONS[..5]],
                ..DbOptions::default()
            },
        )
        .unwrap();
        let has: i64 = db
            .read(|r| {
                Ok(r.conn().query_row(
                    "select count(*) from sqlite_master where name = 'build_history'",
                    [],
                    |row| row.get(0),
                )?)
            })
            .unwrap();
        assert_eq!(has, 0);
        db.checkpoint().unwrap();
    }
    let store = Store::open(&state, StoreConfig::isolated()).unwrap();
    assert_eq!(version(&store), STORE_MIGRATIONS.last().unwrap().version);
    assert_eq!(STORE_MIGRATIONS[5].version, 6);
    assert_eq!(STORE_MIGRATIONS[5].name, "build-history");
    assert_eq!(store.build_history_len().unwrap(), 0);
    store
        .record_build(&run("aaa", "hello", "hello-2", "local", 3.0, 0))
        .unwrap();
    drop(store);
    // Reopening keeps the rows and does not migrate again.
    let store = Store::open(&state, StoreConfig::isolated()).unwrap();
    assert_eq!(version(&store), STORE_MIGRATIONS.last().unwrap().version);
    assert_eq!(store.build_history_len().unwrap(), 1);
}

#[test]
fn records_and_reads_by_key() {
    let tmp = ekabuild_store::testutil::TestDir::new().unwrap();
    let store = Store::open(tmp.path(), StoreConfig::isolated()).unwrap();
    store
        .record_build(&run("d1", "gcc", "gcc-13", "local", 100.0, 1 << 20))
        .unwrap();
    store
        .record_build(&run("d2", "gcc", "gcc-12", "b1", 80.0, 0))
        .unwrap();
    store
        .record_build(&run("d1", "gcc", "gcc-13", "b1", 120.0, 2 << 20))
        .unwrap();
    let h = store
        .build_history("d1", "gcc-13", "gcc", "x86_64-linux")
        .unwrap();
    let norms = |v: &[(f64, String, u64)]| v.iter().map(|(n, _, _)| *n).collect::<Vec<_>>();
    assert_eq!(norms(&h.drv), vec![120.0, 100.0]);
    assert_eq!(h.drv[0].1, "b1");
    assert_eq!(h.drv[1].1, "local");
    assert_eq!(norms(&h.family), vec![120.0, 100.0]);
    assert_eq!(norms(&h.pname), vec![120.0, 80.0, 100.0]);
    assert_eq!(h.sized, vec![(120.0, 2 << 20), (100.0, 1 << 20)]);
    // Another system only shares the sized runs.
    let other = store
        .build_history("d1", "gcc-13", "gcc", "aarch64-linux")
        .unwrap();
    assert!(other.drv.is_empty() && other.family.is_empty() && other.pname.is_empty());
    assert_eq!(other.sized.len(), 2);
}

#[test]
fn history_is_bounded_and_speeds_persist() {
    let tmp = ekabuild_store::testutil::TestDir::new().unwrap();
    let state = tmp.path().join("state");
    let store = Store::open(&state, StoreConfig::isolated()).unwrap();
    for i in 0..PNAME_RUNS + 5 {
        let mut r = run(&format!("d{i}"), "hello", "hello-2", "b1", i as f64, 0);
        r.speed = 2.0 + i as f64 / 100.0;
        r.speed_samples = u32::try_from(i).unwrap();
        store.record_build(&r).unwrap();
    }
    store
        .record_build(&run("o", "other", "other-1", "local", 1.0, 0))
        .unwrap();
    assert_eq!(store.build_history_len().unwrap(), PNAME_RUNS as u64 + 1);
    let h = store
        .build_history("x", "hello-2", "hello", "x86_64-linux")
        .unwrap();
    assert_eq!(h.pname.len(), PNAME_RUNS);
    assert_eq!(h.pname[0].0, (PNAME_RUNS + 4) as f64);
    assert_eq!(h.family.len(), 16);
    drop(store);
    let store = Store::open(&state, StoreConfig::isolated()).unwrap();
    let mut speeds = store.machine_speeds().unwrap();
    speeds.sort_by(|a, b| a.machine.cmp(&b.machine));
    assert_eq!(speeds.len(), 2);
    assert_eq!(speeds[0].machine, "b1");
    assert!((speeds[0].speed - (2.0 + (PNAME_RUNS + 4) as f64 / 100.0)).abs() < 1e-9);
    assert_eq!(speeds[0].samples as usize, PNAME_RUNS + 4);
    assert_eq!(speeds[1].machine, "local");
    assert!(MAX_RUNS > PNAME_RUNS as i64);
}

/// Store migration v10 (Decision 42 (e)): every run's peak memory, 0 for
/// rows from before it.
#[test]
fn peak_memory_is_stored_and_migrated() {
    let tmp = ekabuild_store::testutil::TestDir::new().unwrap();
    let state = tmp.path().join("state");
    fs::create_dir_all(state.join("db")).unwrap();
    {
        let db = Db::open(
            state.join("db/ekabuild.sqlite"),
            DbOptions {
                migrations: vec![&STORE_MIGRATIONS[..8]],
                ..DbOptions::default()
            },
        )
        .unwrap();
        db.write(ekabuild_db::Durability::Relaxed, |t| {
            t.conn().execute(
                "insert into build_history (drv, pname, family, system, machine, secs, norm, at) \
                 values ('old', 'hello', 'hello-2', 'x86_64-linux', 'local', 1, 1, 0)",
                [],
            )?;
            Ok(())
        })
        .unwrap();
        db.checkpoint().unwrap();
    }
    let store = Store::open(&state, StoreConfig::isolated()).unwrap();
    assert_eq!(STORE_MIGRATIONS[9].version, 10);
    assert_eq!(STORE_MIGRATIONS[9].name, "build-history-memory");
    assert_eq!(version(&store), STORE_MIGRATIONS.last().unwrap().version);
    let mut r = run("new", "hello", "hello-2", "local", 2.0, 0);
    r.peak_mem = 3 << 30;
    store.record_build(&r).unwrap();
    let h = store
        .build_history("new", "hello-2", "hello", "x86_64-linux")
        .unwrap();
    assert_eq!(h.drv, vec![(2.0, "local".to_owned(), 3 << 30)]);
    let peaks: Vec<u64> = h.pname.iter().map(|r| r.2).collect();
    assert_eq!(peaks, vec![3 << 30, 0]);
}
