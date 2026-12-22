//! The ekabuild metadata DB: registration, queries, writer and readers.
#![allow(clippy::unwrap_used)]

mod common;

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::thread;

use common::*;
use ekabuild_core::{DrvOutput, Realisation, UnkeyedRealisation};
use ekabuild_db::{
    Db, DbError, DbOptions, Durability, Migration, MigrationStep, NewPath, PathState, RootNode,
};

const LOG: &[Migration] = &[Migration {
    domain: "test-log",
    version: 1,
    name: "log",
    step: MigrationStep::Sql(
        "create table log (seq integer primary key autoincrement, v integer not null);",
    ),
}];

fn open(dir: &tempfile::TempDir) -> Db {
    Db::open(
        dir.path().join("ekabuild.sqlite"),
        DbOptions {
            migrations: vec![LOG],
            ..DbOptions::default()
        },
    )
    .unwrap()
}

fn log_values(db: &Db) -> Vec<i64> {
    db.read(|r| {
        let mut s = r.conn().prepare("select v from log order by seq")?;
        let v = s
            .query_map([], |r| r.get(0))?
            .collect::<Result<Vec<i64>, _>>()?;
        Ok(v)
    })
    .unwrap()
}

#[test]
fn register_and_query_roundtrip() {
    let dir = tempfile::tempdir().unwrap();
    let db = open(&dir);
    let a = sp(1, "a");
    let b = sp(2, "b");
    let c = sp(3, "c");
    let drv = sp(4, "c.drv");

    // Out of order: C (refs B, itself) before B (refs A) before A.
    let mut nc = new_path(&c, &[&b, &c], PathState::Materialised);
    nc.info.info.deriver = Some(drv.clone());
    nc.info.info.sigs = sigs(&[sig("k1", 1), sig("k2", 2)]);
    nc.info.info.ultimate = true;
    nc.info.info.ca = Some(ca_text(&nar_hash(&a)));
    let nb = new_path(&b, &[&a], PathState::CasOnly);
    let na = new_path(&a, &[], PathState::Pending);
    let mut nd = new_path(&drv, &[], PathState::Materialised);
    nd.drv_outputs = BTreeMap::from([("out".to_owned(), c.clone())]);
    db.register_valid_paths(vec![nc.clone(), nb, na, nd], Durability::Durable)
        .unwrap();

    let rc = db.path_info(&c).unwrap().unwrap();
    assert_eq!(rc.info, nc.info);
    assert_eq!(rc.state, PathState::Materialised);
    assert_eq!(rc.root, None);

    assert_eq!(db.references(&b).unwrap(), BTreeSet::from([a.clone()]));
    assert_eq!(
        db.referrers(&b).unwrap(),
        BTreeSet::from([c.clone()]),
        "referrers"
    );
    assert_eq!(
        db.referrers(&c).unwrap(),
        BTreeSet::from([c.clone()]),
        "self-ref"
    );

    let unknown = sp(99, "nope");
    let states = db
        .query_states(&[a.clone(), b.clone(), c.clone(), unknown.clone()])
        .unwrap();
    assert_eq!(states.len(), 3);
    assert_eq!(states[&a], PathState::Pending);
    assert_eq!(
        db.query_valid(&[a.clone(), b.clone(), c.clone(), unknown])
            .unwrap(),
        BTreeSet::from([c.clone()])
    );

    db.read(|r| {
        assert_eq!(r.query_path_from_hash_part(b.hash_part())?, Some(b.clone()));
        assert_eq!(r.query_path_from_hash_part(&"0".repeat(32))?, None);
        assert_eq!(
            r.derivation_outputs(&drv)?,
            BTreeMap::from([("out".to_owned(), c.clone())])
        );
        assert_eq!(r.valid_derivers(&c)?, BTreeSet::from([drv.clone()]));
        assert_eq!(r.path_count()?, 4);
        Ok(())
    })
    .unwrap();
    assert_eq!(db.stats().durable_commits, 1);
}

#[test]
fn many_paths_validity_in_batches() {
    let dir = tempfile::tempdir().unwrap();
    let db = open(&dir);
    let paths: Vec<_> = (0..1500).map(|i| sp(i, "p")).collect();
    let nps = paths
        .iter()
        .map(|p| new_path(p, &[], PathState::Materialised))
        .collect();
    db.register_valid_paths(nps, Durability::Relaxed).unwrap();
    let mut q = paths.clone();
    q.extend((5000..5100).map(|i| sp(i, "missing")));
    assert_eq!(db.query_valid(&q).unwrap().len(), 1500);
}

#[test]
fn missing_reference_rolls_back_batch() {
    let dir = tempfile::tempdir().unwrap();
    let db = open(&dir);
    let a = sp(1, "a");
    let b = sp(2, "b");
    let err = db
        .register_valid_paths(
            vec![new_path(&b, &[&a], PathState::CasOnly)],
            Durability::Relaxed,
        )
        .unwrap_err();
    assert!(
        matches!(err, DbError::InvalidPath(ref p) if *p == a.to_string()),
        "{err}"
    );
    assert_eq!(db.path_count().unwrap(), 0);
}

#[test]
fn cycle_is_rejected() {
    let dir = tempfile::tempdir().unwrap();
    let db = open(&dir);
    let a = sp(1, "a");
    let b = sp(2, "b");
    let err = db
        .register_valid_paths(
            vec![
                new_path(&a, &[&b], PathState::CasOnly),
                new_path(&b, &[&a], PathState::CasOnly),
            ],
            Durability::Relaxed,
        )
        .unwrap_err();
    assert!(matches!(err, DbError::Cycle { .. }), "{err}");
    assert!(
        err.to_string()
            .starts_with("cycle detected in the references of")
    );
    assert_eq!(db.path_count().unwrap(), 0);
}

#[test]
fn non_sha256_nar_hash_is_rejected() {
    let dir = tempfile::tempdir().unwrap();
    let db = open(&dir);
    let a = sp(1, "a");
    let mut np = new_path(&a, &[], PathState::CasOnly);
    np.info.info.nar_hash = ekabuild_core::Hash::compute(ekabuild_core::HashAlgo::Sha512, b"x");
    let err = db
        .register_valid_paths(vec![np], Durability::Relaxed)
        .unwrap_err();
    assert!(matches!(err, DbError::NarHashNotSha256 { .. }));
}

#[test]
fn reregister_updates_metadata_only() {
    let dir = tempfile::tempdir().unwrap();
    let db = open(&dir);
    let a = sp(1, "a");
    let mut first = new_path(&a, &[], PathState::Materialised);
    first.info.info.deriver = Some(sp(9, "a.drv"));
    db.register_valid_paths(vec![first.clone()], Durability::Relaxed)
        .unwrap();

    let mut second = new_path(&a, &[], PathState::CasOnly);
    second.info.info.registration_time = 5;
    second.info.info.deriver = None;
    second.info.info.nar_size = 7;
    second.info.info.sigs = sigs(&[sig("k", 3)]);
    second.info.info.ultimate = true;
    db.register_valid_paths(vec![second], Durability::Relaxed)
        .unwrap();

    let r = db.path_info(&a).unwrap().unwrap();
    assert_eq!(r.state, PathState::Materialised, "state kept");
    assert_eq!(r.info.info.registration_time, 1_700_000_000, "time kept");
    assert_eq!(r.info.info.deriver, first.info.info.deriver, "deriver kept");
    assert_eq!(r.info.info.nar_size, 7);
    assert!(r.info.info.ultimate);
    assert_eq!(r.info.info.sigs, sigs(&[sig("k", 3)]));
}

#[test]
fn registration_time_zero_means_now() {
    let dir = tempfile::tempdir().unwrap();
    let db = open(&dir);
    let a = sp(1, "a");
    let mut np = new_path(&a, &[], PathState::CasOnly);
    np.info.info.registration_time = 0;
    db.register_valid_paths(vec![np], Durability::Relaxed)
        .unwrap();
    let t = db
        .path_info(&a)
        .unwrap()
        .unwrap()
        .info
        .info
        .registration_time;
    assert!(t > 1_700_000_000);
}

#[test]
fn root_nodes_and_state() {
    let dir = tempfile::tempdir().unwrap();
    let db = open(&dir);
    let roots = [
        RootNode::File {
            digest: [1; 32],
            size: 12,
            executable: true,
        },
        RootNode::Directory {
            digest: [2; 32],
            size: 3,
        },
        RootNode::Symlink {
            target: b"../x".to_vec(),
        },
    ];
    for (i, root) in roots.iter().enumerate() {
        let p = sp(i as u32, "r");
        let mut np = new_path(&p, &[], PathState::CasOnly);
        if i == 0 {
            np.root = Some(root.clone());
            db.register_valid_paths(vec![np], Durability::Relaxed)
                .unwrap();
        } else {
            db.register_valid_paths(vec![np], Durability::Relaxed)
                .unwrap();
            assert_eq!(db.path_info(&p).unwrap().unwrap().root, None);
            db.set_content(
                p.clone(),
                Some(root.clone()),
                PathState::Materialised,
                Durability::Relaxed,
            )
            .unwrap();
        }
        let r = db.path_info(&p).unwrap().unwrap();
        assert_eq!(r.root.as_ref(), Some(root));
    }
    let p = sp(1, "r");
    db.set_state(p.clone(), PathState::Pending, Durability::Relaxed)
        .unwrap();
    assert_eq!(db.path_info(&p).unwrap().unwrap().state, PathState::Pending);
    let err = db
        .set_state(sp(77, "x"), PathState::Pending, Durability::Relaxed)
        .unwrap_err();
    assert!(matches!(err, DbError::InvalidPath(_)));
}

#[test]
fn delete_paths_checks_referrers() {
    let dir = tempfile::tempdir().unwrap();
    let db = open(&dir);
    let a = sp(1, "a");
    let b = sp(2, "b");
    let c = sp(3, "c.drv");
    let mut nc = new_path(&c, &[&b, &c], PathState::CasOnly);
    nc.drv_outputs = BTreeMap::from([("out".to_owned(), a.clone())]);
    db.register_valid_paths(
        vec![
            new_path(&a, &[&a], PathState::CasOnly),
            new_path(&b, &[&a], PathState::CasOnly),
            nc,
        ],
        Durability::Relaxed,
    )
    .unwrap();

    let err = db
        .delete_paths(vec![a.clone()], Durability::Relaxed)
        .unwrap_err();
    assert!(
        matches!(err, DbError::PathInUse { ref referrer, .. } if *referrer == b.base_name()),
        "{err}"
    );
    assert_eq!(db.path_count().unwrap(), 3);

    // Referrer-first in the same set, self-references, a missing path.
    assert_eq!(
        db.delete_paths(
            vec![a.clone(), b.clone(), sp(50, "gone")],
            Durability::Relaxed
        )
        .unwrap_err()
        .to_string(),
        format!(
            "cannot delete path '{}' because it is in use by '{}'",
            b.base_name(),
            c.base_name()
        )
    );
    assert_eq!(
        db.delete_paths(vec![a.clone(), b.clone(), c.clone()], Durability::Relaxed)
            .unwrap(),
        3
    );
    assert_eq!(db.path_count().unwrap(), 0);
    db.read(|r| {
        let n: i64 = r
            .conn()
            .query_row("select count(*) from refs", [], |r| r.get(0))?;
        let m: i64 = r
            .conn()
            .query_row("select count(*) from derivation_outputs", [], |r| r.get(0))?;
        assert_eq!((n, m), (0, 0));
        Ok(())
    })
    .unwrap();
}

#[test]
fn realisations_crud() {
    let dir = tempfile::tempdir().unwrap();
    let db = open(&dir);
    let id = DrvOutput {
        drv_path: sp(1, "x.drv"),
        output_name: "out".into(),
    };
    let dep = DrvOutput {
        drv_path: sp(2, "y.drv"),
        output_name: "dev".into(),
    };
    let real = |id: &DrvOutput, out: u32, s: &[ekabuild_core::Signature]| Realisation {
        id: id.clone(),
        value: UnkeyedRealisation {
            out_path: sp(out, "o"),
            signatures: sigs(s),
        },
    };

    // A dependency must be registered first.
    let err = db
        .register_realisation(
            real(&id, 10, &[]),
            BTreeSet::from([dep.clone()]),
            Durability::Relaxed,
        )
        .unwrap_err();
    assert!(matches!(err, DbError::InvalidPath(_)), "{err}");
    assert!(db.realisation(&id).unwrap().is_none());

    db.register_realisation(real(&dep, 11, &[]), BTreeSet::new(), Durability::Relaxed)
        .unwrap();
    db.register_realisation(
        real(&id, 10, &[sig("a", 1)]),
        BTreeSet::from([dep.clone()]),
        Durability::Relaxed,
    )
    .unwrap();
    // Compatible: signatures merge.
    db.register_realisation(
        real(&id, 10, &[sig("b", 2)]),
        BTreeSet::new(),
        Durability::Relaxed,
    )
    .unwrap();
    let r = db.realisation(&id).unwrap().unwrap();
    assert_eq!(r.realisation, real(&id, 10, &[sig("a", 1), sig("b", 2)]));
    assert_eq!(r.dependencies, BTreeSet::from([dep.clone()]));

    // Incompatible.
    let err = db
        .register_realisation(real(&id, 12, &[]), BTreeSet::new(), Durability::Relaxed)
        .unwrap_err();
    assert!(matches!(err, DbError::RealisationConflict { .. }), "{err}");

    // A depended-on realisation can't go first; the dependent can.
    assert!(
        db.delete_realisation(dep.clone(), Durability::Relaxed)
            .is_err()
    );
    assert!(
        db.delete_realisation(id.clone(), Durability::Relaxed)
            .unwrap()
    );
    assert!(
        !db.delete_realisation(id.clone(), Durability::Relaxed)
            .unwrap()
    );
    assert!(
        db.delete_realisation(dep.clone(), Durability::Relaxed)
            .unwrap()
    );
}

#[test]
fn writes_are_ordered() {
    let dir = tempfile::tempdir().unwrap();
    let db = open(&dir);
    let tickets: Vec<_> = (0..300)
        .map(|i| {
            db.submit(Durability::Relaxed, move |t| {
                t.conn().execute("insert into log (v) values (?1)", [i])?;
                Ok(i)
            })
            .unwrap()
        })
        .collect();
    for (i, t) in tickets.into_iter().enumerate() {
        assert_eq!(t.wait().unwrap(), i as i64);
    }
    assert_eq!(log_values(&db), (0..300).collect::<Vec<_>>());
    let s = db.stats();
    assert_eq!(s.batches, 300);
    assert!(s.commits <= 300);
}

/// Block the writer on a first batch, queue more, release: the queued
/// batches commit together in one transaction.
#[test]
fn group_commit_and_failure_isolation() {
    let dir = tempfile::tempdir().unwrap();
    let db = open(&dir);
    let (started_tx, started_rx) = mpsc::channel::<()>();
    let (release_tx, release_rx) = mpsc::channel::<()>();
    let blocker = db
        .submit(Durability::Relaxed, move |t| {
            started_tx.send(()).unwrap();
            release_rx.recv().unwrap();
            t.conn().execute("insert into log (v) values (-1)", [])?;
            Ok(())
        })
        .unwrap();
    started_rx.recv().unwrap();

    let mut tickets = Vec::new();
    for i in 0..10i64 {
        tickets.push(
            db.submit(Durability::Relaxed, move |t| {
                t.conn().execute("insert into log (v) values (?1)", [i])?;
                match i {
                    3 => Err(DbError::InvalidPath("deliberate".into())),
                    5 => panic!("deliberate panic"),
                    _ => Ok(i),
                }
            })
            .unwrap(),
        );
    }
    // One durable batch makes the whole group durable.
    let durable = db
        .submit(Durability::Durable, |t| {
            t.conn().execute("insert into log (v) values (100)", [])?;
            Ok(())
        })
        .unwrap();
    release_tx.send(()).unwrap();

    blocker.wait().unwrap();
    for (i, t) in tickets.into_iter().enumerate() {
        match i {
            3 => assert!(matches!(t.wait(), Err(DbError::InvalidPath(_)))),
            5 => assert!(matches!(t.wait(), Err(DbError::BatchPanicked))),
            _ => assert_eq!(t.wait().unwrap(), i as i64),
        }
    }
    durable.wait().unwrap();

    let s = db.stats();
    assert_eq!(s.batches, 12);
    assert_eq!(s.commits, 2, "blocker alone, then the 11 queued batches");
    assert_eq!(s.durable_commits, 1);
    assert_eq!(
        log_values(&db),
        vec![-1, 0, 1, 2, 4, 6, 7, 8, 9, 100],
        "failed batches rolled back alone"
    );

    // The writer survives the panic.
    db.write(Durability::Relaxed, |t| {
        t.conn().execute("insert into log (v) values (7)", [])?;
        Ok(())
    })
    .unwrap();
}

#[test]
fn readers_see_consistent_committed_snapshots() {
    let dir = tempfile::tempdir().unwrap();
    let db = Arc::new(open(&dir));
    let stop = Arc::new(AtomicBool::new(false));
    let mut readers = Vec::new();
    for _ in 0..6 {
        let db = Arc::clone(&db);
        let stop = Arc::clone(&stop);
        readers.push(thread::spawn(move || {
            let mut last = 0i64;
            let mut reads = 0u64;
            while !stop.load(Ordering::Relaxed) {
                let (n, sum) = db
                    .read(|r| {
                        Ok(r.conn().query_row(
                            "select count(*), coalesce(sum(v), 0) from log",
                            [],
                            |r| Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?)),
                        )?)
                    })
                    .unwrap();
                // Each batch inserts +i and -i: a snapshot sees whole batches.
                assert_eq!(n % 2, 0);
                assert_eq!(sum, 0);
                assert!(n >= last, "snapshots go forward");
                last = n;
                reads += 1;
            }
            reads
        }));
    }
    for i in 1..=400i64 {
        db.write(Durability::Relaxed, move |t| {
            t.conn()
                .execute("insert into log (v) values (?1), (?2)", [i, -i])?;
            Ok(())
        })
        .unwrap();
        // A resolved ticket is visible to the next read.
        if i % 50 == 0 {
            let n: i64 = db
                .read(|r| {
                    Ok(r.conn()
                        .query_row("select count(*) from log", [], |r| r.get(0))?)
                })
                .unwrap();
            assert_eq!(n, 2 * i);
        }
    }
    stop.store(true, Ordering::Relaxed);
    for r in readers {
        assert!(r.join().unwrap() > 0);
    }
}

#[test]
fn reopen_keeps_data_and_checkpoint_works() {
    let dir = tempfile::tempdir().unwrap();
    let a = sp(1, "a");
    {
        let db = open(&dir);
        db.register_valid_paths(
            vec![new_path(&a, &[], PathState::CasOnly)],
            Durability::Durable,
        )
        .unwrap();
        db.checkpoint().unwrap();
    }
    let db = open(&dir);
    assert!(db.path_info(&a).unwrap().is_some());
    let migrations: i64 = db
        .read(|r| {
            Ok(r.conn()
                .query_row("select count(*) from schema_migrations", [], |r| r.get(0))?)
        })
        .unwrap();
    assert_eq!(migrations, 2);
}

#[test]
fn composite_batch_with_custom_sql() {
    // ekabuild-store's pattern: its own rows plus path rows in one batch.
    let dir = tempfile::tempdir().unwrap();
    let db = open(&dir);
    let a = sp(1, "a");
    let np: NewPath = new_path(&a, &[], PathState::Materialised);
    db.write(Durability::Durable, move |t| {
        t.conn().execute("insert into log (v) values (42)", [])?;
        t.register_valid_paths(&[np])?;
        assert!(t.path_info(&a)?.is_some(), "a batch reads its own writes");
        Ok(())
    })
    .unwrap();
    assert_eq!(log_values(&db), vec![42]);
}
