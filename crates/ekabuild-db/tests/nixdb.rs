//! Reading a synthetic Nix `db.sqlite` built from upstream's own
//! `schema.sql` (read at test time) and importing it.
#![allow(clippy::unwrap_used)]

mod common;

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use common::*;
use ekabuild_core::{HashFormat, StoreDir, StorePath};
use ekabuild_db::nixdb::{self, ImportOptions, NixDb, NixDbOptions, NixJournal};
use ekabuild_db::{Db, DbOptions, PathState};
use rusqlite::{Connection, params};

const STORE: &str = "/nix/store";

/// A stand-in for nix-daemon's connection: creates the DB from upstream's
/// schema and stays open (a live writer) while ekabuild reads.
struct FakeNix {
    conn: Connection,
    path: PathBuf,
}

impl FakeNix {
    fn new(dir: &Path, wal: bool, ca: bool) -> Self {
        let path = dir.join("db.sqlite");
        let conn = Connection::open(&path).unwrap();
        let mode: String = conn
            .query_row(
                &format!(
                    "pragma journal_mode = {}",
                    if wal { "wal" } else { "truncate" }
                ),
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(mode, if wal { "wal" } else { "truncate" });
        conn.pragma_update(None, "foreign_keys", true).unwrap();
        let src = nix_src();
        conn.execute_batch(&std::fs::read_to_string(src.join("src/libstore/schema.sql")).unwrap())
            .unwrap();
        if ca {
            conn.execute_batch(
                &std::fs::read_to_string(src.join("src/libstore/ca-specific-schema.sql")).unwrap(),
            )
            .unwrap();
        }
        std::fs::write(dir.join("schema"), "10").unwrap();
        Self { conn, path }
    }

    fn full(p: &StorePath) -> String {
        format!("{STORE}/{p}")
    }

    /// Insert like `addValidPath` + `Refs` (references must exist).
    fn add(&self, p: &StorePath, refs: &[&StorePath], deriver: Option<&StorePath>) -> i64 {
        let h = nar_hash(p).to_string_as(HashFormat::Base16, true);
        assert!(h.starts_with("sha256:"));
        self.conn
            .execute(
                "insert into ValidPaths (path, hash, registrationTime, deriver, narSize, ultimate, sigs, ca) \
                 values (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                params![
                    Self::full(p),
                    h,
                    1_600_000_000 + p.base_name().len() as i64,
                    deriver.map(Self::full),
                    4242,
                    1,
                    format!("{} {}", sig("cache.nixos.org-1", 7), sig("k2", 9)),
                    ca_text(&nar_hash(p)).to_string(),
                ],
            )
            .unwrap();
        let id = self.conn.last_insert_rowid();
        for r in refs {
            self.add_ref(p, r);
        }
        id
    }

    fn add_ref(&self, from: &StorePath, to: &StorePath) {
        self.conn
            .execute(
                "insert into Refs (referrer, reference) values \
                 ((select id from ValidPaths where path = ?1), (select id from ValidPaths where path = ?2))",
                params![Self::full(from), Self::full(to)],
            )
            .unwrap();
    }

    fn open_ro(&self) -> NixDb {
        NixDb::open(&self.path, NixDbOptions::default()).unwrap()
    }
}

fn ekadb(dir: &Path) -> Db {
    Db::open(dir.join("ekabuild.sqlite"), DbOptions::default()).unwrap()
}

#[test]
fn reads_and_imports_with_all_fields() {
    let nixdir = tempfile::tempdir().unwrap();
    let ekadir = tempfile::tempdir().unwrap();
    let nix = FakeNix::new(nixdir.path(), true, false);
    let a = sp(1, "a");
    let b = sp(2, "b");
    let drv = sp(3, "b.drv");
    nix.add(&a, &[], None);
    nix.add(&drv, &[&a], None);
    nix.add(&b, &[&a], Some(&drv));
    nix.add_ref(&b, &b);
    nix.conn
        .execute(
            "insert into DerivationOutputs (drv, id, path) values \
             ((select id from ValidPaths where path = ?1), 'out', ?2)",
            params![FakeNix::full(&drv), FakeNix::full(&b)],
        )
        .unwrap();

    let ro = nix.open_ro();
    assert!(ro.is_wal());
    assert_eq!(ro.schema_version().unwrap(), Some(10));
    assert_eq!(ro.path_count().unwrap(), 3);
    assert!(!ro.has_table("BuildTraceV3").unwrap());

    let rows = ro.paths_after(0, 10).unwrap();
    assert_eq!(rows.len(), 3);
    let rb = &rows[2];
    assert_eq!(rb.info.path, b);
    assert_eq!(
        rb.info.info.nar_hash,
        nar_hash(&b),
        "sha256:<base16> parsed"
    );
    assert_eq!(rb.info.info.references, [a.clone(), b.clone()].into());
    assert_eq!(rb.info.info.deriver, Some(drv.clone()));
    assert_eq!(
        rows[1].drv_outputs,
        BTreeMap::from([("out".to_owned(), b.clone())])
    );

    let db = ekadb(ekadir.path());
    let rep = nixdb::import(&ro, &db, &ImportOptions::default()).unwrap();
    assert_eq!((rep.scanned, rep.imported, rep.last_id), (3, 3, 3));

    let rec = db.path_info(&b).unwrap().unwrap();
    assert_eq!(rec.info, rb.info, "metadata preserved");
    assert_eq!(rec.state, PathState::CasOnly);
    assert_eq!(rec.root, None);
    assert!(rec.info.info.ultimate);
    assert_eq!(rec.info.info.sigs.len(), 2);
    assert!(rec.info.info.ca.is_some());
    assert_eq!(
        db.read(|r| r.derivation_outputs(&drv)).unwrap(),
        BTreeMap::from([("out".to_owned(), b.clone())])
    );
    assert!(
        db.query_valid(std::slice::from_ref(&a)).unwrap().is_empty(),
        "cas-only is not valid"
    );
}

#[test]
fn import_is_incremental_and_idempotent() {
    let nixdir = tempfile::tempdir().unwrap();
    let ekadir = tempfile::tempdir().unwrap();
    let nix = FakeNix::new(nixdir.path(), true, false);
    let paths: Vec<_> = (0..50).map(|i| sp(i, "p")).collect();
    nix.add(&paths[0], &[], None);
    for i in 1..30 {
        nix.add(&paths[i], &[&paths[i - 1]], None);
    }
    let ro = nix.open_ro();
    let db = ekadb(ekadir.path());
    let opts = ImportOptions {
        page_size: 7,
        ..ImportOptions::default()
    };
    let r1 = nixdb::import(&ro, &db, &opts).unwrap();
    assert_eq!((r1.imported, r1.pages, r1.last_id), (30, 5, 30));

    let r2 = nixdb::import(&ro, &db, &opts).unwrap();
    assert_eq!(
        (r2.scanned, r2.imported, r2.last_id),
        (0, 0, 30),
        "nothing new"
    );

    // Nix registers more while ekabuild's connection stays open.
    for i in 30..50 {
        nix.add(&paths[i], &[&paths[i - 1], &paths[0]], None);
    }
    let r3 = nixdb::import(&ro, &db, &opts).unwrap();
    assert_eq!((r3.scanned, r3.imported, r3.last_id), (20, 20, 50));
    assert_eq!(db.path_count().unwrap(), 50);
    assert_eq!(db.referrers(&paths[0]).unwrap().len(), 21);

    // A path ekabuild registered itself is left alone.
    let mine = sp(1000, "mine");
    db.register_valid_paths(
        vec![new_path(&mine, &[], PathState::Materialised)],
        ekabuild_db::Durability::Relaxed,
    )
    .unwrap();
    nix.add(&mine, &[&paths[3]], None);
    let r4 = nixdb::import(&ro, &db, &opts).unwrap();
    assert_eq!((r4.scanned, r4.imported, r4.already_present), (1, 0, 1));
    let rec = db.path_info(&mine).unwrap().unwrap();
    assert_eq!(rec.state, PathState::Materialised);
    assert!(rec.info.info.references.is_empty());
}

/// Nix inserts a registration batch in input order, so a referrer can get a
/// lower id than its reference; a page boundary between them must not break
/// the import.
#[test]
fn forward_references_across_pages() {
    let nixdir = tempfile::tempdir().unwrap();
    let ekadir = tempfile::tempdir().unwrap();
    let nix = FakeNix::new(nixdir.path(), true, false);
    let top = sp(1, "top");
    let mid = sp(2, "mid");
    let leaf = sp(3, "leaf");
    nix.add(&top, &[], None); // id 1
    nix.add(&mid, &[], None); // id 2
    nix.add(&leaf, &[], None); // id 3
    nix.add_ref(&top, &mid);
    nix.add_ref(&mid, &leaf);

    let ro = nix.open_ro();
    let db = ekadb(ekadir.path());
    let rep = nixdb::import(
        &ro,
        &db,
        &ImportOptions {
            page_size: 1,
            ..ImportOptions::default()
        },
    )
    .unwrap();
    assert_eq!(rep.imported, 3);
    assert_eq!(rep.pulled_forward, 2);
    assert_eq!(rep.already_present, 2);
    assert_eq!(db.references(&top).unwrap(), [mid.clone()].into());
    assert_eq!(db.references(&mid).unwrap(), [leaf.clone()].into());
}

#[test]
fn rollback_journal_uses_dotfile_vfs() {
    let nixdir = tempfile::tempdir().unwrap();
    let ekadir = tempfile::tempdir().unwrap();
    let path = {
        let nix = FakeNix::new(nixdir.path(), false, false);
        nix.add(&sp(1, "a"), &[], None);
        nix.path.clone()
    };
    let ro = NixDb::open(&path, NixDbOptions::default()).unwrap();
    assert!(!ro.is_wal());
    let db = ekadb(ekadir.path());
    assert_eq!(
        nixdb::import(&ro, &db, &ImportOptions::default())
            .unwrap()
            .imported,
        1
    );
    drop(ro);
    // Forcing the mode works too.
    let ro = NixDb::open(
        &path,
        NixDbOptions {
            journal: NixJournal::Rollback,
            ..NixDbOptions::default()
        },
    )
    .unwrap();
    assert_eq!(ro.path_count().unwrap(), 1);
}

#[test]
fn read_only_connection_cannot_write() {
    let nixdir = tempfile::tempdir().unwrap();
    let nix = FakeNix::new(nixdir.path(), true, false);
    nix.add(&sp(1, "a"), &[], None);
    // Opening the same file read-only through a plain rusqlite connection
    // with the same URI is what NixDb does; a write must fail.
    let uri = format!("file:{}?mode=ro", nix.path.display());
    let c = Connection::open_with_flags(
        &uri,
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_URI,
    )
    .unwrap();
    assert!(c.execute("delete from ValidPaths", []).is_err());
    let ro = nix.open_ro();
    assert_eq!(ro.path_count().unwrap(), 1);
}

#[test]
fn imports_build_trace() {
    let nixdir = tempfile::tempdir().unwrap();
    let ekadir = tempfile::tempdir().unwrap();
    let nix = FakeNix::new(nixdir.path(), true, true);
    let drv = sp(1, "x.drv");
    let out = sp(2, "x");
    let other = sp(3, "x-other");
    for (o, s) in [(&out, "k1"), (&out, "k2"), (&other, "k3")] {
        nix.conn
            .execute(
                "insert into BuildTraceV3 (drvPath, outputName, outputPath, signatures) \
                 values (?1, 'out', ?2, ?3)",
                params![drv.base_name(), FakeNix::full(o), sig(s, 1).to_string()],
            )
            .unwrap();
    }
    let ro = nix.open_ro();
    let rows = ro.build_trace_after(0, 10).unwrap();
    assert_eq!(rows.len(), 3);
    assert_eq!(rows[0].realisation.value.out_path, out);

    let db = ekadb(ekadir.path());
    let rep = nixdb::import(&ro, &db, &ImportOptions::default()).unwrap();
    assert_eq!(
        (rep.realisations_imported, rep.realisation_conflicts),
        (2, 1)
    );
    let id = ekabuild_core::DrvOutput {
        drv_path: drv.clone(),
        output_name: "out".into(),
    };
    let r = db.realisation(&id).unwrap().unwrap();
    assert_eq!(r.realisation.value.out_path, out);
    assert_eq!(
        r.realisation.value.signatures,
        sigs(&[sig("k1", 1), sig("k2", 1)])
    );
    // Idempotent.
    let rep = nixdb::import(&ro, &db, &ImportOptions::default()).unwrap();
    assert_eq!(rep.realisations_imported + rep.realisation_conflicts, 0);
}

#[test]
fn custom_store_dir_and_errors() {
    let nixdir = tempfile::tempdir().unwrap();
    let nix = FakeNix::new(nixdir.path(), true, false);
    nix.add(&sp(1, "a"), &[], None);
    let ro = NixDb::open(
        &nix.path,
        NixDbOptions {
            store_dir: StoreDir::new("/other/store"),
            ..NixDbOptions::default()
        },
    )
    .unwrap();
    assert!(
        ro.paths_after(0, 10).is_err(),
        "paths outside the store dir"
    );

    let not_db = nixdir.path().join("junk");
    std::fs::write(&not_db, vec![0u8; 100]).unwrap();
    assert!(NixDb::open(&not_db, NixDbOptions::default()).is_err());
    assert!(NixDb::open(nixdir.path().join("missing"), NixDbOptions::default()).is_err());
}
