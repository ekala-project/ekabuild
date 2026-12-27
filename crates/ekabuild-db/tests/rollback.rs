//! The rollback's write-back into a synthetic Nix `db.sqlite` built from
//! upstream's own `schema.sql` and `ca-specific-schema.sql` (read at test
//! time), as `nix-store --load-db` leaves it; and the rule that nothing
//! but `ekabuild rollback --to-nix` reaches the writer (Decision 37 (b)).
#![allow(clippy::unwrap_used)]

mod common;

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use common::*;
use ekabuild_core::{
    ContentAddressMethod, DrvOutput, Hash, HashAlgo, HashFormat, Realisation, StoreDir, StorePath,
    UnkeyedRealisation, ValidPathInfo,
};
use ekabuild_db::nixdb::{NixDb, NixDbOptions};
use ekabuild_db::nixdb_rollback::{WriteBackOptions, ca_matches_path, read_ekabuild, write_back};
use ekabuild_db::{Db, DbOptions, NewPath, PathState};
use rusqlite::{Connection, params};

const STORE: &str = "/nix/store";

fn full(p: &StorePath) -> String {
    format!("{STORE}/{p}")
}

/// A Nix DB as C++ creates it (WAL, upstream schema, optionally with the
/// `ca-derivations` tables).
fn nix_db(dir: &Path, ca: bool) -> (Connection, PathBuf) {
    let path = dir.join("db.sqlite");
    let conn = Connection::open(&path).unwrap();
    let _: String = conn
        .query_row("pragma journal_mode = wal", [], |r| r.get(0))
        .unwrap();
    let src = nix_src();
    conn.execute_batch(&std::fs::read_to_string(src.join("src/libstore/schema.sql")).unwrap())
        .unwrap();
    if ca {
        conn.execute_batch(
            &std::fs::read_to_string(src.join("src/libstore/ca-specific-schema.sql")).unwrap(),
        )
        .unwrap();
    }
    (conn, path)
}

/// What `nix-store --load-db` writes (`addValidPath` from
/// `decodeValidPathInfo`): no ultimate, sigs or ca; registration "now".
fn load_db_row(conn: &Connection, i: &ValidPathInfo, ca: Option<&str>) {
    conn.execute(
        "insert into ValidPaths (path, hash, registrationTime, deriver, narSize, ultimate, sigs, ca) \
         values (?1, ?2, 1800000000, ?3, ?4, null, null, ?5)",
        params![
            full(&i.path),
            i.info.nar_hash.to_string_as(HashFormat::Base16, true),
            i.info.deriver.as_ref().map(full),
            i.info.nar_size as i64,
            ca,
        ],
    )
    .unwrap();
}

fn text_ca_path(name: &str, content: &[u8], refs: &[&StorePath]) -> ValidPathInfo {
    let sd = StoreDir::new(STORE);
    let h = Hash::compute(HashAlgo::Sha256, content);
    let refs: BTreeSet<StorePath> = refs.iter().map(|r| (*r).clone()).collect();
    ValidPathInfo::make_from_ca(
        &sd,
        name,
        ContentAddressMethod::Text,
        h,
        refs,
        false,
        Hash::compute(HashAlgo::Sha256, name.as_bytes()),
    )
    .unwrap()
}

fn with_meta(mut i: ValidPathInfo) -> ValidPathInfo {
    i.info.nar_size = 4242;
    i.info.registration_time = 1_700_000_000;
    i
}

#[test]
fn write_back_fills_what_load_db_drops() {
    let dir = tempfile::tempdir().unwrap();
    let (conn, db_path) = nix_db(dir.path(), true);
    let sd = StoreDir::new(STORE);

    // Plain, built by ekabuild and signed.
    let mut a = with_meta(info(&sp(1, "a"), &[]));
    a.info.ultimate = true;
    a.info.sigs = sigs(&[sig("k-1", 1)]);
    // Text-CA (a .drv) referring to `a`; and a fixed:r one.
    let drv = with_meta(text_ca_path("x.drv", b"Derive(...)", &[&a.path]));
    assert!(ca_matches_path(&sd, &drv));
    let fixed = with_meta(
        ValidPathInfo::make_from_ca(
            &sd,
            "src.tar",
            ContentAddressMethod::NixArchive,
            Hash::compute(HashAlgo::Sha256, b"tarball"),
            BTreeSet::new(),
            false,
            Hash::compute(HashAlgo::Sha256, b"nar of tarball"),
        )
        .unwrap(),
    );
    // A CA field that does not reproduce its path.
    let mut bad = with_meta(info(&sp(9, "bad"), &[]));
    bad.info.ca = Some(ca_text(&nar_hash(&bad.path)));
    assert!(!ca_matches_path(&sd, &bad));
    // C++ already has another CA field for it.
    let conf = with_meta(text_ca_path("conf", b"conf", &[]));
    // Other contents in C++'s DB; and a path C++ lacks.
    let diff = with_meta(text_ca_path("diff", b"diff", &[]));
    let missing = with_meta(text_ca_path("missing", b"missing", &[]));

    for i in [&a, &drv, &fixed, &bad] {
        load_db_row(&conn, i, None);
    }
    let other_ca = ca_text(&nar_hash(&conf.path)).to_string();
    load_db_row(&conn, &conf, Some(&other_ca));
    let mut diff_nix = diff.clone();
    diff_nix.info.nar_hash = Hash::compute(HashAlgo::Sha256, b"other");
    load_db_row(&conn, &diff_nix, None);
    // An existing realisation stays.
    let r_drv2 = sp(21, "y.drv");
    conn.execute(
        "insert into BuildTraceV3 (drvPath, outputName, outputPath, signatures) values (?1, 'out', ?2, '')",
        params![r_drv2.to_string(), full(&fixed.path)],
    )
    .unwrap();

    let real = |drv: &StorePath, out: &StorePath| Realisation {
        id: DrvOutput {
            drv_path: drv.clone(),
            output_name: "out".into(),
        },
        value: UnkeyedRealisation {
            out_path: out.clone(),
            signatures: sigs(&[sig("k-1", 3)]),
        },
    };
    let reals = vec![
        real(&drv.path, &a.path),
        real(&r_drv2, &a.path),
        real(&sp(22, "z.drv"), &missing.path),
    ];
    let infos = vec![
        a.clone(),
        drv.clone(),
        fixed.clone(),
        bad.clone(),
        conf.clone(),
        diff.clone(),
        missing.clone(),
    ];
    let snapshot = || {
        let ro = NixDb::open(&db_path, NixDbOptions::default()).unwrap();
        ro.paths_after(0, 100).unwrap()
    };

    // A dry run writes nothing.
    let before = snapshot();
    let opts = WriteBackOptions::default();
    let dry = write_back(
        &db_path,
        &infos,
        &reals,
        &WriteBackOptions {
            dry_run: true,
            ..opts.clone()
        },
    )
    .unwrap();
    assert!(!dry.committed);
    assert_eq!(snapshot(), before);

    let r = write_back(&db_path, &infos, &reals, &opts).unwrap();
    assert!(r.committed);
    assert_eq!(
        (r.paths, r.not_in_nix, r.different, r.ca_set, r.ca_present),
        (7, 1, 1, 2, 0),
        "{r:?}"
    );
    assert_eq!(r.ca_conflicts, vec![conf.path.clone()]);
    assert_eq!(r.ca_invalid, vec![bad.path.clone()]);
    assert_eq!((r.sigs_added, r.ultimate_set), (1, 1), "{r:?}");
    // Every row C++ wrote with the same contents got ekabuild's (earlier)
    // registration time.
    assert_eq!(r.registration_times, 5, "{r:?}");
    assert_eq!(
        (
            r.realisations_added,
            r.realisation_conflicts,
            r.realisations_skipped
        ),
        (1, 1, 1),
        "{r:?}"
    );
    assert_eq!(dry, {
        let mut d = r.clone();
        d.committed = false;
        d
    });

    let rows = snapshot();
    let row = |p: &StorePath| {
        rows.iter()
            .find(|r| r.info.path == *p)
            .unwrap()
            .info
            .info
            .clone()
    };
    assert_eq!(row(&drv.path).ca, drv.info.ca);
    assert_eq!(row(&fixed.path).ca, fixed.info.ca);
    assert_eq!(row(&bad.path).ca, None);
    assert_eq!(row(&conf.path).ca.unwrap().to_string(), other_ca);
    assert_eq!(row(&diff.path).ca, None);
    assert_eq!(row(&diff.path).registration_time, 1_800_000_000);
    let ra = row(&a.path);
    assert!(ra.ultimate);
    assert_eq!(ra.sigs, a.info.sigs);
    assert_eq!(ra.registration_time, 1_700_000_000);
    assert!(!row(&drv.path).ultimate);
    let trace = |d: &StorePath| -> Option<(String, String)> {
        conn.query_row(
            "select outputPath, signatures from BuildTraceV3 where drvPath = ?1 and outputName = 'out'",
            [d.to_string()],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .ok()
    };
    assert_eq!(
        trace(&drv.path),
        Some((full(&a.path), sig("k-1", 3).to_string()))
    );
    assert_eq!(trace(&r_drv2).unwrap().0, full(&fixed.path));
    // Valid rows were only updated, never inserted.
    assert_eq!(rows.len(), before.len());

    // Idempotent.
    let again = write_back(&db_path, &infos, &reals, &opts).unwrap();
    assert_eq!(
        (
            again.ca_set,
            again.ca_present,
            again.sigs_added,
            again.ultimate_set,
            again.registration_times,
            again.realisations_added,
            again.realisations_present
        ),
        (0, 2, 0, 0, 0, 0, 1),
        "{again:?}"
    );
}

#[test]
fn no_build_trace_table_skips_realisations() {
    let dir = tempfile::tempdir().unwrap();
    let (conn, db_path) = nix_db(dir.path(), false);
    let drv = with_meta(text_ca_path("x.drv", b"Derive", &[]));
    load_db_row(&conn, &drv, None);
    let reals = vec![Realisation {
        id: DrvOutput {
            drv_path: drv.path.clone(),
            output_name: "out".into(),
        },
        value: UnkeyedRealisation::new(drv.path.clone()),
    }];
    let r = write_back(
        &db_path,
        std::slice::from_ref(&drv),
        &reals,
        &WriteBackOptions::default(),
    )
    .unwrap();
    assert_eq!((r.ca_set, r.realisations_skipped), (1, 1), "{r:?}");
    let has: bool = conn
        .query_row(
            "select count(*) from sqlite_master where name = 'BuildTraceV3'",
            [],
            |r| r.get::<_, i64>(0),
        )
        .unwrap()
        == 1;
    assert!(!has, "the write-back never creates C++'s tables");
}

#[test]
fn reads_ekabuild_valid_paths_and_realisations() {
    let dir = tempfile::tempdir().unwrap();
    let db = Db::open(dir.path().join("ekabuild.sqlite"), DbOptions::default()).unwrap();
    let a = info(&sp(1, "a"), &[]);
    let b = info(&sp(2, "b"), &[&a.path]);
    db.register_valid_paths(
        vec![
            NewPath::new(a.clone(), PathState::Materialised),
            NewPath::new(b.clone(), PathState::CasOnly),
        ],
        ekabuild_db::Durability::Durable,
    )
    .unwrap();
    let r = Realisation {
        id: DrvOutput {
            drv_path: sp(3, "a.drv"),
            output_name: "out".into(),
        },
        value: UnkeyedRealisation::new(a.path.clone()),
    };
    db.register_realisation(r.clone(), BTreeSet::new(), ekabuild_db::Durability::Durable)
        .unwrap();
    let (infos, reals) = read_ekabuild(&db).unwrap();
    assert_eq!(infos, vec![a], "materialised paths only");
    assert_eq!(reals, vec![r]);
}

/// Decision 12 stays the rule for everything but the explicit rollback:
/// the writer is reached only from `ekabuild rollback --to-nix`. (ekabuildd
/// itself never opens `db.sqlite`; `ekabuild-store`'s coexist tests check
/// that an owner store leaves it byte-for-byte unchanged.)
#[test]
fn only_the_rollback_command_reaches_the_writer() {
    let crates = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("..");
    let allowed = [
        "ekabuild-db/src/lib.rs",
        "ekabuild-db/src/nixdb_rollback.rs",
        "ekabuild-cli/src/rollback.rs",
    ];
    let mut hits = Vec::new();
    let mut stack = vec![crates.clone()];
    while let Some(d) = stack.pop() {
        for e in std::fs::read_dir(&d).unwrap() {
            let p = e.unwrap().path();
            let rel = p
                .strip_prefix(&crates)
                .unwrap()
                .to_string_lossy()
                .into_owned();
            if p.is_dir() {
                // Sources only (tests may call it; `target` is not here).
                if !rel.ends_with("/tests") && !rel.contains("/tests/") {
                    stack.push(p);
                }
            } else if rel.ends_with(".rs")
                && rel.contains("/src/")
                && std::fs::read_to_string(&p)
                    .unwrap()
                    .contains("nixdb_rollback")
                && !allowed.contains(&rel.as_str())
            {
                hits.push(rel);
            }
        }
    }
    assert!(
        hits.is_empty(),
        "only `ekabuild rollback --to-nix` may write Nix's db.sqlite (Decision 37 (b)); \
         found references to nixdb_rollback in {hits:?}"
    );
    // The daemon's crates do not depend on the CLI.
    for krate in ["ekabuildd", "ekabuild-store", "ekabuild-gc"] {
        let toml = std::fs::read_to_string(crates.join(krate).join("Cargo.toml")).unwrap();
        assert!(
            !toml.contains("ekabuild-cli"),
            "{krate} depends on ekabuild-cli"
        );
    }
}
