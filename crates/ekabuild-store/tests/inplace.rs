//! Build-output registration on the store: `ingest_in_place` +
//! `commit_outputs` (valid ⇒ materialised without a copy), present-but-
//! invalid recovery, CAS-first repair, and a SIGKILL + power-loss loop over
//! in-place commits.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::BTreeSet;
use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use ekabuild_core::{
    DrvOutput, Realisation, StorePath, UnkeyedRealisation, UnkeyedValidPathInfo, ValidPathInfo,
    nix32,
};
use ekabuild_db::PathState;
use ekabuild_store::check::check_invariants;
use ekabuild_store::powerloss::simulate_power_loss;
use ekabuild_store::{
    CasRepair, OutputCommit, Store, StoreConfig, dump_digest, make_tree_writable,
};
use rustix::fs::{AtFlags, Timespec, Timestamps, UTIME_OMIT, utimensat};

fn sp(n: u64, name: &str) -> StorePath {
    let mut h = [0u8; 20];
    h[..8].copy_from_slice(&n.to_be_bytes());
    h[19] = 0x5a;
    StorePath::from_base_name(&format!("{}-{name}", nix32::encode(&h))).unwrap()
}

fn pseudo(len: usize, seed: u64) -> Vec<u8> {
    let mut out = vec![0u8; len];
    let mut h = blake3::Hasher::new();
    h.update(&seed.to_le_bytes());
    h.finalize_xof().fill(&mut out);
    out
}

/// Gives a tree canonical store metadata, as registration's canonicaliser
/// does (mode 0444/0555, mtime 1), children first.
fn canonicalise(p: &Path) {
    let md = fs::symlink_metadata(p).unwrap();
    if md.is_dir() {
        for e in fs::read_dir(p).unwrap() {
            canonicalise(&e.unwrap().path());
        }
    }
    if !md.file_type().is_symlink() {
        let mode = if md.is_dir() || md.mode() & 0o100 != 0 {
            0o555
        } else {
            0o444
        };
        fs::set_permissions(p, std::os::unix::fs::PermissionsExt::from_mode(mode)).unwrap();
    }
    let t = Timestamps {
        last_access: Timespec {
            tv_sec: 0,
            tv_nsec: UTIME_OMIT,
        },
        last_modification: Timespec {
            tv_sec: 1,
            tv_nsec: 0,
        },
    };
    utimensat(rustix::fs::CWD, p, &t, AtFlags::SYMLINK_NOFOLLOW).unwrap();
}

/// A build-output-like tree at `<store>/<p>`, referring to `refs` by path.
fn make_output(store: &Path, p: &StorePath, n: u64, refs: &[&StorePath]) {
    let root = store.join(p.base_name());
    fs::create_dir_all(root.join("lib")).unwrap();
    let mut text = String::new();
    for r in refs {
        text.push_str(&format!("/nix/store/{r}\n"));
    }
    fs::write(root.join("refs"), text).unwrap();
    fs::write(
        root.join("lib/data"),
        pseudo(30_000 + n as usize % 7 * 10_000, n),
    )
    .unwrap();
    fs::write(root.join("shared"), pseudo(20_000, 7)).unwrap();
    std::os::unix::fs::symlink("lib/data", root.join("link")).unwrap();
    canonicalise(&root);
}

fn info(p: &StorePath, refs: &[&StorePath]) -> ValidPathInfo {
    let mut i = UnkeyedValidPathInfo::new(UnkeyedValidPathInfo::dummy_hash());
    i.references = refs.iter().map(|r| (*r).clone()).collect();
    i.ultimate = true;
    ValidPathInfo {
        path: p.clone(),
        info: i,
    }
}

fn open(dir: &Path) -> Store {
    Store::open(dir.join("state"), StoreConfig::isolated()).unwrap()
}

#[test]
fn ingest_in_place_and_commit() {
    let tmp = ekabuild_store::testutil::TestDir::new().unwrap();
    let sd = tmp.path().join("store");
    fs::create_dir(&sd).unwrap();
    let store = open(tmp.path());
    let (a, b) = (sp(1, "a"), sp(2, "a-dev"));
    make_output(&sd, &a, 1, &[&a, &b]);
    make_output(&sd, &b, 2, &[]);
    let ino = fs::metadata(sd.join(a.base_name()).join("lib/data"))
        .unwrap()
        .ino();

    // The tap sees exactly the NAR.
    let mut seen = Vec::new();
    let ia = store
        .ingest_in_place(&sd, &a, Some(&mut seen as &mut dyn ekabuild_nar::NarTap))
        .unwrap();
    assert_eq!(
        seen,
        ekabuild_nar::dump_path(&sd.join(a.base_name()), Vec::new()).unwrap()
    );
    assert_eq!(*ia.nar(), dump_digest(&sd.join(a.base_name())).unwrap());
    let ib = store.ingest_in_place(&sd, &b, None).unwrap();
    // Nothing is registered before the commit.
    assert!(store.path_record(&a).unwrap().is_none());

    let real = Realisation {
        id: DrvOutput {
            drv_path: sp(9, "a.drv"),
            output_name: "out".into(),
        },
        value: UnkeyedRealisation::new(a.clone()),
    };
    store
        .commit_outputs(
            &sd,
            vec![
                OutputCommit {
                    info: info(&a, &[&a, &b]),
                    content: Some(ia),
                },
                OutputCommit {
                    info: info(&b, &[]),
                    content: Some(ib),
                },
            ],
            vec![real.clone()],
        )
        .unwrap();
    for p in [&a, &b] {
        let r = store.path_record(p).unwrap().unwrap();
        assert_eq!(r.state, PathState::Materialised);
        assert!(r.root.is_some());
    }
    assert_eq!(
        store.db().references(&a).unwrap(),
        [a.clone(), b.clone()].into_iter().collect::<BTreeSet<_>>()
    );
    assert!(store.db().realisation(&real.id).unwrap().is_some());
    // In place: same inode, no copy.
    assert_eq!(
        fs::metadata(sd.join(a.base_name()).join("lib/data"))
            .unwrap()
            .ino(),
        ino
    );
    let c = check_invariants(&store, Some(&sd)).unwrap();
    assert!(c.is_clean(), "{:?}", c.problems);

    // Metadata-only update of a valid path.
    let mut i = info(&b, &[]);
    i.info.nar_hash = store.path_record(&b).unwrap().unwrap().info.info.nar_hash;
    i.info.nar_size = store.path_record(&b).unwrap().unwrap().info.info.nar_size;
    i.info.ultimate = false;
    store
        .commit_outputs(
            &sd,
            vec![OutputCommit {
                info: i,
                content: None,
            }],
            vec![],
        )
        .unwrap();
    assert!(!store.path_record(&b).unwrap().unwrap().info.info.ultimate);

    // ... but not of an invalid one.
    let c3 = sp(3, "c");
    assert!(
        store
            .commit_outputs(
                &sd,
                vec![OutputCommit {
                    info: info(&c3, &[]),
                    content: None
                }],
                vec![]
            )
            .is_err()
    );
    drop(store);
    make_tree_writable(tmp.path()).unwrap();
}

#[test]
fn non_canonical_tree_is_refused() {
    let tmp = ekabuild_store::testutil::TestDir::new().unwrap();
    let sd = tmp.path().join("store");
    fs::create_dir(&sd).unwrap();
    let store = open(tmp.path());
    let p = sp(4, "raw");
    fs::write(sd.join(p.base_name()), b"x").unwrap();
    let e = store.ingest_in_place(&sd, &p, None).unwrap_err();
    assert!(e.to_string().contains("canonical"), "{e}");
}

#[test]
fn cas_only_row_is_overwritten_and_invalid_paths_removed() {
    let tmp = ekabuild_store::testutil::TestDir::new().unwrap();
    let sd = tmp.path().join("store");
    fs::create_dir(&sd).unwrap();
    let store = open(tmp.path());
    let p = sp(5, "p");
    // A cas-only registration from an earlier, failed attempt.
    make_output(&sd, &p, 5, &[]);
    let nar = ekabuild_nar::dump_path(&sd.join(p.base_name()), Vec::new()).unwrap();
    let mut old = UnkeyedValidPathInfo::new(UnkeyedValidPathInfo::dummy_hash());
    old.deriver = Some(sp(99, "old.drv"));
    store
        .add_nar(
            &nar[..],
            &ekabuild_store::AddNar {
                path: p.clone(),
                expected: None,
                info: Some(old),
            },
        )
        .unwrap();
    assert_eq!(
        store.path_record(&p).unwrap().unwrap().state,
        PathState::CasOnly
    );

    // Present-but-invalid recovery deletes the tree, keeps the row.
    assert!(store.remove_invalid_path(&sd, &p).unwrap());
    assert!(!sd.join(p.base_name()).exists());
    assert!(!store.remove_invalid_path(&sd, &p).unwrap());

    make_output(&sd, &p, 6, &[]);
    let ing = store.ingest_in_place(&sd, &p, None).unwrap();
    let mut i = info(&p, &[]);
    i.info.deriver = Some(sp(98, "new.drv"));
    store
        .commit_outputs(
            &sd,
            vec![OutputCommit {
                info: i,
                content: Some(ing),
            }],
            vec![],
        )
        .unwrap();
    let r = store.path_record(&p).unwrap().unwrap();
    assert_eq!(r.state, PathState::Materialised);
    assert_eq!(r.info.info.deriver, Some(sp(98, "new.drv")));
    let c = check_invariants(&store, Some(&sd)).unwrap();
    assert!(c.is_clean(), "{:?}", c.problems);
    // A valid path is never deleted.
    assert!(store.remove_invalid_path(&sd, &p).is_err());
    drop(store);
    make_tree_writable(tmp.path()).unwrap();
}

#[test]
fn repair_from_cas() {
    let tmp = ekabuild_store::testutil::TestDir::new().unwrap();
    let sd = tmp.path().join("store");
    fs::create_dir(&sd).unwrap();
    let store = open(tmp.path());
    let p = sp(7, "r");
    make_output(&sd, &p, 7, &[]);
    let ing = store.ingest_in_place(&sd, &p, None).unwrap();
    store
        .commit_outputs(
            &sd,
            vec![OutputCommit {
                info: info(&p, &[]),
                content: Some(ing),
            }],
            vec![],
        )
        .unwrap();
    // Corrupt the tree on disk.
    let f = sd.join(p.base_name()).join("lib/data");
    make_tree_writable(&sd.join(p.base_name())).unwrap();
    fs::set_permissions(&f, std::os::unix::fs::PermissionsExt::from_mode(0o644)).unwrap();
    fs::write(&f, b"garbage").unwrap();
    fs::remove_file(sd.join(p.base_name()).join("shared")).unwrap();
    canonicalise(&sd.join(p.base_name()));
    assert!(!check_invariants(&store, Some(&sd)).unwrap().is_clean());

    assert_eq!(store.repair_from_cas(&sd, &p).unwrap(), CasRepair::Repaired);
    assert_eq!(
        store.path_record(&p).unwrap().unwrap().state,
        PathState::Materialised
    );
    let c = check_invariants(&store, Some(&sd)).unwrap();
    assert!(c.is_clean(), "{:?}", c.problems);
    assert_eq!(fs::read(&f).unwrap(), pseudo(30_000, 7));
    assert_eq!(fs::metadata(&f).unwrap().mode() & 0o7777, 0o444);
    // Also when the tree is gone entirely.
    make_tree_writable(&sd).unwrap();
    ekabuild_store::remove_tree(&sd.join(p.base_name())).unwrap();
    assert_eq!(store.repair_from_cas(&sd, &p).unwrap(), CasRepair::Repaired);
    assert!(check_invariants(&store, Some(&sd)).unwrap().is_clean());

    // A path without CAS content cannot be repaired this way.
    let q = sp(8, "q");
    store
        .db()
        .register_valid_paths(
            vec![ekabuild_db::NewPath::new(info(&q, &[]), PathState::CasOnly)],
            ekabuild_db::Durability::Durable,
        )
        .unwrap();
    assert_eq!(
        store.repair_from_cas(&sd, &q).unwrap(),
        CasRepair::NoContent
    );
    drop(store);
    make_tree_writable(tmp.path()).unwrap();
}

/// Concern 64: a repair never makes the path invalid or its tree absent
/// or partial. A reader polls the DB state and the tree (its `refs` file
/// and `lib/data`, which only the repair puts back) while the path is
/// corrupted and repaired from the CAS again and again.
#[test]
fn repair_has_no_invalid_window() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

    let tmp = ekabuild_store::testutil::TestDir::new().unwrap();
    let sd = tmp.path().join("store");
    fs::create_dir(&sd).unwrap();
    let store = Arc::new(open(tmp.path()));
    let p = sp(11, "window");
    make_output(&sd, &p, 11, &[]);
    let ing = store.ingest_in_place(&sd, &p, None).unwrap();
    store
        .commit_outputs(
            &sd,
            vec![OutputCommit {
                info: info(&p, &[]),
                content: Some(ing),
            }],
            vec![],
        )
        .unwrap();
    let root = sd.join(p.base_name());
    let want = pseudo(30_000 + 11 % 7 * 10_000, 11);

    let stop = Arc::new(AtomicBool::new(false));
    let reads = Arc::new(AtomicU64::new(0));
    let reader = {
        let want = want.clone();
        let (store, p, root, stop, reads) = (
            Arc::clone(&store),
            p.clone(),
            root.clone(),
            Arc::clone(&stop),
            Arc::clone(&reads),
        );
        std::thread::spawn(move || {
            while !stop.load(Ordering::Relaxed) {
                let state = store.path_record(&p).unwrap().unwrap().state;
                assert_eq!(state, PathState::Materialised, "the path became invalid");
                // The tree is always there and readable: either the
                // corrupted one (data rewritten) or the repaired one.
                let refs = fs::read(root.join("refs"));
                assert!(refs.is_ok(), "the tree was missing: {refs:?}");
                let data = fs::read(root.join("lib/data")).expect("lib/data missing");
                assert!(data == want || data == b"garbage", "a partial tree");
                reads.fetch_add(1, Ordering::Relaxed);
            }
        })
    };
    for _ in 0..30 {
        let f = root.join("lib/data");
        make_tree_writable(&root).unwrap();
        // Replaced by a rename, so the reader never sees the corruption
        // itself half-written.
        let t = root.join("lib/.tmp");
        fs::write(&t, b"garbage").unwrap();
        fs::rename(&t, &f).unwrap();
        canonicalise(&root);
        assert_eq!(store.repair_from_cas(&sd, &p).unwrap(), CasRepair::Repaired);
        assert_eq!(fs::read(&f).unwrap(), want);
    }
    stop.store(true, Ordering::Relaxed);
    reader.join().unwrap();
    assert!(reads.load(Ordering::Relaxed) > 0);
    // No staging or replaced tree is left behind.
    let names: Vec<String> = fs::read_dir(&sd)
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .collect();
    assert_eq!(names, [p.base_name().to_owned()], "{names:?}");
    let c = check_invariants(&store, Some(&sd)).unwrap();
    assert!(c.is_clean(), "{:?}", c.problems);
    drop(store);
    make_tree_writable(tmp.path()).unwrap();
}

// --- crash and power loss ---------------------------------------------------

const CHILD_ENV: &str = "EKABUILD_STORE_INPLACE_CHILD";
const SEED_ENV: &str = "EKABUILD_STORE_INPLACE_SEED";

fn config(dir: &Path) -> StoreConfig {
    StoreConfig::isolated()
        .with_pack_target_size(1 << 20)
        .with_sync_log(dir.join("state/sync-log"))
        .with_parallel_ingest_min(40_000)
        .with_ingest_threads(2)
}

fn progress_file(dir: &Path, seed: u64) -> PathBuf {
    dir.join(format!("progress-{seed}"))
}

/// The child: builds pairs of outputs in the store dir (the second refers
/// to the first), ingests them in place and commits each pair, reporting
/// progress, until killed.
fn child_main(dir: &Path, seed: u64) {
    let store = Store::open(dir.join("state"), config(dir)).unwrap();
    let sd = dir.join("store");
    let mut n = seed * 1_000_000;
    let mut done = 0u64;
    loop {
        n += 2;
        let (a, b) = (sp(n, "out"), sp(n + 1, "out-dev"));
        for p in [&a, &b] {
            // A leftover from a killed predecessor: present-but-invalid.
            store.remove_invalid_path(&sd, p).unwrap();
        }
        make_output(&sd, &a, n, &[&a]);
        make_output(&sd, &b, n + 1, &[&a]);
        let ia = store.ingest_in_place(&sd, &a, None).unwrap();
        let ib = store.ingest_in_place(&sd, &b, None).unwrap();
        store
            .commit_outputs(
                &sd,
                vec![
                    OutputCommit {
                        info: info(&a, &[&a]),
                        content: Some(ia),
                    },
                    OutputCommit {
                        info: info(&b, &[&a]),
                        content: Some(ib),
                    },
                ],
                vec![],
            )
            .unwrap();
        done += 1;
        fs::write(progress_file(dir, seed), done.to_string()).unwrap();
    }
}

#[test]
fn inplace_powerloss_child() {
    let Ok(dir) = std::env::var(CHILD_ENV) else {
        return; // Only runs when spawned by `inplace_power_loss_loop`.
    };
    let seed = std::env::var(SEED_ENV).unwrap().parse().unwrap();
    child_main(Path::new(&dir), seed);
}

/// SIGKILL the child at random points of in-place commits, cut packs and
/// the WAL back to random lengths at or above their durable extents, and
/// check that every path the DB calls valid has its tree, with its
/// narHash, on disk (valid ⇒ materialised), and that the CAS renders it.
#[test]
fn inplace_power_loss_loop() {
    let tmp = ekabuild_store::testutil::TestDir::new().unwrap();
    let dir = tmp.path().to_path_buf();
    fs::create_dir_all(dir.join("store")).unwrap();
    let exe = std::env::current_exe().unwrap();
    let mut x: u64 = 0x1234_5678;
    let mut rng = move || {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        x
    };
    let mut max_valid = 0;
    for iter in 0..8u64 {
        let seed = iter + 1;
        let min = 1 + rng() % 4;
        let mut child = Command::new(&exe)
            .args([
                "inplace_powerloss_child",
                "--exact",
                "--nocapture",
                "--test-threads=1",
            ])
            .env(CHILD_ENV, &dir)
            .env(SEED_ENV, seed.to_string())
            .stdout(Stdio::null())
            .stderr(Stdio::inherit())
            .spawn()
            .map(ekabuild_store::testutil::KillOnDrop)
            .unwrap();
        let t0 = Instant::now();
        loop {
            let p: u64 = fs::read_to_string(progress_file(&dir, seed))
                .ok()
                .and_then(|s| s.parse().ok())
                .unwrap_or(0);
            if p >= min {
                break;
            }
            if let Some(st) = child.try_wait().unwrap() {
                panic!("child exited ({st})");
            }
            assert!(t0.elapsed() < Duration::from_secs(300), "child too slow");
            std::thread::sleep(Duration::from_millis(5));
        }
        std::thread::sleep(Duration::from_millis(rng() % 40));
        child.kill().unwrap();
        child.wait().unwrap();

        simulate_power_loss(&dir.join("state"), &dir.join("state/sync-log"), &mut rng).unwrap();
        let store = Store::open(dir.join("state"), config(&dir)).unwrap();
        let c = check_invariants(&store, Some(&dir.join("store"))).unwrap();
        assert!(c.is_clean(), "iteration {iter}: {:?}", c.problems);
        max_valid = max_valid.max(c.materialised_checked);
    }
    assert!(max_valid > 0, "nothing was ever committed");
    let _ = make_tree_writable(&dir);
}

/// Owner-mode takeover (concern 210): every path valid in a (fake) Nix DB
/// is adopted in place with its metadata, references first; a missing or
/// modified tree fails with its referrers and keeps the incomplete marker;
/// a rerun resumes.
#[test]
fn takeover_import_adopts_in_place() {
    use ekabuild_core::HashFormat;
    use ekabuild_store::{INCOMPLETE_MARKER, TakeoverOptions, takeover_incomplete};

    let tmp = ekabuild_store::testutil::TestDir::new().unwrap();
    let sd = tmp.path().join("store");
    fs::create_dir(&sd).unwrap();
    let sds = sd.to_str().unwrap().to_owned();
    let (a, b, c, d, e, f) = (
        sp(1, "a"),
        sp(2, "b"),
        sp(3, "c"),
        sp(4, "missing"),
        sp(5, "e"),
        sp(6, "modified"),
    );
    let drv = sp(7, "c.drv");
    make_output(&sd, &a, 1, &[]);
    make_output(&sd, &b, 2, &[&a]);
    make_output(&sd, &c, 3, &[&b]);
    make_output(&sd, &e, 5, &[&d]);
    make_output(&sd, &f, 6, &[]);
    make_output(&sd, &drv, 7, &[]);
    make_output(&sd, &d, 4, &[]);
    let digest = |p: &StorePath| dump_digest(&sd.join(p.base_name())).unwrap();
    // (path, refs, sigs, ca), referrers before references, as a Nix batch
    // may insert them.
    let rows: Vec<(&StorePath, Vec<&StorePath>, &str, Option<&str>)> = vec![
        (&c, vec![&b], "", None),
        (&b, vec![&a, &b], "k-1:c2lnYg==", None),
        (
            &a,
            vec![],
            "",
            Some("fixed:r:sha256:1b8m03r63zqhnjf7l5wnldhh7c134ap5vpj0850ymkq1iyzicy5s"),
        ),
        (&e, vec![&d], "", None),
        (&d, vec![], "", None),
        (&f, vec![], "", None),
        (&drv, vec![], "", None),
    ];
    let mut digests = std::collections::HashMap::new();
    for (p, ..) in &rows {
        digests.insert((*p).clone(), digest(p));
    }
    // Then the trees go wrong: d disappears, f changes.
    make_tree_writable(&sd.join(d.base_name())).unwrap();
    fs::remove_dir_all(sd.join(d.base_name())).unwrap();
    make_tree_writable(&sd.join(f.base_name())).unwrap();
    fs::remove_file(sd.join(f.base_name()).join("shared")).unwrap();
    fs::write(sd.join(f.base_name()).join("shared"), b"changed").unwrap();
    canonicalise(&sd.join(f.base_name()));

    let nix_src = std::env::var_os("EKABUILD_NIX_SRC")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../../nix"));
    let schema = fs::read_to_string(nix_src.join("src/libstore/schema.sql"))
        .expect("upstream Nix source (EKABUILD_NIX_SRC) with src/libstore/schema.sql");
    let nixdb = tmp.path().join("db.sqlite");
    {
        let conn = rusqlite::Connection::open(&nixdb).unwrap();
        let _: String = conn
            .query_row("pragma journal_mode = wal", [], |r| r.get(0))
            .unwrap();
        conn.execute_batch(&schema).unwrap();
        for (p, _, sigs, ca) in &rows {
            let dg = &digests[*p];
            conn.execute(
                "insert into ValidPaths (path, hash, registrationTime, narSize, ultimate, sigs, ca) \
                 values (?1, ?2, 1700000123, ?3, 1, ?4, ?5)",
                rusqlite::params![
                    format!("{sds}/{p}"),
                    dg.hash.to_string_as(HashFormat::Base16, true),
                    dg.size as i64,
                    sigs,
                    ca
                ],
            )
            .unwrap();
        }
        for (p, refs, ..) in &rows {
            for r in refs {
                conn.execute(
                    "insert into Refs (referrer, reference) values \
                     ((select id from ValidPaths where path = ?1), \
                      (select id from ValidPaths where path = ?2))",
                    rusqlite::params![format!("{sds}/{p}"), format!("{sds}/{r}")],
                )
                .unwrap();
            }
        }
        conn.execute(
            "insert into DerivationOutputs (drv, id, path) values \
             ((select id from ValidPaths where path = ?1), 'out', ?2)",
            rusqlite::params![format!("{sds}/{drv}"), format!("{sds}/{c}")],
        )
        .unwrap();
    }
    let nix = ekabuild_db::nixdb::NixDb::open(
        &nixdb,
        ekabuild_db::nixdb::NixDbOptions {
            store_dir: ekabuild_core::StoreDir::new(&sds),
            ..Default::default()
        },
    )
    .unwrap();

    let store = open(tmp.path());
    let opts = TakeoverOptions {
        jobs: 3,
        batch: 2,
        ..TakeoverOptions::default()
    };
    let r = store.takeover_import(&nix, &sd, &opts).unwrap();
    assert_eq!(
        (r.nix_paths, r.already_valid, r.adopted),
        (7, 0, 4),
        "{r:?}"
    );
    let failed: BTreeSet<StorePath> = r.failed.iter().map(|f| f.path.clone()).collect();
    assert_eq!(
        failed,
        [d.clone(), e.clone(), f.clone()].into(),
        "{:?}",
        r.failed
    );
    assert!(!r.complete);
    assert!(takeover_incomplete(store.state_dir()));

    // Adopted: valid, materialised in place, with Nix's metadata.
    for p in [&a, &b, &c, &drv] {
        let rec = store.path_record(p).unwrap().unwrap();
        assert_eq!(rec.state, PathState::Materialised, "{p}");
        assert!(rec.root.is_some());
        assert_eq!(rec.info.info.nar_hash, digests[p].hash);
        assert_eq!(rec.info.info.registration_time, 1_700_000_123);
        assert!(rec.info.info.ultimate);
    }
    let rb = store.path_record(&b).unwrap().unwrap().info.info;
    assert_eq!(rb.references, [a.clone(), b.clone()].into());
    assert_eq!(
        rb.sigs.iter().map(|s| s.to_string()).collect::<Vec<_>>(),
        vec!["k-1:c2lnYg==".to_owned()]
    );
    let ra = store.path_record(&a).unwrap().unwrap().info.info;
    assert!(ra.ca.is_some(), "CA field kept");
    let outs = store.db().read(|r| r.derivation_outputs(&drv)).unwrap();
    assert_eq!(
        outs.into_iter().collect::<Vec<_>>(),
        vec![("out".to_owned(), c.clone())]
    );
    for p in [&d, &e, &f] {
        assert!(
            store
                .path_record(p)
                .unwrap()
                .is_none_or(|r| r.state != PathState::Materialised),
            "{p}"
        );
    }
    let ck = check_invariants(&store, Some(&sd)).unwrap();
    assert!(ck.problems.is_empty(), "{:?}", ck.problems);

    // Fix the trees and resume: only what failed is done now.
    make_output(&sd, &d, 4, &[]);
    make_tree_writable(&sd.join(f.base_name())).unwrap();
    fs::remove_file(sd.join(f.base_name()).join("shared")).unwrap();
    fs::write(sd.join(f.base_name()).join("shared"), pseudo(20_000, 7)).unwrap();
    canonicalise(&sd.join(f.base_name()));
    let r = store.takeover_import(&nix, &sd, &opts).unwrap();
    assert_eq!(
        (r.already_valid, r.adopted, r.failed.len()),
        (4, 3, 0),
        "{r:?}"
    );
    assert!(r.complete);
    assert!(!store.state_dir().join(INCOMPLETE_MARKER).exists());
    let ck = check_invariants(&store, Some(&sd)).unwrap();
    assert!(ck.problems.is_empty(), "{:?}", ck.problems);
}
