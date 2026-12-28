//! Store-level crash and power-loss safety: SIGKILL a child that ingests
//! and materialises (and, M4, migrates a v2 DB, sends paths to the cold
//! tier and back, and adopts trees from verbatim records; M7, in queued
//! group commits of chains), cut packs and the WAL back to random lengths at or
//! above their durable extents, reopen and check every invariant. Also the
//! open-time recovery of index rows that point past the end of a pack.
//! Deferred adds (write-behind, `ekabuild_store::writebehind`) run in the
//! loop too: their unsynced trees are damaged by the simulation and the
//! open-time check must restore every invariant.

// Test-only file: helpers outside `#[test]` fns may unwrap too.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use ekabuild_core::{Hash, HashAlgo, StorePath, UnkeyedValidPathInfo, ValidPathInfo, nix32};
use ekabuild_db::{Db, DbOptions, Durability, NewPath, PathState};
use ekabuild_store::check::check_invariants;
use ekabuild_store::manifest::{object_keys, tree_of};
use ekabuild_store::objects::{RawRecord, list_packs};
use ekabuild_store::powerloss::simulate_power_loss;
use ekabuild_store::{
    AddNar, NarDigest, Registration, STORE_MIGRATIONS, Store, StoreConfig, make_tree_writable,
};
use ekacas::pack::{PackBuilder, PackRecords};
use sha2::Digest as _;

const CHILD_ENV: &str = "EKABUILD_STORE_POWERLOSS_CHILD";
const SEED_ENV: &str = "EKABUILD_STORE_POWERLOSS_SEED";
const PARK_ENV: &str = "EKABUILD_STORE_POWERLOSS_PARK";

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }
}

fn sp(n: u64) -> StorePath {
    let mut h = [0u8; 20];
    h[..8].copy_from_slice(&n.to_be_bytes());
    h[19] = 0x33;
    StorePath::from_base_name(&format!("{}-p{n}", nix32::encode(&h))).unwrap()
}

fn pseudo(len: usize, seed: u64) -> Vec<u8> {
    let mut out = vec![0u8; len];
    let mut h = blake3::Hasher::new();
    h.update(&seed.to_le_bytes());
    h.finalize_xof().fill(&mut out);
    out
}

/// A small tree for path `n`: shared and unique content, one chunked file.
fn build(root: &Path, n: u64) {
    fs::create_dir_all(root.join("lib")).unwrap();
    fs::write(root.join("shared"), pseudo(20_000, 7)).unwrap();
    fs::write(root.join("lib/own"), pseudo(3000 + n as usize, n)).unwrap();
    fs::write(
        root.join("lib/big"),
        pseudo(200_000 + (n as usize % 5) * 70_000, n + 1000),
    )
    .unwrap();
}

fn digest_of(nar: &[u8]) -> NarDigest {
    NarDigest {
        hash: Hash::from_digest(HashAlgo::Sha256, &sha2::Sha256::digest(nar)).unwrap(),
        size: nar.len() as u64,
    }
}

fn config(dir: &Path) -> StoreConfig {
    StoreConfig::isolated()
        .with_pack_target_size(1 << 20)
        .with_sync_log(dir.join("state/sync-log"))
        .with_parallel_ingest_min(100_000)
        .with_ingest_threads(2)
}

/// Where the child reports how many paths it has committed.
fn progress_file(dir: &Path, seed: u64) -> PathBuf {
    dir.join(format!("progress-{seed}"))
}

/// Where the child says it is parked with unsynced pack bytes.
fn parked_file(dir: &Path, seed: u64) -> PathBuf {
    dir.join(format!("parked-{seed}"))
}

/// The child: ingest paths, materialising every third, and report progress
/// after each one. With `park_after = Some(n)`, after `n` paths it appends
/// an object without syncing (so the newest pack certainly has bytes past
/// its durable extent), says so, and waits to be killed; otherwise it runs
/// until killed.
fn child_main(dir: &Path, seed: u64, park_after: Option<u64>) {
    // A parked child keeps its last deferred adds unsynced (no window
    // passes); the others flush them every 50 ms, mid-run.
    let mut cfg = config(dir);
    if park_after.is_some() {
        cfg = cfg.with_write_behind(
            ekabuild_store::WriteBehindConfig::default().with_window(Duration::from_secs(3600)),
        );
    }
    let store = Store::open(dir.join("state"), cfg).unwrap();
    // A second store, the "cache" that CAS substitutions copy records from.
    let cache = Store::open(
        dir.join(format!("cache-{seed}")),
        StoreConfig::isolated().with_ingest_threads(0),
    )
    .unwrap();
    let target = dir.join("store");
    let src = dir.join(format!("src-{seed}"));
    let mut n = seed * 1_000_000;
    let mut done = 0u64;
    loop {
        n += 1;
        let root = src.join(n.to_string());
        build(&root, n);
        let nar = ekabuild_nar::dump_path(&root, Vec::new()).unwrap();
        let p = sp(n);
        store
            .add_nar(
                &nar[..],
                &AddNar {
                    path: p.clone(),
                    expected: Some(digest_of(&nar)),
                    info: Some(UnkeyedValidPathInfo::new(UnkeyedValidPathInfo::dummy_hash())),
                },
            )
            .unwrap();
        if n.is_multiple_of(3) {
            let r = store
                .materialise(std::slice::from_ref(&p), &target)
                .unwrap();
            assert!(r.failed.is_empty(), "{:?}", r.failed);
            if n.is_multiple_of(2) {
                cold_cycle(&store, &target, &p);
            }
        }
        if n.is_multiple_of(5) {
            cas_substitute(&store, &cache, &src, &target, n);
        }
        if n.is_multiple_of(4) {
            batch_chain(&store, &src, &target, n);
        }
        if n.is_multiple_of(3) {
            queued_chain(&store, &cache, &src, &target, n);
        }
        deferred_chain(&store, &src, &target, n);
        done += 1;
        fs::write(progress_file(dir, seed), done.to_string()).unwrap();
        if park_after.is_some_and(|k| done >= k) {
            store
                .objects()
                .put_chunk(&pseudo(50_000, n + 7_000_000))
                .unwrap();
            fs::write(parked_file(dir, seed), b"").unwrap();
            loop {
                std::thread::sleep(Duration::from_secs(60));
            }
        }
    }
}

/// A group commit (`AddMultipleToStore`'s): three paths, each referring
/// to the previous one, registered in one batch and materialised together.
fn batch_chain(store: &Store, src: &Path, target: &Path, n: u64) {
    let mut items = Vec::new();
    let mut prev: Option<StorePath> = None;
    for k in 0..3u64 {
        let m = 500_000_000 + n * 10 + k;
        let root = src.join(m.to_string());
        // `build` sizes a file by its seed: keep it small.
        build(&root, (n * 10 + k) % 100_000);
        let nar = ekabuild_nar::dump_path(&root, Vec::new()).unwrap();
        let p = sp(m);
        let mut info = UnkeyedValidPathInfo::new(UnkeyedValidPathInfo::dummy_hash());
        info.references.extend(prev.clone());
        let ing = store.ingest_nar(&nar[..], None).unwrap();
        items.push((ing, Registration::new(p.clone(), Some(info))));
        prev = Some(p);
    }
    let paths: Vec<StorePath> = items.iter().map(|(_, r)| r.path.clone()).collect();
    for r in store.register_ingested_batch(items).unwrap() {
        r.unwrap();
    }
    let r = store.materialise(&paths, target).unwrap();
    assert!(r.failed.is_empty(), "{:?}", r.failed);
}

/// First of the path numbers of deferred adds ([`deferred_chain`]).
const DEFERRED_BASE: u64 = 2_000_000_000;

/// Deferred adds (`ekabuild_store::writebehind`, a serial client's
/// `AddToStore`): two paths, the second referring to the first, one in
/// one step and one in two; valid at once, durable only after a flush.
fn deferred_chain(store: &Store, src: &Path, target: &Path, n: u64) {
    let mut prev: Option<StorePath> = None;
    for k in 0..2u64 {
        let m = DEFERRED_BASE + n * 10 + k;
        let root = src.join(m.to_string());
        build(&root, (n * 10 + k) % 100_000 + 29);
        let nar = ekabuild_nar::dump_path(&root, Vec::new()).unwrap();
        let p = sp(m);
        let mut info = UnkeyedValidPathInfo::new(UnkeyedValidPathInfo::dummy_hash());
        info.references.extend(prev.clone());
        let ing = store.ingest_nar(&nar[..], None).unwrap();
        let reg = Registration::new(p.clone(), Some(info));
        if k == 0 {
            let (_, ticket) = store.add_deferred(ing, &reg, target).unwrap().ok().unwrap();
            drop(ticket);
        } else {
            let (_, ticket) = store.register_ingested_deferred(ing, &reg, target).unwrap();
            let r = store
                .materialise_deferred(std::slice::from_ref(&p), target)
                .unwrap();
            assert!(r.failed.is_empty(), "{:?}", r.failed);
            drop(ticket);
        }
        prev = Some(p);
    }
}

/// Whether `p` is a path of [`deferred_chain`].
fn is_deferred(p: &StorePath) -> bool {
    p.name()
        .strip_prefix('p')
        .and_then(|n| n.parse::<u64>().ok())
        .is_some_and(|n| n >= DEFERRED_BASE)
}

/// The cold tier under crashes: a GC by liveness (row, then tree), then
/// re-materialisation from the CAS.
fn cold_cycle(store: &Store, target: &Path, p: &StorePath) {
    let x = p.clone();
    store
        .db()
        .write(Durability::Relaxed, move |t| {
            ekabuild_store::delete_paths_to_cold(t, &[x])
        })
        .unwrap();
    let tree = target.join(p.base_name());
    make_tree_writable(&tree).unwrap();
    fs::remove_dir_all(&tree).unwrap();
    assert!(store.cold_path(p).unwrap().is_some());
    let r = store.adopt_cold(target, std::slice::from_ref(p)).unwrap();
    assert_eq!(r.adopted.len(), 1, "{:?}", r.failed);
}

/// A CAS substitution under crashes: the path's records, from a pack the
/// cache published, ingested verbatim and adopted.
fn cas_substitute(store: &Store, cache: &Store, src: &Path, target: &Path, n: u64) {
    let m = 700_000_000 + n;
    let root = src.join(m.to_string());
    build(&root, n % 100_000 + 7);
    let nar = ekabuild_nar::dump_path(&root, Vec::new()).unwrap();
    let ing = cache.ingest_nar(&nar[..], None).unwrap();
    let node = ing.root().clone();
    let p = sp(m);
    cache
        .register_ingested(
            ing,
            &Registration::new(
                p.clone(),
                Some(UnkeyedValidPathInfo::new(UnkeyedValidPathInfo::dummy_hash())),
            ),
        )
        .unwrap();
    let tree = tree_of(cache.objects(), &node).unwrap();
    let mut pack = PackBuilder::published();
    for k in object_keys(&tree, &node).unwrap() {
        pack.push_bytes(&cache.objects().read_record(k.digest, k.kind).unwrap());
    }
    let pack = pack.finish();
    let recs: Vec<_> = PackRecords::published(&pack)
        .unwrap()
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    let raw: Vec<RawRecord<'_>> = recs.iter().map(RawRecord::from).collect();
    let lease = store.objects().ingest_lease();
    store.objects().ingest_records(&raw).unwrap();
    let d = digest_of(&nar);
    let mut info = UnkeyedValidPathInfo::new(d.hash);
    info.nar_size = d.size;
    store
        .adopt_tree(target, &ValidPathInfo { path: p, info }, &node)
        .unwrap();
    drop(lease);
}

/// The records of a tree built in `cache` (as a cache would publish
/// them), with its root node and NAR digest.
fn published_tree(cache: &Store, root: &Path, m: u64) -> (Vec<u8>, ekacas::Node, NarDigest) {
    let nar = ekabuild_nar::dump_path(root, Vec::new()).unwrap();
    let ing = cache.ingest_nar(&nar[..], None).unwrap();
    let node = ing.root().clone();
    cache
        .register_ingested(
            ing,
            &Registration::new(
                sp(m),
                Some(UnkeyedValidPathInfo::new(UnkeyedValidPathInfo::dummy_hash())),
            ),
        )
        .unwrap();
    let tree = tree_of(cache.objects(), &node).unwrap();
    let mut pack = PackBuilder::published();
    for k in object_keys(&tree, &node).unwrap() {
        pack.push_bytes(&cache.objects().read_record(k.digest, k.kind).unwrap());
    }
    (pack.finish(), node, digest_of(&nar))
}

/// Batched adoption (M7 WP11, concern 96): a chain of three
/// CAS-substituted paths, each referring to the previous one, staged,
/// then submitted in closure order **before** any is valid; the tickets are
/// waited for from several threads, so one of them commits the group.
fn queued_chain(store: &Store, cache: &Store, src: &Path, target: &Path, n: u64) {
    let lease = store.objects().ingest_lease();
    let mut staged = Vec::new();
    let mut prev: Option<StorePath> = None;
    for k in 0..3u64 {
        let m = 800_000_000 + n * 10 + k;
        let root = src.join(m.to_string());
        build(&root, (n * 10 + k) % 100_000 + 11);
        let (pack, node, d) = published_tree(cache, &root, m);
        let recs: Vec<_> = PackRecords::published(&pack)
            .unwrap()
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        let raw: Vec<RawRecord<'_>> = recs.iter().map(RawRecord::from).collect();
        store.objects().ingest_verified_records(&raw).unwrap();
        let mut info = UnkeyedValidPathInfo::new(d.hash);
        info.nar_size = d.size;
        info.references.extend(prev.clone());
        let p = sp(m);
        let item = ekabuild_store::AdoptPath::new(
            ValidPathInfo {
                path: p.clone(),
                info,
            },
            node,
        );
        staged.push(store.stage_tree(target, item).unwrap());
        prev = Some(p);
    }
    let tickets: Vec<_> = staged.into_iter().map(|s| store.submit_staged(s)).collect();
    std::thread::scope(|sc| {
        let waits: Vec<_> = tickets
            .into_iter()
            .map(|t| sc.spawn(move || store.wait_staged(t).unwrap()))
            .collect();
        for w in waits {
            assert_eq!(w.join().unwrap(), ekabuild_store::AdoptOutcome::Adopted);
        }
    });
    drop(lease);
}

/// Polls until `f` holds, failing after a generous timeout (the child may
/// be slow under load; nothing here depends on its speed).
fn wait_for(what: &str, child: &mut std::process::Child, mut f: impl FnMut() -> bool) {
    let t0 = Instant::now();
    while !f() {
        if let Some(st) = child.try_wait().unwrap() {
            panic!("child exited ({st}) while waiting for {what}");
        }
        assert!(
            t0.elapsed() < Duration::from_secs(300),
            "timed out waiting for {what}"
        );
        std::thread::sleep(Duration::from_millis(10));
    }
}

fn read_progress(dir: &Path, seed: u64) -> u64 {
    fs::read_to_string(progress_file(dir, seed))
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(0)
}

/// A state dir whose DB is at ekabuild-store schema v2, with a path: the
/// first child migrates it (v3) and is killed some time after, so the
/// migration is under the loop too.
fn seed_v2_db(state: &Path) {
    fs::create_dir_all(state.join("db")).unwrap();
    let db = Db::open(
        state.join("db/ekabuild.sqlite"),
        DbOptions {
            migrations: vec![&STORE_MIGRATIONS[..2]],
            ..DbOptions::default()
        },
    )
    .unwrap();
    let mut info = UnkeyedValidPathInfo::new(UnkeyedValidPathInfo::dummy_hash());
    info.nar_size = 1;
    db.register_valid_paths(
        vec![NewPath::new(
            ValidPathInfo {
                path: sp(999_999_999),
                info,
            },
            PathState::CasOnly,
        )],
        Durability::Durable,
    )
    .unwrap();
    db.checkpoint().unwrap();
}

#[test]
fn powerloss_child() {
    let Ok(dir) = std::env::var(CHILD_ENV) else {
        return; // Only runs when spawned by `power_loss_loop`.
    };
    let seed = std::env::var(SEED_ENV).unwrap().parse().unwrap();
    let park = std::env::var(PARK_ENV).ok().and_then(|v| v.parse().ok());
    child_main(Path::new(&dir), seed, park);
}

#[test]
fn power_loss_loop() {
    let tmp = ekabuild_store::testutil::TestDir::new().unwrap();
    let dir: PathBuf = tmp.path().to_path_buf();
    fs::create_dir_all(dir.join("store")).unwrap();
    seed_v2_db(&dir.join("state"));
    let exe = std::env::current_exe().unwrap();
    let mut rng = Rng(0xfeed);
    let (mut cut_packs, mut cut_wal, mut max_paths, mut cas_adopted) = (0, 0, 0, 0);
    let mut queued_adopted = 0;
    let (mut trees_damaged, mut wb_rematerialised, mut wb_lost, mut deferred_valid) = (0, 0, 0, 0);
    // At least 12 iterations, then more (up to 19: seed 20 would let
    // `batch_chain`'s path numbers reach `cas_substitute`'s at 700_000_000)
    // until every kind of event below was seen: what a run covers depends
    // on where the kills land, i.e. on timing (concerns 15, 240).
    let mut iter = 0u64;
    loop {
        let covered = iter >= 12
            && max_paths > 0
            && cas_adopted > 0
            && queued_adopted > 0
            && cut_packs > 0
            && deferred_valid > 0
            && trees_damaged > 0
            && wb_rematerialised + wb_lost > 0;
        if covered || iter >= 19 {
            break;
        }
        // Kill points are chosen by progress, not wall-clock time, so the
        // loop does the same under load: even iterations are killed at a
        // random moment after the child committed a random number of
        // paths (mid-ingest, mid-materialisation, ...); odd ones once it is
        // parked with unsynced pack bytes, so some pack is always cut.
        let seed = iter + 1;
        let min_paths = 1 + rng.next() % 6;
        let park = iter % 2 == 1;
        let mut cmd = Command::new(&exe);
        cmd.args([
            "powerloss_child",
            "--exact",
            "--nocapture",
            "--test-threads=1",
        ])
        .env(CHILD_ENV, &dir)
        .env(SEED_ENV, seed.to_string())
        .stdout(Stdio::null())
        .stderr(Stdio::inherit());
        if park {
            cmd.env(PARK_ENV, min_paths.to_string());
        }
        let mut child = ekabuild_store::testutil::KillOnDrop(cmd.spawn().unwrap());
        if park {
            wait_for("the child to park", &mut child, || {
                parked_file(&dir, seed).exists()
            });
        } else {
            wait_for("the child's progress", &mut child, || {
                read_progress(&dir, seed) >= min_paths
            });
            std::thread::sleep(Duration::from_millis(rng.next() % 150));
        }
        child.kill().unwrap();
        assert!(!child.wait().unwrap().success(), "child exited early");

        // A parked child never keeps its unsynced tail whole (the "nothing
        // lost" quarter of `pick` is skipped), so its pack is cut.
        let r = simulate_power_loss(&dir.join("state"), &dir.join("state/sync-log"), &mut || {
            let v = rng.next();
            if park && v % 4 == 1 { v + 1 } else { v }
        })
        .unwrap();
        cut_packs += usize::from(r.packs.iter().any(|t| t.lost() > 0));
        cut_wal += usize::from(r.wal.as_ref().is_some_and(|w| w.lost() > 0));

        let store = Store::open(dir.join("state"), config(&dir)).unwrap();
        let rec = store.recovery_on_open();
        // Only deferred adds may lose pack bytes their index rows point
        // at: every other commit syncs the packs first.
        assert!(
            rec.paths_reset.iter().all(is_deferred),
            "iteration {iter}: {rec:?}"
        );
        let wb = store.write_behind_recovery().clone();
        assert!(
            wb.invalidated
                .iter()
                .chain(&wb.rematerialised)
                .all(is_deferred),
            "iteration {iter}: {wb:?}"
        );
        trees_damaged += r.trees_damaged;
        wb_rematerialised += wb.rematerialised.len();
        wb_lost += rec.paths_reset.len() + wb.invalidated.len();
        deferred_valid += store
            .materialised_paths()
            .unwrap()
            .iter()
            .filter(|p| is_deferred(p))
            .count();
        let c = check_invariants(&store, Some(&dir.join("store"))).unwrap();
        assert!(c.is_clean(), "iteration {iter}: {:?}", c.problems);
        max_paths = max_paths.max(c.paths_rendered);
        // The seeded v2 path survived the migration.
        assert!(store.path_record(&sp(999_999_999)).unwrap().is_some());
        cas_adopted += store
            .materialised_paths()
            .unwrap()
            .iter()
            .filter(|p| p.name().starts_with("p70"))
            .count();
        queued_adopted += store
            .materialised_paths()
            .unwrap()
            .iter()
            .filter(|p| p.name().starts_with("p80"))
            .count();
        eprintln!(
            "power-loss iteration {iter}: {} paths, {} objects, {} materialised; \
             packs cut {:?}, WAL {:?}; unsynced trees {} (damaged {}), \
             write-behind {wb:?}",
            c.paths_rendered,
            c.objects_read,
            c.materialised_checked,
            r.packs.iter().map(|t| t.lost()).collect::<Vec<_>>(),
            r.wal.as_ref().map(|w| (w.len, w.durable, w.new_len)),
            r.unsynced_trees,
            r.trees_damaged,
        );
        iter += 1;
    }
    assert!(max_paths > 0, "the child never committed a path");
    assert!(
        cas_adopted > 0,
        "the child never adopted a CAS-substituted path"
    );
    assert!(
        queued_adopted > 0,
        "the child never adopted a chain in a queued group commit"
    );
    assert!(cut_packs > 0, "no pack was ever cut");
    assert!(deferred_valid > 0, "no deferred add ever survived");
    assert!(trees_damaged > 0, "no unsynced tree was ever damaged");
    assert!(
        wb_rematerialised + wb_lost > 0,
        "the open-time check of deferred adds never repaired anything"
    );
    let _ = cut_wal;
    let _ = make_tree_writable(&dir);
}

/// Index rows past the end of a pack (synced data lost anyway) are dropped
/// on open, and every path needing them is reset to "no content".
#[test]
fn recovery_drops_rows_past_pack_end() {
    let tmp = ekabuild_store::testutil::TestDir::new().unwrap();
    let state = tmp.path().join("state");
    let target = tmp.path().join("store");
    fs::create_dir_all(&target).unwrap();
    let cfg = || {
        StoreConfig::isolated()
            .with_pack_target_size(1 << 20)
            .with_ingest_durability(Durability::Durable)
    };
    let store = Store::open(&state, cfg()).unwrap();
    let mut nars = Vec::new();
    for n in 1..=12u64 {
        let root = tmp.path().join(format!("src/{n}"));
        build(&root, n);
        let nar = ekabuild_nar::dump_path(&root, Vec::new()).unwrap();
        store
            .add_nar(
                &nar[..],
                &AddNar {
                    path: sp(n),
                    expected: Some(digest_of(&nar)),
                    info: Some(UnkeyedValidPathInfo::new(UnkeyedValidPathInfo::dummy_hash())),
                },
            )
            .unwrap();
        nars.push((sp(n), nar));
    }
    let all: Vec<StorePath> = nars.iter().map(|(p, _)| p.clone()).collect();
    store.materialise(&all, &target).unwrap();
    drop(store);

    // Lose the second half of the newest pack.
    let (id, newest) = list_packs(&state.join("cas/packs")).unwrap().pop().unwrap();
    let len = fs::metadata(&newest).unwrap().len();
    fs::OpenOptions::new()
        .write(true)
        .open(&newest)
        .unwrap()
        .set_len(len / 2)
        .unwrap();

    let store = Store::open(&state, cfg()).unwrap();
    let rec = store.recovery_on_open().clone();
    assert!(rec.repaired());
    assert_eq!(rec.short_packs, [id]);
    assert!(!rec.paths_reset.is_empty());
    for p in &rec.paths_reset {
        let r = store.path_record(p).unwrap().unwrap();
        assert!(r.root.is_none());
        assert_eq!(r.state, PathState::CasOnly);
    }
    let failures = store.ingest_failures().unwrap();
    assert_eq!(failures.len(), rec.paths_reset.len());
    // No path is valid (or has content) without its objects.
    let c = check_invariants(&store, Some(&target)).unwrap();
    assert!(c.is_clean(), "{:?}", c.problems);
    assert_eq!(c.paths_rendered, nars.len() - rec.paths_reset.len());

    // Re-ingesting restores them; the next materialisation adopts the
    // trees already on disk.
    for (p, nar) in &nars {
        if rec.paths_reset.contains(p) {
            store
                .add_nar(
                    &nar[..],
                    &AddNar {
                        path: p.clone(),
                        expected: Some(digest_of(nar)),
                        info: None,
                    },
                )
                .unwrap();
        }
    }
    let m = store.materialise(&rec.paths_reset, &target).unwrap();
    assert_eq!(m.adopted.len(), rec.paths_reset.len(), "{m:?}");
    let c = check_invariants(&store, Some(&target)).unwrap();
    assert!(c.is_clean(), "{:?}", c.problems);
    assert_eq!(c.paths_rendered, nars.len());
    drop(store);

    // A second open finds nothing to repair.
    let store = Store::open(&state, cfg()).unwrap();
    assert!(!store.recovery_on_open().repaired());
    drop(store);
    let _ = make_tree_writable(tmp.path());
}

const COMPACT_CHILD_ENV: &str = "EKABUILD_STORE_COMPACT_CHILD";
const COMPACT_KILL_ENV: &str = "EKABUILD_STORE_COMPACT_KILL";

fn compact_config(dir: &Path) -> StoreConfig {
    StoreConfig::isolated()
        .with_pack_target_size(256 << 10)
        .with_sync_log(dir.join("state/sync-log"))
        .with_ingest_threads(0)
}

fn compact_step_kind(s: ekabuild_store::CompactStep) -> u64 {
    use ekabuild_store::CompactStep as S;
    match s {
        S::Marked => 0,
        S::Copied { .. } => 1,
        S::Synced { .. } => 2,
        S::Committed => 3,
        S::Removed { .. } => 4,
        _ => 5,
    }
}

/// The compaction child: deletes the paths listed in `delete` (relaxed
/// durability, so a power loss may undo them), then compacts with no
/// retention. It parks at the `nth` step of kind `kind` (see
/// [`compact_step_kind`]), or after the run if it has fewer.
fn compact_child_main(dir: &Path, seed: u64, kill: (u64, u64)) {
    let store = Store::open(dir.join("state"), compact_config(dir)).unwrap();
    let del: Vec<u64> = fs::read_to_string(dir.join(format!("delete-{seed}")))
        .unwrap()
        .split_whitespace()
        .map(|s| s.parse().unwrap())
        .collect();
    for n in del {
        store
            .db()
            .delete_paths(vec![sp(n)], Durability::Relaxed)
            .unwrap();
    }
    let parked = parked_file(dir, seed);
    let seen = std::sync::Mutex::new(0u64);
    let park = move || {
        fs::write(&parked, b"").unwrap();
        loop {
            std::thread::sleep(Duration::from_secs(60));
        }
    };
    let park2 = park.clone();
    let hook: ekabuild_store::compact::CompactHook = std::sync::Arc::new(move |s| {
        if compact_step_kind(s) == kill.0 {
            let mut n = seen.lock().unwrap();
            *n += 1;
            if *n == kill.1 {
                park2();
            }
        }
    });
    let opts = ekabuild_store::CompactOptions::default()
        .with_retention_period(Duration::ZERO)
        .with_min_dead_percent(1)
        .with_progress(hook);
    store.compact_objects(&opts).unwrap();
    park();
}

#[test]
fn compact_powerloss_child() {
    let Ok(dir) = std::env::var(COMPACT_CHILD_ENV) else {
        return; // Only runs when spawned by `compaction_crash_loop`.
    };
    let seed = std::env::var(SEED_ENV).unwrap().parse().unwrap();
    let kill: Vec<u64> = std::env::var(COMPACT_KILL_ENV)
        .unwrap()
        .split(',')
        .map(|s| s.parse().unwrap())
        .collect();
    compact_child_main(Path::new(&dir), seed, (kill[0], kill[1]));
}

/// SIGKILL (and, every other iteration, a simulated power loss) at a
/// kill point inside compaction chosen from its progress: after liveness,
/// mid-copy, after the new pack is synced, after the index commit, between
/// unlinks. Every registered path must still render its narHash, nothing
/// is reset by recovery, and the next full compaction cleans up whatever
/// the crash left (orphan packs, unlinked-but-not-yet-removed packs).
#[test]
fn compaction_crash_loop() {
    let tmp = ekabuild_store::testutil::TestDir::new().unwrap();
    let dir: PathBuf = tmp.path().to_path_buf();
    let exe = std::env::current_exe().unwrap();
    let mut rng = Rng(0xc0ffee);
    const PATHS: u64 = 18;
    let mut nars = std::collections::BTreeMap::new();
    for n in 1..=PATHS {
        let root = dir.join(format!("src/{n}"));
        build(&root, n);
        nars.insert(n, ekabuild_nar::dump_path(&root, Vec::new()).unwrap());
    }
    let add_missing = |store: &Store| {
        for (n, nar) in &nars {
            if store.path_record(&sp(*n)).unwrap().is_none() {
                store
                    .add_nar(
                        &nar[..],
                        &AddNar {
                            path: sp(*n),
                            expected: Some(digest_of(nar)),
                            info: Some(UnkeyedValidPathInfo::new(
                                UnkeyedValidPathInfo::dummy_hash(),
                            )),
                        },
                    )
                    .unwrap();
            }
        }
    };
    {
        let store = Store::open(dir.join("state"), compact_config(&dir)).unwrap();
        add_missing(&store);
    }
    let (mut cut_packs, mut kinds_hit) = (0, [0u32; 5]);
    for iter in 0..16u64 {
        let seed = iter + 1;
        let power_loss = iter % 2 == 0;
        let ndel = 3 + rng.next() % 8;
        let del: Vec<String> = (0..ndel)
            .map(|_| (1 + rng.next() % PATHS).to_string())
            .collect();
        fs::write(dir.join(format!("delete-{seed}")), del.join(" ")).unwrap();
        let kind = rng.next() % 5;
        let nth = 1 + rng.next() % if kind == 1 { 40 } else { 3 };
        let mut child = Command::new(&exe)
            .args([
                "compact_powerloss_child",
                "--exact",
                "--nocapture",
                "--test-threads=1",
            ])
            .env(COMPACT_CHILD_ENV, &dir)
            .env(SEED_ENV, seed.to_string())
            .env(COMPACT_KILL_ENV, format!("{kind},{nth}"))
            .stdout(Stdio::null())
            .stderr(Stdio::inherit())
            .spawn()
            .map(ekabuild_store::testutil::KillOnDrop)
            .unwrap();
        wait_for("the compaction child to park", &mut child, || {
            parked_file(&dir, seed).exists()
        });
        child.kill().unwrap();
        assert!(!child.wait().unwrap().success(), "child exited early");
        kinds_hit[kind as usize] += 1;
        if power_loss {
            let r =
                simulate_power_loss(&dir.join("state"), &dir.join("state/sync-log"), &mut || {
                    rng.next()
                })
                .unwrap();
            cut_packs += usize::from(r.packs.iter().any(|t| t.lost() > 0));
        }

        let store = Store::open(dir.join("state"), compact_config(&dir)).unwrap();
        let rec = store.recovery_on_open();
        assert!(!rec.repaired(), "iteration {iter}: {rec:?}");
        let c = check_invariants(&store, None).unwrap();
        assert!(c.is_clean(), "iteration {iter}: {:?}", c.problems);
        let registered = store.paths_with_content().unwrap().len();
        // The next run finishes whatever the crash interrupted: afterwards
        // nothing dead is left in any pack.
        let full = ekabuild_store::CompactOptions::default()
            .with_retention_period(Duration::ZERO)
            .with_min_dead_percent(1);
        store.compact_objects(&full).unwrap();
        let again = store.compact_objects(&full).unwrap();
        assert_eq!(again.objects_dropped, 0, "iteration {iter}: {again:?}");
        assert!(
            again.packs_compacted.is_empty(),
            "iteration {iter}: {again:?}"
        );
        assert!(
            again.dead_bytes_left * 100 < again.pack_bytes.max(1),
            "iteration {iter}: {again:?}"
        );
        // No orphan pack and no unlinked-too-late pack survives.
        let on_disk: std::collections::BTreeSet<u32> = list_packs(&dir.join("state/cas/packs"))
            .unwrap()
            .into_iter()
            .map(|(id, _)| id)
            .collect();
        let with_rows: std::collections::BTreeSet<u32> = store
            .indexed_objects()
            .unwrap()
            .iter()
            .map(|e| e.location.pack)
            .collect();
        assert_eq!(on_disk, with_rows, "iteration {iter}");
        let c = check_invariants(&store, None).unwrap();
        assert!(c.is_clean(), "iteration {iter}: {:?}", c.problems);
        assert_eq!(c.paths_rendered, registered);
        eprintln!(
            "compaction crash iteration {iter}: kill at step kind {kind} #{nth}, \
             power loss {power_loss}, {registered} paths, {} objects, {} packs",
            c.objects_read, again.packs
        );
        // Put the deleted paths back (deduplicating against whatever
        // survived) for the next round.
        add_missing(&store);
    }
    eprintln!("kill kinds {kinds_hit:?}, packs cut in {cut_packs} power losses");
    let _ = make_tree_writable(&dir);
}
