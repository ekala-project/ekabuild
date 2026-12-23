//! Store-level crash and power-loss safety: SIGKILL a child that ingests
//! and materialises, cut packs and the WAL back to random lengths at or
//! above their durable extents, reopen and check every invariant. Also the
//! open-time recovery of index rows that point past the end of a pack.

// Test-only file: helpers outside `#[test]` fns may unwrap too.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use ekabuild_core::{Hash, HashAlgo, StorePath, UnkeyedValidPathInfo, nix32};
use ekabuild_db::{Durability, PathState};
use ekabuild_store::check::check_invariants;
use ekabuild_store::objects::list_packs;
use ekabuild_store::powerloss::simulate_power_loss;
use ekabuild_store::{AddNar, NarDigest, Store, StoreConfig, make_tree_writable};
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
    let store = Store::open(dir.join("state"), config(dir)).unwrap();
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
            let r = store.materialise(&[p], &target).unwrap();
            assert!(r.failed.is_empty(), "{:?}", r.failed);
        }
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
    let tmp = tempfile::tempdir().unwrap();
    let dir: PathBuf = tmp.path().to_path_buf();
    fs::create_dir_all(dir.join("store")).unwrap();
    let exe = std::env::current_exe().unwrap();
    let mut rng = Rng(0xfeed);
    let (mut cut_packs, mut cut_wal, mut max_paths) = (0, 0, 0);
    for iter in 0..12u64 {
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
        let mut child = cmd.spawn().unwrap();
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
        assert!(!rec.repaired(), "iteration {iter}: {rec:?}");
        let c = check_invariants(&store, Some(&dir.join("store"))).unwrap();
        assert!(c.is_clean(), "iteration {iter}: {:?}", c.problems);
        max_paths = max_paths.max(c.paths_rendered);
        eprintln!(
            "power-loss iteration {iter}: {} paths, {} objects, {} materialised; \
             packs cut {:?}, WAL {:?}",
            c.paths_rendered,
            c.objects_read,
            c.materialised_checked,
            r.packs.iter().map(|t| t.lost()).collect::<Vec<_>>(),
            r.wal.as_ref().map(|w| (w.len, w.durable, w.new_len)),
        );
    }
    assert!(max_paths > 0, "the child never committed a path");
    assert!(cut_packs > 0, "no pack was ever cut");
    let _ = cut_wal;
    let _ = make_tree_writable(&dir);
}

/// Index rows past the end of a pack (synced data lost anyway) are dropped
/// on open, and every path needing them is reset to "no content".
#[test]
fn recovery_drops_rows_past_pack_end() {
    let tmp = tempfile::tempdir().unwrap();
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
