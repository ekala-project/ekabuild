//! Write-behind durability of deferred adds (`ekabuild_store::writebehind`):
//! the flusher, and the open-time check after a crash that left adds
//! unsynced (trees damaged or missing, CAS content lost, referrers).
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

use ekabuild_core::{StorePath, UnkeyedValidPathInfo, nix32};
use ekabuild_db::PathState;
use ekabuild_store::check::check_invariants;
use ekabuild_store::objects::list_packs;
use ekabuild_store::{
    Registration, Store, StoreConfig, WriteBehindConfig, dump_digest, make_tree_writable,
};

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
    h[19] = 0x77;
    StorePath::from_base_name(&format!("{}-{name}", nix32::encode(&h))).unwrap()
}

fn pseudo(len: usize, seed: u64) -> Vec<u8> {
    let mut out = vec![0u8; len];
    let mut h = blake3::Hasher::new();
    h.update(&seed.to_le_bytes());
    h.finalize_xof().fill(&mut out);
    out
}

/// A store whose flusher never runs on its own (a long window).
fn config(lazy: bool) -> StoreConfig {
    let c = StoreConfig::isolated().with_pack_target_size(1 << 20);
    if lazy {
        c.with_write_behind(WriteBehindConfig::default().with_window(Duration::from_secs(3600)))
    } else {
        c
    }
}

/// Adds a small tree (a file, a directory) as `p`, deferred, referring to
/// `refs`.
fn add(store: &Store, src: &Path, target: &Path, p: &StorePath, seed: u64, refs: &[&StorePath]) {
    let root = src.join(p.base_name());
    fs::create_dir_all(root.join("d")).unwrap();
    fs::write(root.join("f"), pseudo(3000 + seed as usize, seed)).unwrap();
    fs::write(root.join("d/g"), pseudo(100, seed + 1)).unwrap();
    let nar = ekabuild_nar::dump_path(&root, Vec::new()).unwrap();
    let ing = store.ingest_nar(&nar[..], None).unwrap();
    let mut info = UnkeyedValidPathInfo::new(UnkeyedValidPathInfo::dummy_hash());
    info.references.extend(refs.iter().map(|r| (*r).clone()));
    let reg = Registration::new(p.clone(), Some(info));
    let (_, ticket) = store.add_deferred(ing, &reg, target).unwrap().ok().unwrap();
    drop(ticket);
}

fn unsynced(store: &Store) -> i64 {
    store
        .db()
        .read(|r| {
            Ok(r.conn()
                .query_row("select count(*) from unsynced_paths", [], |row| row.get(0))?)
        })
        .unwrap()
}

fn state(store: &Store, p: &StorePath) -> Option<PathState> {
    store.path_record(p).unwrap().map(|r| r.state)
}

fn dirs(tmp: &Tmp) -> (PathBuf, PathBuf, PathBuf) {
    let target = tmp.path().join("store");
    fs::create_dir_all(&target).unwrap();
    (tmp.path().join("state"), tmp.path().join("src"), target)
}

#[test]
fn deferred_adds_are_valid_at_once_and_flushed() {
    let tmp = Tmp::new();
    let (state_dir, src, target) = dirs(&tmp);
    let store = Store::open(&state_dir, config(false)).unwrap();
    let a = sp(1, "a");
    let b = sp(2, "b");
    add(&store, &src, &target, &a, 1, &[]);
    add(&store, &src, &target, &b, 2, &[&a]);
    for p in [&a, &b] {
        assert_eq!(state(&store, p), Some(PathState::Materialised));
        let rec = store.path_record(p).unwrap().unwrap();
        assert_eq!(
            dump_digest(&target.join(p.base_name())).unwrap().hash,
            rec.info.info.nar_hash
        );
    }
    // The flusher's window (50 ms by default) passes.
    let t0 = std::time::Instant::now();
    while unsynced(&store) > 0 {
        assert!(t0.elapsed() < Duration::from_secs(30), "never flushed");
        std::thread::sleep(Duration::from_millis(20));
    }
    let c = check_invariants(&store, Some(&target)).unwrap();
    assert!(c.is_clean(), "{:?}", c.problems);
    drop(store);
    let store = Store::open(&state_dir, config(false)).unwrap();
    assert_eq!(store.write_behind_recovery().unsynced, 0);
}

#[test]
fn closing_the_store_flushes() {
    let tmp = Tmp::new();
    let (state_dir, src, target) = dirs(&tmp);
    let store = Store::open(&state_dir, config(true)).unwrap();
    add(&store, &src, &target, &sp(1, "a"), 1, &[]);
    assert_eq!(unsynced(&store), 1);
    drop(store);
    let store = Store::open(&state_dir, config(true)).unwrap();
    assert_eq!(store.write_behind_recovery().unsynced, 0);
    // A durable commit flushes first, too.
    add(&store, &src, &target, &sp(2, "b"), 2, &[]);
    assert_eq!(unsynced(&store), 1);
    store.flush_write_behind().unwrap();
    assert_eq!(unsynced(&store), 0);
}

/// A crash before the flush: on open, every unsynced path is checked; a
/// damaged or missing tree is written again from the CAS, intact ones stay.
#[test]
fn open_after_a_crash_repairs_unsynced_trees() {
    let tmp = Tmp::new();
    let (state_dir, src, target) = dirs(&tmp);
    let store = Store::open(&state_dir, config(true)).unwrap();
    let a = sp(1, "a");
    let b = sp(2, "b");
    let c = sp(3, "c");
    add(&store, &src, &target, &a, 1, &[]);
    add(&store, &src, &target, &b, 2, &[&a]);
    add(&store, &src, &target, &c, 3, &[]);
    store.abandon_write_behind();
    drop(store);
    // What a power loss can do to unsynced trees: one gone, one truncated.
    let ta = target.join(a.base_name());
    make_tree_writable(&ta).unwrap();
    fs::remove_dir_all(&ta).unwrap();
    let tc = target.join(c.base_name());
    make_tree_writable(&tc).unwrap();
    let mut perm = fs::metadata(tc.join("f")).unwrap().permissions();
    std::os::unix::fs::PermissionsExt::set_mode(&mut perm, 0o644);
    fs::set_permissions(tc.join("f"), perm).unwrap();
    fs::OpenOptions::new()
        .write(true)
        .open(tc.join("f"))
        .unwrap()
        .set_len(10)
        .unwrap();

    let store = Store::open(&state_dir, config(true)).unwrap();
    let r = store.write_behind_recovery().clone();
    assert_eq!(r.unsynced, 3);
    assert_eq!(r.verified, 1, "{r:?}");
    assert!(r.invalidated.is_empty(), "{r:?}");
    // `a`, `c`, and `b` with `a` (it refers to it).
    assert_eq!(r.rematerialised.len(), 3, "{r:?}");
    for p in [&a, &b, &c] {
        assert_eq!(state(&store, p), Some(PathState::Materialised));
    }
    assert_eq!(unsynced(&store), 0);
    let check = check_invariants(&store, Some(&target)).unwrap();
    assert!(check.is_clean(), "{:?}", check.problems);
}

/// A crash that loses an unsynced add's pack bytes: the path becomes
/// invalid, and so does a valid path referring to it, whose own content
/// was durable.
#[test]
fn lost_content_invalidates_the_path_and_its_referrers() {
    let tmp = Tmp::new();
    let (state_dir, src, target) = dirs(&tmp);
    let store = Store::open(&state_dir, config(true)).unwrap();
    // `x` is added and flushed: its objects are durable. `b` has the same
    // content (deduplicated: nothing new in the packs) and refers to `a`,
    // whose content is new and unsynced.
    let x = sp(9, "x");
    add(&store, &src, &target, &x, 7, &[]);
    store.flush_write_behind().unwrap();
    let (pack, synced) = store.objects().synced_extent().unwrap();
    let a = sp(1, "a");
    let b = sp(2, "b");
    add(&store, &src, &target, &a, 1, &[]);
    add(&store, &src, &target, &b, 7, &[&a]);
    store.abandon_write_behind();
    drop(store);
    // The pack loses everything after its durable extent.
    let (id, path) = list_packs(&state_dir.join("cas/packs"))
        .unwrap()
        .into_iter()
        .find(|(id, _)| *id == pack)
        .unwrap();
    assert_eq!(id, pack);
    fs::OpenOptions::new()
        .write(true)
        .open(&path)
        .unwrap()
        .set_len(synced)
        .unwrap();

    let store = Store::open(&state_dir, config(true)).unwrap();
    assert!(store.recovery_on_open().paths_reset.contains(&a));
    let r = store.write_behind_recovery().clone();
    assert_eq!(r.invalidated, vec![b.clone()], "{r:?}");
    assert_eq!(state(&store, &a), Some(PathState::CasOnly));
    assert_eq!(state(&store, &b), Some(PathState::CasOnly));
    assert_eq!(state(&store, &x), Some(PathState::Materialised));
    let check = check_invariants(&store, Some(&target)).unwrap();
    assert!(check.is_clean(), "{:?}", check.problems);
}

/// A durable commit flushes the deferred adds it may refer to first.
#[test]
fn durable_materialise_flushes_deferred_adds_first() {
    let tmp = Tmp::new();
    let (state_dir, src, target) = dirs(&tmp);
    let store = Store::open(&state_dir, config(true)).unwrap();
    let a = sp(1, "a");
    add(&store, &src, &target, &a, 1, &[]);
    assert_eq!(unsynced(&store), 1);
    // A durable `materialise` (here of nothing) flushes before it commits.
    store.materialise(&[], &target).unwrap();
    assert_eq!(unsynced(&store), 0);
}

/// Concern 240 (seen once in `powerloss.rs`'s loop): a crash leaves `x`
/// unsynced; the next process's open-time check verifies it from the page
/// cache and deletes its row. Then `y`, with the same content (no new pack
/// bytes: its objects are `x`'s), and `z`, referring to `y`, are added and
/// flushed. The flush syncs only the new process's own pack, so unless the
/// open-time check synced the dead process's packs, a power loss could
/// still cut `x`'s (and so `y`'s) objects, with no row left to invalidate
/// `z`: "materialised z refers to invalid y".
#[test]
fn open_after_a_crash_syncs_the_dead_process_packs() {
    let tmp = Tmp::new();
    let (state_dir, src, target) = dirs(&tmp);
    let log = tmp.path().join("sync-log");
    let cfg = || config(true).with_sync_log(&log);
    let x = sp(1, "x");
    let y = sp(2, "y");
    let z = sp(3, "z");
    let store = Store::open(&state_dir, cfg()).unwrap();
    add(&store, &src, &target, &x, 1, &[]);
    store.abandon_write_behind();
    drop(store);

    let store = Store::open(&state_dir, cfg()).unwrap();
    assert_eq!(store.write_behind_recovery().verified, 1);
    add(&store, &src, &target, &y, 1, &[]);
    add(&store, &src, &target, &z, 2, &[&y]);
    store.flush_write_behind().unwrap();
    assert_eq!(unsynced(&store), 0);
    // A later durable commit makes their (relaxed) registrations durable.
    store.db().checkpoint().unwrap();
    drop(store);

    // A power loss now: every pack loses everything not known synced.
    let r = ekabuild_store::powerloss::simulate_power_loss(&state_dir, &log, &mut || 0).unwrap();
    assert!(r.packs.iter().all(|t| t.lost() == 0), "{r:?}");
    let store = Store::open(&state_dir, cfg()).unwrap();
    assert!(
        store.recovery_on_open().paths_reset.is_empty(),
        "{:?}",
        store.recovery_on_open()
    );
    for p in [&x, &y, &z] {
        assert_eq!(state(&store, p), Some(PathState::Materialised), "{p}");
    }
    let check = check_invariants(&store, Some(&target)).unwrap();
    assert!(check.is_clean(), "{:?}", check.problems);
}

/// Concern 240's second half: objects lost from a pack with no
/// `unsynced_paths` row left (storage that loses synced data): the path
/// `recovery` resets takes its valid referrers with it.
#[test]
fn referrers_of_reset_paths_are_invalidated_without_unsynced_rows() {
    let tmp = Tmp::new();
    let (state_dir, src, target) = dirs(&tmp);
    // `a`, then (another process, so another pack) `b`, referring to it;
    // both flushed, no `unsynced_paths` row left.
    let a = sp(1, "a");
    let b = sp(2, "b");
    let store = Store::open(&state_dir, config(true)).unwrap();
    add(&store, &src, &target, &a, 1, &[]);
    drop(store);
    let packs = list_packs(&state_dir.join("cas/packs")).unwrap();
    assert_eq!(packs.len(), 1);
    let (_, path) = packs[0].clone();
    let store = Store::open(&state_dir, config(true)).unwrap();
    add(&store, &src, &target, &b, 2, &[&a]);
    assert_eq!(list_packs(&state_dir.join("cas/packs")).unwrap().len(), 2);
    drop(store);
    // The pack holding `a` loses its records anyway.
    fs::OpenOptions::new()
        .write(true)
        .open(&path)
        .unwrap()
        .set_len(ekacas::pack::PACK_HEADER_LEN)
        .unwrap();

    let store = Store::open(&state_dir, config(true)).unwrap();
    assert_eq!(store.recovery_on_open().paths_reset, vec![a.clone()]);
    let r = store.write_behind_recovery().clone();
    assert_eq!(r.unsynced, 0, "{r:?}");
    assert_eq!(r.invalidated, vec![b.clone()], "{r:?}");
    assert_eq!(state(&store, &b), Some(PathState::CasOnly));
    let check = check_invariants(&store, Some(&target)).unwrap();
    assert!(check.is_clean(), "{:?}", check.problems);
}
