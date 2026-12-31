//! CAS object reclamation: random ingest/delete/compact sequences keep
//! every registered path's NAR byte-identical; the retention policy;
//! compaction concurrent with reads and ingests.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::BTreeMap;
use std::io::Write as _;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;

use ekabuild_core::{Hash, HashAlgo, StorePath, UnkeyedValidPathInfo, nix32};
use ekabuild_db::Durability;
use ekabuild_nar::NarWriter;
use ekabuild_store::check::check_invariants;
use ekabuild_store::objects::list_packs;
use ekabuild_store::{AddNar, AddOutcome, CompactOptions, NarDigest, Store, StoreConfig};
use proptest::prelude::*;
use sha2::Digest as _;

fn sp(n: u64) -> StorePath {
    let mut h = [0u8; 20];
    h[..8].copy_from_slice(&n.to_be_bytes());
    h[19] = 0x44;
    StorePath::from_base_name(&format!("{}-c{n}", nix32::encode(&h))).unwrap()
}

fn pseudo(len: usize, seed: u64) -> Vec<u8> {
    let mut out = vec![0u8; len];
    let mut h = blake3::Hasher::new();
    h.update(&seed.to_le_bytes());
    h.finalize_xof().fill(&mut out);
    out
}

fn file<W: std::io::Write>(w: &mut NarWriter<W>, name: &str, data: &[u8]) {
    w.entry(name.as_bytes()).unwrap();
    w.file(false, data.len() as u64).unwrap();
    w.write_all(data).unwrap();
}

/// The NAR of variant `v` of generation `g`: content shared by every path,
/// by a generation, an edited large file (CDC shares most chunks) and
/// unique files.
fn nar(v: u64, g: u64) -> Vec<u8> {
    let mut big = pseudo(300_000, 7);
    let at = (v as usize * 997) % big.len();
    big[at] ^= 0xff;
    let mut w = NarWriter::new(Vec::new()).unwrap();
    w.directory().unwrap();
    file(&mut w, "big", &big);
    file(&mut w, "common", &pseudo(20_000, 1));
    file(&mut w, "gen", &pseudo(150_000, 100 + g));
    w.entry(b"lib").unwrap();
    w.directory().unwrap();
    file(&mut w, "own", &pseudo(3000 + v as usize, 1000 + v));
    w.entry(b"sub").unwrap();
    w.directory().unwrap();
    file(&mut w, "own2", &pseudo(500 + v as usize, 5000 + v));
    w.end_directory().unwrap();
    w.end_directory().unwrap();
    w.entry(b"link").unwrap();
    w.symlink(b"big").unwrap();
    w.end_directory().unwrap();
    w.finish().unwrap()
}

fn digest_of(nar: &[u8]) -> NarDigest {
    NarDigest {
        hash: Hash::from_digest(HashAlgo::Sha256, &sha2::Sha256::digest(nar)).unwrap(),
        size: nar.len() as u64,
    }
}

fn config() -> StoreConfig {
    StoreConfig::isolated()
        .with_pack_target_size(256 << 10)
        .with_ingest_threads(0)
}

fn add(store: &Store, p: &StorePath, nar: &[u8]) -> AddOutcome {
    store
        .add_nar(
            nar,
            &AddNar {
                path: p.clone(),
                expected: Some(digest_of(nar)),
                info: Some(UnkeyedValidPathInfo::new(UnkeyedValidPathInfo::dummy_hash())),
            },
        )
        .unwrap()
}

fn delete(store: &Store, p: &StorePath) {
    store
        .db()
        .delete_paths(vec![p.clone()], Durability::Relaxed)
        .unwrap();
}

/// Every registered path renders byte-identical to its NAR, and the
/// invariants hold.
fn assert_renders(store: &Store, nars: &BTreeMap<StorePath, Vec<u8>>) {
    for (p, nar) in nars {
        let out = store.write_nar(p, Vec::new()).unwrap();
        assert!(out == *nar, "{p} renders differently");
    }
    let c = check_invariants(store, None).unwrap();
    assert!(c.is_clean(), "{:?}", c.problems);
    assert_eq!(c.paths_rendered, nars.len());
}

fn pack_bytes(store: &Store) -> u64 {
    list_packs(store.objects().packs_dir())
        .unwrap()
        .iter()
        .map(|(_, p)| std::fs::metadata(p).unwrap().len())
        .sum()
}

fn packs_on_disk(store: &Store) -> std::collections::BTreeSet<u32> {
    list_packs(store.objects().packs_dir())
        .unwrap()
        .into_iter()
        .map(|(id, _)| id)
        .collect()
}

fn packs_with_rows(store: &Store) -> std::collections::BTreeSet<u32> {
    store
        .indexed_objects()
        .unwrap()
        .iter()
        .map(|e| e.location.pack)
        .collect()
}

fn no_retention() -> CompactOptions {
    CompactOptions::default()
        .with_retention_period(Duration::ZERO)
        .with_min_dead_percent(1)
}

#[derive(Debug, Clone)]
enum Op {
    Add(u64, u64),
    Delete(usize),
    Compact { retain: bool, pct: u8 },
}

fn op() -> impl Strategy<Value = Op> {
    prop_oneof![
        4 => (0u64..12, 0u64..3).prop_map(|(v, g)| Op::Add(v, g)),
        3 => any::<usize>().prop_map(Op::Delete),
        2 => (any::<bool>(), 1u8..=100).prop_map(|(retain, pct)| Op::Compact { retain, pct }),
    ]
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(16))]

    /// Random ingest/delete/compact sequences: every registered path keeps
    /// rendering its exact NAR, and a final full compaction leaves no dead
    /// pack bytes.
    #[test]
    fn prop_compaction_preserves_live_paths(ops in proptest::collection::vec(op(), 1..28)) {
        let tmp = ekabuild_store::testutil::TestDir::new().unwrap();
        let store = Store::open(tmp.path().join("state"), config()).unwrap();
        let mut live: BTreeMap<StorePath, Vec<u8>> = BTreeMap::new();
        for op in ops {
            match op {
                Op::Add(v, g) => {
                    let p = sp(v * 10 + g);
                    let n = nar(v, g);
                    add(&store, &p, &n);
                    live.insert(p, n);
                }
                Op::Delete(i) => {
                    if !live.is_empty() {
                        let p = live.keys().nth(i % live.len()).unwrap().clone();
                        delete(&store, &p);
                        live.remove(&p);
                    }
                }
                Op::Compact { retain, pct } => {
                    let opts = CompactOptions::default().with_min_dead_percent(pct);
                    let opts = if retain {
                        opts
                    } else {
                        opts.with_retention_period(Duration::ZERO)
                    };
                    let r = store.compact_objects(&opts).unwrap();
                    prop_assert!(r.skipped.is_none());
                    assert_renders(&store, &live);
                }
            }
        }
        store.compact_objects(&no_retention()).unwrap();
        assert_renders(&store, &live);
        // A fixpoint: the next run finds nothing to do, no pack is left
        // without rows, and what is dead stays below the 1% threshold.
        let again = store.compact_objects(&no_retention()).unwrap();
        prop_assert_eq!(again.objects_dropped, 0);
        prop_assert!(again.packs_compacted.is_empty(), "{:?}", again);
        prop_assert!(again.dead_bytes_left * 100 < again.pack_bytes.max(1), "{:?}", again);
        prop_assert_eq!(packs_with_rows(&store), packs_on_disk(&store));
        if live.is_empty() {
            prop_assert_eq!(store.indexed_objects().unwrap().len(), 0);
            prop_assert_eq!(pack_bytes(&store), 0);
        }
        drop(store);
        // And it all survives a reopen.
        let store = Store::open(tmp.path().join("state"), config()).unwrap();
        prop_assert!(!store.recovery_on_open().repaired());
        assert_renders(&store, &live);
    }
}

/// Retention: a deleted path's objects survive compaction inside the
/// window, so re-adding it writes nothing; they go once the window has
/// passed, or when the byte budget is exhausted.
#[test]
fn retention_policy() {
    let tmp = ekabuild_store::testutil::TestDir::new().unwrap();
    let store = Store::open(tmp.path().join("state"), config()).unwrap();
    let mut live = BTreeMap::new();
    for v in 0..6 {
        let p = sp(v);
        let n = nar(v, v % 2);
        add(&store, &p, &n);
        live.insert(p, n);
    }
    let objects_before = store.indexed_objects().unwrap().len();
    // Delete half.
    for v in [0, 2, 4] {
        delete(&store, &sp(v));
        live.remove(&sp(v));
    }
    let journal = store.dead_roots().unwrap();
    assert_eq!(journal.len(), 3, "{journal:?}");

    // Inside the window: everything is retained, nothing dropped.
    let r = store
        .compact_objects(&CompactOptions::default().with_min_dead_percent(1))
        .unwrap();
    assert_eq!(r.retained_roots, 3, "{r:?}");
    assert!(r.retained_objects > 0, "{r:?}");
    assert_eq!(r.objects_dropped, 0, "{r:?}");
    assert_eq!(store.indexed_objects().unwrap().len(), objects_before);
    assert_renders(&store, &live);

    // Re-adding a retained path writes no new objects.
    match add(&store, &sp(0), &nar(0, 0)) {
        AddOutcome::Added { new_objects, .. } => assert_eq!(new_objects, 0),
        o => panic!("{o:?}"),
    }
    live.insert(sp(0), nar(0, 0));
    delete(&store, &sp(0));
    live.remove(&sp(0));

    // A budget of one byte keeps only the newest deletion's objects
    // (each root is retained whole once started).
    let now = journal[0].2;
    let r = store
        .compact_objects(
            &CompactOptions::default()
                .with_min_dead_percent(1)
                .with_retention_max_bytes(1)
                .with_now(now),
        )
        .unwrap();
    assert_eq!(r.retained_roots, 1, "{r:?}");
    assert_eq!(r.roots_over_budget, 2, "{r:?}");
    assert!(r.objects_dropped > 0, "{r:?}");
    assert_renders(&store, &live);
    // The newest deletion (sp(0)) is still cheap to re-add.
    let n0 = nar(0, 0);
    match add(&store, &sp(0), &n0) {
        AddOutcome::Added { new_objects, .. } => assert_eq!(new_objects, 0),
        o => panic!("{o:?}"),
    }
    delete(&store, &sp(0));

    // Fifteen days later the window has passed: everything dead goes and
    // the journal is pruned.
    let later = now + 15 * 24 * 3600;
    let r = store
        .compact_objects(
            &CompactOptions::default()
                .with_min_dead_percent(1)
                .with_now(later),
        )
        .unwrap();
    assert_eq!(r.retained_roots, 0, "{r:?}");
    assert_eq!(r.roots_expired, 3, "{r:?}");
    assert!(store.dead_roots().unwrap().is_empty());
    assert_eq!(r.live_objects, r.objects - r.objects_dropped, "{r:?}");
    assert_renders(&store, &live);
    let r = store.compact_objects(&no_retention()).unwrap();
    assert_eq!(r.objects_dropped, 0, "{r:?}");
    match add(&store, &sp(0), &n0) {
        AddOutcome::Added { new_objects, .. } => assert!(new_objects > 0),
        o => panic!("{o:?}"),
    }
}

/// A dry run reports without changing anything; the dead-percent threshold
/// leaves mostly-live packs alone.
#[test]
fn dry_run_and_threshold() {
    let tmp = ekabuild_store::testutil::TestDir::new().unwrap();
    let store = Store::open(tmp.path().join("state"), config()).unwrap();
    let mut live = BTreeMap::new();
    for v in 0..8 {
        let n = nar(v, 0);
        add(&store, &sp(v), &n);
        live.insert(sp(v), n);
    }
    delete(&store, &sp(7));
    live.remove(&sp(7));
    let before = pack_bytes(&store);
    let r = store
        .compact_objects(&no_retention().with_dry_run(true))
        .unwrap();
    assert!(r.reclaimed_bytes > 0, "{r:?}");
    assert_eq!(pack_bytes(&store), before);
    // The one deleted path's unique objects are a small fraction of
    // every pack: a 90% threshold rewrites nothing.
    let r = store
        .compact_objects(&no_retention().with_min_dead_percent(90))
        .unwrap();
    assert!(r.packs_compacted.is_empty(), "{r:?}");
    assert!(r.dead_bytes_left > 0, "{r:?}");
    assert_eq!(pack_bytes(&store), before);
    let r = store.compact_objects(&no_retention()).unwrap();
    assert!(r.reclaimed_bytes > 0 && r.objects_dropped > 0, "{r:?}");
    assert_eq!(pack_bytes(&store), before - r.reclaimed_bytes);
    assert_renders(&store, &live);
}

/// Compaction while other threads render live paths and ingest paths whose
/// content is dead (so ingest revives objects compaction wants to drop).
#[test]
fn concurrent_reads_and_ingests() {
    let tmp = ekabuild_store::testutil::TestDir::new().unwrap();
    let store = Arc::new(Store::open(tmp.path().join("state"), config()).unwrap());
    // Stable paths 0..8, read all the time.
    let mut stable = BTreeMap::new();
    for v in 0..8 {
        let n = nar(v, v % 3);
        add(&store, &sp(v), &n);
        stable.insert(sp(v), n);
    }
    let stop = Arc::new(AtomicBool::new(false));
    let renders = Arc::new(AtomicU64::new(0));
    let mut threads = Vec::new();
    for t in 0..3 {
        let (store, stop, renders, stable) = (
            Arc::clone(&store),
            Arc::clone(&stop),
            Arc::clone(&renders),
            stable.clone(),
        );
        threads.push(std::thread::spawn(move || {
            let mut i = t;
            while !stop.load(Ordering::Relaxed) {
                let (p, n) = stable.iter().nth(i % stable.len()).unwrap();
                let out = store.write_nar(p, Vec::new()).unwrap();
                assert!(out == *n, "{p} rendered differently during compaction");
                renders.fetch_add(1, Ordering::Relaxed);
                i += 1;
            }
        }));
    }
    // A churner: adds and deletes paths 100.. whose content overlaps the
    // deleted ones, so its dedup hits land on objects found dead.
    let churn = {
        let (store, stop) = (Arc::clone(&store), Arc::clone(&stop));
        std::thread::spawn(move || {
            let mut k = 0u64;
            let mut mine: BTreeMap<StorePath, Vec<u8>> = BTreeMap::new();
            while !stop.load(Ordering::Relaxed) {
                let v = 100 + k % 9;
                let p = sp(v);
                if let Some(n) = mine.remove(&p) {
                    assert!(store.write_nar(&p, Vec::new()).unwrap() == n);
                    delete(&store, &p);
                } else {
                    let n = nar(v % 12, k % 3);
                    add(&store, &p, &n);
                    mine.insert(p, n);
                }
                k += 1;
            }
            mine
        })
    };
    let mut rounds = 0;
    let mut retried = 0;
    let t0 = std::time::Instant::now();
    while rounds < 20 || t0.elapsed() < Duration::from_secs(2) {
        let r = store.compact_objects(&no_retention()).unwrap();
        assert!(r.skipped.is_none(), "{r:?}");
        retried += r.batches_retried;
        rounds += 1;
        if rounds > 400 {
            break;
        }
    }
    stop.store(true, Ordering::Relaxed);
    for t in threads {
        t.join().unwrap();
    }
    let mine = churn.join().unwrap();
    let mut all = stable;
    all.extend(mine);
    assert!(renders.load(Ordering::Relaxed) > 0);
    eprintln!("{rounds} compactions, {retried} batches retried");
    assert_renders(&store, &all);
    store.compact_objects(&no_retention()).unwrap();
    assert_renders(&store, &all);
}

/// An ingest that started before compaction holds its lease: compaction
/// waits for it (or is skipped on timeout), and never drops objects the
/// ingest deduplicated against.
#[test]
fn compaction_waits_for_older_ingests() {
    let tmp = ekabuild_store::testutil::TestDir::new().unwrap();
    let store = Store::open(tmp.path().join("state"), config()).unwrap();
    let n = nar(1, 1);
    add(&store, &sp(1), &n);
    delete(&store, &sp(1));
    // Ingest the same content (every object deduplicated against the dead
    // ones), but do not register it yet.
    let ingested = store.ingest_nar(&n[..], None).unwrap();
    let r = store
        .compact_objects(&no_retention().with_lease_timeout(Duration::from_millis(50)))
        .unwrap();
    assert!(r.skipped.is_some(), "{r:?}");
    let objects = store.indexed_objects().unwrap().len();
    assert!(objects > 0);
    store
        .register_ingested(
            ingested,
            &ekabuild_store::Registration::new(
                sp(1),
                Some(UnkeyedValidPathInfo::new(UnkeyedValidPathInfo::dummy_hash())),
            ),
        )
        .unwrap();
    let r = store.compact_objects(&no_retention()).unwrap();
    assert!(r.skipped.is_none());
    assert_eq!(r.objects_dropped, 0, "{r:?}");
    assert_renders(&store, &BTreeMap::from([(sp(1), n)]));
}

/// A cancelled run stops before the mark, or between batches with what it
/// did so far committed; the store stays consistent and the next run
/// finishes the job.
#[test]
fn cancellation() {
    let tmp = ekabuild_store::testutil::TestDir::new().unwrap();
    let store = Store::open(tmp.path().join("state"), config()).unwrap();
    let mut live = BTreeMap::new();
    for v in 0..12 {
        let n = nar(v, v);
        add(&store, &sp(v), &n);
        live.insert(sp(v), n);
    }
    for v in 0..10 {
        delete(&store, &sp(v));
        live.remove(&sp(v));
    }
    assert_eq!(store.pack_bytes().unwrap(), pack_bytes(&store));
    let before = pack_bytes(&store);

    let flag = Arc::new(AtomicBool::new(true));
    let r = store
        .compact_objects(&no_retention().with_cancel(flag.clone()))
        .unwrap();
    assert!(r.cancelled && r.skipped.is_some(), "{r:?}");
    assert_eq!(pack_bytes(&store), before);

    // Cancel once the first batch has committed.
    flag.store(false, Ordering::SeqCst);
    let f = flag.clone();
    let hook: ekabuild_store::compact::CompactHook = Arc::new(move |s| {
        if s == ekabuild_store::CompactStep::Committed {
            f.store(true, Ordering::SeqCst);
        }
    });
    let r = store
        .compact_objects(&no_retention().with_cancel(flag).with_progress(hook))
        .unwrap();
    assert!(r.cancelled && r.skipped.is_none(), "{r:?}");
    assert!(r.reclaimed_bytes > 0 && r.dead_bytes_left > 0, "{r:?}");
    assert!(r.summary().contains("(cancelled)"), "{}", r.summary());
    assert_renders(&store, &live);

    let r = store.compact_objects(&no_retention()).unwrap();
    assert!(!r.cancelled && r.reclaimed_bytes > 0, "{r:?}");
    assert_renders(&store, &live);

    // The outcome record, readable without the store's lock.
    let state = tmp.path().join("state");
    assert_eq!(ekabuild_store::read_last_compaction(&state).unwrap(), None);
    store.record_last_compaction(&r.summary()).unwrap();
    let (t, line) = ekabuild_store::read_last_compaction(&state)
        .unwrap()
        .unwrap();
    assert!(t > 0);
    assert_eq!(line, r.summary());
}

/// Concern 80: pending objects of an abandoned ingest (a dropped
/// `IngestedNar`, e.g. after a failed narHash check) keep their pack
/// unsealed until they expire; then compaction reclaims it. Objects a
/// running ingest wrote or found are never expired, however old.
#[test]
fn abandoned_pending_objects_expire() {
    let tmp = ekabuild_store::testutil::TestDir::new().unwrap();
    let store = Store::open(tmp.path().join("state"), config()).unwrap();
    let objects = store.objects();
    // Abandoned: ingested, never registered.
    let abandoned = store.ingest_nar(&nar(1, 1)[..], None).unwrap();
    drop(abandoned);
    let pending = objects.pending_len();
    assert!(pending > 0);
    // Too recent for a one-hour expiry: kept, and its packs stay unsealed.
    let r = store
        .compact_objects(&no_retention().with_pending_expiry(Some(Duration::from_secs(3600))))
        .unwrap();
    assert_eq!(r.pending_expired, 0);
    assert_eq!(objects.pending_len(), pending);
    assert!(r.packs_compacted.is_empty(), "{r:?}");
    let bytes = pack_bytes(&store);
    assert!(bytes > 0);

    // A running ingest protects what it wrote, and what it found pending.
    let running = store.ingest_nar(&nar(2, 1)[..], None).unwrap();
    let own = objects.pending_len() - pending;
    assert!(own > 0);
    std::thread::sleep(Duration::from_millis(5));
    // Expired now: only the abandoned objects the running ingest did not
    // share (`nar(2, 1)` deduplicates against most of `nar(1, 1)`).
    let r = store
        .compact_objects(
            &no_retention()
                .with_pending_expiry(Some(Duration::ZERO))
                .with_lease_timeout(Duration::from_millis(20)),
        )
        .unwrap();
    // Skipped (an older ingest runs), but the expiry happened.
    assert!(r.skipped.is_some(), "{r:?}");
    assert!(r.pending_expired > 0, "{r:?}");
    assert!(
        objects.pending_len() >= own,
        "a running ingest's objects expired"
    );
    store
        .register_ingested(
            running,
            &ekabuild_store::Registration::new(
                sp(2),
                Some(UnkeyedValidPathInfo::new(UnkeyedValidPathInfo::dummy_hash())),
            ),
        )
        .unwrap();
    assert_renders(&store, &BTreeMap::from([(sp(2), nar(2, 1))]));

    // Everything else of the abandoned ingest expires; its pack bytes are
    // reclaimed and the registered path still renders.
    let r = store
        .compact_objects(&no_retention().with_pending_expiry(Some(Duration::ZERO)))
        .unwrap();
    assert_eq!(objects.pending_len(), 0, "{r:?}");
    assert!(!r.packs_compacted.is_empty(), "{r:?}");
    assert!(r.reclaimed_bytes > 0, "{r:?}");
    assert_renders(&store, &BTreeMap::from([(sp(2), nar(2, 1))]));

    // A later ingest of the expired content just writes it again.
    add(&store, &sp(1), &nar(1, 1));
    assert_renders(
        &store,
        &BTreeMap::from([(sp(1), nar(1, 1)), (sp(2), nar(2, 1))]),
    );
}

/// `watch_blobs` (served delta packs, concern 199): blobs of live paths
/// and of retained roots are alive, those of collected paths dead.
#[test]
fn watched_blobs_report_liveness() {
    use ekacas::BlobDigest;
    let tmp = ekabuild_store::testutil::TestDir::new().unwrap();
    let store = Store::open(tmp.path().join("state"), config()).unwrap();
    add(&store, &sp(1), &nar(1, 0));
    add(&store, &sp(2), &nar(2, 0));
    delete(&store, &sp(2));
    let own1 = BlobDigest::of(&pseudo(3001, 1001));
    let own2 = BlobDigest::of(&pseudo(3002, 1002));
    // Chunked (a blob index row), live through sp(1).
    let mut big = pseudo(300_000, 7);
    big[997] ^= 0xff;
    let big1 = BlobDigest::of(&big);
    let absent = BlobDigest::of(b"never stored");
    let watch = vec![own1, own2, big1, absent];
    // sp(2) is retained: only the absent blob is dead.
    let r = store
        .compact_objects(&CompactOptions::default().with_watch_blobs(watch.clone()))
        .unwrap();
    assert_eq!(r.watched_dead, vec![absent], "{r:?}");
    // Without retention sp(2)'s own blob is dead too: in a dry run, the run
    // that drops it, and every run after.
    for dry in [true, false, false] {
        let r = store
            .compact_objects(
                &no_retention()
                    .with_dry_run(dry)
                    .with_watch_blobs(watch.clone()),
            )
            .unwrap();
        assert_eq!(r.watched_dead, vec![own2, absent], "{r:?}");
    }
}
