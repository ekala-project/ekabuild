//! Chunk samples (`ekabuild_store::samples`, M6c): the SQL triggers sample
//! exactly the chunks `Digest::is_sampled` picks; per-path samples; the
//! `±samples` journal follows ingest, deletion and compaction.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::{BTreeSet, HashSet};
use std::io::Write as _;
use std::time::Duration;

use ekabuild_core::{Hash, HashAlgo, StorePath, UnkeyedValidPathInfo, nix32};
use ekabuild_db::Durability;
use ekabuild_nar::NarWriter;
use ekabuild_store::objects::ObjectKind;
use ekabuild_store::{AddNar, CompactOptions, NarDigest, Store, StoreConfig};
use ekacas::{Digest, SAMPLE_DIVISOR};
use sha2::Digest as _;

fn sp(n: u64) -> StorePath {
    let mut h = [0u8; 20];
    h[..8].copy_from_slice(&n.to_be_bytes());
    h[19] = 0x55;
    StorePath::from_base_name(&format!("{}-s{n}", nix32::encode(&h))).unwrap()
}

/// Small files (one chunk each, under their BLAKE3) `seed*10000 + i`.
fn contents(seed: u64, n: u64) -> Vec<Vec<u8>> {
    (0..n)
        .map(|i| format!("file {seed} {i}\n").repeat(3).into_bytes())
        .collect()
}

fn nar(files: &[Vec<u8>]) -> Vec<u8> {
    let mut w = NarWriter::new(Vec::new()).unwrap();
    w.directory().unwrap();
    let mut names: Vec<String> = (0..files.len()).map(|i| format!("f{i:05}")).collect();
    names.sort();
    for (name, data) in names.iter().zip(files) {
        w.entry(name.as_bytes()).unwrap();
        w.file(false, data.len() as u64).unwrap();
        w.write_all(data).unwrap();
    }
    w.end_directory().unwrap();
    w.finish().unwrap()
}

fn add(store: &Store, p: &StorePath, files: &[Vec<u8>]) {
    let nar = nar(files);
    store
        .add_nar(
            &nar[..],
            &AddNar {
                path: p.clone(),
                expected: Some(NarDigest {
                    hash: Hash::from_digest(HashAlgo::Sha256, &sha2::Sha256::digest(&nar)).unwrap(),
                    size: nar.len() as u64,
                }),
                info: Some(UnkeyedValidPathInfo::new(UnkeyedValidPathInfo::dummy_hash())),
            },
        )
        .unwrap();
}

fn sampled_of(files: &[Vec<u8>]) -> BTreeSet<Digest> {
    files
        .iter()
        .map(|f| Digest::of(f))
        .filter(|d| d.is_sampled(SAMPLE_DIVISOR))
        .collect()
}

#[test]
fn samples_follow_ingest_and_deletion() {
    let dir = ekabuild_store::testutil::TestDir::new().unwrap();
    let store = Store::open(
        dir.path(),
        StoreConfig::isolated()
            .with_pack_target_size(256 << 10)
            .with_ingest_threads(0),
    )
    .unwrap();
    let (a, b) = (sp(1), sp(2));
    // `a` and `b` share their first 1000 files.
    let fa = contents(1, 4000);
    let mut fb = fa[..1000].to_vec();
    fb.extend(contents(2, 3000));
    let start = store.samples_since(None).unwrap();
    assert!(start.full && start.added.is_empty());

    add(&store, &a, &fa);
    // The SQL rule is `Digest::is_sampled` with k = 64: the triggers kept
    // exactly the sampled chunk rows.
    let all = store.indexed_objects().unwrap();
    let want: HashSet<Digest> = all
        .iter()
        .filter(|e| e.kind == ObjectKind::Chunk && e.digest.is_sampled(SAMPLE_DIVISOR))
        .map(|e| e.digest)
        .collect();
    assert!(want.len() > 30, "{}", want.len());
    assert_eq!(store.sampled_digests().unwrap(), want);
    let sa = sampled_of(&fa);
    assert_eq!(want.iter().copied().collect::<BTreeSet<_>>(), sa);

    // A delta: `b`'s new samples only.
    let d = store.samples_since(Some(start.seq)).unwrap();
    assert!(!d.full);
    assert_eq!(d.added.len(), sa.len());
    let after_a = d.seq;
    add(&store, &b, &fb);
    let sb = sampled_of(&fb);
    let d = store.samples_since(Some(after_a)).unwrap();
    assert!(!d.full && d.removed.is_empty());
    let added: BTreeSet<Digest> = d.added.iter().map(|s| s.digest).collect();
    assert_eq!(added, sb.difference(&sa).copied().collect());
    assert!(d.added.iter().all(|s| s.stored_len > 0));

    // Per-path samples: computed on first demand, then kept.
    for _ in 0..2 {
        let ps = store.path_samples(&[a.clone(), b.clone(), sp(9)]).unwrap();
        assert_eq!(ps.len(), 2, "unregistered paths are left out");
        let got = |i: usize| ps[i].1.iter().map(|s| s.digest).collect::<BTreeSet<_>>();
        assert_eq!(ps[0].0, a);
        assert_eq!(got(0), sa);
        assert_eq!(got(1), sb);
    }

    // Delete `a` and compact without retention: its own chunks go, the
    // shared ones stay, and the journal says so.
    let before = store.sample_position().unwrap();
    store
        .db()
        .delete_paths(vec![a.clone()], Durability::Relaxed)
        .unwrap();
    assert!(
        store
            .path_samples(std::slice::from_ref(&a))
            .unwrap()
            .is_empty()
    );
    store
        .compact_objects(
            &CompactOptions::default()
                .with_retention_period(Duration::ZERO)
                .with_min_dead_percent(1),
        )
        .unwrap();
    let d = store.samples_since(Some(before)).unwrap();
    let removed: BTreeSet<Digest> = d.removed.iter().copied().collect();
    assert_eq!(removed, sa.difference(&sb).copied().collect());
    assert_eq!(
        store.sampled_digests().unwrap(),
        sb.iter().copied().collect::<HashSet<_>>()
    );
    // `b`'s samples are intact.
    let ps = store.path_samples(std::slice::from_ref(&b)).unwrap();
    assert_eq!(ps[0].1.len(), sb.len());

    // Behind the floor or ahead of the journal: a snapshot.
    store.trim_samples(before).unwrap();
    assert!(store.samples_since(Some(before - 1)).unwrap().full);
    assert!(!store.samples_since(Some(before)).unwrap().full);
    let full = store.samples_since(Some(u64::MAX)).unwrap();
    assert!(full.full);
    assert_eq!(full.added.len(), sb.len());
}
