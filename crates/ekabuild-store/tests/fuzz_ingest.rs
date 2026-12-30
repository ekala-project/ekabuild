//! Property-based fuzzing of NAR ingestion into the CAS (Decision 13,
//! `research/conformance-testing.md` §2.5): [`Store::ingest_nar`] parses
//! untrusted NARs (substitutes, `AddToStoreNar`) into objects.
//!
//! Valid NARs of generated trees, mutated, must never panic the ingester;
//! it succeeds exactly when the parser accepts the NAR, and its narHash and
//! narSize are those of the bytes consumed. Nothing is registered (the
//! ingested result is dropped, a veto).
//!
//! Cases default to a small count; set `PROPTEST_CASES` for a longer run.

#![allow(clippy::unwrap_used)]

use std::collections::BTreeMap;
use std::io::Write;

use ekabuild_core::{Hash, HashAlgo};
use ekabuild_nar::{NarWriter, copy_nar};
use ekabuild_store::testutil::TestDir;
use ekabuild_store::{Store, StoreConfig};
use proptest::prelude::*;
use proptest::sample::Index;
use proptest::test_runner::TestRunner;
use sha2::Digest as _;

fn config(default: u32) -> ProptestConfig {
    let cases = std::env::var("PROPTEST_CASES")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(default);
    ProptestConfig {
        cases,
        failure_persistence: None,
        ..ProptestConfig::default()
    }
}

#[derive(Debug, Clone)]
enum Tree {
    File(bool, Vec<u8>),
    Symlink(Vec<u8>),
    Dir(BTreeMap<Vec<u8>, Tree>),
}

fn tree() -> impl Strategy<Value = Tree> {
    let name = prop::collection::vec(1u8..=255, 1..6).prop_filter("valid name", |n| {
        n != b"." && n != b".." && !n.contains(&b'/')
    });
    let leaf = prop_oneof![
        (any::<bool>(), prop::collection::vec(any::<u8>(), 0..64))
            .prop_map(|(x, c)| Tree::File(x, c)),
        // Above the chunking threshold, so blob indexes are built too.
        (any::<u8>(), 65_537usize..70_000).prop_map(|(b, n)| Tree::File(false, vec![b; n])),
        prop::collection::vec(1u8..=255, 1..16).prop_map(Tree::Symlink),
    ];
    leaf.prop_recursive(4, 24, 4, move |inner| {
        prop::collection::btree_map(name.clone(), inner, 0..4).prop_map(Tree::Dir)
    })
}

fn write<W: Write>(w: &mut NarWriter<W>, t: &Tree) {
    match t {
        Tree::File(x, c) => {
            w.file(*x, c.len() as u64).unwrap();
            w.write_all(c).unwrap();
        }
        Tree::Symlink(target) => w.symlink(target).unwrap(),
        Tree::Dir(entries) => {
            w.directory().unwrap();
            for (n, child) in entries {
                w.entry(n).unwrap();
                write(w, child);
            }
            w.end_directory().unwrap();
        }
    }
}

fn to_nar(t: &Tree) -> Vec<u8> {
    let mut w = NarWriter::new(Vec::new()).unwrap();
    write(&mut w, t);
    w.finish().unwrap()
}

#[derive(Debug, Clone)]
enum Mutation {
    Xor(Index, u8),
    Word(Index, u64),
    Remove(Index, usize),
    Splice(Index, Index, usize),
}

fn mutation() -> impl Strategy<Value = Mutation> {
    prop_oneof![
        2 => (any::<Index>(), 1u8..).prop_map(|(i, b)| Mutation::Xor(i, b)),
        2 => (any::<Index>(), prop::sample::select(&[0u64, 1, 8, 255, 65_536, 65_537, u64::MAX][..]))
            .prop_map(|(i, v)| Mutation::Word(i, v)),
        1 => (any::<Index>(), 1usize..32).prop_map(|(i, n)| Mutation::Remove(i, n)),
        1 => (any::<Index>(), any::<Index>(), 1usize..12)
            .prop_map(|(a, b, n)| Mutation::Splice(a, b, n)),
    ]
}

/// Mutations land in the first 4 KiB (the structure), not in the middle
/// of a large file's contents.
fn mutate(seed: &[u8], ms: &[Mutation]) -> Vec<u8> {
    let mut v = seed.to_vec();
    for m in ms {
        let len = v.len().min(4096);
        let words = len / 8;
        if words == 0 {
            break;
        }
        match m {
            Mutation::Xor(i, b) => v[i.index(len)] ^= b,
            Mutation::Word(i, val) => {
                let at = i.index(words) * 8;
                v[at..at + 8].copy_from_slice(&val.to_le_bytes());
            }
            Mutation::Remove(i, n) => {
                let at = i.index(len);
                v.drain(at..(at + n).min(len));
            }
            Mutation::Splice(a, b, n) => {
                let (from, to) = (a.index(words), b.index(words));
                let n = (*n).min(words - from);
                let src = v[from * 8..(from + n) * 8].to_vec();
                v.splice(to * 8..to * 8, src);
            }
        }
    }
    v
}

/// Runs the cases of `strategy` against one fresh store, deleted after.
fn run<S: Strategy>(
    default: u32,
    strategy: S,
    f: impl Fn(&Store, S::Value) -> Result<(), TestCaseError>,
) {
    let dir = TestDir::new().unwrap();
    let store = Store::open(
        dir.path().join("state"),
        StoreConfig::isolated().with_pack_target_size(1 << 20),
    )
    .unwrap();
    let mut runner = TestRunner::new(config(default));
    if let Err(e) = runner.run(&strategy, |v| f(&store, v)) {
        panic!("{e}");
    }
}

fn check(store: &Store, data: &[u8]) -> Result<(), TestCaseError> {
    let parsed = copy_nar(data, Vec::new());
    match (store.ingest_nar(data, None), parsed) {
        (Ok(ing), Ok(canonical)) => {
            prop_assert_eq!(&canonical[..], &data[..canonical.len()]);
            let want =
                Hash::from_digest(HashAlgo::Sha256, &sha2::Sha256::digest(&canonical)).unwrap();
            prop_assert_eq!(&ing.nar().hash, &want);
            prop_assert_eq!(ing.nar().size, canonical.len() as u64);
        }
        (Err(_), Err(_)) => {}
        (i, p) => prop_assert!(false, "ingest {:?} but parse {:?}", i.is_ok(), p.is_ok()),
    }
    Ok(())
}

#[test]
fn ingest_mutated() {
    run(
        64,
        (tree(), prop::collection::vec(mutation(), 0..4)),
        |store, (t, ms)| check(store, &mutate(&to_nar(&t), &ms)),
    );
}

#[test]
fn ingest_arbitrary() {
    run(
        64,
        prop::collection::vec(any::<u8>(), 0..256),
        |store, b| check(store, &b),
    );
}
