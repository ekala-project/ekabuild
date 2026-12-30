//! Property-based fuzzing of NAR restore (Decision 13,
//! `research/conformance-testing.md` §2.5): [`restore_nar`] unpacks
//! untrusted NARs (substitutes, `AddToStoreNar`, `AddMultipleToStore`).
//!
//! Valid NARs of generated trees, mutated (flips, "interesting" length
//! words, inserts, deletes, token splices), are restored as entry `x` of a
//! fresh directory. Restore must never panic and must agree with the
//! parser ([`copy_nar`]): it succeeds exactly when the NAR parses, and then
//! the restored tree dumps back to the bytes consumed, and nothing but `x`
//! was created next to it (no entry escapes through `..`, `/` or a symlink).
//!
//! Cases default to a small count; set `PROPTEST_CASES` for a longer run.

#![allow(clippy::unwrap_used)]

use std::collections::BTreeMap;
use std::fs::File;
use std::io::Write;
use std::os::fd::AsFd;

use ekabuild_build::register::restore_nar;
use ekabuild_nar::{NarWriter, copy_nar, dump_path};
use proptest::prelude::*;
use proptest::sample::Index;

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
    let name = prop_oneof![
        prop::collection::vec(prop::sample::select(&b"ab.-"[..]), 1..4),
        prop::collection::vec(1u8..=255, 1..8),
    ]
    .prop_filter("valid name", |n| {
        n != b"." && n != b".." && !n.contains(&b'/')
    });
    let leaf = prop_oneof![
        (any::<bool>(), prop::collection::vec(any::<u8>(), 0..40))
            .prop_map(|(x, c)| Tree::File(x, c)),
        prop_oneof![
            Just(b"..".to_vec()),
            Just(b"/etc/passwd".to_vec()),
            Just(b"../../x".to_vec()),
            prop::collection::vec(1u8..=255, 1..16),
        ]
        .prop_map(Tree::Symlink),
    ];
    leaf.prop_recursive(4, 32, 5, move |inner| {
        prop::collection::btree_map(name.clone(), inner, 0..5).prop_map(Tree::Dir)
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

/// Names that would escape the parent if the parser let them through.
const EVIL_NAMES: &[&[u8]] = &[b"..", b".", b"a/b", b"/", b"", b"a\0b"];

#[derive(Debug, Clone)]
enum Mutation {
    Xor(Index, u8),
    Word(Index, u64),
    Remove(Index, usize),
    Insert(Index, Vec<u8>),
    /// Duplicate an aligned run of 8-byte words (whole tokens).
    Splice(Index, Index, usize),
    /// Replace the token at a word with a framed evil name.
    Name(Index, Index),
}

fn mutation() -> impl Strategy<Value = Mutation> {
    prop_oneof![
        2 => (any::<Index>(), 1u8..).prop_map(|(i, b)| Mutation::Xor(i, b)),
        2 => (any::<Index>(), prop::sample::select(&[0u64, 1, 2, 8, 255, 256, 4096, u64::MAX][..]))
            .prop_map(|(i, v)| Mutation::Word(i, v)),
        1 => (any::<Index>(), 1usize..32).prop_map(|(i, n)| Mutation::Remove(i, n)),
        1 => (any::<Index>(), prop::collection::vec(any::<u8>(), 1..16))
            .prop_map(|(i, b)| Mutation::Insert(i, b)),
        2 => (any::<Index>(), any::<Index>(), 1usize..12)
            .prop_map(|(a, b, n)| Mutation::Splice(a, b, n)),
        1 => (any::<Index>(), any::<Index>()).prop_map(|(i, n)| Mutation::Name(i, n)),
    ]
}

fn mutate(seed: &[u8], ms: &[Mutation]) -> Vec<u8> {
    let mut v = seed.to_vec();
    for m in ms {
        let len = v.len();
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
            Mutation::Insert(i, b) => {
                let at = i.index(len + 1);
                v.splice(at..at, b.iter().copied());
            }
            Mutation::Splice(a, b, n) => {
                let (from, to) = (a.index(words), b.index(words));
                let n = (*n).min(words - from);
                let src = v[from * 8..(from + n) * 8].to_vec();
                v.splice(to * 8..to * 8, src);
            }
            Mutation::Name(i, n) => {
                let name = EVIL_NAMES[n.index(EVIL_NAMES.len())];
                let mut tok = (name.len() as u64).to_le_bytes().to_vec();
                tok.extend_from_slice(name);
                tok.resize(tok.len().div_ceil(8).max(2) * 8, 0);
                let at = i.index(words) * 8;
                v.splice(at..(at + 16).min(len), tok);
            }
        }
    }
    v
}

fn check(data: &[u8]) -> Result<(), TestCaseError> {
    let tmp = tempfile::tempdir().unwrap();
    let parent = File::open(tmp.path()).unwrap();
    let restored = restore_nar(data, parent.as_fd(), b"x");
    let parsed = copy_nar(data, Vec::new());
    let entries: Vec<_> = std::fs::read_dir(tmp.path())
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect();
    prop_assert!(
        entries.is_empty() || entries == ["x"],
        "restore created {:?}",
        entries
    );
    match (restored, parsed) {
        (Ok(()), Ok(canonical)) => {
            prop_assert_eq!(&canonical[..], &data[..canonical.len()]);
            let dumped = dump_path(&tmp.path().join("x"), Vec::new()).unwrap();
            prop_assert_eq!(dumped, canonical);
        }
        (Err(_), Err(_)) => {}
        (r, p) => prop_assert!(false, "restore {:?} but parse {:?}", r.is_ok(), p.is_ok()),
    }
    Ok(())
}

proptest! {
    #![proptest_config(config(128))]

    #[test]
    fn restore_valid(t in tree()) {
        check(&to_nar(&t))?;
    }

    #[test]
    fn restore_mutated(t in tree(), ms in prop::collection::vec(mutation(), 1..4)) {
        check(&mutate(&to_nar(&t), &ms))?;
    }
}
