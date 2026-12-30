//! Property-based fuzzing of the NAR parser (Decision 13,
//! `research/conformance-testing.md` §2.5), beyond the single-byte
//! corruptions of `structure.rs`: several mutations at once, including
//! "interesting" values written over length words, inserted and deleted
//! bytes, and splices of the NAR into itself.
//!
//! The parser must never panic and never allocate from a declared length
//! (file contents are streamed; names, targets and tags are capped), and
//! anything it accepts must be canonical: [`copy_nar`] re-serialises it to
//! exactly the bytes it consumed, which are a prefix of the input. Reading
//! the events by hand, with partial content reads, sees the same prefix.
//!
//! Cases default to a small count; set `PROPTEST_CASES` for a longer run
//! (under `ulimit -v` to catch large allocations).

#![allow(clippy::unwrap_used)]
use std::io::{Cursor, Read};

use ekabuild_nar::{Event, NarHasher, NarReader, copy_nar};
use proptest::prelude::*;
use proptest::sample::Index;

mod common;
use common::{to_nar, tree};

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

const INTERESTING: &[u64] = &[
    0,
    1,
    7,
    8,
    9,
    13,
    31,
    32,
    33,
    255,
    256,
    4095,
    4096,
    0xffff_ffff,
    1 << 40,
    i64::MAX as u64,
    u64::MAX - 7,
    u64::MAX,
];

#[derive(Debug, Clone)]
enum Mutation {
    Xor(Index, u8),
    Insert(Index, Vec<u8>),
    Remove(Index, usize),
    /// A `u64` over the 8-byte word at the index (NAR tokens are aligned).
    Word(Index, u64),
    /// Copy an aligned run of words elsewhere (duplicates whole tokens).
    Splice(Index, Index, usize),
}

fn mutation() -> impl Strategy<Value = Mutation> {
    prop_oneof![
        2 => (any::<Index>(), 1u8..).prop_map(|(i, b)| Mutation::Xor(i, b)),
        1 => (any::<Index>(), prop::collection::vec(any::<u8>(), 1..24))
            .prop_map(|(i, b)| Mutation::Insert(i, b)),
        1 => (any::<Index>(), 1usize..48).prop_map(|(i, n)| Mutation::Remove(i, n)),
        3 => (any::<Index>(), prop::sample::select(INTERESTING))
            .prop_map(|(i, v)| Mutation::Word(i, v)),
        2 => (any::<Index>(), any::<Index>(), 1usize..12)
            .prop_map(|(a, b, n)| Mutation::Splice(a, b, n)),
    ]
}

fn mutate(seed: &[u8], ms: &[Mutation]) -> Vec<u8> {
    let mut v = seed.to_vec();
    for m in ms {
        let len = v.len();
        if len < 8 {
            break;
        }
        match m {
            Mutation::Xor(i, b) => v[i.index(len)] ^= b,
            Mutation::Insert(i, b) => {
                let at = i.index(len + 1);
                v.splice(at..at, b.iter().copied());
            }
            Mutation::Remove(i, n) => {
                let at = i.index(len);
                v.drain(at..(at + n).min(len));
            }
            Mutation::Word(i, val) => {
                let at = i.index(len / 8) * 8;
                v[at..at + 8].copy_from_slice(&val.to_le_bytes());
            }
            Mutation::Splice(a, b, n) => {
                let words = len / 8;
                let (from, to) = (a.index(words), b.index(words));
                let n = (*n).min(words - from);
                let src = v[from * 8..(from + n) * 8].to_vec();
                v.splice(to * 8..to * 8, src);
            }
        }
    }
    v
}

/// Walks the events, reading `partial` bytes of each file's contents (the
/// rest is skipped by the parser). Returns the bytes consumed.
fn walk(data: &[u8], partial: usize) -> Option<u64> {
    let mut r = NarReader::new(Cursor::new(data));
    let mut buf = vec![0u8; partial];
    loop {
        match r.next_event() {
            Ok(Some(Event::File { size, .. })) => {
                let mut c = r.contents();
                assert_eq!(c.remaining(), size);
                let want = partial.min(usize::try_from(size).unwrap_or(usize::MAX));
                if c.read_exact(&mut buf[..want]).is_err() {
                    return None;
                }
            }
            Ok(Some(Event::Entry { name })) => {
                assert!(!name.is_empty() && name.len() <= 255);
                assert!(!name.contains(&b'/') && !name.contains(&0));
                assert!(name != b"." && name != b"..");
            }
            Ok(Some(Event::Symlink { target })) => {
                assert!(!target.is_empty() && target.len() <= 4095 && !target.contains(&0));
            }
            Ok(Some(_)) => {}
            Ok(None) => return Some(r.into_inner().position()),
            Err(_) => return None,
        }
    }
}

fn check(data: &[u8], partial: usize) -> Result<(), TestCaseError> {
    let copied = copy_nar(data, Vec::new());
    let walked = walk(data, partial);
    match copied {
        Ok(out) => {
            prop_assert_eq!(&out[..], &data[..out.len()]);
            prop_assert_eq!(walked, Some(out.len() as u64));
            let mut h = NarReader::new(NarHasher::new(data));
            while h.next_event().unwrap().is_some() {}
            prop_assert_eq!(h.into_inner().size(), out.len() as u64);
        }
        Err(_) => prop_assert_eq!(walked, None),
    }
    Ok(())
}

const KINDS: &[&[u8]] = &[b"regular", b"directory", b"symlink"];

proptest! {
    #![proptest_config(config(256))]

    #[test]
    fn mutated_nars(
        t in tree(),
        ms in prop::collection::vec(mutation(), 1..4),
        partial in 0usize..40,
    ) {
        check(&mutate(&to_nar(&t), &ms), partial)?;
    }

    /// A valid NAR prefix (magic and a root type) followed by garbage.
    #[test]
    fn garbage_after_header(
        kind in prop::sample::select(KINDS),
        tail in prop::collection::vec(any::<u8>(), 0..256),
    ) {
        let mut v = Vec::new();
        for tok in [&b"nix-archive-1"[..], b"(", b"type", kind] {
            v.extend_from_slice(&(tok.len() as u64).to_le_bytes());
            v.extend_from_slice(tok);
            v.resize(v.len().div_ceil(8) * 8, 0);
        }
        v.extend_from_slice(&tail);
        check(&v, 3)?;
    }

    #[test]
    fn arbitrary_bytes(b in prop::collection::vec(any::<u8>(), 0..512)) {
        check(&b, 5)?;
    }
}
