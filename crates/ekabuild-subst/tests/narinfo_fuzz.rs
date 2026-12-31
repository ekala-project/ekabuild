//! Property-based fuzzing of `.narinfo` parsing (Decision 13,
//! `research/conformance-testing.md` §2.5): narinfos come from binary
//! caches, untrusted until their signatures are checked.
//!
//! The parser is upstream's lenient one (unknown fields kept aside, any
//! hash encoding, `Compression:` defaulting to bzip2, ...), so a narinfo
//! has many spellings. The properties: arbitrary and mutated text never
//! panics; generated narinfos round-trip through
//! [`NarInfo::to_string`]; and whatever parses is a fixed point of
//! print-then-parse (minus the unknown fields, which are never printed),
//! with printing stable after one round.
//!
//! Cases default to a small count; set `PROPTEST_CASES` for a longer run.

#![allow(clippy::unwrap_used)]

use ekabuild_core::{ContentAddress, ContentAddressMethod, Hash, HashAlgo, Signature, StoreDir};
use ekabuild_core::{StorePath, nix32};
use ekabuild_subst::NarInfo;
use ekabuild_subst::compression::Compression;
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

fn store_path() -> impl Strategy<Value = StorePath> {
    (any::<[u8; 20]>(), "[a-zA-Z0-9+_?=-][a-zA-Z0-9.+_?=-]{0,15}").prop_map(|(h, n)| {
        StorePath::from_base_name(&format!("{}-{n}", nix32::encode(&h))).unwrap()
    })
}

fn hash() -> impl Strategy<Value = Hash> {
    (
        prop::sample::select(
            &[
                HashAlgo::Sha256,
                HashAlgo::Sha1,
                HashAlgo::Sha512,
                HashAlgo::Md5,
            ][..],
        ),
        any::<u64>(),
    )
        .prop_map(|(a, seed)| Hash::compute(a, &seed.to_le_bytes()))
}

fn sig() -> impl Strategy<Value = Signature> {
    ("[a-z][a-z.-]{0,10}-[0-9]", any::<[u8; 32]>()).prop_map(|(name, seed)| {
        let s = ekacas::SecretKey::from_seed(&name, &seed).sign(b"fingerprint");
        Signature::parse(&s.to_string()).unwrap()
    })
}

fn ca() -> impl Strategy<Value = ContentAddress> {
    (
        prop::sample::select(
            &[
                ContentAddressMethod::Flat,
                ContentAddressMethod::NixArchive,
                ContentAddressMethod::Text,
            ][..],
        ),
        any::<u64>(),
    )
        .prop_map(|(method, seed)| ContentAddress {
            method,
            hash: Hash::compute(HashAlgo::Sha256, &seed.to_le_bytes()),
        })
}

fn narinfo() -> impl Strategy<Value = NarInfo> {
    (
        store_path(),
        "[a-zA-Z0-9/._:-]{1,40}",
        prop::sample::select(&Compression::ALL[..]),
        prop::option::of(hash()),
        any::<u64>(),
        hash(),
        1..u64::MAX,
        prop::collection::btree_set(store_path(), 0..4),
        prop::option::of(store_path()),
        prop::collection::btree_set(sig(), 0..3),
        prop::option::of(ca()),
    )
        .prop_map(
            |(
                path,
                url,
                compression,
                file_hash,
                file_size,
                nar_hash,
                nar_size,
                references,
                deriver,
                sigs,
                ca,
            )| NarInfo {
                path,
                url,
                compression,
                file_hash,
                file_size,
                nar_hash,
                nar_size,
                references,
                deriver,
                sigs,
                ca,
                provenance: None,
                extra: Vec::new(),
            },
        )
}

/// Lines and fragments that steer mutations towards the grammar.
const TOKENS: &[&str] = &[
    "\n",
    ":",
    ": ",
    " ",
    "StorePath: ",
    "URL: ",
    "Compression: ",
    "FileHash: ",
    "FileSize: ",
    "NarHash: ",
    "NarSize: ",
    "References: ",
    "Deriver: unknown-deriver\n",
    "Sig: ",
    "CA: ",
    "CA: fixed:r:sha256:",
    "sha256:",
    "sha256-",
    "18446744073709551616",
    "-1",
    "+1",
    "0",
    "\u{e9}",
    "/nix/store/",
];

#[derive(Debug, Clone)]
enum Mutation {
    Set(Index, u8),
    Insert(Index, Index),
    Remove(Index, usize),
    Splice(Index, Index, usize),
    Truncate(Index),
}

fn mutation() -> impl Strategy<Value = Mutation> {
    prop_oneof![
        2 => (any::<Index>(), any::<u8>()).prop_map(|(i, b)| Mutation::Set(i, b)),
        3 => (any::<Index>(), any::<Index>()).prop_map(|(i, t)| Mutation::Insert(i, t)),
        2 => (any::<Index>(), 1usize..24).prop_map(|(i, n)| Mutation::Remove(i, n)),
        2 => (any::<Index>(), any::<Index>(), 1usize..80)
            .prop_map(|(a, b, n)| Mutation::Splice(a, b, n)),
        1 => any::<Index>().prop_map(Mutation::Truncate),
    ]
}

fn mutate(seed: &str, ms: &[Mutation]) -> String {
    let mut v = seed.as_bytes().to_vec();
    for m in ms {
        let len = v.len();
        if len == 0 {
            break;
        }
        match m {
            Mutation::Set(i, b) => v[i.index(len)] = *b,
            Mutation::Insert(i, t) => {
                let at = i.index(len + 1);
                let tok = TOKENS[t.index(TOKENS.len())];
                v.splice(at..at, tok.bytes());
            }
            Mutation::Remove(i, n) => {
                let at = i.index(len);
                v.drain(at..(at + n).min(len));
            }
            Mutation::Splice(a, b, n) => {
                let (from, to) = (a.index(len), b.index(len + 1));
                let n = (*n).min(len - from);
                let src = v[from..from + n].to_vec();
                v.splice(to..to, src);
            }
            Mutation::Truncate(i) => v.truncate(i.index(len)),
        }
    }
    String::from_utf8_lossy(&v).into_owned()
}

fn check(s: &str) -> Result<(), TestCaseError> {
    let dir = StoreDir::default();
    if let Ok(mut n) = NarInfo::parse(&dir, s, "fuzz.narinfo") {
        let _ = n.to_path_info();
        n.extra.clear();
        let printed = n.to_string(&dir);
        let again = NarInfo::parse(&dir, &printed, "printed.narinfo");
        prop_assert_eq!(again.as_ref().ok(), Some(&n), "printed:\n{}", printed);
        prop_assert_eq!(again.unwrap().to_string(&dir), printed);
    }
    Ok(())
}

proptest! {
    #![proptest_config(config(256))]

    #[test]
    fn round_trip(n in narinfo()) {
        let dir = StoreDir::default();
        let s = n.to_string(&dir);
        prop_assert_eq!(NarInfo::parse(&dir, &s, "x.narinfo").unwrap(), n);
    }

    #[test]
    fn mutated(n in narinfo(), ms in prop::collection::vec(mutation(), 1..5)) {
        check(&mutate(&n.to_string(&StoreDir::default()), &ms))?;
    }

    #[test]
    fn arbitrary_text(s in "(\\PC|\n){0,300}") {
        check(&s)?;
    }

    #[test]
    fn arbitrary_lines(lines in prop::collection::vec(
        (prop::sample::select(TOKENS), "[ -~]{0,60}"), 0..12,
    )) {
        let s: String = lines.iter().map(|(k, v)| format!("{k}{v}\n")).collect();
        check(&s)?;
    }
}
