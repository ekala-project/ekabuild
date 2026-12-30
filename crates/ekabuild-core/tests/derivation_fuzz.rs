//! Property-based fuzzing of the ATerm derivation parser (Decision 13,
//! `research/conformance-testing.md` §2.5), beyond the single-byte changes
//! of `derivation_props.rs`: several mutations at once (inserted and
//! deleted bytes, splices of the text into itself, ATerm punctuation and
//! escapes), over seeds written here and, when present, upstream's `.drv`
//! test files read at test time from `$EKABUILD_NIX_SRC` (never copied).
//!
//! The parser must never panic (or recurse without bound), and whatever it
//! accepts prints back to exactly the input (each value has one spelling),
//! except for fixed outputs, whose base-16 hash also parses in upper case
//! as upstream; for those, printing and parsing again is a fixed point.
//!
//! Cases default to a small count; set `PROPTEST_CASES` for a longer run.

#![allow(clippy::unwrap_used)]

use std::path::PathBuf;
use std::sync::OnceLock;

use ekabuild_core::derivation::{Derivation, DerivationOutput, ExperimentalFeatures, InputNode};
use ekabuild_core::{ContentAddressMethod, Hash, HashAlgo, HashFormat, StoreDir};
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

const H: &str = "g1w7hy3qg1w7hy3qg1w7hy3qg1w7hy3q";

/// Seeds written for this test (not upstream data): input-addressed,
/// fixed, floating, deferred and impure outputs, input derivations,
/// escapes in strings, and a dynamic-derivations ATerm.
fn own_seeds() -> Vec<Vec<u8>> {
    vec![
        format!(
            "Derive([(\"dev\",\"/nix/store/{H}-foo-dev\",\"\",\"\"),(\"out\",\"/nix/store/{H}-foo\",\"\",\"\")],\
             [(\"/nix/store/{H}-dep.drv\",[\"lib\",\"out\"])],[\"/nix/store/{H}-src\"],\
             \"x86_64-linux\",\"/bin/sh\",[\"-c\",\"echo \\\"hi\\\"\\n\\t\\\\done\"],\
             [(\"dev\",\"/nix/store/{H}-foo-dev\"),(\"out\",\"/nix/store/{H}-foo\"),(\"x\",\"a\\rb\")])"
        )
        .into_bytes(),
        fixed_seed(),
        format!(
            "Derive([(\"out\",\"\",\"r:sha256\",\"\")],[(\"/nix/store/{H}-a.drv\",[\"out\"])],[],\
             \"x86_64-linux\",\"/bin/sh\",[],[(\"__json\",\"{{\\\"a\\\":[1,{{\\\"b\\\":null}}]}}\")])"
        )
        .into_bytes(),
        format!(
            "Derive([(\"out\",\"\",\"\",\"\")],[],[\"/nix/store/{H}-s\"],\"x\",\"b\",[\"\"],[(\"out\",\"\")])"
        )
        .into_bytes(),
        b"Derive([(\"out\",\"\",\"r:sha256\",\"impure\")],[],[],\"x\",\"b\",[],[])".to_vec(),
        format!(
            "DrvWithVersion(\"xp-dyn-drv\",[(\"out\",\"\",\"\",\"\")],\
             [(\"/nix/store/{H}-d.drv\",([\"out\"],[(\"x\",[\"y\"]),(\"z\",([],[(\"w\",[\"v\"])]))]))],\
             [],\"x\",\"b\",[],[])"
        )
        .into_bytes(),
    ]
}

/// A fixed-output (`builtin:fetchurl`) derivation, its path computed.
fn fixed_seed() -> Vec<u8> {
    let hash = Hash::compute(HashAlgo::Sha256, b"fixed");
    let dir = StoreDir::default();
    let path = dir
        .make_fixed_output_path(
            "foo",
            ContentAddressMethod::NixArchive,
            &hash,
            &Default::default(),
            false,
        )
        .unwrap();
    format!(
        "Derive([(\"out\",\"{}\",\"r:sha256\",\"{}\")],\
         [],[],\"builtin\",\"builtin:fetchurl\",[],[(\"url\",\"http://example.org/\")])",
        dir.display(&path),
        hash.to_string_as(HashFormat::Base16, false)
    )
    .into_bytes()
}

fn upstream_seeds() -> Vec<Vec<u8>> {
    let Some(root) = std::env::var_os("EKABUILD_NIX_SRC") else {
        return Vec::new();
    };
    let dir = PathBuf::from(root).join("src/libstore-tests/data/derivation");
    let mut out = Vec::new();
    let mut stack = vec![dir];
    while let Some(d) = stack.pop() {
        let Ok(rd) = std::fs::read_dir(&d) else {
            continue;
        };
        for e in rd.flatten() {
            let p = e.path();
            if p.is_dir() {
                stack.push(p);
            } else if p.extension().is_some_and(|x| x == "drv")
                && let Ok(b) = std::fs::read(&p)
            {
                out.push(b);
            }
        }
    }
    out.sort();
    out
}

fn seeds() -> &'static [Vec<u8>] {
    static SEEDS: OnceLock<Vec<Vec<u8>>> = OnceLock::new();
    SEEDS.get_or_init(|| {
        let mut v = own_seeds();
        v.extend(upstream_seeds());
        v
    })
}

/// Fragments that steer mutations towards the grammar.
const TOKENS: &[&[u8]] = &[
    b"(",
    b")",
    b"[",
    b"]",
    b",",
    b"\"",
    b"\\",
    b"\\\"",
    b"\\n",
    b"\\x",
    b"([],[",
    b"[(\"",
    b"\",\"",
    b"/nix/store/",
    b"r:",
    b"text:",
    b"git:",
    b"sha256",
    b"impure:sha1",
    b"\0",
    b"\xff",
    b"Derive(",
    b"DrvWithVersion(\"xp-dyn-drv\",",
];

#[derive(Debug, Clone)]
enum Mutation {
    Set(Index, u8),
    Insert(Index, Index),
    Remove(Index, usize),
    /// Copy a range of the text to another place (nesting, duplicates).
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

fn mutate(seed: &[u8], ms: &[Mutation]) -> Vec<u8> {
    let mut v = seed.to_vec();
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
                v.splice(at..at, tok.iter().copied());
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
    v
}

fn check(b: &[u8]) -> Result<(), TestCaseError> {
    let dir = StoreDir::default();
    for windows in [false, true] {
        let Ok(drv) = ekabuild_core::derivation::aterm::parse(
            &dir,
            b,
            "foo",
            ExperimentalFeatures::ALL,
            windows,
        ) else {
            continue;
        };
        let printed = ekabuild_core::derivation::aterm::unparse(&drv, &dir, windows).unwrap();
        // The derived values used on untrusted derivations do not panic.
        let _ = drv.store_path(&dir);
        let _ = ekabuild_core::derivation::json::to_json(&drv);
        if drv.inputs.drvs.values().any(escaped_dynamic_name) {
            // Upstream quirk, matched: a dynamic output name is parsed
            // with escapes but printed verbatim (concern 276).
            continue;
        }
        let fixed = drv
            .outputs
            .values()
            .any(|o| matches!(o, DerivationOutput::CaFixed { .. }));
        if !fixed {
            prop_assert_eq!(&printed[..], b);
        }
        let again = ekabuild_core::derivation::aterm::parse(
            &dir,
            &printed,
            "foo",
            ExperimentalFeatures::ALL,
            windows,
        )
        .unwrap();
        prop_assert_eq!(&again, &drv);
    }
    Ok(())
}

/// Whether a dynamic output name (a key of an input's nested output map)
/// holds a character that the ATerm string syntax escapes.
fn escaped_dynamic_name(node: &InputNode) -> bool {
    node.dynamic_outputs.iter().any(|(name, child)| {
        name.bytes()
            .any(|b| matches!(b, b'"' | b'\\' | b'\n' | b'\r' | b'\t'))
            || escaped_dynamic_name(child)
    })
}

proptest! {
    #![proptest_config(config(256))]

    #[test]
    fn mutated_aterms(i in any::<Index>(), ms in prop::collection::vec(mutation(), 1..5)) {
        let s = seeds();
        check(&mutate(&s[i.index(s.len())], &ms))?;
    }

    #[test]
    fn arbitrary_after_keyword(
        v in any::<bool>(),
        tail in prop::collection::vec(any::<u8>(), 0..200),
    ) {
        let mut b = if v {
            b"DrvWithVersion(\"xp-dyn-drv\",".to_vec()
        } else {
            b"Derive(".to_vec()
        };
        b.extend_from_slice(&tail);
        check(&b)?;
    }

    #[test]
    fn arbitrary_bytes(b in prop::collection::vec(any::<u8>(), 0..256)) {
        check(&b)?;
    }
}

/// Deep nesting of the dynamic-derivations input map is refused, not
/// recursed into without bound.
#[test]
fn deep_nesting_is_refused() {
    let mut node = "[\"o\"]".to_owned();
    for _ in 0..10_000 {
        node = format!("([],[(\"x\",{node})])");
    }
    let s = format!(
        "DrvWithVersion(\"xp-dyn-drv\",[],[(\"/nix/store/{H}-d.drv\",{node})],[],\"x\",\"b\",[],[])"
    );
    let dir = StoreDir::default();
    assert!(Derivation::parse_aterm(&dir, s.as_bytes(), "foo", ExperimentalFeatures::ALL).is_err());
}

/// Found by `mutated_aterms`: upstream parses a dynamic output name (the
/// key of a nested `inputDrvs` output map) with `parseString`, escapes
/// and all, but prints it with `printUnquotedString`
/// (`nix:src/libstore/derivation/aterm.cc`, `parseDerivedPathMapNode`
/// and `unparseDerivedPathMapNode`). Matched, since the printed ATerm
/// fixes the `.drv` path; the printed text then no longer parses.
#[test]
fn escaped_dynamic_output_name_is_printed_verbatim() {
    let s = format!(
        "DrvWithVersion(\"xp-dyn-drv\",[],[(\"/nix/store/{H}-d.drv\",([],[(\"g\\\"o\",[\"x\"])]))],\
         [],\"x\",\"b\",[],[])"
    );
    let dir = StoreDir::default();
    let drv =
        Derivation::parse_aterm(&dir, s.as_bytes(), "foo", ExperimentalFeatures::ALL).unwrap();
    let node = drv.inputs.drvs.values().next().unwrap();
    assert!(node.dynamic_outputs.contains_key("g\"o"));
    let printed = String::from_utf8(drv.to_aterm(&dir).unwrap()).unwrap();
    assert_eq!(printed, s.replace("g\\\"o", "g\"o"));
    assert!(
        Derivation::parse_aterm(&dir, printed.as_bytes(), "foo", ExperimentalFeatures::ALL)
            .is_err()
    );
}

#[test]
fn own_seeds_parse() {
    let dir = StoreDir::default();
    for s in own_seeds() {
        let drv = Derivation::parse_aterm(&dir, &s, "foo", ExperimentalFeatures::ALL)
            .unwrap_or_else(|e| panic!("{}: {e}", String::from_utf8_lossy(&s)));
        let fixed = drv
            .outputs
            .values()
            .any(|o| matches!(o, DerivationOutput::CaFixed { .. }));
        if !fixed {
            assert_eq!(drv.to_aterm(&dir).unwrap(), s);
        }
    }
}
