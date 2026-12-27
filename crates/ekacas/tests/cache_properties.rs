//! Fuzz-style property tests of the cache v1 decoders (proptest; no
//! cargo-fuzz): round trips, and for arbitrary or mutated input, that the
//! decoders never panic and that **whatever decodes re-encodes to the same
//! bytes** (canonicality).

// Test-only file: helpers outside `#[test]` fns may unwrap too.
#![allow(clippy::unwrap_used)]

use std::collections::BTreeSet;
use std::sync::Arc;

use ekacas::blob::BlobChunk;
use ekacas::chunking::{CHUNK_MAX, CHUNK_THRESHOLD};
use ekacas::fingerprint::{cas_root, parse_cas_root};
use ekacas::manifest::MAX_STRING_LEN;
use ekacas::pack::{ObjectKind, PackRecords, encode_record, parse_record_raw, prepare_record};
use ekacas::{
    BaseContent, BlobDigest, BlobIndex, ChunkDigest, Digest, Directory, Layout, Listing, Location,
    ManifestError, ManifestV2, Name, Node, PathManifest, SecretKey, Signature, Statement,
    SymlinkTarget, Tree,
};
use proptest::prelude::*;

const HASHES: [&str; 4] = [
    "n5wkd9frr45pa74if5gpz9j7mifg27fh",
    "g1w7hy3qg1w7hy3qg1w7hy3qg1w7hy3q",
    "0c3x8gy6dj9wxb6bmdv5l8xak91vbmbr",
    "1b9p07z77phvv2hf6gm9f28syp2ar6ab",
];

fn digest() -> impl Strategy<Value = Digest> {
    any::<[u8; 32]>().prop_map(Digest::from_bytes)
}

/// A synthetic, valid blob index of `size > CHUNK_THRESHOLD` bytes.
fn index_of(size: u64, seed: u8) -> BlobIndex {
    let mut chunks = Vec::new();
    let mut left = size;
    let mut i = 0u8;
    while left > 0 {
        let len = left.min(u64::from(CHUNK_MAX)) as u32;
        chunks.push(BlobChunk {
            digest: ChunkDigest::from_bytes([seed ^ i; 32]),
            len,
        });
        left -= u64::from(len);
        i = i.wrapping_add(1);
    }
    BlobIndex::new(chunks).unwrap()
}

/// A file node: small or chunked (with its index).
fn file() -> impl Strategy<Value = (Node, Option<(BlobDigest, BlobIndex)>)> {
    (
        any::<u8>(),
        prop_oneof![0u64..100, (CHUNK_THRESHOLD + 1)..(CHUNK_THRESHOLD * 3)],
        any::<bool>(),
    )
        .prop_map(|(seed, size, executable)| {
            // Few distinct seeds, so the same blob recurs in a tree.
            let digest = BlobDigest::from_bytes([seed % 4; 32]);
            // The same digest must always have the same size.
            let size = if size > CHUNK_THRESHOLD {
                CHUNK_THRESHOLD + 1 + u64::from(seed % 4) * 1000
            } else {
                u64::from(seed % 4)
            };
            let digest = if size > CHUNK_THRESHOLD {
                BlobDigest::from_bytes([0x80 | (seed % 4); 32])
            } else {
                digest
            };
            let idx = (size > CHUNK_THRESHOLD).then(|| (digest, index_of(size, seed % 4)));
            (
                Node::File {
                    digest,
                    size,
                    executable,
                },
                idx,
            )
        })
}

/// A tree: its root node, every directory, every blob index.
#[derive(Debug, Clone)]
struct GenTree {
    root: Node,
    dirs: Vec<Directory>,
    blobs: Vec<(BlobDigest, BlobIndex)>,
}

fn leaf() -> impl Strategy<Value = GenTree> {
    prop_oneof![
        file().prop_map(|(root, idx)| GenTree {
            root,
            dirs: vec![],
            blobs: idx.into_iter().collect(),
        }),
        proptest::collection::vec(1u8..=255, 1..8).prop_map(|t| GenTree {
            root: Node::Symlink {
                target: SymlinkTarget::new(t).unwrap(),
            },
            dirs: vec![],
            blobs: vec![],
        }),
    ]
}

fn tree() -> impl Strategy<Value = GenTree> {
    leaf().prop_recursive(3, 24, 4, |inner| {
        proptest::collection::vec(
            (prop::sample::select(&["a", "b", "c", "dd", "é"][..]), inner),
            0..4,
        )
        .prop_map(|entries| {
            let mut dir = Directory::new();
            let mut dirs = Vec::new();
            let mut blobs = Vec::new();
            for (name, t) in entries {
                if dir.get(name.as_bytes()).is_some() {
                    continue;
                }
                dir.insert(Name::new(name.as_bytes()).unwrap(), t.root)
                    .unwrap();
                dirs.extend(t.dirs);
                blobs.extend(t.blobs);
            }
            let root = dir.as_node();
            dirs.push(dir);
            GenTree { root, dirs, blobs }
        })
    })
}

fn sig() -> impl Strategy<Value = Signature> {
    (
        prop::sample::select(&["k1", "cache.example.org-1", "z"][..]),
        proptest::collection::vec(any::<u8>(), 1..70),
    )
        .prop_map(|(k, sig)| Signature {
            key_name: k.into(),
            sig,
        })
}

fn layout() -> impl Strategy<Value = Layout> {
    let loc = (
        1u8..=3,
        digest(),
        prop::sample::select(&["cas/v1/p/a.ekbp", "cas/v1/p/b.ekbp", "x"][..]),
        16u64..1 << 40,
        78u32..100_000,
    );
    let delta = (digest(), digest(), 16u64..1000, 46u32..1000);
    (
        proptest::collection::vec(loc, 0..6),
        proptest::collection::vec(delta, 0..3),
    )
        .prop_map(|(locs, deltas)| {
            let mut l = Layout::new();
            for (k, d, url, offset, record_len) in locs {
                l.insert(
                    ObjectKind::from_u8(k).unwrap(),
                    d,
                    Location {
                        pack: Arc::from(url),
                        offset,
                        record_len,
                    },
                )
                .unwrap();
            }
            for (t, b, offset, record_len) in deltas {
                if t != b {
                    l.insert_delta(
                        BlobDigest::new(t),
                        BlobDigest::new(b),
                        Location {
                            pack: Arc::from("cas/v1/p/d.ekbp"),
                            offset,
                            record_len,
                        },
                    )
                    .unwrap();
                }
            }
            l
        })
}

fn manifest() -> impl Strategy<Value = PathManifest> {
    (
        tree(),
        any::<[u8; 32]>(),
        0u64..1000,
        proptest::collection::btree_set(0usize..4, 0..4),
        any::<bool>(),
        proptest::option::of("[a-z:0-9]{1,20}"),
        proptest::collection::btree_set(sig(), 0..3),
        proptest::collection::btree_set(sig(), 0..3),
        layout(),
    )
        .prop_map(
            |(t, nar_hash, extra, refs, deriver, ca, sigs, cas_sigs, layout)| {
                let path = |i: usize| format!("/nix/store/{}-p{i}", HASHES[i]);
                let tree = Tree::new(&t.root, t.dirs, t.blobs).unwrap();
                let files = tree.file_bytes(&t.root).unwrap();
                PathManifest {
                    statement: Statement {
                        store_path: path(0),
                        nar_hash,
                        nar_size: files + 1 + extra,
                        references: refs.into_iter().map(path).collect(),
                        deriver: deriver.then(|| format!("/nix/store/{}-x.drv", HASHES[3])),
                        ca,
                        root: t.root,
                    },
                    sigs,
                    cas_sigs,
                    tree,
                    layout,
                }
            },
        )
}

#[derive(Debug, Clone)]
enum Mutation {
    Flip(usize, u8),
    Insert(usize, u8),
    Delete(usize),
    Truncate(usize),
    SetU32(usize, u32),
}

fn mutations() -> impl Strategy<Value = Vec<Mutation>> {
    proptest::collection::vec(
        prop_oneof![
            (any::<usize>(), 1u8..=255).prop_map(|(i, b)| Mutation::Flip(i, b)),
            (any::<usize>(), any::<u8>()).prop_map(|(i, b)| Mutation::Insert(i, b)),
            any::<usize>().prop_map(Mutation::Delete),
            any::<usize>().prop_map(Mutation::Truncate),
            (
                any::<usize>(),
                prop_oneof![Just(0u32), Just(1), Just(u32::MAX), any::<u32>()]
            )
                .prop_map(|(i, v)| Mutation::SetU32(i, v)),
        ],
        1..4,
    )
}

fn mutate(mut b: Vec<u8>, ms: &[Mutation]) -> Vec<u8> {
    for m in ms {
        if b.is_empty() {
            break;
        }
        let n = b.len();
        match *m {
            Mutation::Flip(i, x) => b[i % n] ^= x,
            Mutation::Insert(i, x) => b.insert(i % (n + 1), x),
            Mutation::Delete(i) => {
                b.remove(i % n);
            }
            Mutation::Truncate(i) => b.truncate(i % n),
            Mutation::SetU32(i, v) => {
                if n >= 4 {
                    let i = i % (n - 3);
                    b[i..i + 4].copy_from_slice(&v.to_le_bytes());
                }
            }
        }
    }
    b
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    #[test]
    fn manifest_round_trip(m in manifest()) {
        let content = m.encode_content().unwrap();
        let back = PathManifest::decode_content(&content).unwrap();
        prop_assert_eq!(&back, &m);
        prop_assert_eq!(back.encode_content().unwrap(), content);
        let file = m.encode().unwrap();
        prop_assert_eq!(PathManifest::decode(&file).unwrap(), m);
    }

    /// `ekm.v2` (M7c): complete and based forms round-trip; the complete
    /// one converts back to the same tree; mutations are canonical or
    /// rejected.
    #[test]
    fn manifest_v2_round_trip_and_mutations(
        m in manifest(),
        base in manifest(),
        ms in mutations(),
    ) {
        let full = ManifestV2::full(&m).unwrap();
        let c = full.encode_content().unwrap();
        prop_assert_eq!(&ManifestV2::decode_content(&c).unwrap(), &full);
        let back = full.clone().into_manifest().unwrap();
        prop_assert_eq!(&back.tree, &m.tree);
        prop_assert_eq!(&back.statement, &m.statement);
        let bp = format!("/nix/store/{}-base", HASHES[1]);
        let bc = BaseContent::of(&base.tree, &base.statement.root);
        let based = ManifestV2::based(&m, &bp, &bc).unwrap();
        let c2 = based.encode_content().unwrap();
        prop_assert_eq!(&ManifestV2::decode_content(&c2).unwrap(), &based);
        prop_assert!(based.directories.len() <= m.tree.directories().len());
        prop_assert!(based.clone().into_manifest().unwrap().tree.is_partial());
        for content in [c, c2] {
            let bad = mutate(content, &ms);
            if let Ok(d) = ManifestV2::decode_content(&bad) {
                prop_assert_eq!(d.encode_content().unwrap(), bad);
            }
        }
    }

    /// Mutated manifests never panic, and anything that still decodes is
    /// canonical: it re-encodes to exactly the mutated bytes.
    #[test]
    fn manifest_mutations_are_canonical_or_rejected(m in manifest(), ms in mutations()) {
        let content = m.encode_content().unwrap();
        let bad = mutate(content, &ms);
        if let Ok(d) = PathManifest::decode_content(&bad) {
            prop_assert_eq!(d.encode_content().unwrap(), bad);
        }
    }

    #[test]
    fn manifest_arbitrary_bytes(mut b in proptest::collection::vec(any::<u8>(), 0..512)) {
        let _ = PathManifest::decode(&b);
        // With a valid magic, the parser gets further.
        b.splice(0..b.len().min(8), *b"EKM1\0\0\0\0");
        if let Ok(d) = PathManifest::decode_content(&b) {
            prop_assert_eq!(d.encode_content().unwrap(), b);
        }
    }

    #[test]
    fn signatures_cover_the_statement(m in manifest(), seed in any::<[u8; 32]>()) {
        let k = SecretKey::from_seed("k", &seed);
        let pk = k.to_public_key().unwrap();
        let s = m.statement.sign_cas(&k);
        prop_assert!(m.statement.verify_cas(&s, &pk));
        let mut other = m.statement.clone();
        other.nar_size += 1;
        prop_assert!(!other.verify_cas(&s, &pk));
        let mut other = m.statement.clone();
        other.root = Node::Symlink { target: SymlinkTarget::new(b"x".to_vec()).unwrap() };
        prop_assert!(other == m.statement || !other.verify_cas(&s, &pk));
        // Deriver and CA are not covered (as for stock `Sig`).
        let mut other = m.statement.clone();
        other.ca = None;
        other.deriver = None;
        prop_assert!(other.verify_cas(&s, &pk));
    }

    #[test]
    fn cas_root_round_trip(t in tree()) {
        let text = cas_root(&t.root);
        prop_assert_eq!(parse_cas_root(&text).unwrap(), t.root);
    }

    #[test]
    fn cas_root_arbitrary(s in "(dir|file|symlink|x)?:[0-9a-fA-F:+]{0,80}") {
        if let Ok(n) = parse_cas_root(&s) {
            prop_assert_eq!(cas_root(&n), s);
        }
    }

    #[test]
    fn listing_round_trip_and_mutations(
        names in proptest::collection::btree_set((0usize..4, "[a-z0-9.+_-]{1,12}"), 0..8),
        ms in mutations(),
    ) {
        let names: BTreeSet<String> = names
            .into_iter()
            .filter(|(_, n)| !n.starts_with('.'))
            .map(|(h, n)| format!("{}-{n}", HASHES[h]))
            .collect();
        let l = Listing::new(names.clone()).unwrap();
        prop_assert_eq!(l.base_names(), &names);
        let c = l.encode_content().unwrap();
        prop_assert_eq!(Listing::decode_content(&c).unwrap(), l.clone());
        prop_assert_eq!(Listing::decode(&l.encode().unwrap()).unwrap(), l);
        let bad = mutate(c, &ms);
        if let Ok(d) = Listing::decode_content(&bad) {
            prop_assert_eq!(d.encode_content().unwrap(), bad.clone());
        }
        let _ = Listing::decode(&bad);
    }

    /// Records: a mutated record either fails or parses to a record whose
    /// data verifies and whose bytes are exactly its re-encoding.
    #[test]
    fn record_mutations(
        raw in prop_oneof![
            proptest::collection::vec(any::<u8>(), 0..300),
            proptest::collection::vec(0u8..2, 0..3000),
        ],
        kind in 1u8..=2,
        ms in mutations(),
    ) {
        let kind = ObjectKind::from_u8(kind).unwrap();
        let rec = prepare_record(kind, Digest::of(&raw), &raw).unwrap();
        let (h, n, got) = parse_record_raw(&rec.bytes).unwrap();
        prop_assert_eq!(n, rec.bytes.len());
        prop_assert_eq!(&got, &raw);
        prop_assert_eq!(h.kind, kind);
        let bad = mutate(rec.bytes, &ms);
        if let Ok((h, n, got)) = parse_record_raw(&bad) {
            prop_assert_eq!(Digest::of(&got), h.check.unwrap_or(h.digest));
            let again = encode_record(h.kind, h.digest, h.codec, h.raw_len, &bad[h.len()..n], h.check).unwrap();
            prop_assert_eq!(&again.bytes[..], &bad[..n]);
        }
        // Whole packs: strict, every byte accounted for.
        let mut pack = ekacas::pack::pack_header(0).to_vec();
        pack.extend_from_slice(&bad);
        if let Ok(recs) = PackRecords::published(&pack).unwrap().collect::<Result<Vec<_>, _>>() {
            let total: usize = recs.iter().map(|r| r.bytes.len()).sum();
            prop_assert_eq!(total + 16, pack.len());
        }
    }

    #[test]
    fn signature_text_round_trip(s in sig(), junk in "[A-Za-z0-9+/=:\n*-]{0,40}") {
        prop_assert_eq!(Signature::parse(&s.to_string()).unwrap(), s);
        let _ = Signature::parse(&junk);
    }
}

/// Over-bound declarations are rejected before allocating: a manifest
/// claiming 4 GiB of directory bytes, or a frame claiming 2^40 bytes.
#[test]
fn over_bound_inputs_rejected_cheaply() {
    let mut b = b"EKM1\0\0\0\0".to_vec();
    b.extend_from_slice(&(MAX_STRING_LEN as u32 + 1).to_le_bytes());
    assert_eq!(
        PathManifest::decode_content(&b),
        Err(ManifestError::BadString("store path"))
    );
    // A zstd frame header declaring 2^40 bytes of content.
    let mut frame = vec![0x28, 0xb5, 0x2f, 0xfd, 0xc0, 0x00];
    frame.extend_from_slice(&(1u64 << 40).to_le_bytes());
    frame.extend_from_slice(&[0; 8]);
    assert!(matches!(
        PathManifest::decode(&frame),
        Err(ManifestError::Frame(ekacas::FrameError::ContentSize { .. }))
    ));
    assert!(Listing::decode(&frame).is_err());
}
