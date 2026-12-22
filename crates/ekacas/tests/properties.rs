//! Property tests: directory encode/decode round-trips, strict decoding, and
//! name/target validation.

// Test-only file: helpers outside `#[test]` fns may unwrap too.
#![allow(clippy::unwrap_used)]

use ekacas::chunking::{CHUNK_MAX, chunk_boundaries};
use ekacas::{
    BlobDigest, Digest, Directory, DirectoryDigest, MAX_NAME_LEN, MAX_TARGET_LEN, Name, NameError,
    Node, SymlinkTarget,
};
use proptest::prelude::*;

/// Valid names: bytes other than NUL and `/`, 1..=255 long, not `.`/`..`.
fn name_strategy() -> impl Strategy<Value = Name> {
    prop_oneof![
        // Short names from a small alphabet, to exercise sorting of
        // prefixes and near-collisions.
        proptest::collection::vec(prop::sample::select(&b"ab.\xff"[..]), 1..4),
        proptest::collection::vec(1u8..=255, 1..=MAX_NAME_LEN),
    ]
    .prop_filter_map("invalid name", |b| Name::new(b).ok())
}

fn target_strategy() -> impl Strategy<Value = SymlinkTarget> {
    proptest::collection::vec(1u8..=255, 1..64)
        .prop_map(|b| SymlinkTarget::new(b).expect("no NUL, non-empty"))
}

fn node_strategy() -> impl Strategy<Value = Node> {
    prop_oneof![
        (any::<[u8; 32]>(), 0..u64::MAX / 1024).prop_map(|(d, size)| Node::Directory {
            digest: DirectoryDigest::from_bytes(d),
            size,
        }),
        (any::<[u8; 32]>(), any::<u64>(), any::<bool>()).prop_map(|(d, size, executable)| {
            Node::File {
                digest: BlobDigest::from_bytes(d),
                size,
                executable,
            }
        }),
        target_strategy().prop_map(|target| Node::Symlink { target }),
    ]
}

fn directory_strategy() -> impl Strategy<Value = Directory> {
    proptest::collection::btree_map(name_strategy(), node_strategy(), 0..24).prop_map(|m| {
        Directory::try_from_entries(m).expect("unique names, sizes bounded below overflow")
    })
}

proptest! {
    #[test]
    fn directory_round_trips(dir in directory_strategy()) {
        let enc = dir.encode();
        prop_assert_eq!(enc.len(), dir.encoded_len());
        let back = Directory::decode(&enc).unwrap();
        prop_assert_eq!(&back, &dir);
        prop_assert_eq!(back.encode(), enc.clone());
        prop_assert_eq!(dir.digest().digest(), Digest::of(&enc));
        prop_assert_eq!(back.size(), dir.size());
    }

    #[test]
    fn digest_is_insertion_order_independent(dir in directory_strategy()) {
        let reversed = Directory::try_from_entries(
            dir.clone().into_iter().collect::<Vec<_>>().into_iter().rev(),
        ).unwrap();
        prop_assert_eq!(reversed.digest(), dir.digest());
    }

    #[test]
    fn decode_never_panics(bytes in proptest::collection::vec(any::<u8>(), 0..512)) {
        // Anything that decodes must be canonical: re-encoding gives the input.
        if let Ok(dir) = Directory::decode(&bytes) {
            prop_assert_eq!(dir.encode(), bytes);
        }
    }

    #[test]
    fn truncation_or_extension_is_rejected(dir in directory_strategy(), extra in any::<u8>(), cut in any::<prop::sample::Index>()) {
        let enc = dir.encode();
        let end = cut.index(enc.len());
        prop_assert!(Directory::decode(&enc[..end]).is_err());
        let mut longer = enc.clone();
        longer.push(extra);
        prop_assert!(Directory::decode(&longer).is_err());
    }

    #[test]
    fn single_byte_flip_never_decodes_to_same_directory(
        dir in directory_strategy(),
        pos in any::<prop::sample::Index>(),
        flip in 1u8..=255,
    ) {
        let mut enc = dir.encode();
        let i = pos.index(enc.len());
        enc[i] ^= flip;
        if let Ok(other) = Directory::decode(&enc) {
            prop_assert_ne!(other.digest(), dir.digest());
            prop_assert_eq!(other.encode(), enc);
        }
    }

    #[test]
    fn name_validation_matches_rules(bytes in proptest::collection::vec(any::<u8>(), 0..300)) {
        let expected_ok = !bytes.is_empty()
            && bytes.len() <= MAX_NAME_LEN
            && bytes != b"."
            && bytes != b".."
            && !bytes.contains(&b'/')
            && !bytes.contains(&0);
        let got = Name::new(bytes.clone());
        prop_assert_eq!(got.is_ok(), expected_ok, "{:?}", got);
        if let Ok(n) = got {
            prop_assert_eq!(n.as_bytes(), &bytes[..]);
        }
    }

    #[test]
    fn name_error_is_specific(prefix in proptest::collection::vec((1u8..=255).prop_filter("no slash", |b| *b != b'/'), 0..10), bad in prop::sample::select(&[0u8, b'/'][..])) {
        let mut b = prefix;
        b.push(bad);
        let e = Name::new(b).unwrap_err();
        prop_assert_eq!(e, if bad == 0 { NameError::Nul } else { NameError::Slash });
    }

    #[test]
    fn name_order_is_byte_order(a in name_strategy(), b in name_strategy()) {
        prop_assert_eq!(a.cmp(&b), a.as_bytes().cmp(b.as_bytes()));
    }

    #[test]
    fn target_validation_matches_rules(bytes in proptest::collection::vec(any::<u8>(), 0..5000)) {
        let expected_ok =
            !bytes.is_empty() && bytes.len() <= MAX_TARGET_LEN && !bytes.contains(&0);
        prop_assert_eq!(SymlinkTarget::new(bytes).is_ok(), expected_ok);
    }

    #[test]
    fn chunks_tile_input(data in proptest::collection::vec(any::<u8>(), 0..300_000)) {
        let mut pos = 0u64;
        for c in chunk_boundaries(&data) {
            prop_assert_eq!(c.offset, pos);
            prop_assert!(c.length > 0 && c.length <= CHUNK_MAX);
            pos += u64::from(c.length);
        }
        prop_assert_eq!(pos, data.len() as u64);
    }
}
