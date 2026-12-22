//! Golden `blob.v1` encodings: pins the frozen chunk-list format.

// Test-only file: helpers outside `#[test]` fns may unwrap too.
#![allow(clippy::unwrap_used)]

use ekacas::blob::{BlobChunk, BlobIndex, BlobIndexError, chunk_reader};
use ekacas::chunking::{CHUNK_MAX, CHUNK_MIN};
use ekacas::{BlobDigest, ChunkDigest};

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn unhex(s: &str) -> Vec<u8> {
    let s: String = s.split_whitespace().collect();
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

/// Same generator as the chunking golden test: 1 MiB of keyed BLAKE3 XOF.
fn golden_input() -> Vec<u8> {
    let mut h = blake3::Hasher::new_keyed(&[0x42; 32]);
    h.update(b"ekacas chunking golden v1");
    let mut out = vec![0u8; 1 << 20];
    h.finalize_xof().fill(&mut out);
    out
}

/// A hand-built two-chunk index, byte by byte.
#[test]
fn two_chunk_encoding() {
    let index = BlobIndex::new(vec![
        BlobChunk {
            digest: ChunkDigest::from_bytes([0x11; 32]),
            len: CHUNK_MAX,
        },
        BlobChunk {
            digest: ChunkDigest::from_bytes([0x22; 32]),
            len: 3,
        },
    ])
    .unwrap();
    assert_eq!(index.total_size(), 65539);
    let expected = unhex(
        "0300010000000000 0200000000000000
         1111111111111111111111111111111111111111111111111111111111111111 00000100
         2222222222222222222222222222222222222222222222222222222222222222 03000000",
    );
    assert_eq!(hex(&index.encode()), hex(&expected));
    assert_eq!(index.encoded_len(), expected.len());
    assert_eq!(BlobIndex::decode(&expected).unwrap(), index);
}

/// The index of the chunking golden input: pins the encoding of real
/// FastCDC output end to end.
#[test]
fn golden_input_index() {
    let data = golden_input();
    let (digest, index) = BlobIndex::from_contents(&data).unwrap();
    assert_eq!(
        digest.digest().to_hex(),
        "dd08f636e4bf611ba8df2b08ce218e161f94c2470df89503afe29ee9fb46bff4"
    );
    assert_eq!(index.chunks().len(), 49);
    // First and last cut points match the chunking golden test.
    assert_eq!(index.chunks()[0].len, 31157);
    assert_eq!(index.chunks()[48].len, 7860);
    let enc = index.encode();
    assert_eq!(enc.len(), 16 + 36 * 49);
    assert_eq!(
        blake3::hash(&enc).to_hex().as_str(),
        "7ccc1e185a62ec8a705ef529f47961d1c0d13281ab2a38f59102435f96967257"
    );
    assert_eq!(BlobIndex::decode(&enc).unwrap(), index);

    let streamed = chunk_reader(&data[..], data.len() as u64, |_, _| Ok::<(), ()>(())).unwrap();
    assert_eq!(streamed.digest, BlobDigest::of(&data));
    assert_eq!(streamed.index.unwrap(), index);
}

#[test]
fn strict_decoding() {
    let good = BlobIndex::new(vec![
        BlobChunk {
            digest: ChunkDigest::from_bytes([1; 32]),
            len: CHUNK_MIN,
        },
        BlobChunk {
            digest: ChunkDigest::from_bytes([2; 32]),
            len: CHUNK_MAX,
        },
    ])
    .unwrap()
    .encode();

    // Every strict prefix and every extension is rejected.
    for n in 0..good.len() {
        assert!(BlobIndex::decode(&good[..n]).is_err(), "prefix {n}");
    }
    let mut long = good.clone();
    long.push(0);
    assert!(matches!(
        BlobIndex::decode(&long),
        Err(BlobIndexError::LengthMismatch { .. })
    ));

    // Wrong total size.
    let mut bad = good.clone();
    bad[0] ^= 1;
    assert!(matches!(
        BlobIndex::decode(&bad),
        Err(BlobIndexError::SizeMismatch { .. })
    ));

    // Huge declared count must not allocate or overflow.
    let mut huge = good.clone();
    huge[8..16].copy_from_slice(&u64::MAX.to_le_bytes());
    assert!(matches!(
        BlobIndex::decode(&huge),
        Err(BlobIndexError::LengthMismatch { .. })
    ));

    // Zero-length chunk.
    let mut zero = good.clone();
    zero[16 + 32..16 + 36].copy_from_slice(&0u32.to_le_bytes());
    assert!(matches!(
        BlobIndex::decode(&zero),
        Err(BlobIndexError::ChunkLength { index: 0, len: 0 })
    ));

    // Small total: no index allowed.
    let small = unhex(
        "0500000000000000 0100000000000000
         0101010101010101010101010101010101010101010101010101010101010101 05000000",
    );
    assert_eq!(
        BlobIndex::decode(&small),
        Err(BlobIndexError::NotChunked(5))
    );

    // Empty list.
    assert!(BlobIndex::decode(&[0; 16]).is_err());
}
