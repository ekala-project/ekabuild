//! Bounds on a record's `raw_len` (`FORMATS.md` §1.1, §1.2, §2.2; concern
//! 281): a cap per kind, and a ratio for zstd blob indexes. A small record
//! can no longer make a reader decompress gigabytes before its hash check,
//! and the largest objects our writers produce still round-trip.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use ekacas::blob::BlobChunk;
use ekacas::chunking::{CHUNK_MAX, CHUNK_MIN};
use ekacas::directory::MAX_DIRECTORY_LEN;
use ekacas::pack::{
    Codec, ObjectKind, PackBuilder, PackError, PackRecords, RecordError, encode_record,
    max_raw_len, parse_header, parse_header_own, parse_record_for, parse_record_raw,
    prepare_record, zstd_ratio_ok,
};
use ekacas::{BlobIndex, ChunkDigest, DecodeError, Digest, Directory, Name, Node};

/// One zstd frame (no checksum, single segment) declaring `declared` bytes
/// of content, made of RLE blocks of zero bytes producing `produced` bytes:
/// 4 bytes per 128 KiB block, so 8 KiB of frame for 256 MiB of output.
fn rle_frame(declared: u64, produced: u64) -> Vec<u8> {
    const BLOCK: u64 = 128 << 10;
    let mut f = vec![0x28, 0xb5, 0x2f, 0xfd];
    // Frame header descriptor: 8-byte content size, single segment.
    f.push(0b1110_0000);
    f.extend_from_slice(&declared.to_le_bytes());
    let mut left = produced;
    loop {
        let n = left.min(BLOCK);
        left -= n;
        let last = u32::from(left == 0);
        // Block header: last flag, type 1 (RLE), size = repeat count.
        let h = last | (1 << 1) | ((n as u32) << 3);
        f.extend_from_slice(&h.to_le_bytes()[..3]);
        f.push(0);
        if left == 0 {
            return f;
        }
    }
}

fn bomb(kind: ObjectKind, raw_len: u32) -> Vec<u8> {
    let frame = rle_frame(u64::from(raw_len), u64::from(raw_len));
    let check = (kind == ObjectKind::BlobIndex).then(|| Digest::of(b"check"));
    encode_record(
        kind,
        Digest::of(b"key"),
        Codec::Zstd,
        raw_len,
        &frame,
        check,
    )
    .unwrap()
    .bytes
}

#[test]
fn rle_bomb_is_rejected_on_its_header() {
    const DECLARED: u32 = 256 << 20;
    for kind in [ObjectKind::Directory, ObjectKind::BlobIndex] {
        let rec = bomb(kind, DECLARED);
        // The fuzzer's case: about 8 KiB of record for 256 MiB of output.
        assert!(rec.len() < 8300, "{}", rec.len());
        let max = match kind {
            ObjectKind::Directory => max_raw_len(kind),
            // The ratio bound: 2 × stored + 4096.
            _ => 2 * (rec.len() as u32 - 78) + 4096,
        };
        let too_large = RecordError::TooLarge {
            kind,
            raw_len: DECLARED,
            max,
        };
        assert_eq!(parse_header(&rec), Err(too_large.clone()));
        assert_eq!(parse_record_raw(&rec).err(), Some(too_large.clone()));
        let mut pack = PackBuilder::published();
        pack.push_bytes(&rec);
        let pack = pack.finish();
        let got: Vec<_> = PackRecords::published(&pack).unwrap().collect();
        assert_eq!(
            got,
            vec![Err(PackError::Record {
                offset: 16,
                reason: too_large
            })]
        );
    }
    // Up to u32::MAX, as the fuzzer could declare before the caps.
    for kind in [ObjectKind::Directory, ObjectKind::BlobIndex] {
        assert!(matches!(
            parse_header(&bomb(kind, u32::MAX)),
            Err(RecordError::TooLarge { .. })
        ));
    }
    // A store reading its own packs skips only the blob-index ratio.
    assert!(parse_header_own(&bomb(ObjectKind::BlobIndex, DECLARED)).is_ok());
    assert!(parse_header_own(&bomb(ObjectKind::Directory, DECLARED)).is_err());
}

#[test]
fn caps_are_documented_numbers() {
    assert_eq!(max_raw_len(ObjectKind::Chunk), 65536);
    assert_eq!(max_raw_len(ObjectKind::Directory), 67_108_864);
    assert_eq!(MAX_DIRECTORY_LEN, 64 << 20);
    // No size cap on a blob index (a file's size is unbounded) ...
    assert_eq!(max_raw_len(ObjectKind::BlobIndex), u32::MAX);
    // ... but a zstd one decompresses to at most 2 × stored + 4 KiB.
    assert!(zstd_ratio_ok(ObjectKind::BlobIndex, 2 * 1000 + 4096, 1000));
    assert!(!zstd_ratio_ok(ObjectKind::BlobIndex, 2 * 1000 + 4097, 1000));
    assert!(zstd_ratio_ok(ObjectKind::Directory, u32::MAX, 1));
}

#[test]
fn a_record_must_be_the_object_asked_for_before_it_is_decompressed() {
    // A bomb under the cap, so only the key check can refuse it early.
    let rec = bomb(ObjectKind::Directory, 1 << 20);
    assert_eq!(
        parse_record_for(&rec, ObjectKind::Directory, Digest::of(b"other")).err(),
        Some(RecordError::HeaderMismatch)
    );
    assert_eq!(
        parse_record_for(&rec, ObjectKind::Chunk, Digest::of(b"key")).err(),
        Some(RecordError::HeaderMismatch)
    );
    // Asked for by its own key it is decompressed, and fails its hash.
    assert_eq!(
        parse_record_for(&rec, ObjectKind::Directory, Digest::of(b"key")).err(),
        Some(RecordError::HashMismatch)
    );
    let raw = b"chunk".to_vec();
    let good = prepare_record(ObjectKind::Chunk, Digest::of(&raw), &raw).unwrap();
    let (_, n, got) = parse_record_for(&good.bytes, ObjectKind::Chunk, Digest::of(&raw)).unwrap();
    assert_eq!((n, got), (good.bytes.len(), raw));
}

#[test]
fn a_frame_producing_more_than_raw_len_fails() {
    // The frame claims 64 KiB but its blocks produce 1 MiB: decompression
    // stops at the buffer of `raw_len` bytes.
    let frame = rle_frame(64 << 10, 1 << 20);
    let rec = encode_record(
        ObjectKind::Directory,
        Digest::of(b"key"),
        Codec::Zstd,
        64 << 10,
        &frame,
        None,
    )
    .unwrap();
    assert!(matches!(
        parse_record_raw(&rec.bytes),
        Err(RecordError::Decompress(_))
    ));
}

/// A directory whose encoding is exactly `len` bytes (file entries with
/// names of 1..=255 bytes; an entry is `50 + name length` bytes).
fn directory_of_len(len: usize) -> Directory {
    let mut left = len - 8;
    let mut entries = Vec::new();
    let mut i = 0usize;
    while left > 0 {
        let take = if left == 305 || left >= 305 + 51 {
            305
        } else if left <= 305 {
            left
        } else {
            left - 51
        };
        let mut name = format!("{i:08}").into_bytes();
        name.resize(take - 50, b'a');
        entries.push((
            Name::new(name).unwrap(),
            Node::File {
                digest: ekacas::BlobDigest::new(Digest::of(&i.to_le_bytes())),
                size: 1,
                executable: false,
            },
        ));
        left -= take;
        i += 1;
    }
    let d = Directory::try_from_entries(entries).unwrap();
    assert_eq!(d.encoded_len(), len);
    d
}

#[test]
fn the_largest_directory_round_trips_and_one_byte_more_is_refused() {
    let d = directory_of_len(MAX_DIRECTORY_LEN);
    let raw = d.encode();
    let rec = prepare_record(ObjectKind::Directory, Digest::of(&raw), &raw).unwrap();
    let (h, n, got) =
        parse_record_for(&rec.bytes, ObjectKind::Directory, Digest::of(&raw)).unwrap();
    assert_eq!(
        (h.raw_len as usize, n),
        (MAX_DIRECTORY_LEN, rec.bytes.len())
    );
    assert_eq!(Directory::decode(&got).unwrap(), d);

    let over = directory_of_len(MAX_DIRECTORY_LEN + 1).encode();
    assert!(prepare_record(ObjectKind::Directory, Digest::of(&over), &over).is_err());
    assert_eq!(
        Directory::decode(&over),
        Err(DecodeError::TooLarge(MAX_DIRECTORY_LEN + 1))
    );
}

/// A blob index of distinct chunks, as real (FastCDC) indexes are: its
/// digests are incompressible, so zstd stays far within the ratio.
fn index_of_distinct(chunks: usize) -> BlobIndex {
    BlobIndex::new(
        (0..chunks)
            .map(|i| BlobChunk {
                digest: ChunkDigest::of(&i.to_le_bytes()),
                len: CHUNK_MIN + ((i as u64 * 7919) % u64::from(CHUNK_MAX - CHUNK_MIN)) as u32,
            })
            .collect(),
    )
    .unwrap()
}

#[test]
fn a_large_blob_index_round_trips_compressed() {
    // 2^20 chunks (a 4 to 64 GiB file, 36 MiB of index): no size cap.
    let idx = index_of_distinct(1 << 20);
    let raw = idx.encode();
    assert_eq!(raw.len(), 16 + 36 * (1 << 20));
    let key = Digest::of(b"the blob");
    let rec = prepare_record(ObjectKind::BlobIndex, key, &raw).unwrap();
    assert_eq!(rec.codec, Codec::Zstd);
    assert!(zstd_ratio_ok(
        ObjectKind::BlobIndex,
        rec.raw_len,
        rec.stored_len
    ));
    let (h, _, got) = parse_record_for(&rec.bytes, ObjectKind::BlobIndex, key).unwrap();
    assert_eq!(h.raw_len as usize, raw.len());
    assert_eq!(got, raw);
}

#[test]
fn a_blob_index_of_repeated_chunks_is_stored_raw() {
    // A 1 GiB file of zeros: 16384 identical CHUNK_MAX chunks. zstd would
    // shrink its index ~5000×, over the ratio, so the writer stores it raw.
    let chunk = BlobChunk {
        digest: ChunkDigest::of(&[0; CHUNK_MAX as usize]),
        len: CHUNK_MAX,
    };
    let raw = BlobIndex::new(vec![chunk; 16384]).unwrap().encode();
    let key = Digest::of(b"zeros");
    let rec = prepare_record(ObjectKind::BlobIndex, key, &raw).unwrap();
    assert_eq!(
        (rec.codec, rec.stored_len as usize),
        (Codec::Raw, raw.len())
    );
    let (_, _, got) = parse_record_for(&rec.bytes, ObjectKind::BlobIndex, key).unwrap();
    assert_eq!(got, raw);
    // The same object as zstd (what a writer did before the rule) is
    // refused by readers, but still read by the store that wrote it.
    let z = ekacas::pack::compress_object(&raw).unwrap().1.unwrap();
    let old = encode_record(
        ObjectKind::BlobIndex,
        key,
        Codec::Zstd,
        raw.len() as u32,
        &z,
        Some(Digest::of(&raw)),
    )
    .unwrap();
    assert!(matches!(
        parse_header(&old.bytes),
        Err(RecordError::TooLarge { .. })
    ));
    assert!(parse_header_own(&old.bytes).is_ok());
    assert_eq!(
        ekacas::pack::parse_record_own(&old.bytes).unwrap().1,
        old.bytes.len()
    );
}
