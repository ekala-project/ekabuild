//! A zstd blob index over the ratio readers now allow (concern 281), as
//! writers produced before the rule, stays readable in the store that
//! wrote it, and leaves the store re-encoded so other readers accept it.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::Arc;

use ekabuild_store::objects::{MemoryIndex, ObjectKind, ObjectStore, rebuild_index};
use ekacas::blob::BlobChunk;
use ekacas::chunking::CHUNK_MAX;
use ekacas::pack::{Codec, PackBuilder, compress_object, encode_record, parse_header};
use ekacas::{BlobIndex, ChunkDigest, Digest};

#[test]
fn an_old_over_ratio_blob_index_is_read_and_served_re_encoded() {
    let dir = tempfile::tempdir().unwrap();
    let cas = dir.path().join("cas");
    let packs = {
        let store = ObjectStore::open(&cas, Arc::new(MemoryIndex::new())).unwrap();
        store.packs_dir().to_path_buf()
    };
    // The index of a 1 GiB file of zeros, stored as zstd (~5000×).
    let chunk = BlobChunk {
        digest: ChunkDigest::of(&[0; CHUNK_MAX as usize]),
        len: CHUNK_MAX,
    };
    let raw = BlobIndex::new(vec![chunk; 16384]).unwrap().encode();
    let z = compress_object(&raw).unwrap().1.unwrap();
    let key = Digest::of(b"zeros");
    let old = encode_record(
        ObjectKind::BlobIndex,
        key,
        Codec::Zstd,
        raw.len() as u32,
        &z,
        Some(Digest::of(&raw)),
    )
    .unwrap();
    assert!(parse_header(&old.bytes).is_err());
    let mut pack = PackBuilder::new(900);
    pack.push(&old);
    std::fs::write(packs.join("pack-0000000900.ekp"), pack.finish()).unwrap();

    let index = MemoryIndex::new();
    let report = rebuild_index(&packs, &index).unwrap();
    assert!(report.corrupt.is_empty(), "{:?}", report.corrupt);
    let store = ObjectStore::open(&cas, Arc::new(index)).unwrap();
    assert_eq!(store.get(key, ObjectKind::BlobIndex).unwrap(), raw);
    let out = store.read_record(key, ObjectKind::BlobIndex).unwrap();
    let h = parse_header(&out).unwrap();
    assert_eq!((h.codec, h.raw_len as usize), (Codec::Raw, raw.len()));
    assert_eq!(ekacas::pack::parse_record_raw(&out).unwrap().2, raw);
}
