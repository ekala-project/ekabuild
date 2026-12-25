//! Object layer: round trips, dedup, corruption, torn tails, index rebuild,
//! rotation and concurrency.

// Test-only file: helpers outside `#[test]` fns may unwrap too.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::HashSet;
use std::fs::{self, OpenOptions};
use std::io::Read;
use std::os::unix::fs::FileExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use ekabuild_store::objects::{
    Codec, MemoryIndex, ObjectError, ObjectIndex, ObjectKind, ObjectStore, PACK_HEADER_LEN,
    RecordError, StoreOptions, list_packs, rebuild_index, scan_pack,
};
use ekacas::chunking::{CHUNK_MIN, CHUNK_THRESHOLD};
use ekacas::{BlobDigest, BlobIndex, Digest, Directory, Name, Node};
use proptest::prelude::*;
use rayon::prelude::*;

/// Deterministic incompressible bytes.
fn random(len: usize, seed: u64) -> Vec<u8> {
    let mut key = [0u8; 32];
    key[..8].copy_from_slice(&seed.to_le_bytes());
    let mut h = blake3::Hasher::new_keyed(&key);
    h.update(b"ekabuild-store test data");
    let mut out = vec![0u8; len];
    h.finalize_xof().fill(&mut out);
    out
}

/// Deterministic compressible bytes (text-like).
fn text(len: usize, seed: u64) -> Vec<u8> {
    let words: &[&[u8]] = &[
        b"lib",
        b"nix ",
        b"store ",
        b"/bin/",
        b"\n",
        b"0123",
        b"glibc-2.40 ",
    ];
    let r = random(len, seed);
    let mut out = Vec::with_capacity(len + 16);
    let mut i = 0;
    while out.len() < len {
        out.extend_from_slice(words[r[i % r.len().max(1)] as usize % words.len()]);
        i += 1;
    }
    out.truncate(len);
    out
}

struct Fixture {
    _tmp: ekabuild_store::testutil::TestDir,
    cas: PathBuf,
    index: Arc<MemoryIndex>,
    store: ObjectStore,
}

fn fixture() -> Fixture {
    fixture_with(StoreOptions::default())
}

fn fixture_with(opts: StoreOptions) -> Fixture {
    let tmp = ekabuild_store::testutil::TestDir::new().unwrap();
    let cas = tmp.path().join("cas");
    let index = Arc::new(MemoryIndex::new());
    let store = ObjectStore::open_with(&cas, index.clone(), opts).unwrap();
    Fixture {
        _tmp: tmp,
        cas,
        index,
        store,
    }
}

fn read_back(store: &ObjectStore, d: BlobDigest) -> Vec<u8> {
    store.read_file(d).unwrap().read_all().unwrap()
}

fn only_pack(dir: &Path) -> PathBuf {
    let packs = list_packs(dir).unwrap();
    assert_eq!(packs.len(), 1, "{packs:?}");
    packs[0].1.clone()
}

const SIZES: &[usize] = &[
    0,
    1,
    100,
    CHUNK_MIN as usize - 1,
    CHUNK_MIN as usize,
    CHUNK_THRESHOLD as usize - 1,
    CHUNK_THRESHOLD as usize,
    CHUNK_THRESHOLD as usize + 1,
    CHUNK_THRESHOLD as usize + CHUNK_MIN as usize,
    2 * CHUNK_THRESHOLD as usize,
    (1 << 20) - 1,
    1 << 20,
    (1 << 20) + 1,
    5 * (1 << 20) + 12345,
];

#[test]
fn round_trip_sizes() {
    let f = fixture();
    let mut stored = Vec::new();
    for (i, &len) in SIZES.iter().enumerate() {
        for data in [random(len, i as u64), text(len, i as u64)] {
            let s = f.store.put_file(&data[..], len as u64).unwrap();
            assert_eq!(s.digest, BlobDigest::of(&data), "len {len}");
            assert_eq!(s.size, len as u64);
            let expect_chunks = if len as u64 > CHUNK_THRESHOLD {
                BlobIndex::from_contents(&data).unwrap().1.chunks().len()
            } else {
                1
            };
            assert_eq!(s.chunks, expect_chunks);
            // Readable while still pending.
            assert_eq!(read_back(&f.store, s.digest), data);
            assert_eq!(
                s.node(true),
                Node::File {
                    digest: s.digest,
                    size: len as u64,
                    executable: true
                }
            );
            stored.push((s.digest, data));
        }
    }
    assert!(f.store.commit().unwrap() > 0);
    assert_eq!(f.store.pending_len(), 0);
    // Reopen on the same index: everything reads back from the packs.
    let reopened = ObjectStore::open(&f.cas, f.index.clone()).unwrap();
    for (d, data) in &stored {
        let r = reopened.read_file(*d).unwrap();
        assert_eq!(r.size(), data.len() as u64);
        assert_eq!(&r.read_all().unwrap(), data);
    }
    // Compressible content was compressed.
    let pack_len = fs::metadata(only_pack(f.store.packs_dir())).unwrap().len();
    let total: usize = stored.iter().map(|(_, d)| d.len()).sum();
    assert!(pack_len < total as u64, "{pack_len} >= {total}");
}

#[test]
fn empty_file_is_an_object() {
    let f = fixture();
    let s = f.store.put_file(&b""[..], 0).unwrap();
    assert_eq!(s.digest, BlobDigest::of(b""));
    assert_eq!(s.new_objects, 1);
    f.store.commit().unwrap();
    assert!(
        f.store
            .contains(s.digest.digest(), ObjectKind::Chunk)
            .unwrap()
    );
    assert!(read_back(&f.store, s.digest).is_empty());
}

#[test]
fn size_mismatch_is_rejected() {
    let f = fixture();
    let data = random(200_000, 1);
    for (input, size) in [
        (&data[..], 200_001),
        (&data[..], 199_999),
        (&data[..10], 11),
    ] {
        assert!(matches!(
            f.store.put_file(input, size),
            Err(ObjectError::Input(_))
        ));
    }
}

#[test]
fn dedup_whole_files_and_shared_chunks() {
    let f = fixture();
    let a = random(3 << 20, 7);
    let s1 = f.store.put_file(&a[..], a.len() as u64).unwrap();
    assert!(s1.new_objects > 1);
    let pack = only_pack(f.store.packs_dir());
    let len1 = fs::metadata(&pack).unwrap().len();

    // Same content again: nothing written, before or after commit.
    let s2 = f.store.put_file(&a[..], a.len() as u64).unwrap();
    assert_eq!((s2.digest, s2.new_objects, s2.new_bytes), (s1.digest, 0, 0));
    f.store.commit().unwrap();
    let s3 = f.store.put_file(&a[..], a.len() as u64).unwrap();
    assert_eq!(s3.new_objects, 0);
    assert_eq!(fs::metadata(&pack).unwrap().len(), len1);

    // b shares a's first 2 MiB: those chunks are stored once.
    let mut b = a[..2 << 20].to_vec();
    b.extend_from_slice(&random(1 << 20, 8));
    let sb = f.store.put_file(&b[..], b.len() as u64).unwrap();
    assert!(sb.new_objects < sb.chunks / 2, "{sb:?}");
    f.store.commit().unwrap();

    let chunks = |d: &[u8]| -> HashSet<Digest> {
        BlobIndex::from_contents(d)
            .unwrap()
            .1
            .chunks()
            .iter()
            .map(|c| c.digest.digest())
            .collect()
    };
    let ca = chunks(&a);
    let cb = chunks(&b);
    assert!(ca.intersection(&cb).count() > 50);
    let union = ca.union(&cb).count();
    let entries = f.index.entries();
    let n_chunks = entries
        .iter()
        .filter(|e| e.kind == ObjectKind::Chunk)
        .count();
    let n_idx = entries
        .iter()
        .filter(|e| e.kind == ObjectKind::BlobIndex)
        .count();
    assert_eq!((n_chunks, n_idx), (union, 2));
    // And every chunk record in the pack is unique.
    let scan = scan_pack(list_packs(f.store.packs_dir()).unwrap()[0].0, &pack).unwrap();
    assert_eq!(scan.entries.len(), union + 2);
    assert_eq!(read_back(&f.store, sb.digest), b);
}

#[test]
fn typed_objects_put_get() {
    let f = fixture();
    let (cd, new) = f.store.put_chunk(b"hello").unwrap();
    assert!(new);
    assert!(!f.store.put_chunk(b"hello").unwrap().1);
    assert_eq!(cd.digest(), Digest::of(b"hello"));

    let mut dir = Directory::new();
    dir.insert(
        Name::new(&b"hello"[..]).unwrap(),
        Node::File {
            digest: BlobDigest::new(cd.digest()),
            size: 5,
            executable: false,
        },
    )
    .unwrap();
    let (dd, new) = f.store.put_directory(&dir).unwrap();
    assert!(new);
    assert!(!f.store.put_directory(&dir).unwrap().1);
    assert_eq!(dd, dir.digest());

    f.store.commit().unwrap();
    assert_eq!(
        f.store.get(cd.digest(), ObjectKind::Chunk).unwrap(),
        b"hello"
    );
    assert_eq!(f.store.get_directory(dd).unwrap(), dir);
    assert!(matches!(
        f.store.get(cd.digest(), ObjectKind::Directory),
        Err(ObjectError::NotFound { .. })
    ));
    assert!(matches!(
        f.store.get(Digest::of(b"nope"), ObjectKind::Chunk),
        Err(ObjectError::NotFound { .. })
    ));

    // A blob index needs its chunks.
    let big = random(300_000, 3);
    let (bd, idx) = BlobIndex::from_contents(&big).unwrap();
    assert!(matches!(
        f.store.put_blob_index(bd, &idx),
        Err(ObjectError::NotFound { .. })
    ));
    let mut pos = 0;
    for c in idx.chunks() {
        f.store.put_chunk(&big[pos..pos + c.len as usize]).unwrap();
        pos += c.len as usize;
    }
    assert!(f.store.put_blob_index(bd, &idx).unwrap());
    assert!(!f.store.put_blob_index(bd, &idx).unwrap());
    assert_eq!(f.store.get_blob_index(bd).unwrap(), idx);
    assert_eq!(read_back(&f.store, bd), big);

    // An index stored under the wrong blob digest is caught at EOF.
    let wrong = BlobDigest::of(b"something else");
    f.store.put_blob_index(wrong, &idx).unwrap();
    let mut out = Vec::new();
    let err = f
        .store
        .read_file(wrong)
        .unwrap()
        .read_to_end(&mut out)
        .unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
}

/// Flip every byte of a small pack in turn: each read returns the right
/// bytes or an error, never wrong data, and the damaged object fails.
#[test]
fn every_byte_flip_is_detected() {
    let f = fixture();
    let objs: Vec<Vec<u8>> = vec![
        b"a".to_vec(),
        text(3000, 1),
        random(700, 2),
        Vec::new(),
        text(100_000, 3),
    ];
    let mut digests = Vec::new();
    for o in &objs {
        digests.push(f.store.put_file(&o[..], o.len() as u64).unwrap().digest);
    }
    f.store.commit().unwrap();
    let entries = f.index.entries();
    let originals: std::collections::HashMap<_, _> = entries
        .iter()
        .map(|e| (e.key(), f.store.get(e.digest, e.kind).unwrap()))
        .collect();
    let mut harmless = 0u64;
    let pack = only_pack(f.store.packs_dir());
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .open(&pack)
        .unwrap();
    let len = file.metadata().unwrap().len();
    for pos in PACK_HEADER_LEN..len {
        let mut b = [0u8; 1];
        file.read_exact_at(&mut b, pos).unwrap();
        file.write_all_at(&[b[0] ^ 0x5a], pos).unwrap();

        let hit = entries
            .iter()
            .find(|e| pos >= e.location.offset && pos < e.location.offset + e.record_len())
            .expect("every byte belongs to a record");
        // A flip that still decodes to the identical bytes (e.g. in an
        // unused zstd header bit) is harmless; anything else must fail.
        match f.store.get(hit.digest, hit.kind) {
            Err(ObjectError::Corrupt { .. }) => {}
            Ok(bytes) => {
                assert_eq!(
                    bytes,
                    originals[&hit.key()],
                    "wrong data after flip at {pos}"
                );
                assert_eq!(
                    hit.location.codec,
                    Codec::Zstd,
                    "raw flip at {pos} undetected"
                );
                harmless += 1;
            }
            Err(e) => panic!("unexpected error {e}"),
        }
        for (d, o) in digests.iter().zip(&objs) {
            if let Ok(got) = f
                .store
                .read_file(*d)
                .and_then(|r| r.read_all().map_err(|e| ObjectError::Input(e.to_string())))
            {
                assert_eq!(&got, o, "wrong data after flip at {pos}");
            }
        }
        file.write_all_at(&b, pos).unwrap();
    }
    assert!(harmless * 50 < len, "{harmless} of {len} flips undetected");
    for (d, o) in digests.iter().zip(&objs) {
        assert_eq!(&read_back(&f.store, *d), o);
    }
}

#[test]
fn corrupt_chunk_fails_file_read() {
    let f = fixture();
    let data = random(1 << 20, 9);
    let s = f.store.put_file(&data[..], data.len() as u64).unwrap();
    f.store.commit().unwrap();
    let pack = only_pack(f.store.packs_dir());
    let file = OpenOptions::new()
        .write(true)
        .read(true)
        .open(&pack)
        .unwrap();
    let mid = file.metadata().unwrap().len() / 2;
    let mut b = [0u8; 1];
    file.read_exact_at(&mut b, mid).unwrap();
    file.write_all_at(&[!b[0]], mid).unwrap();
    let mut out = Vec::new();
    let err = f
        .store
        .read_file(s.digest)
        .unwrap()
        .read_to_end(&mut out)
        .unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
    assert!(out.len() < data.len());
}

#[test]
fn torn_tail_is_ignored_by_scanner() {
    let f = fixture();
    let objs: Vec<Vec<u8>> = (0..20).map(|i| text(5000 + i * 100, i as u64)).collect();
    for o in &objs {
        f.store.put_file(&o[..], o.len() as u64).unwrap();
    }
    f.store.commit().unwrap();
    let pack = only_pack(f.store.packs_dir());
    let mut entries = f.index.entries();
    entries.sort_by_key(|e| e.location.offset);
    let last = *entries.last().unwrap();

    for cut in [1, 10, 46, last.record_len() - 1] {
        let file = OpenOptions::new().write(true).open(&pack).unwrap();
        file.set_len(last.location.offset + cut).unwrap();
        let scan = scan_pack(last.location.pack, &pack).unwrap();
        assert_eq!(scan.entries.len(), entries.len() - 1);
        assert!(scan.corrupt.is_empty());
        let tail = scan.torn_tail.unwrap();
        assert_eq!((tail.offset, tail.len), (last.location.offset, cut));

        let rebuilt = MemoryIndex::new();
        let report = rebuild_index(f.store.packs_dir(), &rebuilt).unwrap();
        assert_eq!(report.torn_tails.len(), 1);
        assert_eq!(rebuilt.len(), entries.len() - 1);
        assert!(!rebuilt.contains(&last.key()).unwrap());
        // Through the old index, the torn object reads as corrupt.
        assert!(matches!(
            f.store.get(last.digest, last.kind),
            Err(ObjectError::Corrupt {
                reason: RecordError::Truncated,
                ..
            })
        ));
    }
    // A zero-filled tail (as after a crash with delayed allocation).
    let file = OpenOptions::new().write(true).open(&pack).unwrap();
    file.set_len(last.location.offset + last.record_len() + 4096)
        .unwrap();
    let scan = scan_pack(last.location.pack, &pack).unwrap();
    assert_eq!(scan.entries.len(), entries.len() - 1);
}

#[test]
fn mid_pack_corruption_is_skipped() {
    let f = fixture();
    for i in 0..10u64 {
        let o = random(2000, i);
        f.store.put_file(&o[..], o.len() as u64).unwrap();
    }
    f.store.commit().unwrap();
    let pack = only_pack(f.store.packs_dir());
    let mut entries = f.index.entries();
    entries.sort_by_key(|e| e.location.offset);
    let victim = entries[4];
    let file = OpenOptions::new().write(true).open(&pack).unwrap();
    // Corrupt its stored_len so the record runs into its neighbours.
    file.write_all_at(&[0xff, 0xff], victim.location.offset + 42)
        .unwrap();
    let scan = scan_pack(victim.location.pack, &pack).unwrap();
    assert_eq!(scan.entries.len(), 9);
    assert_eq!(scan.corrupt.len(), 1);
    assert_eq!(scan.corrupt[0].offset, victim.location.offset);
    assert!(scan.torn_tail.is_none());
}

#[test]
fn rebuild_matches_committed_index() {
    let f = fixture_with(StoreOptions::default().with_pack_target_size(256 << 10));
    let mut digests = Vec::new();
    for i in 0..40u64 {
        let len = (i as usize * 37_123) % 400_000;
        let d = if i % 2 == 0 {
            random(len, i)
        } else {
            text(len, i)
        };
        digests.push((f.store.put_file(&d[..], len as u64).unwrap().digest, d));
        if i % 7 == 0 {
            f.store.commit().unwrap();
        }
    }
    f.store.commit().unwrap();
    // Rotation produced several packs, none much over the target.
    let packs = list_packs(f.store.packs_dir()).unwrap();
    assert!(packs.len() > 3, "{}", packs.len());
    for (_, p) in &packs {
        assert!(fs::metadata(p).unwrap().len() <= (256 << 10) + 70_000);
    }

    let rebuilt = Arc::new(MemoryIndex::new());
    let report = rebuild_index(f.store.packs_dir(), rebuilt.as_ref()).unwrap();
    assert!(report.corrupt.is_empty() && report.torn_tails.is_empty());
    assert!(report.bad_headers.is_empty());
    let mut a = f.index.entries();
    let mut b = rebuilt.entries();
    a.sort_by_key(|e| (e.kind, e.digest));
    b.sort_by_key(|e| (e.kind, e.digest));
    assert_eq!(a, b);

    // A fresh store on the rebuilt index reads everything and writes to a
    // new pack.
    let store = ObjectStore::open(&f.cas, rebuilt).unwrap();
    for (d, data) in &digests {
        assert_eq!(&read_back(&store, *d), data);
    }
    store.put_chunk(b"new").unwrap();
    store.commit().unwrap();
    assert_eq!(
        list_packs(store.packs_dir()).unwrap().len(),
        packs.len() + 1
    );
}

#[test]
fn parallel_ingest_and_read() {
    let f = fixture_with(StoreOptions::default().with_pack_target_size(1 << 20));
    // Distinct files plus duplicates, so concurrent writers race on the
    // same chunks.
    let files: Vec<Vec<u8>> = (0..64u64)
        .map(|i| {
            let len = 1000 + (i as usize % 16) * 50_000;
            if i % 3 == 0 {
                random(len, i % 8)
            } else {
                text(len, i)
            }
        })
        .collect();
    let stored: Vec<BlobDigest> = files
        .par_iter()
        .map(|d| {
            let s = f.store.put_file(&d[..], d.len() as u64).unwrap();
            assert_eq!(read_back(&f.store, s.digest), *d);
            s.digest
        })
        .collect();
    // Commit concurrently with more reads.
    rayon::join(
        || f.store.commit().unwrap(),
        || {
            stored.par_iter().zip(&files).for_each(|(d, data)| {
                assert_eq!(&read_back(&f.store, *d), data);
            })
        },
    );
    f.store.commit().unwrap();
    // Each object is recorded once in the index, and duplicates in the packs
    // are rare (only from the commit/put race, which this test doesn't hit).
    let rebuilt = MemoryIndex::new();
    let report = rebuild_index(f.store.packs_dir(), &rebuilt).unwrap();
    assert_eq!(report.records, f.index.len());
    assert_eq!(rebuilt.len(), f.index.len());
}

#[test]
fn missing_pack_reads_as_corrupt() {
    let f = fixture();
    let (d, _) = f.store.put_chunk(b"gone").unwrap();
    f.store.commit().unwrap();
    let pack = only_pack(f.store.packs_dir());
    // A fresh store (no cached file handle).
    let store = ObjectStore::open(&f.cas, f.index.clone()).unwrap();
    fs::remove_file(pack).unwrap();
    assert!(matches!(
        store.get(d.digest(), ObjectKind::Chunk),
        Err(ObjectError::Corrupt {
            reason: RecordError::PackMissing,
            ..
        })
    ));
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(24))]

    #[test]
    fn prop_round_trip(len in 0usize..400_000, seed in any::<u64>(), compressible in any::<bool>()) {
        let f = fixture();
        let data = if compressible { text(len, seed) } else { random(len, seed) };
        let s = f.store.put_file(&data[..], len as u64).unwrap();
        prop_assert_eq!(s.digest, BlobDigest::of(&data));
        f.store.commit().unwrap();
        prop_assert_eq!(read_back(&f.store, s.digest), data);
    }
}
