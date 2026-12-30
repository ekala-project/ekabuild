//! Property-based fuzzing of the ekacas decoders (Decision 13,
//! `research/conformance-testing.md` §2.5): `directory.v1`, `blob.v1`,
//! `EKOB` records and `EKBPACK1` packs, `delta.v1` (and its records and
//! delta packs), `ekm.v1`/`ekm.v2` manifests, `EKC1` listings and `CASRoot`
//! text.
//!
//! For each decoder:
//! 1. arbitrary bytes, and valid encodings mutated (bit flips, byte sets,
//!    inserts, deletes, truncation, splices and "interesting" length words)
//!    never panic and either fail or decode;
//! 2. whatever decodes re-encodes to exactly the input (the formats are
//!    canonical, `FORMATS.md` §0), and valid values round-trip.
//!
//! The seeds are encodings built here by this crate's encoders, plus the
//! frozen golden vectors of `testdata/cache-v1` (this crate's own output).
//! Cases default to a small count so the workspace gate stays fast; set
//! `PROPTEST_CASES` for a longer run, e.g. `PROPTEST_CASES=20000 cargo test
//! -p ekacas --test fuzz_formats`. Run under `ulimit -v` to catch large
//! allocations driven by declared lengths.

// Test-only file: helpers outside `#[test]` fns may unwrap too.
#![allow(clippy::unwrap_used)]

use std::path::PathBuf;
use std::sync::OnceLock;

use ekacas::delta::{self, Delta};
use ekacas::fingerprint::{cas_root, parse_cas_root};
use ekacas::pack::{self, ObjectKind, PackBuilder, PackRecords, prepare_record};
use ekacas::{
    BlobChunk, BlobDigest, BlobIndex, ChunkDigest, Digest, Directory, DirectoryDigest, Listing,
    ManifestV2, Name, Node, PathManifest, SymlinkTarget,
};
use proptest::prelude::*;
use proptest::sample::Index;

/// `PROPTEST_CASES` if set, else `default`.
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

// ---------------------------------------------------------------------------
// Mutations
// ---------------------------------------------------------------------------

/// Values that tend to break length and count handling.
const INTERESTING: &[u64] = &[
    0,
    1,
    2,
    7,
    8,
    0x7f,
    0x80,
    0xff,
    0x100,
    0xffff,
    0x1_0000,
    0x7fff_ffff,
    0x8000_0000,
    0xffff_fffe,
    0xffff_ffff,
    0x1_0000_0000,
    1 << 40,
    i64::MAX as u64,
    u64::MAX - 1,
    u64::MAX,
];

#[derive(Debug, Clone)]
enum Mutation {
    Xor(Index, u8),
    Set(Index, u8),
    Insert(Index, Vec<u8>),
    Remove(Index, usize),
    Truncate(Index),
    /// Overwrite a little-endian word of `width` bytes.
    Word(Index, u64, usize),
    /// Copy `len` bytes from one place over another.
    Splice(Index, Index, usize),
}

fn mutation() -> impl Strategy<Value = Mutation> {
    prop_oneof![
        3 => (any::<Index>(), 1u8..).prop_map(|(i, b)| Mutation::Xor(i, b)),
        2 => (any::<Index>(), any::<u8>()).prop_map(|(i, b)| Mutation::Set(i, b)),
        1 => (any::<Index>(), prop::collection::vec(any::<u8>(), 1..16))
            .prop_map(|(i, b)| Mutation::Insert(i, b)),
        1 => (any::<Index>(), 1usize..64).prop_map(|(i, n)| Mutation::Remove(i, n)),
        1 => any::<Index>().prop_map(Mutation::Truncate),
        3 => (any::<Index>(), prop::sample::select(INTERESTING), prop::sample::select(&[1usize, 2, 4, 8][..]))
            .prop_map(|(i, v, w)| Mutation::Word(i, v, w)),
        1 => (any::<Index>(), any::<Index>(), 1usize..64)
            .prop_map(|(a, b, n)| Mutation::Splice(a, b, n)),
    ]
}

fn mutations() -> impl Strategy<Value = Vec<Mutation>> {
    prop::collection::vec(mutation(), 1..4)
}

fn mutate(seed: &[u8], ms: &[Mutation]) -> Vec<u8> {
    let mut v = seed.to_vec();
    for m in ms {
        if v.is_empty() {
            if let Mutation::Insert(_, b) = m {
                v.extend_from_slice(b);
            }
            continue;
        }
        let len = v.len();
        match m {
            Mutation::Xor(i, b) => v[i.index(len)] ^= b,
            Mutation::Set(i, b) => v[i.index(len)] = *b,
            Mutation::Insert(i, b) => {
                let at = i.index(len + 1);
                v.splice(at..at, b.iter().copied());
            }
            Mutation::Remove(i, n) => {
                let at = i.index(len);
                v.drain(at..(at + n).min(len));
            }
            Mutation::Truncate(i) => v.truncate(i.index(len)),
            Mutation::Word(i, val, w) => {
                let at = i.index(len);
                let n = (*w).min(len - at);
                v[at..at + n].copy_from_slice(&val.to_le_bytes()[..n]);
            }
            Mutation::Splice(a, b, n) => {
                let (from, to) = (a.index(len), b.index(len));
                let n = (*n).min(len - from).min(len - to);
                let src = v[from..from + n].to_vec();
                v[to..to + n].copy_from_slice(&src);
            }
        }
    }
    v
}

// ---------------------------------------------------------------------------
// Seeds
// ---------------------------------------------------------------------------

fn noise(label: &str, len: usize) -> Vec<u8> {
    let mut h = blake3::Hasher::new_keyed(&[0x5f; 32]);
    h.update(label.as_bytes());
    let mut out = vec![0u8; len];
    h.finalize_xof().fill(&mut out);
    out
}

fn name(s: &str) -> Name {
    Name::new(s.as_bytes()).unwrap()
}

fn sample_directory() -> Directory {
    let mut sub = Directory::new();
    sub.insert(
        name("link"),
        Node::Symlink {
            target: SymlinkTarget::new(b"../a".to_vec()).unwrap(),
        },
    )
    .unwrap();
    let mut d = Directory::new();
    d.insert(
        name("a"),
        Node::File {
            digest: BlobDigest::of(b"a"),
            size: 1,
            executable: true,
        },
    )
    .unwrap();
    d.insert(
        name("big"),
        Node::File {
            digest: BlobDigest::of(b"big"),
            size: 1 << 20,
            executable: false,
        },
    )
    .unwrap();
    d.insert(name("sub"), sub.as_node()).unwrap();
    d.insert(
        name("z\u{e9}"),
        Node::Symlink {
            target: SymlinkTarget::new(b"/nix/store/x".to_vec()).unwrap(),
        },
    )
    .unwrap();
    d
}

struct Seeds {
    directory: Vec<u8>,
    blob_index: Vec<u8>,
    records: Vec<Vec<u8>>,
    pack: Vec<u8>,
    delta: Vec<u8>,
    delta_record: Vec<u8>,
    delta_pack: Vec<u8>,
    delta_base: Vec<u8>,
    listing: Vec<u8>,
    /// `ekm.v1` content, then `ekm.v2` content.
    manifests_v1: Vec<Vec<u8>>,
    manifests_v2: Vec<Vec<u8>>,
    /// Whole (zstd) manifest and listing files.
    manifest_files: Vec<Vec<u8>>,
}

fn golden(name: &str) -> Vec<u8> {
    let p = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("testdata/cache-v1")
        .join(name);
    std::fs::read(&p).unwrap_or_else(|e| panic!("{}: {e}", p.display()))
}

fn seeds() -> &'static Seeds {
    static SEEDS: OnceLock<Seeds> = OnceLock::new();
    SEEDS.get_or_init(|| {
        let dir = sample_directory();
        let directory = dir.encode();
        let big = noise("big", 140_000);
        let (_, index) = BlobIndex::from_contents(&big).unwrap();
        let blob_index = index.encode();

        let small = b"hello hello hello hello hello hello hello".repeat(20);
        let mut records = vec![
            prepare_record(ObjectKind::Chunk, Digest::of(b"x"), b"x").unwrap(),
            prepare_record(ObjectKind::Chunk, Digest::of(&small), &small).unwrap(),
            prepare_record(ObjectKind::Directory, Digest::of(&directory), &directory).unwrap(),
            prepare_record(
                ObjectKind::BlobIndex,
                BlobDigest::of(&big).digest(),
                &blob_index,
            )
            .unwrap(),
        ];
        let mut pb = PackBuilder::published();
        for r in &records {
            pb.push(r);
        }
        let pack = pb.finish();

        let base = noise("delta-base", 20_000);
        let mut target = base.clone();
        target[5_000..5_040].copy_from_slice(&[0xa5; 40]);
        let d = Delta::compute(&base, &target, 3).unwrap();
        let delta = d.encode();
        let rec = d.record();
        let delta_record = rec.bytes.clone();
        let mut dp = PackBuilder::published();
        dp.push(&rec);
        let delta_pack = dp.finish();
        records.push(rec);

        let listing = Listing::new([
            "0c3x8gy6dj9wxb6bmdv5l8xak91vbmbr-sample-1.0.drv",
            "n5wkd9frr45pa74if5gpz9j7mifg27fh-sample-1.0",
        ])
        .unwrap()
        .encode_content()
        .unwrap();

        let mut manifests_v1 = Vec::new();
        let mut manifests_v2 = Vec::new();
        for f in ["sample.ekm.content", "single-deltas.ekm.content"] {
            let c = golden(f);
            let m = PathManifest::decode_content(&c).unwrap();
            manifests_v1.push(m.encode_content().unwrap());
            manifests_v2.push(ManifestV2::full(&m).unwrap().encode_content().unwrap());
        }
        for f in ["sample.ekm2.content", "based.ekm2.content"] {
            let c = golden(f);
            let m = ManifestV2::decode_content(&c).unwrap();
            manifests_v2.push(m.encode_content().unwrap());
        }
        let manifest_files = vec![golden("sample.ekm"), golden("sample.ekm2")];

        Seeds {
            directory,
            blob_index,
            records: records.into_iter().map(|r| r.bytes).collect(),
            pack,
            delta,
            delta_record,
            delta_pack,
            delta_base: base,
            listing,
            manifests_v1,
            manifests_v2,
            manifest_files,
        }
    })
}

/// A seed from a list, by index.
fn pick(list: &[Vec<u8>], i: Index) -> &[u8] {
    &list[i.index(list.len())]
}

// ---------------------------------------------------------------------------
// Checks: decode never panics; what decodes is canonical
// ---------------------------------------------------------------------------

fn check_directory(b: &[u8]) -> Result<(), TestCaseError> {
    if let Ok(d) = Directory::decode(b) {
        prop_assert_eq!(d.encode(), b);
        prop_assert_eq!(d.encoded_len(), b.len());
    }
    Ok(())
}

fn check_blob_index(b: &[u8]) -> Result<(), TestCaseError> {
    if let Ok(i) = BlobIndex::decode(b) {
        prop_assert_eq!(i.encode(), b);
        prop_assert_eq!(BlobIndex::new(i.chunks().to_vec()).unwrap(), i);
    }
    Ok(())
}

/// A record decodes only if it is canonical: re-preparing its raw data
/// under its key gives a record of the same object with the same codec
/// rules (zstd bytes themselves are not canonical, `FORMATS.md` §0).
fn check_record(b: &[u8]) -> Result<(), TestCaseError> {
    let _ = pack::parse_header(b);
    if let Ok((h, n, raw)) = pack::parse_record_raw(b) {
        prop_assert!(n <= b.len());
        prop_assert_eq!(n as u64, h.record_len());
        prop_assert_eq!(raw.len(), h.raw_len as usize);
        match h.kind {
            ObjectKind::Chunk | ObjectKind::Directory => {
                prop_assert_eq!(Digest::of(&raw), h.digest);
            }
            ObjectKind::BlobIndex => {
                prop_assert_eq!(Some(Digest::of(&raw)), h.check);
                prop_assert!(BlobIndex::decode(&raw).is_ok());
            }
        }
        if h.codec == pack::Codec::Raw {
            let again =
                pack::encode_record(h.kind, h.digest, h.codec, h.raw_len, &raw, h.check).unwrap();
            prop_assert_eq!(&again.bytes[..], &b[..n]);
        }
    }
    if let Ok((d, key, n)) = delta::parse_record(b) {
        prop_assert_eq!(key, d.digest());
        prop_assert_eq!(&d.record().bytes[..], &b[..n]);
    }
    Ok(())
}

fn check_pack(b: &[u8]) -> Result<(), TestCaseError> {
    let _ = pack::parse_pack_header(b);
    if let Ok((records, _)) = PackRecords::new(b) {
        let mut end = pack::PACK_HEADER_LEN;
        let mut ok = true;
        for r in records {
            match r {
                Ok(r) => {
                    prop_assert_eq!(r.offset, end);
                    end += r.bytes.len() as u64;
                }
                Err(_) => {
                    ok = false;
                    break;
                }
            }
        }
        if ok {
            prop_assert_eq!(end, b.len() as u64);
        }
    }
    if let Ok(ds) = delta::parse_delta_pack(b) {
        let mut pb = PackBuilder::published();
        for (d, off, len) in &ds {
            prop_assert_eq!(pb.push(&d.record()), *off);
            prop_assert_eq!(d.record().bytes.len(), *len as usize);
        }
        prop_assert_eq!(pb.finish(), b);
    }
    Ok(())
}

fn check_delta(b: &[u8]) -> Result<(), TestCaseError> {
    if let Ok(d) = Delta::decode(b) {
        prop_assert_eq!(d.encode(), b);
        prop_assert_eq!(d.encoded_len(), b.len());
        // Applying to the right-sized base either fails or yields the
        // target (verified inside `apply`).
        let base = &seeds().delta_base;
        if d.base_size() == base.len() as u64
            && let Ok(t) = d.apply(base)
        {
            prop_assert_eq!(BlobDigest::of(&t), d.target());
        }
    }
    Ok(())
}

fn check_manifest_v1(b: &[u8]) -> Result<(), TestCaseError> {
    if let Ok(m) = PathManifest::decode_content(b) {
        prop_assert_eq!(m.encode_content().unwrap(), b);
        prop_assert!(m.validate().is_ok());
    }
    Ok(())
}

fn check_manifest_v2(b: &[u8]) -> Result<(), TestCaseError> {
    if let Ok(m) = ManifestV2::decode_content(b) {
        prop_assert_eq!(m.encode_content().unwrap(), b);
        prop_assert!(m.validate().is_ok());
        let _ = m.chunk_list();
        let _ = m.into_manifest();
    }
    Ok(())
}

fn check_listing(b: &[u8]) -> Result<(), TestCaseError> {
    if let Ok(l) = Listing::decode_content(b) {
        prop_assert_eq!(l.encode_content().unwrap(), b);
    }
    Ok(())
}

/// Whole files: one zstd frame around the content. The compressed bytes
/// are not canonical, the content is.
fn check_files(b: &[u8]) -> Result<(), TestCaseError> {
    if let Ok(m) = PathManifest::decode(b) {
        let c = m.encode_content().unwrap();
        prop_assert_eq!(PathManifest::decode(&m.encode().unwrap()).unwrap(), m);
        check_manifest_v1(&c)?;
    }
    if let Ok(m) = ManifestV2::decode(b) {
        prop_assert_eq!(ManifestV2::decode(&m.encode().unwrap()).unwrap(), m);
    }
    if let Ok(l) = Listing::decode(b) {
        prop_assert_eq!(Listing::decode(&l.encode().unwrap()).unwrap(), l);
    }
    Ok(())
}

fn check_all(b: &[u8]) -> Result<(), TestCaseError> {
    check_directory(b)?;
    check_blob_index(b)?;
    check_record(b)?;
    check_pack(b)?;
    check_delta(b)?;
    check_manifest_v1(b)?;
    check_manifest_v2(b)?;
    check_listing(b)?;
    check_files(b)?;
    if let Ok(s) = std::str::from_utf8(b) {
        check_cas_root(s)?;
    }
    Ok(())
}

fn check_cas_root(s: &str) -> Result<(), TestCaseError> {
    if let Ok(n) = parse_cas_root(s) {
        prop_assert_eq!(cas_root(&n), s);
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Generated values, for round trips
// ---------------------------------------------------------------------------

fn node() -> impl Strategy<Value = Node> {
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
        prop::collection::vec(1u8..=255, 1..32).prop_map(|b| Node::Symlink {
            target: SymlinkTarget::new(b).unwrap()
        }),
    ]
}

/// A valid chunk list: every chunk but the last at least `CHUNK_MIN`, all
/// at most `CHUNK_MAX`, more than `CHUNK_THRESHOLD` in total.
fn blob_index() -> impl Strategy<Value = BlobIndex> {
    use ekacas::chunking::{CHUNK_MAX, CHUNK_MIN};
    (
        prop::collection::vec((any::<[u8; 32]>(), CHUNK_MIN..=CHUNK_MAX), 1..24),
        any::<[u8; 32]>(),
        1..=CHUNK_MAX,
    )
        .prop_filter_map("not above the threshold", |(body, d, last)| {
            let mut chunks: Vec<BlobChunk> = body
                .into_iter()
                .map(|(d, len)| BlobChunk {
                    digest: ChunkDigest::from_bytes(d),
                    len,
                })
                .collect();
            chunks.push(BlobChunk {
                digest: ChunkDigest::from_bytes(d),
                len: last,
            });
            BlobIndex::new(chunks).ok()
        })
}

// ---------------------------------------------------------------------------
// Properties
// ---------------------------------------------------------------------------

proptest! {
    #![proptest_config(config(256))]

    #[test]
    fn arbitrary_bytes(b in prop::collection::vec(any::<u8>(), 0..512)) {
        check_all(&b)?;
    }

    /// Arbitrary bytes behind a valid prefix (magic, header), so that the
    /// decoders get past their first check.
    #[test]
    fn arbitrary_after_magic(
        which in 0usize..6,
        tail in prop::collection::vec(any::<u8>(), 0..256),
    ) {
        let mut b = match which {
            0 => b"EKM1\0\0\0\0".to_vec(),
            1 => b"EKM2\0\0\0\0".to_vec(),
            2 => b"EKC1\n".to_vec(),
            3 => pack::pack_header(0).to_vec(),
            4 => b"EKOB\x02".to_vec(),
            _ => vec![0x28, 0xb5, 0x2f, 0xfd],
        };
        b.extend_from_slice(&tail);
        check_all(&b)?;
    }

    #[test]
    fn mutated_directory(ms in mutations()) {
        check_directory(&mutate(&seeds().directory, &ms))?;
    }

    #[test]
    fn mutated_blob_index(ms in mutations()) {
        check_blob_index(&mutate(&seeds().blob_index, &ms))?;
    }

    #[test]
    fn mutated_record(i in any::<Index>(), ms in mutations()) {
        check_record(&mutate(pick(&seeds().records, i), &ms))?;
    }

    #[test]
    fn mutated_pack(which in any::<bool>(), ms in mutations()) {
        let s = seeds();
        let seed = if which { &s.pack } else { &s.delta_pack };
        check_pack(&mutate(seed, &ms))?;
    }

    #[test]
    fn mutated_delta(record in any::<bool>(), ms in mutations()) {
        let s = seeds();
        if record {
            check_record(&mutate(&s.delta_record, &ms))?;
        } else {
            check_delta(&mutate(&s.delta, &ms))?;
        }
    }

    #[test]
    fn mutated_manifest_v1(i in any::<Index>(), ms in mutations()) {
        check_manifest_v1(&mutate(pick(&seeds().manifests_v1, i), &ms))?;
    }

    #[test]
    fn mutated_manifest_v2(i in any::<Index>(), ms in mutations()) {
        check_manifest_v2(&mutate(pick(&seeds().manifests_v2, i), &ms))?;
    }

    #[test]
    fn mutated_listing(ms in mutations()) {
        check_listing(&mutate(&seeds().listing, &ms))?;
    }

    #[test]
    fn mutated_files(i in any::<Index>(), ms in mutations()) {
        check_files(&mutate(pick(&seeds().manifest_files, i), &ms))?;
    }

    /// Any decoder fed any other format's seed, mutated.
    #[test]
    fn crossed_seeds(i in any::<Index>(), ms in mutations()) {
        let s = seeds();
        let all: Vec<&[u8]> = [&s.directory, &s.blob_index, &s.pack, &s.delta, &s.listing]
            .into_iter()
            .map(Vec::as_slice)
            .chain(s.manifests_v1.iter().map(Vec::as_slice))
            .chain(s.manifests_v2.iter().map(Vec::as_slice))
            .collect();
        check_all(&mutate(all[i.index(all.len())], &ms))?;
    }

    #[test]
    fn blob_index_round_trips(i in blob_index()) {
        let enc = i.encode();
        prop_assert_eq!(enc.len(), i.encoded_len());
        prop_assert_eq!(BlobIndex::decode(&enc).unwrap(), i);
    }

    #[test]
    fn records_round_trip(
        kind in prop::sample::select(&[ObjectKind::Chunk, ObjectKind::Directory][..]),
        raw in prop_oneof![
            prop::collection::vec(any::<u8>(), 0..2048),
            (any::<u8>(), 0usize..4096).prop_map(|(b, n)| vec![b; n]),
        ],
    ) {
        let rec = prepare_record(kind, Digest::of(&raw), &raw).unwrap();
        let (h, n, back) = pack::parse_record_raw(&rec.bytes).unwrap();
        prop_assert_eq!((h.kind, h.codec, n), (kind, rec.codec, rec.bytes.len()));
        prop_assert_eq!(back, raw);
    }

    #[test]
    fn cas_root_round_trips(n in node()) {
        let s = cas_root(&n);
        prop_assert_eq!(parse_cas_root(&s).unwrap(), n);
    }

    #[test]
    fn listing_round_trips(names in prop::collection::btree_set("[0-9a-df-np-sv-z]{32}-[a-z0-9][a-z0-9.+_-]{0,19}", 0..8)) {
        let l = Listing::new(names.iter().map(String::as_str)).unwrap();
        let c = l.encode_content().unwrap();
        prop_assert_eq!(Listing::decode_content(&c).unwrap(), l.clone());
        prop_assert_eq!(Listing::decode(&l.encode().unwrap()).unwrap(), l);
    }
}

#[test]
fn seeds_are_valid() {
    let s = seeds();
    check_all(&s.directory).unwrap();
    assert!(Directory::decode(&s.directory).is_ok());
    assert!(BlobIndex::decode(&s.blob_index).is_ok());
    for r in &s.records[..4] {
        assert!(pack::parse_record(r).is_ok());
    }
    assert!(delta::parse_record(&s.delta_record).is_ok());
    assert_eq!(PackRecords::published(&s.pack).unwrap().count(), 4);
    assert_eq!(delta::parse_delta_pack(&s.delta_pack).unwrap().len(), 1);
    assert!(Delta::decode(&s.delta).is_ok());
    assert!(Listing::decode_content(&s.listing).is_ok());
    for m in &s.manifests_v1 {
        check_manifest_v1(m).unwrap();
        assert!(PathManifest::decode_content(m).is_ok());
    }
    for m in &s.manifests_v2 {
        check_manifest_v2(m).unwrap();
        assert!(ManifestV2::decode_content(m).is_ok());
    }
    assert!(PathManifest::decode(&s.manifest_files[0]).is_ok());
    assert!(ManifestV2::decode(&s.manifest_files[1]).is_ok());
}

/// A tiny zstd record whose frame declares nearly 4 GiB.
fn bomb_record(kind: ObjectKind) -> Vec<u8> {
    let declared: u32 = 0xffff_fff0;
    // Frame: magic, FHD (4-byte content size, single segment), the size,
    // then one last RLE block of one byte.
    let mut frame = vec![0x28, 0xb5, 0x2f, 0xfd, 0xa0];
    frame.extend_from_slice(&declared.to_le_bytes());
    frame.extend_from_slice(&[0x0b, 0, 0, 0]);
    let mut rec = b"EKOB".to_vec();
    rec.push(kind as u8);
    rec.extend_from_slice(Digest::of(b"x").as_bytes());
    rec.push(1);
    rec.extend_from_slice(&declared.to_le_bytes());
    rec.extend_from_slice(&(frame.len() as u32).to_le_bytes());
    if kind == ObjectKind::BlobIndex {
        rec.extend_from_slice(Digest::of(b"x").as_bytes());
    }
    rec.extend_from_slice(&frame);
    rec
}

/// Directory and blob-index records have no cap on `raw_len` below
/// `u32::MAX` (`FORMATS.md` §2.2), so the frame may declare ~4 GiB. The
/// decoder must fail cleanly, not abort, when that much cannot be
/// allocated (run under `ulimit -v`); the zstd crate reserves fallibly.
/// A frame of real RLE blocks (4 bytes per 128 KiB) does decompress to
/// its declared size before the digest check: concern 277.
#[test]
fn declared_size_bomb() {
    for kind in [ObjectKind::Directory, ObjectKind::BlobIndex] {
        let rec = bomb_record(kind);
        assert!(pack::parse_header(&rec).is_ok());
        assert!(pack::parse_record(&rec).is_err());
    }
}
