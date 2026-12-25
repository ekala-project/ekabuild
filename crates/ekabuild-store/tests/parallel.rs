//! Intra-path parallel ingest stores exactly what sequential ingest stores.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::fs;
use std::path::Path;

use ekabuild_core::{Hash, HashAlgo, StorePath, UnkeyedValidPathInfo, nix32};
use ekabuild_nar::dump_path;
use ekabuild_store::check::check_invariants;
use ekabuild_store::objects::list_packs;
use ekabuild_store::{AddNar, AddOutcome, NarDigest, Store, StoreConfig, StoreError};
use sha2::Digest as _;

fn sp(seed: u32, name: &str) -> StorePath {
    let mut h = [0u8; 20];
    h[..4].copy_from_slice(&seed.to_be_bytes());
    h[19] = 0x22;
    StorePath::from_base_name(&format!("{}-{name}", nix32::encode(&h))).unwrap()
}

fn pseudo(len: usize, seed: u64) -> Vec<u8> {
    let mut out = vec![0u8; len];
    let mut h = blake3::Hasher::new();
    h.update(&seed.to_le_bytes());
    h.finalize_xof().fill(&mut out);
    out
}

/// Compressible pseudo-text, so zstd records differ from raw ones.
fn text(len: usize, seed: u64) -> Vec<u8> {
    let words = [
        &b"lorem "[..],
        b"ipsum ",
        b"dolor ",
        b"sit ",
        b"amet\n",
        b"nix ",
    ];
    let r = pseudo(len, seed);
    let mut out = Vec::with_capacity(len + 8);
    let mut i = 0;
    while out.len() < len {
        out.extend_from_slice(words[r[i % r.len()] as usize % words.len()]);
        i += 1;
    }
    out.truncate(len);
    out
}

/// Trees that exercise every ordering case of the pipeline: chunked and
/// single-chunk files at the threshold, repeats inside one NAR (files,
/// chunks within a file, whole directories), empty files and directories,
/// and many small objects (batches closed by object count).
fn build(root: &Path, seed: u64) {
    fs::create_dir_all(root.join("a/sub/empty")).unwrap();
    fs::create_dir_all(root.join("b/sub/empty")).unwrap();
    fs::create_dir_all(root.join("many")).unwrap();
    fs::write(root.join("a/sub/x"), text(70_000, seed)).unwrap();
    fs::write(root.join("b/sub/x"), text(70_000, seed)).unwrap(); // same dir twice
    fs::write(root.join("big1"), pseudo(5 << 20, seed)).unwrap();
    fs::write(root.join("big2"), pseudo(5 << 20, seed)).unwrap(); // same file twice
    fs::write(root.join("text"), text(9 << 20, seed + 1)).unwrap();
    fs::write(root.join("zeros"), vec![0u8; 3 << 20]).unwrap(); // repeated chunks
    fs::write(root.join("t64k"), pseudo(65_536, seed + 2)).unwrap();
    fs::write(root.join("t64k1"), pseudo(65_537, seed + 3)).unwrap();
    fs::write(root.join("empty"), b"").unwrap();
    for i in 0..700u64 {
        fs::write(
            root.join(format!("many/f{i:04}")),
            text(100 + i as usize, i),
        )
        .unwrap();
    }
    std::os::unix::fs::symlink("big1", root.join("link")).unwrap();
}

fn digest_of(nar: &[u8]) -> NarDigest {
    NarDigest {
        hash: Hash::from_digest(HashAlgo::Sha256, &sha2::Sha256::digest(nar)).unwrap(),
        size: nar.len() as u64,
    }
}

fn add(
    store: &Store,
    path: &StorePath,
    nar: &[u8],
    expected: Option<NarDigest>,
) -> Result<AddOutcome, StoreError> {
    store.add_nar(
        nar,
        &AddNar {
            path: path.clone(),
            expected,
            info: Some(UnkeyedValidPathInfo::new(UnkeyedValidPathInfo::dummy_hash())),
        },
    )
}

/// Runs the same ingest sequence on `store`; returns every outcome.
fn run(store: &Store, nars: &[(StorePath, Vec<u8>)]) -> Vec<String> {
    let mut out = Vec::new();
    for (i, (p, nar)) in nars.iter().enumerate() {
        let d = digest_of(nar);
        if i == 1 {
            // A rejected ingest first: its objects stay pending, and the
            // accepted ingest of the same content must find them there.
            let mut bad = d.clone();
            bad.size += 1;
            let e = add(store, p, nar, Some(bad)).unwrap_err();
            assert!(matches!(e, StoreError::NarMismatch { .. }), "{e}");
            out.push("rejected".to_owned());
        }
        out.push(format!("{:?}", add(store, p, nar, Some(d)).unwrap()));
    }
    out
}

fn packs(store: &Store) -> Vec<(u32, Vec<u8>)> {
    list_packs(store.objects().packs_dir())
        .unwrap()
        .into_iter()
        .map(|(id, p)| (id, fs::read(p).unwrap()))
        .collect()
}

#[test]
fn parallel_ingest_is_byte_identical_to_sequential() {
    let tmp = ekabuild_store::testutil::TestDir::new().unwrap();
    let mut nars = Vec::new();
    for (i, seed) in [1u64, 2, 1].iter().enumerate() {
        let root = tmp.path().join(format!("src{i}"));
        build(&root, *seed);
        // The third tree shares most content with the first.
        if i == 2 {
            fs::write(root.join("extra"), text(200_000, 99)).unwrap();
        }
        nars.push((
            sp(i as u32, &format!("p{i}")),
            dump_path(&root, Vec::new()).unwrap(),
        ));
    }

    let seq_cfg = StoreConfig::isolated()
        .with_pack_target_size(8 << 20)
        .with_ingest_threads(0);
    // Tiny in-flight cap: the parser keeps hitting backpressure.
    let par_cfg = StoreConfig::isolated()
        .with_pack_target_size(8 << 20)
        .with_ingest_threads(6)
        .with_parallel_ingest_min(0)
        .with_ingest_inflight_cap(1);
    let seq = Store::open(tmp.path().join("seq"), seq_cfg).unwrap();
    let par = Store::open(tmp.path().join("par"), par_cfg).unwrap();

    let a = run(&seq, &nars);
    let b = run(&par, &nars);
    assert_eq!(
        a, b,
        "outcomes (root nodes, narHash, object and byte counts)"
    );
    // Same objects at the same locations ...
    assert_eq!(
        seq.indexed_objects().unwrap(),
        par.indexed_objects().unwrap()
    );
    // ... and the same pack files, byte for byte.
    let (pa, pb) = (packs(&seq), packs(&par));
    assert!(
        pa.len() > 1,
        "expected pack rotation, got {} packs",
        pa.len()
    );
    assert_eq!(pa.len(), pb.len());
    for ((ia, da), (ib, db)) in pa.iter().zip(&pb) {
        assert_eq!(ia, ib);
        assert!(da == db, "pack {ia} differs");
    }
    for (p, nar) in &nars {
        assert_eq!(seq.root_node(p).unwrap(), par.root_node(p).unwrap());
        let rendered = par.write_nar(p, Vec::new()).unwrap();
        assert!(rendered == *nar, "render of {p}");
    }
    let r = check_invariants(&par, None).unwrap();
    assert!(r.is_clean(), "{:?}", r.problems);
}

#[test]
fn parallel_ingest_rejects_bad_streams() {
    let tmp = ekabuild_store::testutil::TestDir::new().unwrap();
    let root = tmp.path().join("src");
    build(&root, 7);
    let nar = dump_path(&root, Vec::new()).unwrap();
    let store = Store::open(
        tmp.path().join("st"),
        StoreConfig::isolated()
            .with_ingest_threads(3)
            .with_parallel_ingest_min(0),
    )
    .unwrap();
    let p = sp(9, "bad");
    // Truncated in the middle of a chunked file, and at the very end.
    for cut in [nar.len() / 2, nar.len() - 1] {
        let e = add(&store, &p, &nar[..cut], None).unwrap_err();
        assert!(
            matches!(e, StoreError::Nar(_) | StoreError::Object(_)),
            "{e}"
        );
        assert!(store.root_node(&p).unwrap().is_none());
    }
    // The full stream still ingests afterwards.
    add(&store, &p, &nar, Some(digest_of(&nar))).unwrap();
    let r = check_invariants(&store, None).unwrap();
    assert!(r.is_clean(), "{:?}", r.problems);
}
