//! M4 store API (`docs/m4-design.md` §5.3, §6): path manifests of real
//! paths, verbatim record ingest from a published pack, adopting trees
//! (one-shot and two-phase), the cold tier's lifecycle and pruning, and
//! the v3 migration of an existing v2 DB.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::BTreeSet;
use std::fs;
use std::io::Write as _;
use std::path::{Path, PathBuf};

use ekabuild_core::{
    Hash, HashAlgo, StoreDir, StorePath, UnkeyedValidPathInfo, ValidPathInfo, nix32,
};
use ekabuild_db::{Db, DbOptions, Durability, NewPath, PathState};
use ekabuild_nar::NarWriter;
use ekabuild_store::check::check_invariants;
use ekabuild_store::manifest::{object_keys, render_manifest, tree_of};
use ekabuild_store::objects::{ObjectError, RawRecord};
use ekabuild_store::{
    AddNar, AdoptFailure, AdoptOutcome, AdoptPath, CompactOptions, NarDigest, STORE_MIGRATIONS,
    Store, StoreConfig, StoreError, delete_paths_to_cold, make_tree_writable,
};
use ekacas::PathManifest;
use ekacas::pack::{PackBuilder, PackRecords};
use sha2::Digest as _;

fn sp(n: u64) -> StorePath {
    let mut h = [0u8; 20];
    h[..8].copy_from_slice(&n.to_be_bytes());
    h[19] = 0x55;
    StorePath::from_base_name(&format!("{}-m{n}", nix32::encode(&h))).unwrap()
}

fn pseudo(len: usize, seed: u64) -> Vec<u8> {
    let mut out = vec![0u8; len];
    let mut h = blake3::Hasher::new();
    h.update(&seed.to_le_bytes());
    h.finalize_xof().fill(&mut out);
    out
}

fn file<W: std::io::Write>(w: &mut NarWriter<W>, name: &str, exec: bool, data: &[u8]) {
    w.entry(name.as_bytes()).unwrap();
    w.file(exec, data.len() as u64).unwrap();
    w.write_all(data).unwrap();
}

/// A NAR with a chunked file, small files, a subdirectory and a symlink.
fn nar(v: u64) -> Vec<u8> {
    let mut w = NarWriter::new(Vec::new()).unwrap();
    w.directory().unwrap();
    file(&mut w, "big", false, &pseudo(300_000, 7 + v));
    file(&mut w, "common", true, &pseudo(20_000, 1));
    w.entry(b"lib").unwrap();
    w.directory().unwrap();
    file(&mut w, "own", false, &pseudo(3000 + v as usize, 1000 + v));
    w.end_directory().unwrap();
    w.entry(b"link").unwrap();
    w.symlink(b"lib/own").unwrap();
    w.end_directory().unwrap();
    w.finish().unwrap()
}

fn digest_of(nar: &[u8]) -> NarDigest {
    NarDigest {
        hash: Hash::from_digest(HashAlgo::Sha256, &sha2::Sha256::digest(nar)).unwrap(),
        size: nar.len() as u64,
    }
}

fn open(dir: &Path) -> Store {
    Store::open(dir.join("state"), StoreConfig::isolated()).unwrap()
}

/// Adds `nar` as `p` (cas-only) with `refs` and `sigs`.
fn add(store: &Store, p: &StorePath, nar: &[u8], refs: &[StorePath], sigs: &[&str]) {
    let mut info = UnkeyedValidPathInfo::new(UnkeyedValidPathInfo::dummy_hash());
    info.references = refs.iter().cloned().collect();
    info.sigs = sigs
        .iter()
        .map(|s| ekabuild_core::Signature::parse(s).unwrap())
        .collect();
    store
        .add_nar(
            nar,
            &AddNar {
                path: p.clone(),
                expected: Some(digest_of(nar)),
                info: Some(info),
            },
        )
        .unwrap();
}

fn info_of(p: &StorePath, nar: &[u8], refs: &[StorePath]) -> ValidPathInfo {
    let d = digest_of(nar);
    let mut info = UnkeyedValidPathInfo::new(d.hash);
    info.nar_size = d.size;
    info.references = refs.iter().cloned().collect();
    ValidPathInfo {
        path: p.clone(),
        info,
    }
}

fn is_valid(store: &Store, p: &StorePath) -> bool {
    store
        .db()
        .query_valid(std::slice::from_ref(p))
        .unwrap()
        .contains(p)
}

fn staging_leftovers(store_dir: &Path) -> Vec<String> {
    fs::read_dir(store_dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .filter(|n| n.starts_with("tmp-ekabuild-"))
        .collect()
}

fn remove_tree(path: &Path) {
    if fs::symlink_metadata(path).is_ok_and(|m| m.is_dir()) {
        make_tree_writable(path).unwrap();
        fs::remove_dir_all(path).unwrap();
    } else {
        let _ = fs::remove_file(path);
    }
}

/// A published pack with every object of `p`'s tree, read verbatim from
/// `store`.
fn publish_pack(store: &Store, p: &StorePath) -> Vec<u8> {
    let root = store.root_node(p).unwrap().unwrap();
    let tree = tree_of(store.objects(), &root).unwrap();
    let mut pack = PackBuilder::published();
    for k in object_keys(&tree, &root).unwrap() {
        pack.push_bytes(&store.objects().read_record(k.digest, k.kind).unwrap());
    }
    pack.finish()
}

fn sig(name: &str, seed: u8) -> String {
    ekacas::SecretKey::from_seed(name, &[seed; 32])
        .sign(b"payload")
        .to_string()
}

/// Up to four real paths of `/nix/store` (directories and one file),
/// each under 8 MiB, in a stable order.
fn real_paths() -> Vec<(StorePath, PathBuf)> {
    fn small(p: &Path, budget: &mut i64) -> bool {
        let Ok(m) = fs::symlink_metadata(p) else {
            return false;
        };
        *budget -= m.len() as i64;
        if *budget < 0 {
            return false;
        }
        if m.is_dir() {
            let Ok(rd) = fs::read_dir(p) else {
                return false;
            };
            for e in rd {
                let Ok(e) = e else { return false };
                if !small(&e.path(), budget) {
                    return false;
                }
            }
        }
        true
    }
    let Ok(rd) = fs::read_dir("/nix/store") else {
        return Vec::new();
    };
    let mut names: Vec<String> = rd
        .filter_map(|e| e.ok())
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .filter(|n| !n.ends_with(".drv") && !n.ends_with(".lock"))
        .collect();
    names.sort();
    let (mut dirs, mut files) = (Vec::new(), Vec::new());
    for n in names {
        let Ok(p) = StorePath::from_base_name(&n) else {
            continue;
        };
        let full = Path::new("/nix/store").join(&n);
        let Ok(m) = fs::symlink_metadata(&full) else {
            continue;
        };
        if m.is_dir() && dirs.len() < 3 && small(&full, &mut (8 << 20)) {
            dirs.push((p, full));
        } else if m.is_file() && files.is_empty() && small(&full, &mut (8 << 20)) {
            files.push((p, full));
        }
        if dirs.len() == 3 && !files.is_empty() {
            break;
        }
    }
    dirs.extend(files);
    dirs
}

/// `path_manifest` → encode → decode → render gives the registered
/// narHash, for real paths imported read-only from `/nix/store`.
#[test]
fn manifest_round_trip_real_paths() {
    let paths = real_paths();
    if paths.is_empty() {
        eprintln!("no /nix/store: skipped");
        return;
    }
    let tmp = ekabuild_store::testutil::TestDir::new().unwrap();
    let store_dir = tmp.path().join("store");
    fs::create_dir_all(&store_dir).unwrap();
    let store = open(tmp.path());
    let sd = StoreDir::new("/nix/store");
    for (p, full) in &paths {
        let nar = ekabuild_nar::dump_path(full, Vec::new()).unwrap();
        add(&store, p, &nar, &[], &[&sig("cache.example.org-1", 3)]);
        let r = store
            .materialise(std::slice::from_ref(p), &store_dir)
            .unwrap();
        assert!(r.failed.is_empty(), "{:?}", r.failed);
        store
            .add_path_cas_sigs(
                p,
                &[ekacas::Signature::parse(&sig("cas-1", 4)).unwrap()]
                    .into_iter()
                    .collect(),
            )
            .unwrap();

        let m = store.path_manifest(&sd, p).unwrap();
        assert_eq!(
            m.statement.store_path,
            format!("/nix/store/{}", p.base_name())
        );
        assert_eq!(m.sigs.len(), 1);
        assert_eq!(m.cas_sigs.len(), 1);
        let bytes = m.encode().unwrap();
        let back = PathManifest::decode(&bytes).unwrap();
        assert_eq!(back, m);
        let rendered = render_manifest(store.objects(), &back, Vec::new()).unwrap();
        assert_eq!(rendered, nar, "{p}");
        let d = digest_of(&rendered);
        assert_eq!(d.hash.digest(), &back.statement.nar_hash[..]);
        assert_eq!(d.size, back.statement.nar_size);
    }
    // Not valid: no manifest.
    let p = sp(1);
    add(&store, &p, &nar(1), &[], &[]);
    assert!(store.path_manifest(&sd, &p).is_err());
}

/// Records from a published pack (built by `PackBuilder`) are verified,
/// appended verbatim, committed with `adopt_tree`, and deduplicated; a
/// corrupt batch writes nothing.
#[test]
fn ingest_records_from_published_pack() {
    let tmp = ekabuild_store::testutil::TestDir::new().unwrap();
    let (a_dir, b_dir) = (tmp.path().join("a"), tmp.path().join("b"));
    let store_dir = tmp.path().join("store");
    fs::create_dir_all(&store_dir).unwrap();
    let src = open(&a_dir);
    let dst = open(&b_dir);
    let p = sp(10);
    let n = nar(10);
    add(&src, &p, &n, &[], &[]);
    let pack = publish_pack(&src, &p);
    let records: Vec<_> = PackRecords::published(&pack)
        .unwrap()
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    assert!(records.len() > 5);
    let raw: Vec<RawRecord<'_>> = records.iter().map(RawRecord::from).collect();

    // A flipped byte in one record: the whole batch is refused.
    let mut bad = records[2].bytes.to_vec();
    let last = bad.len() - 1;
    bad[last] ^= 1;
    let mut with_bad = raw.clone();
    with_bad[2] = RawRecord(&bad);
    let err = dst.objects().ingest_records(&with_bad).unwrap_err();
    assert!(
        matches!(err, ObjectError::BadRecord { index: 2, .. }),
        "{err}"
    );
    assert_eq!(dst.objects().pending_len(), 0);
    // Trailing bytes after a record are refused too.
    let mut long = records[0].bytes.to_vec();
    long.push(0);
    assert!(dst.objects().ingest_records(&[RawRecord(&long)]).is_err());

    let set = dst.objects().ingest_records(&raw).unwrap();
    assert_eq!(set.len(), records.len());
    assert_eq!(dst.objects().pending_len(), records.len());
    // Verbatim: the stored record is byte-identical.
    for r in &records {
        let got = dst
            .objects()
            .read_record(r.header.digest, r.header.kind)
            .unwrap();
        assert_eq!(got, r.bytes);
    }
    // Pending again: already there, tracked, nothing appended.
    let again = dst.objects().ingest_records(&raw).unwrap();
    assert_eq!(again.len(), records.len());
    assert_eq!(dst.objects().pending_len(), records.len());

    let root = src.root_node(&p).unwrap().unwrap();
    dst.adopt_tree(&store_dir, &info_of(&p, &n, &[]), &root)
        .unwrap();
    assert!(is_valid(&dst, &p));
    assert_eq!(dst.objects().pending_len(), 0);
    assert_eq!(dst.write_nar(&p, Vec::new()).unwrap(), n);
    assert_eq!(
        ekabuild_nar::dump_path(&store_dir.join(p.base_name()), Vec::new()).unwrap(),
        n
    );
    // Committed: a new batch is all dedup hits.
    assert!(dst.objects().ingest_records(&raw).unwrap().is_empty());
    let c = check_invariants(&dst, Some(&store_dir)).unwrap();
    assert!(c.is_clean(), "{:?}", c.problems);
}

/// `adopt_tree` refuses a narHash mismatch and leaves no row and no
/// staging; a missing object or an invalid reference fails too; the
/// two-phase API commits a chain in one batch.
#[test]
fn adopt_tree_checks() {
    let tmp = ekabuild_store::testutil::TestDir::new().unwrap();
    let store_dir = tmp.path().join("store");
    fs::create_dir_all(&store_dir).unwrap();
    let src = open(&tmp.path().join("src"));
    let dst = open(&tmp.path().join("dst"));
    let (a, b, c) = (sp(20), sp(21), sp(22));
    let (na, nb, nc) = (nar(20), nar(21), nar(22));
    add(&src, &a, &na, &[], &[]);
    add(&src, &b, &nb, std::slice::from_ref(&a), &[]);
    add(&src, &c, &nc, &[], &[]);
    let root = |p: &StorePath| src.root_node(p).unwrap().unwrap();

    // Missing objects.
    let e = dst
        .adopt_tree(&store_dir, &info_of(&a, &na, &[]), &root(&a))
        .unwrap_err();
    assert!(
        matches!(e, StoreError::Object(ObjectError::NotFound { .. })),
        "{e}"
    );
    let r = dst
        .adopt_trees(
            &store_dir,
            vec![AdoptPath::new(info_of(&a, &na, &[]), root(&a))],
        )
        .unwrap();
    assert!(matches!(r.failed[0].1, AdoptFailure::MissingObjects(ref k) if !k.is_empty()));

    for p in [&a, &b, &c] {
        let pack = publish_pack(&src, p);
        let recs: Vec<_> = PackRecords::published(&pack)
            .unwrap()
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        let raw: Vec<RawRecord<'_>> = recs.iter().map(RawRecord::from).collect();
        let set = dst.objects().ingest_records(&raw).unwrap();
        if *p == c {
            // Committed alone, before any path refers to them.
            assert!(dst.objects().commit_set(&set).unwrap() > 0);
        }
    }

    // A narHash mismatch: a's tree claimed as c's content.
    let e = dst
        .adopt_tree(&store_dir, &info_of(&c, &nc, &[]), &root(&a))
        .unwrap_err();
    assert!(matches!(e, StoreError::NarMismatch { .. }), "{e}");
    assert!(dst.path_record(&c).unwrap().is_none());
    assert!(!store_dir.join(c.base_name()).exists());
    assert!(staging_leftovers(&store_dir).is_empty());

    // b's reference a is neither valid nor in the batch.
    let r = dst
        .adopt_trees(
            &store_dir,
            vec![AdoptPath::new(
                info_of(&b, &nb, std::slice::from_ref(&a)),
                root(&b),
            )],
        )
        .unwrap();
    assert_eq!(r.failed[0].1, AdoptFailure::Reference(a.clone()));
    assert!(dst.path_record(&b).unwrap().is_none());

    // In one batch, a mismatch on a fails its referrer b; c goes through.
    let mut bad_a = info_of(&a, &na, &[]);
    bad_a.info.nar_size += 1;
    let r = dst
        .adopt_trees(
            &store_dir,
            vec![
                AdoptPath::new(info_of(&b, &nb, std::slice::from_ref(&a)), root(&b)),
                AdoptPath::new(bad_a, root(&a)),
                AdoptPath::new(info_of(&c, &nc, &[]), root(&c)),
            ],
        )
        .unwrap();
    assert_eq!(r.adopted, std::slice::from_ref(&c));
    assert_eq!(r.failed.len(), 2, "{:?}", r.failed);
    assert!(!store_dir.join(a.base_name()).exists());
    assert!(!store_dir.join(b.base_name()).exists());
    assert!(staging_leftovers(&store_dir).is_empty());

    // Two-phase: stage b then a, commit both at once.
    let sb = dst
        .stage_tree(
            &store_dir,
            AdoptPath::new(info_of(&b, &nb, std::slice::from_ref(&a)), root(&b)),
        )
        .unwrap();
    let mut ia = AdoptPath::new(info_of(&a, &na, &[]), root(&a));
    ia.cas_sigs
        .insert(ekacas::Signature::parse(&sig("cas-1", 9)).unwrap());
    let sa = dst.stage_tree(&store_dir, ia).unwrap();
    assert!(sa.matches() && sb.matches());
    assert!(
        !store_dir.join(a.base_name()).exists(),
        "staged is not visible"
    );
    let r = dst.commit_staged(vec![sb, sa]).unwrap();
    assert_eq!(r.adopted.len(), 2, "{:?}", r.failed);
    assert!(is_valid(&dst, &a) && is_valid(&dst, &b));
    assert_eq!(dst.path_cas_sigs(&a).unwrap().len(), 1);
    assert!(staging_leftovers(&store_dir).is_empty());
    // Already valid.
    let r = dst
        .adopt_trees(
            &store_dir,
            vec![AdoptPath::new(info_of(&a, &na, &[]), root(&a))],
        )
        .unwrap();
    assert_eq!(r.already, std::slice::from_ref(&a));
    // A staged mismatch is refused at commit.
    let mut bad_c = info_of(&c, &nc, &[]);
    bad_c.path = sp(23);
    let s = dst
        .stage_tree(&store_dir, AdoptPath::new(bad_c, root(&a)))
        .unwrap();
    assert!(!s.matches());
    let r = dst.commit_staged(vec![s]).unwrap();
    assert!(matches!(r.failed[0].1, AdoptFailure::NarMismatch { .. }));
    assert!(dst.path_record(&sp(23)).unwrap().is_none());
    assert!(staging_leftovers(&store_dir).is_empty());

    let ch = check_invariants(&dst, Some(&store_dir)).unwrap();
    assert!(ch.is_clean(), "{:?}", ch.problems);
}

/// GC by liveness → cold (metadata kept, never valid) → re-materialised
/// with no download → valid; `DeleteSpecific` leaves no cold row;
/// compaction prunes cold rows with their dead roots.
/// The group commit of [`Store::submit_staged`] (M7 WP11, concern 96): a
/// chain submitted before any of it is valid becomes valid in closure
/// order (one batch, or the referrer in a later one); a failed path fails
/// its referrers whether they are in its batch or a later one.
#[test]
fn queued_group_commit() {
    let tmp = ekabuild_store::testutil::TestDir::new().unwrap();
    let store_dir = tmp.path().join("store");
    fs::create_dir_all(&store_dir).unwrap();
    let src = open(&tmp.path().join("src"));
    let dst = open(&tmp.path().join("dst"));
    let (a, b, c, d) = (sp(30), sp(31), sp(32), sp(33));
    let (na, nb, nc, nd) = (nar(30), nar(31), nar(32), nar(33));
    add(&src, &a, &na, &[], &[]);
    add(&src, &b, &nb, std::slice::from_ref(&a), &[]);
    add(&src, &c, &nc, &[], &[]);
    add(&src, &d, &nd, std::slice::from_ref(&c), &[]);
    let root = |p: &StorePath| src.root_node(p).unwrap().unwrap();
    for p in [&a, &b, &c, &d] {
        let pack = publish_pack(&src, p);
        let recs: Vec<_> = PackRecords::published(&pack)
            .unwrap()
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        let raw: Vec<RawRecord<'_>> = recs.iter().map(RawRecord::from).collect();
        dst.objects().ingest_verified_records(&raw).unwrap();
    }
    let stage = |info: ValidPathInfo, p: &StorePath| {
        dst.stage_tree(&store_dir, AdoptPath::new(info, root(p)))
            .unwrap()
    };

    // a then b (b refers to a); b's ticket is waited for first, from
    // another thread, while neither is valid.
    let ta = dst.submit_staged(stage(info_of(&a, &na, &[]), &a));
    let tb = dst.submit_staged(stage(info_of(&b, &nb, std::slice::from_ref(&a)), &b));
    std::thread::scope(|s| {
        let wb = s.spawn(|| dst.wait_staged(tb).unwrap());
        assert_eq!(wb.join().unwrap(), AdoptOutcome::Adopted);
        assert_eq!(dst.wait_staged(ta).unwrap(), AdoptOutcome::Adopted);
    });
    assert!(is_valid(&dst, &a) && is_valid(&dst, &b));
    // Again: already valid.
    let t = dst.submit_staged(stage(info_of(&a, &na, &[]), &a));
    assert_eq!(dst.wait_staged(t).unwrap(), AdoptOutcome::AlreadyValid);

    // c renders to a different NAR than its statement says: it fails, and
    // so does d, which refers to it, though d is committed in a later
    // batch.
    let mut bad_c = info_of(&c, &nc, &[]);
    bad_c.info.nar_size += 1;
    let tc = dst.submit_staged(stage(bad_c, &c));
    assert!(matches!(
        dst.wait_staged(tc).unwrap(),
        AdoptOutcome::Failed(AdoptFailure::NarMismatch { .. })
    ));
    let td = dst.submit_staged(stage(info_of(&d, &nd, std::slice::from_ref(&c)), &d));
    assert_eq!(
        dst.wait_staged(td).unwrap(),
        AdoptOutcome::Failed(AdoptFailure::Reference(c.clone()))
    );
    // In one batch too.
    let mut bad_c = info_of(&c, &nc, &[]);
    bad_c.info.nar_size += 1;
    let tc = dst.submit_staged(stage(bad_c, &c));
    let td = dst.submit_staged(stage(info_of(&d, &nd, std::slice::from_ref(&c)), &d));
    assert!(matches!(
        dst.wait_staged(td).unwrap(),
        AdoptOutcome::Failed(AdoptFailure::Reference(_))
    ));
    assert!(matches!(
        dst.wait_staged(tc).unwrap(),
        AdoptOutcome::Failed(AdoptFailure::NarMismatch { .. })
    ));
    assert!(!is_valid(&dst, &c) && !is_valid(&dst, &d));
    assert!(!store_dir.join(c.base_name()).exists());
    assert!(!store_dir.join(d.base_name()).exists());
    assert!(staging_leftovers(&store_dir).is_empty());

    let ch = check_invariants(&dst, Some(&store_dir)).unwrap();
    assert!(ch.is_clean(), "{:?}", ch.problems);
}

#[test]
fn cold_tier_lifecycle() {
    let tmp = ekabuild_store::testutil::TestDir::new().unwrap();
    let store_dir = tmp.path().join("store");
    fs::create_dir_all(&store_dir).unwrap();
    let store = open(tmp.path());
    let (a, b, c) = (sp(30), sp(31), sp(32));
    let (na, nb, nc) = (nar(30), nar(31), nar(32));
    let s1 = sig("cache.example.org-1", 5);
    add(&store, &a, &na, &[], &[&s1]);
    add(&store, &b, &nb, &[a.clone(), b.clone()], &[]);
    add(&store, &c, &nc, &[], &[]);
    let r = store
        .materialise(&[a.clone(), b.clone(), c.clone()], &store_dir)
        .unwrap();
    assert!(r.failed.is_empty());
    let cas_sig: BTreeSet<_> = [ekacas::Signature::parse(&sig("cas-1", 6)).unwrap()].into();
    store.add_path_cas_sigs(&a, &cas_sig).unwrap();
    let before_a = store.path_record(&a).unwrap().unwrap();
    let objects_before = store.indexed_objects().unwrap().len();
    let packs_before = store.pack_bytes().unwrap();

    // GC by liveness: a and b in one set (their edge goes first), c by
    // `DeleteSpecific`.
    let (x, y) = (a.clone(), b.clone());
    store
        .db()
        .write(Durability::Durable, move |t| {
            delete_paths_to_cold(t, &[y, x])
        })
        .unwrap();
    let z = c.clone();
    store
        .db()
        .write(Durability::Durable, move |t| t.delete_paths(&[z]))
        .unwrap();
    for p in [&a, &b, &c] {
        remove_tree(&store_dir.join(p.base_name()));
        assert!(!is_valid(&store, p));
        assert!(store.path_record(p).unwrap().is_none());
    }
    assert_eq!(store.cold_paths().unwrap(), {
        let mut v = vec![a.clone(), b.clone()];
        v.sort();
        v
    });
    assert!(
        store.cold_path(&c).unwrap().is_none(),
        "DeleteSpecific is not cold"
    );
    let ca = store.cold_path(&a).unwrap().unwrap();
    assert_eq!(ca.info.info.nar_hash, before_a.info.info.nar_hash);
    assert_eq!(ca.info.info.sigs, before_a.info.info.sigs);
    assert_eq!(ca.cas_sigs, cas_sig);
    let cb = store.cold_path(&b).unwrap().unwrap();
    assert_eq!(cb.info.info.references, [a.clone(), b.clone()].into());
    // Never valid, and invisible to every validity query.
    assert!(
        store
            .db()
            .query_valid(&[a.clone(), b.clone()])
            .unwrap()
            .is_empty()
    );
    let hp = a.hash_part().to_owned();
    assert!(
        store
            .db()
            .read(|r| r.query_path_from_hash_part(&hp))
            .unwrap()
            .is_none()
    );
    let ch = check_invariants(&store, Some(&store_dir)).unwrap();
    assert!(ch.is_clean(), "{:?}", ch.problems);

    // Retention keeps the objects: compaction (default policy) keeps the
    // cold rows.
    let rep = store.compact_objects(&CompactOptions::default()).unwrap();
    assert_eq!(rep.cold_pruned, 0);
    assert_eq!(store.cold_paths().unwrap().len(), 2);

    // b's reference a is cold too: realised in the same batch, no download.
    let r = store
        .adopt_cold(&store_dir, &[b.clone(), a.clone()])
        .unwrap();
    assert_eq!(r.adopted.len(), 2, "{:?}", r.failed);
    assert!(is_valid(&store, &a) && is_valid(&store, &b));
    assert_eq!(store.indexed_objects().unwrap().len(), objects_before);
    assert_eq!(store.pack_bytes().unwrap(), packs_before);
    assert!(store.cold_paths().unwrap().is_empty());
    let back = store.path_record(&a).unwrap().unwrap();
    assert_eq!(back.info.info.sigs, before_a.info.info.sigs);
    assert_eq!(store.path_cas_sigs(&a).unwrap(), cas_sig);
    assert_eq!(
        ekabuild_nar::dump_path(&store_dir.join(b.base_name()), Vec::new()).unwrap(),
        nb
    );
    // c was not cold.
    let r = store
        .adopt_cold(&store_dir, std::slice::from_ref(&c))
        .unwrap();
    assert_eq!(r.failed.len(), 1);
    let ch = check_invariants(&store, Some(&store_dir)).unwrap();
    assert!(ch.is_clean(), "{:?}", ch.problems);

    // Registering a cold path again (e.g. a rebuild) removes its row.
    let (x, y) = (a.clone(), b.clone());
    store
        .db()
        .write(Durability::Durable, move |t| {
            delete_paths_to_cold(t, &[y, x])
        })
        .unwrap();
    remove_tree(&store_dir.join(a.base_name()));
    remove_tree(&store_dir.join(b.base_name()));
    add(&store, &a, &na, &[], &[]);
    assert_eq!(store.cold_paths().unwrap(), std::slice::from_ref(&b));

    // Retention over: compaction prunes b's cold row before its objects.
    let rep = store
        .compact_objects(
            &CompactOptions::default().with_retention_period(std::time::Duration::ZERO),
        )
        .unwrap();
    assert_eq!(rep.cold_pruned, 1);
    assert!(store.cold_paths().unwrap().is_empty());
    let ch = check_invariants(&store, Some(&store_dir)).unwrap();
    assert!(ch.is_clean(), "{:?}", ch.problems);

    // Over the byte budget: pruned too, unless a registered path shares
    // the root.
    let d = sp(33);
    add(&store, &d, &nar(33), &[], &[]);
    store
        .materialise(std::slice::from_ref(&d), &store_dir)
        .unwrap();
    let x = d.clone();
    store
        .db()
        .write(Durability::Durable, move |t| delete_paths_to_cold(t, &[x]))
        .unwrap();
    assert_eq!(store.cold_paths().unwrap(), std::slice::from_ref(&d));
    let rep = store
        .compact_objects(&CompactOptions::default().with_retention_max_bytes(0))
        .unwrap();
    assert_eq!(rep.cold_pruned, 1);
    let ch = check_invariants(&store, Some(&store_dir)).unwrap();
    assert!(ch.is_clean(), "{:?}", ch.problems);
}

/// A cold path whose objects are gone fails and leaves the cold tier.
#[test]
fn cold_path_with_missing_objects_is_forgotten() {
    let tmp = ekabuild_store::testutil::TestDir::new().unwrap();
    let store_dir = tmp.path().join("store");
    fs::create_dir_all(&store_dir).unwrap();
    let store = open(tmp.path());
    let a = sp(40);
    add(&store, &a, &nar(40), &[], &[]);
    store
        .materialise(std::slice::from_ref(&a), &store_dir)
        .unwrap();
    let x = a.clone();
    store
        .db()
        .write(Durability::Durable, move |t| delete_paths_to_cold(t, &[x]))
        .unwrap();
    remove_tree(&store_dir.join(a.base_name()));
    // Drop the objects behind the cold tier's back.
    store
        .db()
        .write(Durability::Durable, |t| {
            t.conn().execute("delete from objects", [])?;
            Ok(())
        })
        .unwrap();
    let r = store
        .adopt_cold(&store_dir, std::slice::from_ref(&a))
        .unwrap();
    assert!(matches!(r.failed[0].1, AdoptFailure::MissingObjects(_)));
    assert!(store.cold_paths().unwrap().is_empty());
    assert!(!is_valid(&store, &a));
}

/// A DB at ekabuild-store schema v2 is migrated to v3 on open, keeping
/// its paths, which can then go cold.
#[test]
fn migrates_existing_v2_db() {
    let tmp = ekabuild_store::testutil::TestDir::new().unwrap();
    let state = tmp.path().join("state");
    fs::create_dir_all(state.join("db")).unwrap();
    let a = sp(50);
    {
        let db = Db::open(
            state.join("db/ekabuild.sqlite"),
            DbOptions {
                migrations: vec![&STORE_MIGRATIONS[..2]],
                ..DbOptions::default()
            },
        )
        .unwrap();
        let mut info = UnkeyedValidPathInfo::new(UnkeyedValidPathInfo::dummy_hash());
        info.nar_size = 1;
        let np = NewPath::new(
            ValidPathInfo {
                path: a.clone(),
                info,
            },
            PathState::CasOnly,
        );
        db.register_valid_paths(vec![np], Durability::Durable)
            .unwrap();
        let v: u32 = db
            .read(|r| {
                Ok(r.conn().query_row(
                    "select max(version) from schema_migrations where domain = 'ekabuild-store'",
                    [],
                    |row| row.get(0),
                )?)
            })
            .unwrap();
        assert_eq!(v, 2);
        db.checkpoint().unwrap();
    }
    let store = Store::open(&state, StoreConfig::isolated()).unwrap();
    let v: u32 = store
        .db()
        .read(|r| {
            Ok(r.conn().query_row(
                "select max(version) from schema_migrations where domain = 'ekabuild-store'",
                [],
                |row| row.get(0),
            )?)
        })
        .unwrap();
    // v3 (cold tier) and v4 (inventory journal).
    assert_eq!(v as usize, STORE_MIGRATIONS.len());
    assert!(store.path_record(&a).unwrap().is_some());
    // The journal starts empty: a cas-only path is not valid.
    let inv = store.inventory_since(0, 0).unwrap();
    assert!(inv.full && inv.added.is_empty());
    assert!(store.cold_paths().unwrap().is_empty());
    // A cas-only path never goes cold.
    let x = a.clone();
    store
        .db()
        .write(Durability::Durable, move |t| delete_paths_to_cold(t, &[x]))
        .unwrap();
    assert!(store.path_record(&a).unwrap().is_none());
    assert!(store.cold_paths().unwrap().is_empty());
    let ch = check_invariants(&store, None).unwrap();
    assert!(ch.is_clean(), "{:?}", ch.problems);
    drop(store);
    // An older build that knows only v2 refuses the migrated DB.
    let e = Db::open(
        state.join("db/ekabuild.sqlite"),
        DbOptions {
            migrations: vec![&STORE_MIGRATIONS[..2]],
            ..DbOptions::default()
        },
    );
    assert!(e.is_err());
}
