//! On-demand deltas between two daemons of this process (`CasDeltas`,
//! `docs/m6-design.md` §7, M6c): the holder serves a worker connection
//! over an in-memory duplex; the asker plans, applies and verifies, then
//! fetches what is still missing and adopts the path (its NAR re-rendered
//! and checked).

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::BTreeMap;
use std::io::Write as _;
use std::path::Path;
use std::sync::Arc;

use ekabuild_config::{DaemonSettings, NixPaths};
use ekabuild_core::{Hash, HashAlgo, StorePath, UnkeyedValidPathInfo, ValidPathInfo};
use ekabuild_nar::NarWriter;
use ekabuild_wire::cas::{self as wcas, DeltaWant, ObjectKey};
use ekabuild_wire::client::cas::{
    DeltaSink, PackSink, ResumeOptions, TransferError, fetch_deltas, fetch_resumable,
};
use ekabuild_wire::client::{WorkerClient, WorkerClientConfig};
use ekabuild_wire::daemon::{ServerConfig, ServerConnection, serve_connection};
use ekabuild_wire::version::{FEATURE_EKABUILD_CAS, FEATURE_EKABUILD_CAS_DELTA};
use ekacas::delta::Delta;
use ekacas::{BlobDigest, PathManifest};
use tokio::io::{DuplexStream, ReadHalf, WriteHalf};

use super::*;
use crate::session::Session;

pub(crate) fn daemon(dir: &Path) -> Arc<Daemon> {
    let mut paths = NixPaths::from_vars(|_| None).unwrap();
    paths.relocate(&dir.join("home"), &BTreeMap::new()).unwrap();
    for d in [
        paths.real_store_dir.clone().unwrap(),
        paths.ekabuild_state_dir.clone(),
        paths.ekabuild_state_dir.join("tmp"),
    ] {
        std::fs::create_dir_all(d).unwrap();
    }
    let store = ekabuild_store::Store::open(
        &paths.ekabuild_state_dir,
        ekabuild_store::StoreConfig::isolated(),
    )
    .unwrap();
    let settings = DaemonSettings {
        substituters: Vec::new(),
        ..DaemonSettings::default()
    };
    let subst = crate::subst::SubstPool::new(&settings, paths.store_dir.clone());
    let tmp = paths.ekabuild_state_dir.join("tmp");
    Arc::new(Daemon::new(store, paths, settings, tmp, subst))
}

pub(crate) fn pseudo(len: usize, seed: u64) -> Vec<u8> {
    let mut out = vec![0u8; len];
    let mut h = blake3::Hasher::new();
    h.update(&seed.to_le_bytes());
    h.finalize_xof().fill(&mut out);
    out
}

/// The 1 MiB "binary" of a package: `rebuild` rewrites 24 bytes every
/// 32 KiB, as a hash-only rebuild rewrites embedded store paths, so most
/// of its chunks change.
pub(crate) fn binary(rebuild: u64) -> Vec<u8> {
    let mut b = pseudo(1 << 20, 7);
    if rebuild > 0 {
        for at in (0..b.len()).step_by(32 << 10) {
            b[at..at + 24].copy_from_slice(&pseudo(24, rebuild * 1000 + at as u64));
        }
    }
    b
}

/// `foo-1.0`'s NAR: `bin/foo` and a small unique `share/notes`.
pub(crate) fn nar(rebuild: u64) -> Vec<u8> {
    let mut w = NarWriter::new(Vec::new()).unwrap();
    w.directory().unwrap();
    w.entry(b"bin").unwrap();
    w.directory().unwrap();
    w.entry(b"foo").unwrap();
    let b = binary(rebuild);
    w.file(true, b.len() as u64).unwrap();
    w.write_all(&b).unwrap();
    w.end_directory().unwrap();
    w.entry(b"share").unwrap();
    w.directory().unwrap();
    w.entry(b"notes").unwrap();
    let n = pseudo(3000, 100 + rebuild);
    w.file(false, n.len() as u64).unwrap();
    w.write_all(&n).unwrap();
    w.end_directory().unwrap();
    w.end_directory().unwrap();
    w.finish().unwrap()
}

pub(crate) fn info(hash_char: char, nar: &[u8]) -> ValidPathInfo {
    let mut info = UnkeyedValidPathInfo::new(Hash::compute(HashAlgo::Sha256, nar));
    info.nar_size = nar.len() as u64;
    ValidPathInfo {
        path: StorePath::from_base_name(&format!("{}-foo-1.0", hash_char.to_string().repeat(32)))
            .unwrap(),
        info,
    }
}

pub(crate) fn add(d: &Arc<Daemon>, info: &ValidPathInfo, nar: &[u8]) {
    let roots = d.temp_roots.session("test");
    crate::add::add_nar_with_info(d, &roots, info.clone(), nar, false).unwrap();
}

/// Old (`a…-foo-1.0`) and rebuilt (`b…-foo-1.0`) paths.
pub(crate) struct Fixture {
    pub(crate) old: (ValidPathInfo, Vec<u8>),
    pub(crate) new: (ValidPathInfo, Vec<u8>),
}

pub(crate) fn fixture() -> Fixture {
    let (o, n) = (nar(0), nar(1));
    Fixture {
        old: (info('a', &o), o),
        new: (info('b', &n), n),
    }
}

type Client = WorkerClient<ReadHalf<DuplexStream>, WriteHalf<DuplexStream>>;

/// A trusted worker connection to `d` (with `ekabuild-cas-delta-1` unless
/// `deltas` is false).
async fn connect(d: &Arc<Daemon>, deltas: bool) -> Client {
    let (a, b) = tokio::io::duplex(1 << 20);
    let d = Arc::clone(d);
    let mut feats = vec![FEATURE_EKABUILD_CAS];
    if deltas {
        feats.push(FEATURE_EKABUILD_CAS_DELTA);
    }
    let server_feats = feats.clone();
    tokio::spawn(async move {
        let (r, w) = tokio::io::split(b);
        let mut cfg = ServerConfig::new(true);
        cfg.store_dir = d.store_dir().clone();
        cfg.version = cfg.version.clone().with_features(server_feats);
        let Ok(conn) = ServerConnection::handshake(r, w, cfg).await else {
            return;
        };
        let mut session = Session::new(d);
        let _ = serve_connection(conn, &mut session).await;
    });
    let (r, w) = tokio::io::split(a);
    let mut cfg = WorkerClientConfig::default();
    cfg.version = cfg.version.with_features(feats);
    WorkerClient::handshake(r, w, cfg).await.unwrap()
}

/// This store as a fetch sink.
struct Local(Arc<Daemon>);

impl PackSink for Local {
    fn missing(
        &self,
        keys: Vec<ObjectKey>,
    ) -> wcas::BoxFuture<'static, Result<Vec<ObjectKey>, String>> {
        let r = crate::cas_ops::missing(&self.0, &keys);
        Box::pin(async move { r })
    }

    fn commit_pack(&self, pack: Vec<u8>) -> wcas::BoxFuture<'static, Result<(), String>> {
        let r = crate::cas_ops::ingest_pack(&self.0, &pack).map(drop);
        Box::pin(async move { r })
    }
}

struct Link(Client);

impl ekabuild_wire::client::cas::CasLink for Link {
    type R = ReadHalf<DuplexStream>;
    type W = WriteHalf<DuplexStream>;

    fn client(&mut self) -> Option<&mut Client> {
        Some(&mut self.0)
    }

    fn reconnect(&mut self) -> wcas::BoxFuture<'_, Result<(), String>> {
        Box::pin(async { Err("no reconnects here".to_owned()) })
    }
}

/// The new path's manifest and keys from the holder, and what the asker
/// lacks of them.
async fn manifests(
    c: &mut Client,
    asker: &Arc<Daemon>,
    p: &StorePath,
) -> (Vec<(StorePath, Vec<u8>)>, Vec<ObjectKey>, Vec<ObjectKey>) {
    let ms = c.cas_manifests(std::slice::from_ref(p)).await.unwrap();
    assert_eq!(ms.len(), 1);
    let keys = ms[0].keys.clone();
    let missing = crate::cas_ops::missing(asker, &keys).unwrap();
    (
        vec![(ms[0].path.clone(), ms[0].manifest.clone())],
        keys,
        missing,
    )
}

/// The `bin/foo` blobs of the old and new paths.
fn binaries(f: &Fixture, holder: &Daemon) -> (BlobDigest, BlobDigest) {
    let blob = |p: &StorePath| {
        let m: PathManifest = holder.store.path_manifest(holder.store_dir(), p).unwrap();
        ekacas::delta_base::tree_files(&m.tree, &m.statement.root)
            .into_iter()
            .find(|(rel, _, _)| rel == b"bin/foo")
            .unwrap()
            .1
    };
    (blob(&f.old.0.path), blob(&f.new.0.path))
}

/// Fetch the rest and adopt the path: its NAR must render and match.
async fn finish(c: Client, asker: &Arc<Daemon>, f: &Fixture, keys: &[ObjectKey]) -> u64 {
    let sink: Arc<dyn PackSink> = Arc::new(Local(Arc::clone(asker)));
    let mut link = Link(c);
    let r = fetch_resumable(&mut link, keys, &sink, &ResumeOptions::default())
        .await
        .map_err(|e: TransferError| e.to_string())
        .unwrap();
    let ms = link
        .0
        .cas_manifests(std::slice::from_ref(&f.new.0.path))
        .await
        .unwrap();
    let roots: crate::add::Roots = Arc::new(asker.temp_roots.session("test-adopt"));
    let res =
        crate::cas_ops::adopt_pushed(asker, &roots, None, &[ms[0].manifest.as_slice()]).unwrap();
    assert_eq!(res[0].1, None, "{res:?}");
    assert!(asker.is_valid(&f.new.0.path).unwrap());
    r.bytes
}

#[tokio::test(flavor = "multi_thread")]
async fn negotiates_applies_and_adopts() {
    let tmp = tempfile::tempdir().unwrap();
    let holder = daemon(&tmp.path().join("holder"));
    let asker = daemon(&tmp.path().join("asker"));
    let f = fixture();
    add(&holder, &f.old.0, &f.old.1);
    add(&holder, &f.new.0, &f.new.1);
    add(&asker, &f.old.0, &f.old.1);
    let (old_bin, new_bin) = binaries(&f, &holder);

    let mut c = connect(&holder, true).await;
    assert!(c.has_cas_delta());
    let (bodies, keys, missing) = manifests(&mut c, &asker, &f.new.0.path).await;

    // The plan: one pair for bin/foo against the old bin/foo, with a
    // budget of half its missing chunk bytes; share/notes (3000 bytes,
    // unrelated content) is asked too and gets "none" (over budget).
    let wants = plan(&asker, &bodies, &missing).unwrap();
    let foo = wants
        .iter()
        .find(|w| w.target == *new_bin.as_bytes())
        .unwrap();
    assert_eq!(foo.base, *old_bin.as_bytes());
    assert!(foo.budget > 64 << 10, "{foo:?}");

    let ds: Arc<dyn DeltaSink> = Arc::new(Asker(Arc::downgrade(&asker)));
    let r = fetch_deltas(&mut c, &ds, bodies.clone(), missing.clone()).await;
    assert_eq!(r.applied, 1, "{r:?}");
    assert_eq!(r.failed, 0);
    assert_eq!(r.asked, wants.len() as u64);
    // 32 rewritten spots of 24 bytes: a delta of a few KiB, against
    // ~1 MiB of missing chunks.
    assert!(r.bytes < 16 << 10, "{r:?}");

    // bin/foo's objects are all here now; share/notes's are not.
    let after = crate::cas_ops::missing(&asker, &keys).unwrap();
    assert!(after.len() < missing.len());
    let idx = asker.store.objects().get_blob_index(new_bin).unwrap();
    for ch in idx.chunks() {
        assert!(
            asker
                .store
                .objects()
                .contains(ch.digest.digest(), ObjectKind::Chunk)
                .unwrap()
        );
    }

    // The rest comes as chunks, and the path adopts (NAR re-rendered).
    let chunk_bytes = finish(c, &asker, &f, &keys).await;
    assert!(chunk_bytes < 64 << 10, "{chunk_bytes}");

    // Asked again, the holder answers from its cache.
    let (answers, s) = serve(&holder, &[*foo]).await;
    assert!(answers[0].is_some());
    assert_eq!((s.cached, s.computed), (1, 0));
}

#[tokio::test(flavor = "multi_thread")]
async fn falls_back_without_base_or_over_budget() {
    let tmp = tempfile::tempdir().unwrap();
    let holder = daemon(&tmp.path().join("holder"));
    let asker = daemon(&tmp.path().join("asker"));
    let f = fixture();
    // The holder has only the new path: it lacks the base.
    add(&holder, &f.new.0, &f.new.1);
    add(&asker, &f.old.0, &f.old.1);
    let mut c = connect(&holder, true).await;
    let (bodies, keys, missing) = manifests(&mut c, &asker, &f.new.0.path).await;
    let ds: Arc<dyn DeltaSink> = Arc::new(Asker(Arc::downgrade(&asker)));
    let r = fetch_deltas(&mut c, &ds, bodies, missing.clone()).await;
    assert!(r.asked >= 1);
    assert_eq!((r.received, r.applied), (0, 0), "{r:?}");
    assert_eq!(crate::cas_ops::missing(&asker, &keys).unwrap(), missing);
    // Everything comes as chunks.
    let bytes = finish(c, &asker, &f, &keys).await;
    assert!(bytes > 512 << 10, "{bytes}");

    // A holder with both, asked with a budget below the delta: none.
    add(&holder, &f.old.0, &f.old.1);
    let (old_bin, new_bin) = binaries(&f, &holder);
    let w = DeltaWant {
        base: *old_bin.as_bytes(),
        target: *new_bin.as_bytes(),
        budget: 100,
    };
    let (answers, _) = serve(&holder, &[w]).await;
    assert_eq!(answers, vec![None]);
    // A base it does not hold: none.
    let w = DeltaWant { base: [7; 32], ..w };
    assert_eq!(serve(&holder, &[w]).await.0, vec![None]);

    // A peer without the feature is not asked.
    let mut c = connect(&holder, false).await;
    assert!(!c.has_cas_delta());
    let fresh = daemon(&tmp.path().join("fresh"));
    add(&fresh, &f.old.0, &f.old.1);
    let (bodies, _, missing) = manifests(&mut c, &fresh, &f.new.0.path).await;
    let ds: Arc<dyn DeltaSink> = Arc::new(Asker(Arc::downgrade(&fresh)));
    let r = fetch_deltas(&mut c, &ds, bodies, missing).await;
    assert_eq!(r.asked, 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn lying_and_corrupt_deltas_are_rejected() {
    let tmp = tempfile::tempdir().unwrap();
    let asker = daemon(&tmp.path().join("asker"));
    let holder = daemon(&tmp.path().join("holder"));
    let f = fixture();
    add(&asker, &f.old.0, &f.old.1);
    add(&holder, &f.old.0, &f.old.1);
    add(&holder, &f.new.0, &f.new.1);
    let (old_bin, new_bin) = binaries(&f, &holder);
    let (base, target) = (binary(0), binary(1));
    let want = DeltaWant {
        base: *old_bin.as_bytes(),
        target: *new_bin.as_bytes(),
        budget: 1 << 20,
    };
    let missing_before = |d: &Daemon| {
        let idx = holder.store.objects().get_blob_index(new_bin).unwrap();
        idx.chunks()
            .iter()
            .filter(|c| {
                !d.store
                    .objects()
                    .contains(c.digest.digest(), ObjectKind::Chunk)
                    .unwrap()
            })
            .count()
    };
    let before = missing_before(&asker);
    assert!(before > 0);

    // A delta that produces other content but claims the target: the
    // header is valid, the output's BLAKE3 is not the target's.
    let mut other = target.clone();
    other[500] ^= 1;
    let mut enc = Delta::compute(&base, &other, 3).unwrap().encode();
    enc[32..64].copy_from_slice(new_bin.as_bytes());
    let lying = Delta::decode(&enc).unwrap().record().bytes;
    let e = apply(&asker, &want, &lying).unwrap_err();
    assert!(e.contains("does not match the target"), "{e}");

    // A delta for another pair.
    let rec = Delta::compute(&base, &other, 3).unwrap().record().bytes;
    let e = apply(&asker, &want, &rec).unwrap_err();
    assert!(e.contains("not for the pair"), "{e}");

    // A corrupt record (a flipped byte in its frame).
    let mut rec = Delta::compute(&base, &target, 3).unwrap().record().bytes;
    let n = rec.len();
    rec[n - 3] ^= 0x40;
    assert!(apply(&asker, &want, &rec).is_err());

    // Over its budget.
    let rec = Delta::compute(&base, &target, 3).unwrap().record().bytes;
    let small = DeltaWant {
        budget: rec.len() as u64 - 1,
        ..want
    };
    assert!(apply(&asker, &small, &rec).unwrap_err().contains("budget"));

    // Nothing was stored by any of them.
    assert_eq!(missing_before(&asker), before);

    // Through the wire, a failure is counted and leaves the chunks for
    // the fetch: a sink that corrupts every record it applies.
    struct Corrupting(Asker);
    impl DeltaSink for Corrupting {
        fn wants(
            &self,
            m: Vec<(StorePath, Vec<u8>)>,
            k: Vec<ObjectKey>,
        ) -> wcas::BoxFuture<'static, Result<Vec<DeltaWant>, String>> {
            self.0.wants(m, k)
        }
        fn apply(
            &self,
            w: DeltaWant,
            mut rec: Vec<u8>,
        ) -> wcas::BoxFuture<'static, Result<(), String>> {
            let n = rec.len();
            rec[n - 1] ^= 1;
            self.0.apply(w, rec)
        }
    }
    let mut c = connect(&holder, true).await;
    let (bodies, keys, missing) = manifests(&mut c, &asker, &f.new.0.path).await;
    let ds: Arc<dyn DeltaSink> = Arc::new(Corrupting(Asker(Arc::downgrade(&asker))));
    let r = fetch_deltas(&mut c, &ds, bodies, missing.clone()).await;
    assert_eq!((r.applied, r.failed), (0, 1), "{r:?}");
    assert_eq!(crate::cas_ops::missing(&asker, &keys).unwrap(), missing);
    finish(c, &asker, &f, &keys).await;
}

#[test]
fn memory_and_responses_are_bounded() {
    // The cache keeps at most its cap, evicting the least recently used.
    let mut c = Cache {
        cap: 1000,
        ..Cache::default()
    };
    let k = |i: u8| ([i; 32], [i; 32], 3);
    for i in 0..10 {
        c.put(k(i), Arc::new(vec![0; 200]));
        assert!(c.bytes <= 1000);
    }
    assert!(c.get(&k(0)).is_none());
    assert!(c.get(&k(9)).is_some());
    // A record over a quarter of the cap is not kept.
    c.put(k(42), Arc::new(vec![0; 300]));
    assert!(c.get(&k(42)).is_none());
    assert_eq!(c.map.len(), c.order.len());

    // The response cap: records beyond it are "none".
    let w = |budget| DeltaWant {
        base: [1; 32],
        target: [2; 32],
        budget,
    };
    let recs = vec![
        Some(Arc::new(vec![0; 400])),
        Some(Arc::new(vec![0; 400])),
        Some(Arc::new(vec![0; 400])),
        None,
        Some(Arc::new(vec![0; 100])),
    ];
    let out = assemble(&[w(1000), w(300), w(1000), w(1000), w(1000)], recs, 900);
    let sizes: Vec<Option<usize>> = out.iter().map(|r| r.as_ref().map(Vec::len)).collect();
    // 400 sent; 400 over its budget of 300; 400 fits (800); none; 100
    // would make 900: fits exactly.
    assert_eq!(sizes, vec![Some(400), None, Some(400), None, Some(100)]);
}

#[tokio::test]
async fn budgets_block_and_clamp() {
    let b = Budget::new(64 << 20);
    // More than the whole budget is clamped to it (one delta always fits).
    let all = b.take(1 << 40).await.unwrap();
    assert_eq!(b.sem.available_permits(), 0);
    // A second taker waits until the first is done.
    let waiting = tokio::time::timeout(std::time::Duration::from_millis(50), b.take(1)).await;
    assert!(waiting.is_err());
    drop(all);
    let p = b.take(40 << 20).await.unwrap();
    assert_eq!(b.sem.available_permits(), 24);
    drop(p);

    // Answers to a pair beyond the request limit are refused by decoding.
    let many: Vec<DeltaWant> = (0..=wcas::MAX_DELTA_PAIRS)
        .map(|_| DeltaWant {
            base: [0; 32],
            target: [1; 32],
            budget: 1,
        })
        .collect();
    assert!(wcas::decode_delta_wants(&wcas::encode_delta_wants(&many)).is_err());
}
