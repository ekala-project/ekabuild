//! Single-round-trip sync between two daemons of this process
//! (`CasSync`, `CasStage`, `research/cas/single-round-trip-sync.md`): the
//! holder serves worker connections over in-memory duplexes; the asker
//! runs [`sync_paths`] with a sink over its own store, and adopts (the NAR
//! re-rendered and checked). Wrong hints, a cut stream and a sender
//! without the feature are each covered.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::path::Path;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::task::{Context, Poll};

use ekabuild_wire::cas::{self as wcas, DeltaWant, StageResult};
use ekabuild_wire::client::cas::{CasLink, PackSink, ResumeOptions, TransferError};
use ekabuild_wire::client::sync::{
    AdoptFail, ResolvedTree, SyncOptions, SyncOutcome, SyncReport, SyncSink, sync_paths,
};
use ekabuild_wire::client::{WorkerClient, WorkerClientConfig};
use ekabuild_wire::daemon::{ServerConfig, ServerConnection, serve_connection};
use ekabuild_wire::version::{
    FEATURE_EKABUILD_CAS, FEATURE_EKABUILD_CAS_DELTA, FEATURE_EKABUILD_CAS_STREAM,
    FEATURE_EKABUILD_CAS_SYNC,
};
use tokio::io::{AsyncRead, DuplexStream, ReadBuf, ReadHalf, WriteHalf};

use super::*;
use crate::peer_delta::tests::{Fixture, add, daemon, fixture, info, nar};
use crate::session::Session;

/// A reader that fails once `left` bytes were read: a connection lost
/// in the middle of a stream.
/// (`u64::MAX`: never.)
struct CutRead {
    inner: ReadHalf<DuplexStream>,
    left: Arc<AtomicU64>,
}

impl AsyncRead for CutRead {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let left = self.left.load(Ordering::SeqCst);
        if left == 0 {
            return Poll::Ready(Err(std::io::Error::other("test: connection cut")));
        }
        let before = buf.filled().len();
        let r = Pin::new(&mut self.inner).poll_read(cx, buf);
        if let Poll::Ready(Ok(())) = &r
            && left != u64::MAX
        {
            let n = (buf.filled().len() - before) as u64;
            self.left.store(left.saturating_sub(n), Ordering::SeqCst);
        }
        r
    }
}

type Client = WorkerClient<CutRead, WriteHalf<DuplexStream>>;

/// A trusted worker connection to `d`, both sides with `feats`; the
/// client's reads fail after `cut` bytes.
async fn connect(d: &Arc<Daemon>, feats: &[&'static str], cut: Option<u64>) -> Client {
    let (a, b) = tokio::io::duplex(1 << 20);
    let d = Arc::clone(d);
    let server_feats = feats.to_vec();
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
    cfg.version = cfg.version.with_features(feats.to_vec());
    // The handshake is read before the cut starts counting.
    let left = Arc::new(AtomicU64::new(u64::MAX));
    let c = WorkerClient::handshake(
        CutRead {
            inner: r,
            left: Arc::clone(&left),
        },
        w,
        cfg,
    )
    .await
    .unwrap();
    if let Some(n) = cut {
        left.store(n.max(1), Ordering::SeqCst);
    }
    c
}

const ALL: [&str; 4] = [
    FEATURE_EKABUILD_CAS,
    FEATURE_EKABUILD_CAS_STREAM,
    FEATURE_EKABUILD_CAS_DELTA,
    FEATURE_EKABUILD_CAS_SYNC,
];

/// A link to the holder, re-dialled (uncut) after a loss.
struct Link {
    holder: Arc<Daemon>,
    feats: Vec<&'static str>,
    c: Client,
    reconnects: Arc<AtomicU64>,
}

impl Link {
    async fn new(holder: &Arc<Daemon>, feats: &[&'static str], cut: Option<u64>) -> Self {
        Self {
            holder: Arc::clone(holder),
            feats: feats.to_vec(),
            c: connect(holder, feats, cut).await,
            reconnects: Arc::default(),
        }
    }
}

impl CasLink for Link {
    type R = CutRead;
    type W = WriteHalf<DuplexStream>;

    fn client(&mut self) -> Option<&mut Client> {
        Some(&mut self.c)
    }

    fn reconnect(&mut self) -> wcas::BoxFuture<'_, Result<(), String>> {
        Box::pin(async move {
            self.reconnects.fetch_add(1, Ordering::SeqCst);
            self.c = connect(&self.holder, &self.feats, None).await;
            Ok(())
        })
    }
}

/// The asker's store as a sync sink (trusted adoption), with test
/// overrides: extra hints, and deltas that fail as with a missing base.
struct Local {
    d: Arc<Daemon>,
    extra_hints: Vec<(StorePath, [u8; 32])>,
    no_hints: bool,
    fail_deltas: bool,
}

impl Local {
    fn new(d: &Arc<Daemon>) -> Self {
        Self {
            d: Arc::clone(d),
            extra_hints: Vec::new(),
            no_hints: false,
            fail_deltas: false,
        }
    }
}

impl PackSink for Local {
    fn missing(
        &self,
        keys: Vec<ObjectKey>,
    ) -> wcas::BoxFuture<'static, Result<Vec<ObjectKey>, String>> {
        let r = crate::cas_ops::missing(&self.d, &keys);
        Box::pin(async move { r })
    }

    fn commit_pack(&self, pack: Vec<u8>) -> wcas::BoxFuture<'static, Result<(), String>> {
        let r = crate::cas_ops::ingest_pack(&self.d, &pack).map(drop);
        Box::pin(async move { r })
    }
}

impl SyncSink for Local {
    fn hints(&self, want: Vec<StorePath>) -> wcas::BoxFuture<'static, Result<wcas::Hints, String>> {
        let mut r = if self.no_hints {
            Ok(Vec::new())
        } else {
            hints(&self.d, &want)
        };
        if let Ok(h) = &mut r {
            h.extend(self.extra_hints.iter().cloned());
        }
        Box::pin(async move { r })
    }

    fn resolve(
        &self,
        path: StorePath,
        manifest: Vec<u8>,
    ) -> wcas::BoxFuture<'static, Result<ResolvedTree, String>> {
        let r = resolve(&self.d, &path, &manifest);
        Box::pin(async move { r })
    }

    fn apply_delta(
        &self,
        want: DeltaWant,
        record: Vec<u8>,
    ) -> wcas::BoxFuture<'static, Result<(), String>> {
        if self.fail_deltas {
            return Box::pin(async { Err("test: the base is gone".to_owned()) });
        }
        crate::peer_delta::Asker::apply_to(&Arc::downgrade(&self.d), want, record)
    }

    fn adopt(
        &self,
        _path: StorePath,
        manifest: Vec<u8>,
    ) -> wcas::BoxFuture<'static, Result<(), AdoptFail>> {
        let roots: crate::add::Roots = Arc::new(self.d.temp_roots.session("test-sync"));
        let r = crate::cas_ops::adopt_pushed(&self.d, &roots, None, &[manifest.as_slice()]);
        Box::pin(async move {
            match r {
                Ok(v) => match v.into_iter().next() {
                    Some((_, None)) => Ok(()),
                    Some((_, Some(e))) => Err(AdoptFail::Refused(e)),
                    None => Err(AdoptFail::Refused("nothing".into())),
                },
                Err(e) => Err(AdoptFail::Abort(e)),
            }
        })
    }
}

/// `foo-1.0`'s NAR with `bin/foo` of `rebuild` and `share/notes` of
/// `notes`.
fn nar_of(rebuild: u64, notes: u64) -> Vec<u8> {
    use std::io::Write as _;
    let mut w = ekabuild_nar::NarWriter::new(Vec::new()).unwrap();
    w.directory().unwrap();
    w.entry(b"bin").unwrap();
    w.directory().unwrap();
    w.entry(b"foo").unwrap();
    let b = crate::peer_delta::tests::binary(rebuild);
    w.file(true, b.len() as u64).unwrap();
    w.write_all(&b).unwrap();
    w.end_directory().unwrap();
    w.entry(b"share").unwrap();
    w.directory().unwrap();
    w.entry(b"notes").unwrap();
    let n = crate::peer_delta::tests::pseudo(3000, notes);
    w.file(false, n.len() as u64).unwrap();
    w.write_all(&n).unwrap();
    w.end_directory().unwrap();
    w.end_directory().unwrap();
    w.finish().unwrap()
}

/// Old and new `foo-1.0` whose `share` directories are the same, so that
/// a manifest of the new one based on the old one leaves it out.
fn shared_fixture() -> Fixture {
    let (o, n) = (nar_of(0, 100), nar_of(1, 100));
    Fixture {
        old: (info('a', &o), o),
        new: (info('b', &n), n),
    }
}

/// Holder with the old and new `foo-1.0` of [`shared_fixture`], and an
/// asker holding nothing.
fn setup_shared(tmp: &Path) -> (Arc<Daemon>, Arc<Daemon>, Fixture) {
    let holder = daemon(&tmp.join("holder"));
    let asker = daemon(&tmp.join("asker"));
    let f = shared_fixture();
    add(&holder, &f.old.0, &f.old.1);
    add(&holder, &f.new.0, &f.new.1);
    (holder, asker, f)
}

/// Holder with the old and new `foo-1.0`, an asker with `asker_old` as
/// its `a…-foo-1.0` (`None`: nothing).
fn setup(tmp: &Path, asker_old: Option<u64>) -> (Arc<Daemon>, Arc<Daemon>, Fixture) {
    let holder = daemon(&tmp.join("holder"));
    let asker = daemon(&tmp.join("asker"));
    let f = fixture();
    add(&holder, &f.old.0, &f.old.1);
    add(&holder, &f.new.0, &f.new.1);
    if let Some(rebuild) = asker_old {
        let n = nar(rebuild);
        add(&asker, &info('a', &n), &n);
    }
    (holder, asker, f)
}

async fn sync(
    holder: &Arc<Daemon>,
    sink: Local,
    want: &[StorePath],
    cut: Option<u64>,
    separate: bool,
) -> (Result<SyncReport, TransferError>, u64) {
    let sink: Arc<dyn SyncSink> = Arc::new(sink);
    let mut main = Link::new(holder, &ALL, cut).await;
    let mut repair = Link::new(holder, &ALL, None).await;
    let r = sync_paths(
        &mut main,
        separate.then_some(&mut repair),
        want,
        &sink,
        // The behaviour without hints is tested too.
        &SyncOptions {
            require_bases: false,
            ..SyncOptions::default()
        },
    )
    .await;
    (r, main.reconnects.load(Ordering::SeqCst))
}

fn adopted(r: &SyncReport) -> bool {
    r.outcomes.iter().all(|(_, o)| *o == SyncOutcome::Adopted)
}

#[tokio::test(flavor = "multi_thread")]
async fn a_hinted_base_gives_a_based_manifest_and_a_delta() {
    let tmp = tempfile::tempdir().unwrap();
    let (holder, asker, f) = setup(tmp.path(), Some(0));
    let want = [f.new.0.path.clone()];
    let (r, _) = sync(&holder, Local::new(&asker), &want, None, true).await;
    let r = r.unwrap();
    assert!(adopted(&r), "{r:?}");
    assert!(asker.is_valid(&f.new.0.path).unwrap());
    assert_eq!(r.requests, 1);
    assert_eq!((r.based, r.sent.based), (1, 1), "{r:?}");
    assert_eq!(r.deltas_applied, 1, "{r:?}");
    assert_eq!(r.repaired_paths, 0, "{r:?}");
    assert!(r.sent.skipped > 0, "{r:?}");
    // bin/foo (1 MiB, 24 bytes changed every 32 KiB) came as a delta.
    assert!(r.bytes < 200 << 10, "{} bytes", r.bytes);

    // The same without hints: a complete manifest and every object.
    let tmp2 = tempfile::tempdir().unwrap();
    let (holder2, asker2, f2) = setup(tmp2.path(), Some(0));
    let mut l = Local::new(&asker2);
    l.no_hints = true;
    let (r2, _) = sync(
        &holder2,
        l,
        std::slice::from_ref(&f2.new.0.path),
        None,
        true,
    )
    .await;
    let r2 = r2.unwrap();
    assert!(adopted(&r2), "{r2:?}");
    assert_eq!((r2.based, r2.deltas_applied), (0, 0));
    assert!(r2.bytes > 1 << 20, "{}", r2.bytes);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_base_with_another_root_is_not_used() {
    // The asker's `a…-foo-1.0` has other contents than the holder's (a
    // non-deterministic build): its root differs, so the hint is ignored.
    let tmp = tempfile::tempdir().unwrap();
    let (holder, asker, f) = setup(tmp.path(), Some(5));
    let (r, _) = sync(
        &holder,
        Local::new(&asker),
        std::slice::from_ref(&f.new.0.path),
        None,
        true,
    )
    .await;
    let r = r.unwrap();
    assert!(adopted(&r), "{r:?}");
    assert_eq!(
        (r.based, r.deltas_applied, r.repaired_paths),
        (0, 0, 0),
        "{r:?}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_gone_base_is_repaired() {
    // The asker hints a base it does not hold (as if collected after the
    // hint): the based manifest cannot be resolved here, so its complete
    // manifest and the missing objects are fetched on the repair link (or
    // after the stream, without one).
    for separate in [true, false] {
        let tmp = tempfile::tempdir().unwrap();
        let (holder, asker, f) = setup_shared(tmp.path());
        let root = crate::cas_sync::root_of(&holder, &f.old.0.path).unwrap();
        let mut l = Local::new(&asker);
        l.extra_hints = vec![(f.old.0.path.clone(), root)];
        let (r, _) = sync(
            &holder,
            l,
            std::slice::from_ref(&f.new.0.path),
            None,
            separate,
        )
        .await;
        let r = r.unwrap();
        assert!(adopted(&r), "{r:?}");
        assert!(asker.is_valid(&f.new.0.path).unwrap());
        assert_eq!(r.sent.based, 1, "{r:?}");
        assert_eq!(r.repaired_paths, 1, "{r:?}");
        assert!(r.repaired_objects > 0, "{r:?}");
        // The objects the sender did send were not needed by any
        // resolved tree: dropped, then fetched exactly.
        assert!(r.dropped > 0, "{r:?}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_delta_whose_base_is_missing_is_repaired() {
    let tmp = tempfile::tempdir().unwrap();
    let (holder, asker, f) = setup(tmp.path(), Some(0));
    let mut l = Local::new(&asker);
    l.fail_deltas = true;
    let (r, _) = sync(&holder, l, std::slice::from_ref(&f.new.0.path), None, true).await;
    let r = r.unwrap();
    assert!(adopted(&r), "{r:?}");
    assert_eq!(r.sent.deltas, 1, "{r:?}");
    assert_eq!((r.deltas_applied, r.deltas_failed), (0, 1), "{r:?}");
    // bin/foo's chunks were repaired.
    assert_eq!(r.repaired_paths, 1, "{r:?}");
    assert!(r.repaired_objects > 0, "{r:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_cut_stream_resumes_without_starting_over() {
    // Three unrelated paths, no hints: the stream is cut in the middle
    // of the second path's objects.
    let tmp = tempfile::tempdir().unwrap();
    let holder = daemon(&tmp.path().join("holder"));
    let mut want = Vec::new();
    for (c, seed) in [('c', 21), ('d', 22), ('f', 23)] {
        let n = nar(seed);
        let i = info(c, &n);
        add(&holder, &i, &n);
        want.push(i.path);
    }
    let uncut = {
        let asker = daemon(&tmp.path().join("uncut"));
        let mut l = Local::new(&asker);
        l.no_hints = true;
        let (r, n) = sync(&holder, l, &want, None, true).await;
        let r = r.unwrap();
        assert!(adopted(&r) && n == 0, "{r:?}");
        r.bytes
    };
    for separate in [true, false] {
        let asker = daemon(&tmp.path().join(format!("cut-{separate}")));
        let mut l = Local::new(&asker);
        l.no_hints = true;
        let (r, reconnects) = sync(&holder, l, &want, Some(uncut * 5 / 10), separate).await;
        let r = r.unwrap();
        assert!(adopted(&r), "{r:?}");
        for p in &want {
            assert!(asker.is_valid(p).unwrap());
        }
        assert_eq!(reconnects, 1);
        assert_eq!(r.resumes, 1, "{r:?}");
        // The path cut midway is completed by repair; nothing whole is
        // sent twice (a window is committed at a cut).
        assert!(r.repaired_paths >= 1, "{r:?}");
        assert!(
            r.bytes <= uncut + uncut / 10,
            "cut: {} bytes, uncut: {uncut}",
            r.bytes
        );
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_sender_without_the_feature_is_refused_up_front() {
    // Without `ekabuild-cas-sync-1` on the holder, nothing is sent and the
    // caller falls back to the complete sequence (`TransferError::Remote`
    // before anything was received).
    let tmp = tempfile::tempdir().unwrap();
    let (holder, asker, f) = setup(tmp.path(), Some(0));
    let old = &ALL[..3];
    let mut main = Link::new(&holder, old, None).await;
    assert!(!main.c.has_cas_sync() && main.c.has_cas_delta());
    let sink: Arc<dyn SyncSink> = Arc::new(Local::new(&asker));
    let r = sync_paths::<Link>(
        &mut main,
        None,
        std::slice::from_ref(&f.new.0.path),
        &sink,
        &SyncOptions {
            resume: ResumeOptions::default(),
            ..SyncOptions::default()
        },
    )
    .await;
    assert!(matches!(r, Err(TransferError::Remote(_))), "{r:?}");
    assert!(!asker.is_valid(&f.new.0.path).unwrap());
    // The connection is still usable for the complete sequence.
    let ms = main
        .c
        .cas_manifests(std::slice::from_ref(&f.new.0.path))
        .await
        .unwrap();
    assert_eq!(ms.len(), 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn unavailable_paths_are_reported() {
    let tmp = tempfile::tempdir().unwrap();
    let (holder, asker, f) = setup(tmp.path(), Some(0));
    let n = nar(40);
    let gone = info('z', &n).path;
    let (r, _) = sync(
        &holder,
        Local::new(&asker),
        &[gone.clone(), f.new.0.path.clone()],
        None,
        true,
    )
    .await;
    let r = r.unwrap();
    assert_eq!(
        r.outcomes,
        vec![
            (gone, SyncOutcome::Unavailable),
            (f.new.0.path.clone(), SyncOutcome::Adopted)
        ]
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn staging_by_cas_stage() {
    // Home (the holder here) stages the new path to a builder holding the
    // old one: a based manifest, a delta and the rest in one stream,
    // adopted there.
    let tmp = tempfile::tempdir().unwrap();
    let (home, builder, f) = setup(tmp.path(), Some(0));
    let root = root_of(&builder, &f.old.0.path).unwrap();
    let mut c = connect(&builder, &ALL, None).await;
    let mut body = StageBody::new(
        &home,
        vec![f.new.0.path.clone()],
        vec![(f.old.0.path.clone(), root)],
        true,
    );
    let res = c.cas_stage(&mut body).await.unwrap();
    assert_eq!(res, vec![(f.new.0.path.clone(), StageResult::Adopted)]);
    assert!(builder.is_valid(&f.new.0.path).unwrap());
    let sent = body.bytes.load(Ordering::SeqCst);
    assert!(sent < 200 << 10, "{sent} bytes");

    // A wrong inventory hint (the builder lacks the base, whose `share`
    // directory the manifest leaves out): the tree cannot be resolved
    // there, and the answer says so; the complete sequence completes it.
    let tmp = tempfile::tempdir().unwrap();
    let (home, builder, f) = setup_shared(tmp.path());
    let root = root_of(&home, &f.old.0.path).unwrap();
    let mut c = connect(&builder, &ALL, None).await;
    let mut body = StageBody::new(
        &home,
        vec![f.new.0.path.clone()],
        vec![(f.old.0.path.clone(), root)],
        true,
    );
    let res = c.cas_stage(&mut body).await.unwrap();
    assert_eq!(res, vec![(f.new.0.path.clone(), StageResult::NoTree)]);
    assert!(!builder.is_valid(&f.new.0.path).unwrap());

    // A builder that lacks only some objects says which.
    let tmp = tempfile::tempdir().unwrap();
    let (home, builder, f) = setup(tmp.path(), None);
    let mut c = connect(&builder, &ALL, None).await;
    let body = StageBody::new(&home, vec![f.new.0.path.clone()], Vec::new(), false);
    // Drop every record from the stream: only the manifest goes.
    struct ManifestsOnly(StageBody);
    impl wcas::BodySource for ManifestsOnly {
        fn next_chunk(&mut self) -> wcas::BoxFuture<'_, std::io::Result<Option<Vec<u8>>>> {
            Box::pin(async move {
                loop {
                    let Some(items) = self.0.sender.next().await.map_err(std::io::Error::other)?
                    else {
                        return Ok(None);
                    };
                    let mut out = Vec::new();
                    for i in items
                        .iter()
                        .filter(|i| !matches!(i, wcas::SyncItem::Record(_)))
                    {
                        wcas::encode_sync_item(&mut out, i);
                    }
                    if !out.is_empty() {
                        return Ok(Some(out));
                    }
                }
            })
        }
    }
    let mut only = ManifestsOnly(body);
    let res = c.cas_stage(&mut only).await.unwrap();
    let [(p, StageResult::Missing(keys))] = res.as_slice() else {
        panic!("{res:?}")
    };
    assert_eq!(p, &f.new.0.path);
    let all = crate::cas_ops::manifests(&home, std::slice::from_ref(&f.new.0.path));
    assert_eq!(keys.len(), all[0].keys.len());
}

#[tokio::test(flavor = "multi_thread")]
async fn a_path_without_a_base_uses_the_complete_sequence() {
    // By default a wanted path with no hinted base is refused up front
    // (concern 269): the exact diff of the complete sequence would skip
    // what this store holds under other names.
    let tmp = tempfile::tempdir().unwrap();
    let (holder, asker, f) = setup(tmp.path(), None);
    let mut main = Link::new(&holder, &ALL, None).await;
    let sink: Arc<dyn SyncSink> = Arc::new(Local::new(&asker));
    let r = sync_paths::<Link>(
        &mut main,
        None,
        std::slice::from_ref(&f.new.0.path),
        &sink,
        &SyncOptions::default(),
    )
    .await;
    assert!(matches!(r, Err(TransferError::Remote(_))), "{r:?}");
    // With a base it goes.
    let tmp = tempfile::tempdir().unwrap();
    let (holder, asker, f) = setup(tmp.path(), Some(0));
    let mut main = Link::new(&holder, &ALL, None).await;
    let sink: Arc<dyn SyncSink> = Arc::new(Local::new(&asker));
    let r = sync_paths::<Link>(
        &mut main,
        None,
        std::slice::from_ref(&f.new.0.path),
        &sink,
        &SyncOptions::default(),
    )
    .await
    .unwrap();
    assert!(adopted(&r), "{r:?}");
}

/// `info` for `nar` named `<32 × hash_char>-name`.
fn named(hash_char: char, name: &str, nar: &[u8]) -> ekabuild_core::ValidPathInfo {
    let mut i = info(hash_char, nar);
    i.path =
        StorePath::from_base_name(&format!("{}-{name}", hash_char.to_string().repeat(32))).unwrap();
    i
}

/// A single-file NAR (a `.drv`).
fn file_nar(contents: &[u8]) -> Vec<u8> {
    use std::io::Write as _;
    let mut w = ekabuild_nar::NarWriter::new(Vec::new()).unwrap();
    w.file(false, contents.len() as u64).unwrap();
    w.write_all(contents).unwrap();
    w.finish().unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn a_version_bump_is_based_on_the_old_output_not_its_drv() {
    // Concern 301: both sides hold `foo-1.0` and its `foo-1.0.drv`, whose
    // versionless name is `foo` too, and the `.drv` sorts first. A bump to
    // `foo-1.1` must be based on `foo-1.0` (share/ elided, bin/foo as a
    // delta), as `CasDeltas` picks it, not on the `.drv`.
    let tmp = tempfile::tempdir().unwrap();
    let holder = daemon(&tmp.path().join("holder"));
    let asker = daemon(&tmp.path().join("asker"));
    let (o, n) = (nar_of(0, 100), nar_of(1, 100));
    // The output path of the `.drv` below, as adding it checks.
    let mut old = info('a', &o);
    old.path = StorePath::from_base_name("ibpnvjly1a40sgkqhhqiazfhi4dpv82l-foo-1.0").unwrap();
    let new = named('b', "foo-1.1", &n);
    let out = holder.print(&old.path);
    let dn = file_nar(
        format!(
            "Derive([(\"out\",\"{out}\",\"\",\"\")],[],[],\"x86_64-linux\",\"/bin/sh\",[],\
             [(\"out\",\"{out}\")])"
        )
        .as_bytes(),
    );
    let drv = named('0', "foo-1.0.drv", &dn);
    for d in [&holder, &asker] {
        add(d, &old, &o);
        add(d, &drv, &dn);
    }
    add(&holder, &new, &n);

    // The asker hints only what can be a base of an output.
    let h = hints(&asker, std::slice::from_ref(&new.path)).unwrap();
    assert_eq!(
        h.iter().map(|(p, _)| p.clone()).collect::<Vec<_>>(),
        vec![old.path.clone()]
    );
    // And `CasStage` from home bases on the output too.
    assert!(every_path_based(
        &holder,
        std::slice::from_ref(&new.path),
        &h
    ));
    // A `.drv` alone is no base: the stage falls back to the complete
    // sequence rather than sending the path whole.
    let drv_hint = [(drv.path.clone(), root_of(&asker, &drv.path).unwrap())];
    assert!(!every_path_based(
        &holder,
        std::slice::from_ref(&new.path),
        &drv_hint
    ));

    // Even when hinted, the `.drv` is not used as the base.
    let mut l = Local::new(&asker);
    l.extra_hints = vec![(drv.path.clone(), root_of(&asker, &drv.path).unwrap())];
    let (r, _) = sync(&holder, l, std::slice::from_ref(&new.path), None, true).await;
    let r = r.unwrap();
    assert!(adopted(&r), "{r:?}");
    assert_eq!((r.based, r.sent.based), (1, 1), "{r:?}");
    assert_eq!(r.deltas_applied, 1, "{r:?}");
    assert!(r.sent.skipped > 0, "{r:?}");
    assert!(r.bytes < 200 << 10, "{} bytes", r.bytes);
}
