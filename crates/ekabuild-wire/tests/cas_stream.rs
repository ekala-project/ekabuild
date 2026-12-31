//! Streamed, resumable CAS transfers (`docs/m6-design.md` §6, M6 WP3)
//! between the client drivers and an in-memory peer over cuttable
//! connections: resumption after cuts at random points (deterministic
//! seeds) re-sends at most one window per cut; corrupted records are
//! rejected and sent again; peers without `ekabuild-cas-stream-1` get the
//! non-streamed ops; with `ekabuild-cas-stream-ack-1` nothing the receiver
//! acknowledged is sent again after a cut, and peers without it still push.

#![allow(clippy::unwrap_used, clippy::expect_used)]

#[path = "cas_common/mod.rs"]
mod common;

use std::collections::HashSet;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};

use common::{MapSink, MapSource, PIPE, Rng, Shared, TestLink, objects};
use ekabuild_wire::cas::{BoxFuture, CommitWindow, MAX_RECORD, ObjectKey, StreamItem};
use ekabuild_wire::client::ClientError;
use ekabuild_wire::client::cas::{
    AckHook, PackSink, PackSource, ResumeOptions, TransferError, fetch_resumable, push_resumable,
};
use ekabuild_wire::daemon::StderrMessage;

/// The receivers' commit window in these tests.
const WINDOW: u64 = 1 << 20;

fn opts() -> ResumeOptions {
    ResumeOptions {
        max_stalls: 3,
        window: CommitWindow::new(WINDOW, std::time::Duration::from_secs(3600)),
        on_ack: None,
    }
}

fn source(objs: &[(ObjectKey, Vec<u8>)]) -> Arc<MapSource> {
    Arc::new(MapSource {
        records: objs.iter().cloned().collect(),
        corrupt_once: Default::default(),
    })
}

fn keys(objs: &[(ObjectKey, Vec<u8>)]) -> Vec<ObjectKey> {
    let mut k: Vec<ObjectKey> = objs.iter().map(|o| o.0).collect();
    k.sort();
    k
}

/// Excess wire bytes a cut may cost: the receiver's uncommitted window, a
/// record being read, the pipe and the peers' buffers, and the next
/// attempt's `CasMissing` request.
fn per_cut(n_keys: usize) -> u64 {
    WINDOW + (16 << 10) + 2 * PIPE as u64 + (128 << 10) + 33 * n_keys as u64 + 4096
}

async fn push_once(
    objs: &[(ObjectKey, Vec<u8>)],
    budgets: Vec<u64>,
) -> (
    Arc<Shared>,
    TestLink,
    ekabuild_wire::client::cas::TransferReport,
) {
    let shared = Shared::new(WINDOW);
    let mut link = TestLink::new(Arc::clone(&shared), budgets, true, true).await;
    let src: Arc<dyn PackSource> = source(objs);
    let r = push_resumable(&mut link, &keys(objs), &src, &opts())
        .await
        .unwrap();
    (shared, link, r)
}

#[tokio::test]
async fn push_resumes_after_cuts_at_random_points() {
    let objs = objects(1, 1200); // about 10 MiB
    let size: u64 = objs.iter().map(|o| o.1.len() as u64).sum();
    let (_, base, r0) = push_once(&objs, vec![]).await;
    assert!(r0.streamed);
    assert_eq!(r0.resumes, 0);
    let base_up = base.wire.up.load(Ordering::Relaxed);
    assert!(base_up >= size);

    for seed in 1..=8u64 {
        let mut rng = Rng(seed);
        let cuts = 1 + (rng.next() % 3) as usize;
        // Each connection carries at least two windows before its cut, so
        // every attempt makes progress.
        let budgets: Vec<u64> = (0..cuts)
            .map(|_| rng.range(2 * WINDOW + (64 << 10), size / 2))
            .collect();
        let (shared, link, r) = push_once(&objs, budgets).await;
        // A budget larger than what is left is never reached.
        let cuts = r.resumes as usize;
        assert!(cuts >= 1, "seed {seed}");
        let got = shared.committed.lock().unwrap();
        assert_eq!(got.len(), objs.len(), "seed {seed}");
        for (k, rec) in &objs {
            assert_eq!(got.get(k), Some(rec), "seed {seed}");
        }
        let up = link.wire.up.load(Ordering::Relaxed);
        let excess = up.saturating_sub(base_up);
        assert!(
            excess <= cuts as u64 * per_cut(objs.len()),
            "seed {seed}: {cuts} cuts cost {excess} bytes (bound {})",
            cuts as u64 * per_cut(objs.len())
        );
        eprintln!("push seed {seed}: {cuts} cuts, {excess} bytes re-sent of {size}");
    }
}

async fn fetch_once(
    objs: &[(ObjectKey, Vec<u8>)],
    budgets: Vec<u64>,
    corrupt: &[ObjectKey],
) -> (
    Arc<MapSink>,
    TestLink,
    ekabuild_wire::client::cas::TransferReport,
) {
    let shared = Shared::new(WINDOW);
    *shared.objects.lock().unwrap() = objs.iter().cloned().collect();
    shared
        .corrupt_once
        .lock()
        .unwrap()
        .extend(corrupt.iter().copied());
    let mut link = TestLink::new(Arc::clone(&shared), budgets, true, true).await;
    let sink = Arc::new(MapSink::default());
    let dyn_sink: Arc<dyn PackSink> = sink.clone();
    let r = fetch_resumable(&mut link, &keys(objs), &dyn_sink, &opts())
        .await
        .unwrap();
    (sink, link, r)
}

#[tokio::test]
async fn fetch_resumes_after_cuts_at_random_points() {
    let objs = objects(2, 1200);
    let size: u64 = objs.iter().map(|o| o.1.len() as u64).sum();
    let (sink, base, r0) = fetch_once(&objs, vec![], &[]).await;
    assert!(r0.streamed);
    assert_eq!(sink.have.lock().unwrap().len(), objs.len());
    // The receiver commits every window, holding at most one in memory.
    assert!(sink.max_pack.load(Ordering::Relaxed) <= WINDOW + MAX_RECORD.min(1 << 20));
    assert!(sink.commits.load(Ordering::Relaxed) >= size / WINDOW);
    let base_down = base.wire.down.load(Ordering::Relaxed);

    for seed in 11..=18u64 {
        let mut rng = Rng(seed);
        let cuts = 1 + (rng.next() % 3) as usize;
        let budgets: Vec<u64> = (0..cuts).map(|_| rng.range(2 * WINDOW, size / 2)).collect();
        let (sink, link, r) = fetch_once(&objs, budgets, &[]).await;
        let cuts = r.resumes as usize;
        assert!(cuts >= 1, "seed {seed}");
        let have = sink.have.lock().unwrap();
        for (k, rec) in &objs {
            assert_eq!(have.get(k), Some(rec), "seed {seed}");
        }
        let down = link.wire.down.load(Ordering::Relaxed);
        let excess = down.saturating_sub(base_down);
        assert!(
            excess <= cuts as u64 * per_cut(objs.len()),
            "seed {seed}: {cuts} cuts cost {excess} bytes"
        );
        eprintln!("fetch seed {seed}: {cuts} cuts, {excess} bytes re-fetched of {size}");
    }
}

#[tokio::test]
async fn corrupted_records_are_rejected_and_sent_again() {
    let objs = objects(3, 200);
    let bad: Vec<ObjectKey> = vec![objs[7].0, objs[150].0];

    // Fetch: the remote serves two records corrupted once.
    let (sink, _, r) = fetch_once(&objs, vec![], &bad).await;
    assert_eq!(r.rejected, 2);
    assert_eq!(r.resumes, 0);
    {
        let have = sink.have.lock().unwrap();
        for (k, rec) in &objs {
            assert_eq!(have.get(k), Some(rec));
        }
    }

    // Push: the source yields them corrupted once; the receiver rejects
    // them, keeps the rest, and the next `CasMissing` asks for them again.
    let shared = Shared::new(WINDOW);
    let mut link = TestLink::new(Arc::clone(&shared), vec![], true, true).await;
    let src = source(&objs);
    src.corrupt_once.lock().unwrap().extend(bad.iter().copied());
    let src: Arc<dyn PackSource> = src;
    let r = push_resumable(&mut link, &keys(&objs), &src, &opts())
        .await
        .unwrap();
    assert_eq!(r.rejected, 2);
    let got = shared.committed.lock().unwrap();
    assert_eq!(got.len(), objs.len());
    for (k, rec) in &objs {
        assert_eq!(got.get(k), Some(rec));
    }
}

#[tokio::test]
async fn always_corrupt_gives_up() {
    // A remote that never serves a good copy stalls the transfer, which
    // then fails instead of looping.
    let objs = objects(4, 10);
    let shared = Shared::new(WINDOW);
    *shared.objects.lock().unwrap() = objs.iter().cloned().collect();
    // Corrupted on every attempt.
    let g_shared = Arc::clone(&shared);
    let bad = objs[0].0;
    *shared.generator.lock().unwrap() = Some(Arc::new(move |k: &ObjectKey| {
        let r = g_shared.objects.lock().unwrap().get(k).cloned()?;
        Some(if *k == bad { common::corrupt(&r) } else { r })
    }));
    let mut link = TestLink::new(Arc::clone(&shared), vec![], true, true).await;
    let sink: Arc<dyn PackSink> = Arc::new(MapSink::default());
    let e = fetch_resumable(&mut link, &keys(&objs), &sink, &opts())
        .await
        .unwrap_err();
    assert!(matches!(e, TransferError::Remote(_)), "{e}");
}

#[tokio::test]
async fn non_streaming_peers_get_the_pack_ops() {
    let objs = objects(5, 300);
    for (server_stream, client_stream) in [(false, true), (true, false), (false, false)] {
        let ctx = format!("server {server_stream}, client {client_stream}");
        // Push.
        let shared = Shared::new(WINDOW);
        let mut link =
            TestLink::new(Arc::clone(&shared), vec![], server_stream, client_stream).await;
        assert!(!link.client_mut().has_cas_stream(), "{ctx}");
        assert!(link.client_mut().has_cas(), "{ctx}");
        // The streamed ops are refused locally, nothing sent.
        let e = link
            .client_mut()
            .cas_fetch_stream(&[objs[0].0])
            .await
            .unwrap_err();
        assert!(matches!(e, ClientError::Unsupported { .. }), "{ctx}: {e}");
        assert!(!link.client_mut().is_broken(), "{ctx}");
        let src: Arc<dyn PackSource> = source(&objs);
        let r = push_resumable(&mut link, &keys(&objs), &src, &opts())
            .await
            .unwrap();
        assert!(!r.streamed, "{ctx}");
        assert_eq!(shared.committed.lock().unwrap().len(), objs.len(), "{ctx}");

        // Fetch.
        let shared = Shared::new(WINDOW);
        *shared.objects.lock().unwrap() = objs.iter().cloned().collect();
        let mut link =
            TestLink::new(Arc::clone(&shared), vec![], server_stream, client_stream).await;
        let sink = Arc::new(MapSink::default());
        let dyn_sink: Arc<dyn PackSink> = sink.clone();
        let r = fetch_resumable(&mut link, &keys(&objs), &dyn_sink, &opts())
            .await
            .unwrap();
        assert!(!r.streamed, "{ctx}");
        assert_eq!(sink.have.lock().unwrap().len(), objs.len(), "{ctx}");
    }
}

#[tokio::test]
async fn pack_ops_resume_too() {
    // A non-streaming peer: resumption still works at pack granularity.
    let objs = objects(6, 3000);
    let size: u64 = objs.iter().map(|o| o.1.len() as u64).sum();
    let shared = Shared::new(WINDOW);
    let mut link = TestLink::new(Arc::clone(&shared), vec![size / 2], false, true).await;
    let src: Arc<dyn PackSource> = source(&objs);
    let r = push_resumable(&mut link, &keys(&objs), &src, &opts())
        .await
        .unwrap();
    assert_eq!(r.resumes, 1);
    assert!(!r.streamed);
    assert_eq!(shared.committed.lock().unwrap().len(), objs.len());
}

#[tokio::test]
async fn fetch_stream_entries_and_absent_objects() {
    let objs = objects(7, 5);
    let shared = Shared::new(WINDOW);
    *shared.objects.lock().unwrap() = objs.iter().cloned().collect();
    let mut link = TestLink::new(Arc::clone(&shared), vec![], true, true).await;
    let unknown = [9u8; 33];
    let ask = [objs[0].0, unknown, objs[1].0];
    let c = link.client_mut();
    {
        let mut s = c.cas_fetch_stream(&ask).await.unwrap();
        assert_eq!(
            s.next_item().await.unwrap(),
            Some(StreamItem::Record(objs[0].1.clone()))
        );
        assert_eq!(
            s.next_item().await.unwrap(),
            Some(StreamItem::Absent(unknown))
        );
        assert_eq!(
            s.next_item().await.unwrap(),
            Some(StreamItem::Record(objs[1].1.clone()))
        );
        assert_eq!(s.next_item().await.unwrap(), None);
    }
    // Read to its end, the connection is usable.
    assert!(!c.is_broken());
    assert_eq!(c.cas_missing(&[objs[0].0]).await.unwrap(), vec![objs[0].0]);
    // Dropped early, it is not.
    {
        let mut s = c.cas_fetch_stream(&ask).await.unwrap();
        s.next_item().await.unwrap();
    }
    assert!(c.is_broken());

    // A fetch of an object the remote lacks fails without retrying.
    let mut link = TestLink::new(Arc::clone(&shared), vec![], true, true).await;
    let sink: Arc<dyn PackSink> = Arc::new(MapSink::default());
    let e = fetch_resumable(&mut link, &[objs[2].0, unknown], &sink, &opts())
        .await
        .unwrap_err();
    assert!(e.to_string().contains("no longer has"), "{e}");
    assert_eq!(link.connections, 1);
}

#[tokio::test]
async fn malformed_fetch_request_is_recoverable() {
    let shared = Shared::new(WINDOW);
    let mut link = TestLink::new(Arc::clone(&shared), vec![], true, true).await;
    let c = link.client_mut();
    let e = c
        .private_call_stream_response(ekabuild_wire::worker::Op::CasFetchStream, b"nonsense")
        .await
        .unwrap_err();
    assert!(matches!(e, ClientError::Remote(_)), "{e}");
    assert!(!c.is_broken());
    assert!(c.cas_missing(&[]).await.unwrap().is_empty());
}

// ---------------------------------------------------------------------
// Durable commit acks (`ekabuild-cas-stream-ack-1`, concern 167 (b))

/// What a push did, in order: the source read a key (it is about to be
/// sent), or the receiver acknowledged it as durably committed.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Event {
    Read(ObjectKey),
    Acked(ObjectKey),
}

/// A source that logs every key it reads.
struct LoggedSource {
    inner: Arc<MapSource>,
    log: Arc<Mutex<Vec<Event>>>,
}

impl PackSource for LoggedSource {
    fn pack(&self, keys: Vec<ObjectKey>) -> BoxFuture<'static, Result<Vec<u8>, String>> {
        self.log
            .lock()
            .unwrap()
            .extend(keys.iter().map(|k| Event::Read(*k)));
        self.inner.pack(keys)
    }
}

#[tokio::test]
async fn push_resumes_after_the_last_durable_ack() {
    let objs = objects(8, 1200);
    let size: u64 = objs.iter().map(|o| o.1.len() as u64).sum();
    for seed in 21..=28u64 {
        let mut rng = Rng(seed);
        let cuts = 1 + (rng.next() % 3) as usize;
        let budgets: Vec<u64> = (0..cuts)
            .map(|_| rng.range(2 * WINDOW + (64 << 10), size / 2))
            .collect();
        let shared = Shared::new(WINDOW);
        let mut link = TestLink::new(Arc::clone(&shared), budgets, true, true).await;
        let log = Arc::new(Mutex::new(Vec::new()));
        let src: Arc<dyn PackSource> = Arc::new(LoggedSource {
            inner: source(&objs),
            log: Arc::clone(&log),
        });
        let mut o = opts();
        let (hook_log, hook_shared) = (Arc::clone(&log), Arc::clone(&shared));
        o.on_ack = Some(AckHook(Arc::new(move |keys: &[ObjectKey]| {
            // Acknowledged only once the receiver committed them.
            let committed = hook_shared.committed.lock().unwrap();
            assert!(keys.iter().all(|k| committed.contains_key(k)));
            hook_log
                .lock()
                .unwrap()
                .extend(keys.iter().map(|k| Event::Acked(*k)));
        })));
        let r = push_resumable(&mut link, &keys(&objs), &src, &o)
            .await
            .unwrap();
        assert!(r.resumes >= 1, "seed {seed}");
        assert!(r.acked > 0, "seed {seed}");
        let got = shared.committed.lock().unwrap();
        for (k, rec) in &objs {
            assert_eq!(got.get(k), Some(rec), "seed {seed}");
        }
        // Nothing acknowledged is read (sent) again.
        let log = log.lock().unwrap();
        let mut acked = HashSet::new();
        for e in log.iter() {
            match e {
                Event::Acked(k) => {
                    acked.insert(*k);
                }
                Event::Read(k) => {
                    assert!(!acked.contains(k), "seed {seed}: re-sent after its ack");
                }
            }
        }
        assert_eq!(acked.len() as u64, r.acked, "seed {seed}");
        eprintln!(
            "ack seed {seed}: {} cuts, {} of {} records acknowledged",
            r.resumes,
            r.acked,
            objs.len()
        );
    }
}

#[tokio::test]
async fn peers_without_acks_still_push() {
    let objs = objects(9, 600);
    let size: u64 = objs.iter().map(|o| o.1.len() as u64).sum();
    let with = common::features(true);
    let without = common::features_without_acks();
    for (server, client, ctx) in [
        (without.clone(), with.clone(), "old receiver"),
        (with.clone(), without.clone(), "old sender"),
        (without.clone(), without.clone(), "neither"),
    ] {
        for budgets in [vec![], vec![size / 2]] {
            let shared = Shared::new(WINDOW);
            let mut link = TestLink::with_features(
                common::mem_server(Arc::clone(&shared)),
                budgets.clone(),
                server.clone(),
                client.clone(),
            )
            .await;
            assert!(link.client_mut().has_cas_stream(), "{ctx}");
            assert!(!link.client_mut().has_cas_stream_ack(), "{ctx}");
            let logged = Arc::new(Mutex::new(Vec::new()));
            let l2 = Arc::clone(&logged);
            link.client_mut()
                .set_log_sink(Box::new(move |m: StderrMessage| l2.lock().unwrap().push(m)));
            let src: Arc<dyn PackSource> = source(&objs);
            let r = push_resumable(&mut link, &keys(&objs), &src, &opts())
                .await
                .unwrap();
            assert!(r.streamed, "{ctx}");
            assert_eq!(r.acked, 0, "{ctx}");
            assert_eq!(r.resumes as usize, budgets.len(), "{ctx}");
            // The receiver sent no ack the sender did not ask for.
            assert!(shared.acks.lock().unwrap().is_empty(), "{ctx}");
            assert!(
                !logged
                    .lock()
                    .unwrap()
                    .iter()
                    .any(|m| matches!(m, StderrMessage::Result { .. })),
                "{ctx}"
            );
            assert_eq!(shared.committed.lock().unwrap().len(), objs.len(), "{ctx}");
        }
    }
}
