//! Memory stays bounded while multi-GiB object streams are pushed and
//! fetched (`docs/m6-design.md` §6, M6 WP3): 2 GiB each way of synthetic
//! 64 KiB chunks, generated on demand and discarded after verification,
//! through the streamed ops. The process's peak RSS must stay far below
//! the stream size. Alone in its test binary so that the peak is its own.

#![allow(clippy::unwrap_used, clippy::expect_used)]

#[path = "cas_common/mod.rs"]
mod common;

use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::Ordering;

use common::{MapSink, Shared, TestLink, chunk_record};
use ekabuild_wire::cas::{BATCH_BYTES, BoxFuture, ObjectKey, WINDOW_BYTES};
use ekabuild_wire::client::cas::{
    PackSink, PackSource, ResumeOptions, fetch_resumable, push_resumable,
};
use ekacas::pack::PackBuilder;

const CHUNK: usize = 64 << 10;
const TOTAL: u64 = 2 << 30;

/// Chunk `i`: its index, then a fixed pattern.
fn content(i: u64) -> Vec<u8> {
    let mut v = vec![0xa5u8; CHUNK];
    v[..8].copy_from_slice(&i.to_le_bytes());
    v
}

struct Gen {
    index: HashMap<ObjectKey, u64>,
}

impl PackSource for Gen {
    fn pack(&self, keys: Vec<ObjectKey>) -> BoxFuture<'static, Result<Vec<u8>, String>> {
        let mut b = PackBuilder::published();
        for k in &keys {
            b.push_bytes(&chunk_record(&content(self.index[k])).1);
        }
        let p = b.finish();
        Box::pin(async move { Ok(p) })
    }
}

fn peak_rss() -> u64 {
    let s = std::fs::read_to_string("/proc/self/status").unwrap();
    let line = s.lines().find(|l| l.starts_with("VmHWM:")).unwrap();
    let kb: u64 = line.split_whitespace().nth(1).unwrap().parse().unwrap();
    kb << 10
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn multi_gib_streams_in_bounded_memory() {
    let n = TOTAL / CHUNK as u64;
    let keys: Vec<ObjectKey> = (0..n).map(|i| chunk_record(&content(i)).0).collect();
    let index: Arc<HashMap<ObjectKey, u64>> = Arc::new(
        keys.iter()
            .enumerate()
            .map(|(i, k)| (*k, i as u64))
            .collect(),
    );
    let before = peak_rss();

    // Push: the receiver verifies every record and keeps only keys.
    let shared = Shared::new(WINDOW_BYTES);
    shared.discard.store(true, Ordering::Relaxed);
    let mut link = TestLink::new(Arc::clone(&shared), vec![], true, true).await;
    let src: Arc<dyn PackSource> = Arc::new(Gen {
        index: (*index).clone(),
    });
    let r = push_resumable(&mut link, &keys, &src, &ResumeOptions::default())
        .await
        .unwrap();
    assert!(r.streamed);
    assert!(r.bytes >= TOTAL);
    assert_eq!(shared.committed.lock().unwrap().len() as u64, n);
    assert!(shared.commits.load(Ordering::Relaxed) >= TOTAL / WINDOW_BYTES);
    assert!(shared.max_batch.load(Ordering::Relaxed) <= BATCH_BYTES + CHUNK as u64 + 256);
    let after_push = peak_rss();

    // Fetch: the sender generates records as they are asked for.
    let shared = Shared::new(WINDOW_BYTES);
    let gi = Arc::clone(&index);
    *shared.generator.lock().unwrap() = Some(Arc::new(move |k: &ObjectKey| {
        gi.get(k).map(|i| chunk_record(&content(*i)).1)
    }));
    let mut link = TestLink::new(Arc::clone(&shared), vec![], true, true).await;
    let sink = Arc::new(MapSink {
        discard: true,
        ..Default::default()
    });
    let dyn_sink: Arc<dyn PackSink> = sink.clone();
    let r = fetch_resumable(&mut link, &keys, &dyn_sink, &ResumeOptions::default())
        .await
        .unwrap();
    assert!(r.streamed);
    assert!(r.bytes >= TOTAL);
    assert_eq!(sink.have.lock().unwrap().len() as u64, n);
    assert!(sink.max_pack.load(Ordering::Relaxed) <= WINDOW_BYTES + CHUNK as u64 + 256);
    let after_fetch = peak_rss();

    eprintln!(
        "peak RSS: {} MiB before, {} MiB after pushing, {} MiB after fetching {} MiB each way",
        before >> 20,
        after_push >> 20,
        after_fetch >> 20,
        TOTAL >> 20
    );
    // Windows (64 MiB), batches, source packs and buffers; never the
    // stream.
    assert!(
        after_fetch < before + (400 << 20),
        "peak RSS grew by {} MiB",
        (after_fetch - before) >> 20
    );
}
