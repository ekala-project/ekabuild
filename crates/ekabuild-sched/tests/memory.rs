//! Memory admission (Decision 42 (e), concern 227): the peak memory of
//! each build is recorded into the build history, and with a gate the pool
//! admits a build only while its estimated peak fits in free memory.

#![allow(clippy::unwrap_used)]

mod common;

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use common::*;
use ekabuild_sched::place::{BuildRecord, HistoryKey};
use ekabuild_sched::{MemoryGate, MemoryProbe, Priority, RequestOptions, TokenPool};

const GIB: u64 = 1 << 30;

/// Free memory and the builds' usage, set by the test (`u64::MAX`:
/// unknown).
#[derive(Debug)]
struct FakeMem {
    available: AtomicU64,
    using: AtomicU64,
}

impl FakeMem {
    fn new(available: u64) -> Arc<Self> {
        Arc::new(Self {
            available: AtomicU64::new(available),
            using: AtomicU64::new(u64::MAX),
        })
    }
}

impl MemoryProbe for FakeMem {
    fn available(&self) -> Option<u64> {
        let v = self.available.load(Ordering::SeqCst);
        (v != u64::MAX).then_some(v)
    }

    fn builds_using(&self) -> Option<u64> {
        let v = self.using.load(Ordering::SeqCst);
        (v != u64::MAX).then_some(v)
    }
}

fn gate(mem: &Arc<FakeMem>, headroom: u64) -> MemoryGate {
    MemoryGate {
        probe: Arc::clone(mem) as Arc<dyn MemoryProbe>,
        headroom,
        recheck: Duration::from_secs(1),
    }
}

fn acquire(pool: &TokenPool, mem: Option<u64>) -> tokio::task::JoinHandle<ekabuild_sched::Grant> {
    let p = pool.clone();
    let ticket = pool.ticket();
    tokio::spawn(async move {
        p.acquire_with(ticket, Priority::Interactive, 1, &[], mem)
            .await
    })
}

async fn settle() {
    for _ in 0..10 {
        tokio::task::yield_now().await;
    }
}

/// A build whose estimate does not fit waits; it is admitted once free
/// memory allows (here without any pool event: on a re-check), and a build
/// without an estimate is admitted as without a gate.
#[tokio::test(start_paused = true)]
async fn admission_waits_for_memory_then_proceeds() {
    let mem = FakeMem::new(10 * GIB);
    let pool = TokenPool::new(4, 4);
    pool.set_memory_gate(Some(gate(&mem, GIB)));
    let a = acquire(&pool, Some(6 * GIB));
    settle().await;
    let a = a.await.unwrap();
    assert_eq!(pool.memory_reserved(), 6 * GIB);
    // 10 − 1 headroom − 6 reserved = 3 < 4.
    let b = acquire(&pool, Some(4 * GIB));
    settle().await;
    assert_eq!(pool.waiting(), 1);
    assert_eq!(
        pool.wait_reason_with(&[], Some(4 * GIB)),
        Some("waiting for free memory")
    );
    // No estimate: admitted as without a gate.
    let c = acquire(&pool, None);
    settle().await;
    let c = c.await.unwrap();
    assert_eq!(pool.waiting(), 1);
    // `a` now uses its whole estimate and something else freed memory:
    // 12 − 1 − (6 − 6) = 11 ≥ 4, seen on the next re-check.
    mem.available.store(12 * GIB, Ordering::SeqCst);
    mem.using.store(6 * GIB, Ordering::SeqCst);
    tokio::time::sleep(Duration::from_millis(1500)).await;
    let b = b.await.unwrap();
    assert_eq!(pool.memory_reserved(), 10 * GIB);
    drop((a, b, c));
    assert_eq!(pool.memory_reserved(), 0);
    assert_eq!(pool.in_use(), (0, 0));
}

/// A build is admitted when nothing else runs, however large its estimate,
/// so a build bigger than the machine still runs and nothing deadlocks.
#[tokio::test(start_paused = true)]
async fn a_lone_oversized_build_still_runs() {
    let mem = FakeMem::new(GIB);
    let pool = TokenPool::new(2, 2);
    pool.set_memory_gate(Some(gate(&mem, 0)));
    let big = acquire(&pool, Some(100 * GIB));
    settle().await;
    let big = big.await.unwrap();
    // While it runs, another estimated build waits…
    let next = acquire(&pool, Some(GIB / 2));
    settle().await;
    assert_eq!(pool.waiting(), 1);
    // …and is admitted (alone) once it is done.
    drop(big);
    let next = next.await.unwrap();
    drop(next);
}

/// Without a gate (`build-memory-admission = false`), estimates change
/// nothing.
#[tokio::test(start_paused = true)]
async fn without_a_gate_estimates_are_ignored() {
    let pool = TokenPool::new(4, 4);
    assert!(!pool.memory_gated());
    let gs: Vec<_> = (0..3).map(|_| acquire(&pool, Some(1 << 50))).collect();
    settle().await;
    assert_eq!(pool.waiting(), 0);
    assert_eq!(pool.wait_reason_with(&[], Some(1 << 50)), None);
    for g in gs {
        drop(g.await.unwrap());
    }
    assert_eq!(pool.memory_reserved(), 0);
}

/// A big build passed over for memory for one aging interval stops later
/// estimated builds from overtaking it (builds without an estimate still
/// may), so memory drains for it.
#[tokio::test(start_paused = true)]
async fn a_starved_build_stops_estimated_ones_overtaking() {
    let mem = FakeMem::new(10 * GIB);
    let pool = TokenPool::new(4, 4).with_aging(Duration::from_secs(10));
    pool.set_memory_gate(Some(gate(&mem, 0)));
    let a = acquire(&pool, Some(4 * GIB));
    settle().await;
    let a = a.await.unwrap();
    let big = acquire(&pool, Some(8 * GIB));
    settle().await;
    // A young big build: a small one overtakes it.
    let small = acquire(&pool, Some(GIB));
    settle().await;
    let small = small.await.unwrap();
    assert_eq!(pool.waiting(), 1);
    tokio::time::sleep(Duration::from_secs(11)).await;
    // Starved now: the next small estimated build waits behind it…
    let small2 = acquire(&pool, Some(GIB));
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert_eq!(pool.waiting(), 2);
    // …one without an estimate does not.
    let plain = acquire(&pool, None);
    settle().await;
    let plain = plain.await.unwrap();
    // `a` ends: 10 − 1 = 9 ≥ 8, the big build goes first.
    drop(a);
    let big = big.await.unwrap();
    drop((big, small, plain));
    drop(small2.await.unwrap());
}

/// Each local build's `memory.peak` is recorded into the build history
/// once memory admission is on, and later jobs of the same family carry
/// the estimate (also stated in remote reservations).
#[tokio::test(start_paused = true)]
async fn peak_memory_is_recorded_and_estimated() {
    let w = World::new(2);
    w.exec
        .pool
        .set_memory_gate(Some(gate(&FakeMem::new(64 * GIB), 0)));
    w.exec.peaks.lock().insert("big-1.0".into(), 3 * GIB);
    let first = w.store.drv("big-1.0", &[], &[]);
    w.sched
        .submit(request(vec![built(&first)], RequestOptions::default()))
        .finish()
        .await
        .unwrap();
    // Recorded by a task of its own.
    tokio::time::sleep(Duration::from_millis(10)).await;
    let key = HistoryKey::new(first.hash_part(), "big-1.0", SYSTEM);
    let rows = w.store.history.lock().rows(&key);
    assert_eq!(rows.drv.len(), 1);
    assert_eq!(rows.drv[0].peak_mem, 3 * GIB);
    let second = w.store.drv("big-1.1", &[], &[]);
    w.sched
        .submit(request(vec![built(&second)], RequestOptions::default()))
        .finish()
        .await
        .unwrap();
    assert_eq!(
        *w.exec.job_peaks.lock(),
        vec![
            ("big-1.0".to_owned(), None),
            ("big-1.1".to_owned(), Some(3 * GIB))
        ]
    );
}

fn seed(w: &World, name: &str, peak_mem: u64) {
    w.store.history.lock().record(BuildRecord {
        key: HistoryKey::new("00000000000000000000000000000000", name, SYSTEM),
        machine: "local".into(),
        secs: 1.0,
        norm: 1.0,
        input_bytes: 0,
        speed: 1.0,
        speed_samples: 0,
        peak_mem,
    });
}

/// Two builds of 6 GiB each on 10 GiB run one after the other with the
/// gate, and together without it (where nothing is read or recorded).
#[tokio::test(start_paused = true)]
async fn builds_that_do_not_fit_together_run_in_turn() {
    for gated in [true, false] {
        let w = World::new(2);
        if gated {
            w.exec
                .pool
                .set_memory_gate(Some(gate(&FakeMem::new(10 * GIB), 0)));
        }
        seed(&w, "m-0", 6 * GIB);
        let a = w.store.drv("m-1", &[], &[]);
        let b = w.store.drv("m-2", &[], &[]);
        let res = w
            .sched
            .submit(request(
                vec![built(&a), built(&b)],
                RequestOptions::default(),
            ))
            .finish()
            .await
            .unwrap();
        assert!(res.iter().all(Option::is_some));
        let peak = w.stats().peak.load(std::sync::atomic::Ordering::SeqCst);
        let jobs = w.exec.job_peaks.lock().clone();
        if gated {
            assert_eq!(peak, 1, "{jobs:?}");
            assert!(jobs.iter().all(|(_, m)| *m == Some(6 * GIB)), "{jobs:?}");
        } else {
            assert_eq!(peak, 2, "{jobs:?}");
            assert!(jobs.iter().all(|(_, m)| m.is_none()), "{jobs:?}");
            // Only the seeded row: nothing recorded.
            assert_eq!(w.store.history.lock().len(), 1);
        }
    }
}
