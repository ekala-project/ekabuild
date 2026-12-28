//! The token pool: admission order, cores, and the `max-jobs` bound under
//! load (property tests).

#![allow(clippy::unwrap_used)]

mod common;

use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use common::*;
use ekabuild_core::{BuildStatus, BuildSuccessStatus};
use ekabuild_sched::{Priority, RequestOptions, TokenPool};
use proptest::prelude::*;

fn rt() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .start_paused(true)
        .build()
        .unwrap()
}

/// A build that a running build waits for (recursive Nix) is admitted
/// beyond `max-jobs`; the slot it takes counts until it ends.
#[tokio::test(start_paused = true)]
async fn nested_builds_do_not_wait_for_a_slot() {
    let pool = TokenPool::new(1, 2);
    let outer = pool.acquire(pool.ticket(), Priority::Interactive, 0).await;
    assert_eq!(outer.cores(), 2);
    let nested = pool.acquire_nested(0);
    assert_eq!(nested.cores(), 1);
    assert_eq!(pool.in_use(), (2, 3));
    let pool2 = pool.clone();
    let waiter = tokio::spawn(async move {
        let t = pool2.ticket();
        pool2.acquire(t, Priority::Interactive, 1).await
    });
    tokio::task::yield_now().await;
    assert_eq!(pool.waiting(), 1);
    drop(outer);
    tokio::task::yield_now().await;
    // Still over the limit with the nested build.
    assert_eq!(pool.waiting(), 1);
    drop(nested);
    let g = waiter.await.unwrap();
    assert_eq!(pool.in_use(), (1, g.cores()));
}

#[tokio::test(start_paused = true)]
async fn priority_then_fifo() {
    let pool = TokenPool::new(1, 1);
    let first = pool.acquire(pool.ticket(), Priority::Batch, 1).await;
    let order = Arc::new(parking_lot::Mutex::new(Vec::new()));
    let mut tasks = Vec::new();
    for (name, class) in [
        ("batch", Priority::Batch),
        ("interactive", Priority::Interactive),
        ("ifd", Priority::Evaluation),
        ("interactive2", Priority::Interactive),
    ] {
        let pool = pool.clone();
        let order = Arc::clone(&order);
        let ticket = pool.ticket();
        tasks.push(tokio::spawn(async move {
            let g = pool.acquire(ticket, class, 1).await;
            order.lock().push(name);
            tokio::time::sleep(Duration::from_millis(10)).await;
            drop(g);
        }));
        tokio::task::yield_now().await;
    }
    assert_eq!(pool.waiting(), 4);
    assert_eq!(pool.wait_reason(), Some("waiting for a free build slot"));
    drop(first);
    for t in tasks {
        t.await.unwrap();
    }
    assert_eq!(
        *order.lock(),
        vec!["ifd", "interactive", "interactive2", "batch"]
    );
}

#[tokio::test(start_paused = true)]
async fn aging_promotes_waiters() {
    let pool = TokenPool::new(1, 1).with_aging(Duration::from_secs(10));
    let first = pool.acquire(pool.ticket(), Priority::Batch, 1).await;
    let old = pool.ticket();
    // The batch waiter has waited 25 s (two classes) when the evaluation
    // one arrives: it was first, so it wins the tie.
    tokio::time::sleep(Duration::from_secs(25)).await;
    let young = pool.ticket();
    let p1 = pool.clone();
    let batch = tokio::spawn(async move { p1.acquire(old, Priority::Batch, 1).await });
    tokio::task::yield_now().await;
    let p2 = pool.clone();
    let ifd = tokio::spawn(async move { p2.acquire(young, Priority::Evaluation, 1).await });
    tokio::task::yield_now().await;
    drop(first);
    let g = batch.await.unwrap();
    assert_eq!(pool.waiting(), 1);
    drop(g);
    drop(ifd.await.unwrap());
}

#[tokio::test(start_paused = true)]
async fn cores_share() {
    let pool = TokenPool::new(4, 8);
    // Alone: everything (0 = all).
    let a = pool.acquire(pool.ticket(), Priority::Interactive, 0).await;
    assert_eq!(a.cores(), 8);
    drop(a);
    // Asking for fewer gets fewer.
    let b = pool.acquire(pool.ticket(), Priority::Interactive, 3).await;
    assert_eq!(b.cores(), 3);
    // 5 free, nobody waiting: 5.
    let c = pool.acquire(pool.ticket(), Priority::Interactive, 0).await;
    assert_eq!(c.cores(), 5);
    // None free: still admitted, with one.
    let d = pool.acquire(pool.ticket(), Priority::Interactive, 0).await;
    assert_eq!(d.cores(), 1);
    assert_eq!(pool.in_use(), (3, 9));
    drop((b, c, d));
    assert_eq!(pool.in_use(), (0, 0));
}

#[tokio::test(start_paused = true)]
async fn cancelled_waiters_leave_the_queue() {
    let pool = TokenPool::new(1, 1);
    let g = pool.acquire(pool.ticket(), Priority::Interactive, 1).await;
    let p = pool.clone();
    let t = tokio::spawn(async move {
        let _g = p.acquire(p.ticket(), Priority::Interactive, 1).await;
    });
    tokio::task::yield_now().await;
    assert_eq!(pool.waiting(), 1);
    t.abort();
    let _ = t.await;
    assert_eq!(pool.waiting(), 0);
    drop(g);
    assert_eq!(pool.in_use(), (0, 0));
}

#[derive(Debug, Clone)]
struct Case {
    max_jobs: u32,
    /// Per node: its dependencies (indices of earlier nodes) and duration.
    nodes: Vec<(Vec<usize>, u64)>,
    /// Per request: the nodes it wants.
    requests: Vec<Vec<usize>>,
    /// Requests start this many seconds apart.
    stagger: u64,
}

fn case() -> impl Strategy<Value = Case> {
    (1u32..=4, 1usize..=20).prop_flat_map(|(max_jobs, n)| {
        let nodes = (0..n)
            .map(|i| {
                (
                    proptest::collection::vec(0..i.max(1), 0..=i.min(4)),
                    1u64..=5,
                )
            })
            .collect::<Vec<_>>();
        let requests = proptest::collection::vec(proptest::collection::vec(0..n, 1..=4), 1..=4);
        (Just(max_jobs), nodes, requests, 0u64..=3).prop_map(
            |(max_jobs, nodes, requests, stagger)| {
                let nodes = nodes
                    .into_iter()
                    .enumerate()
                    .map(|(i, (deps, d))| {
                        let mut deps: Vec<usize> = deps.into_iter().filter(|&x| x < i).collect();
                        deps.sort_unstable();
                        deps.dedup();
                        (deps, d)
                    })
                    .collect();
                Case {
                    max_jobs,
                    nodes,
                    requests,
                    stagger,
                }
            },
        )
    })
}

fn run_case(c: &Case) -> Result<(), TestCaseError> {
    rt().block_on(async {
        let w = World::new(c.max_jobs);
        let mut drvs = Vec::new();
        for (i, (deps, d)) in c.nodes.iter().enumerate() {
            let name = format!("n{i}");
            let ds: Vec<_> = deps.iter().map(|&j| &drvs[j]).collect();
            let p = w.store.drv(&name, &ds, &[]);
            w.exec
                .set(&name, Behaviour::Ok(Duration::from_secs(*d), vec![]));
            drvs.push(p);
        }
        let mut handles = Vec::new();
        for (k, r) in c.requests.iter().enumerate() {
            let targets = r.iter().map(|&i| built(&drvs[i])).collect();
            let opts = RequestOptions {
                keep_going: k % 2 == 0,
                ..RequestOptions::default()
            };
            handles.push(w.sched.submit(request(targets, opts)));
            tokio::time::sleep(Duration::from_secs(c.stagger)).await;
        }
        for h in handles {
            let res = h.finish().await.map_err(TestCaseError::fail)?;
            for r in res {
                let r = r.ok_or_else(|| TestCaseError::fail("cancelled goal"))?;
                prop_assert!(matches!(r.status(), BuildStatus::Success(_)));
            }
        }
        let peak = w.stats().peak.load(Ordering::SeqCst);
        prop_assert!(peak <= c.max_jobs as usize, "peak {peak} > {}", c.max_jobs);
        // Everything wanted was built exactly once.
        for i in 0..c.nodes.len() {
            let name = format!("n{i}");
            let n = w.stats().completed(&name);
            prop_assert!(n <= 1, "{} built {} times", name, n);
        }
        prop_assert!(w.stats().killed.lock().is_empty());
        prop_assert_eq!(w.sched.live_goals(), 0);
        prop_assert_eq!(w.sched.pool().in_use(), (0, 0));
        prop_assert!(w.sched.temp_roots().is_empty());
        Ok(())
    })
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(64))]

    #[test]
    fn pool_never_exceeds_max_jobs(c in case()) {
        run_case(&c)?;
    }
}

#[test]
fn everything_wanted_is_built() {
    // A wide graph with one request wanting the top: all nodes built.
    rt().block_on(async {
        let w = World::new(2);
        let leaves: Vec<_> = (0..10)
            .map(|i| w.store.drv(&format!("l{i}"), &[], &[]))
            .collect();
        let refs: Vec<_> = leaves.iter().collect();
        let top = w.store.drv("top", &refs, &[]);
        let res = w
            .sched
            .submit(request(vec![built(&top)], RequestOptions::default()))
            .finish()
            .await
            .unwrap();
        assert_eq!(
            res[0].as_ref().unwrap().status(),
            BuildStatus::Success(BuildSuccessStatus::Built)
        );
        for i in 0..10 {
            assert_eq!(w.stats().completed(&format!("l{i}")), 1);
        }
        assert_eq!(w.stats().peak.load(Ordering::SeqCst), 2);
    });
}

/// A latched grant (concern 245, Decision 38): dropping it parks the slot
/// until the latch goes; `release` frees it at once.
#[tokio::test(start_paused = true)]
async fn latched_grants_park_their_slot() {
    let pool = TokenPool::new(1, 1);
    let g = pool.acquire(pool.ticket(), Priority::Interactive, 0).await;
    let (g, latch) = g.latched();
    drop(g);
    assert_eq!(pool.in_use(), (1, 1));
    let pool2 = pool.clone();
    let waiter = tokio::spawn(async move {
        let t = pool2.ticket();
        pool2.acquire(t, Priority::Interactive, 0).await
    });
    tokio::task::yield_now().await;
    assert_eq!(pool.waiting(), 1);
    drop(latch);
    let next = waiter.await.unwrap();
    assert_eq!(pool.in_use(), (1, 1));

    // `release` ignores the latch; a drop after the latch went frees too.
    let (next, latch) = next.latched();
    next.release();
    assert_eq!(pool.in_use(), (0, 0));
    drop(latch);
    let g = pool.acquire(pool.ticket(), Priority::Interactive, 0).await;
    let (g, latch) = g.latched();
    drop(latch);
    drop(g);
    assert_eq!(pool.in_use(), (0, 0));
}
