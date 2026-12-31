//! The token pool: admission order, cores, and the `max-jobs` bound under
//! load (property tests).

#![allow(clippy::unwrap_used)]

mod common;

use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use common::*;
use ekabuild_core::{BuildStatus, BuildSuccessStatus};
use ekabuild_sched::{Priority, RequestOptions, Share, TokenPool};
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

/// Decision 42 (d): evaluation builds jump ahead of queued interactive
/// work, but a steady stream of them (each request below its share) does
/// not starve it: the interactive waiter is promoted after one aging
/// interval and then wins on FIFO.
#[tokio::test(start_paused = true)]
async fn evaluation_builds_do_not_starve_interactive_ones() {
    let aging = Duration::from_secs(10);
    let pool = TokenPool::new(1, 1).with_aging(aging);
    let t0 = tokio::time::Instant::now();
    let mut first = Some(pool.acquire(pool.ticket(), Priority::Batch, 1).await);
    let order = Arc::new(parking_lot::Mutex::new(Vec::new()));
    let p = pool.clone();
    let o = Arc::clone(&order);
    let interactive = tokio::spawn(async move {
        let shares = [Share {
            account: 1,
            jobs: 4,
        }];
        let g = p
            .acquire_shared(p.ticket(), Priority::Interactive, 1, &shares)
            .await;
        o.lock().push("interactive".to_owned());
        let at = t0.elapsed();
        tokio::time::sleep(Duration::from_secs(2)).await;
        drop(g);
        at
    });
    tokio::task::yield_now().await;
    // A new evaluation build every second, each holding the slot for 2 s.
    let mut evals = Vec::new();
    for i in 0..30u64 {
        let p = pool.clone();
        let o = Arc::clone(&order);
        evals.push(tokio::spawn(async move {
            let shares = [Share {
                account: 100 + i,
                jobs: 4,
            }];
            let g = p
                .acquire_shared(p.ticket(), Priority::Evaluation, 1, &shares)
                .await;
            o.lock().push(format!("eval{i}"));
            tokio::time::sleep(Duration::from_secs(2)).await;
            drop(g);
        }));
        if i == 0 {
            tokio::task::yield_now().await;
            drop(first.take());
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
    let at = interactive.await.unwrap();
    for e in evals {
        e.await.unwrap();
    }
    let order = order.lock();
    let pos = order.iter().position(|n| n == "interactive").unwrap();
    // Evaluation builds went first while it was young…
    assert!(pos >= 3, "{order:?}");
    // …but it ran within an aging interval plus one build.
    assert!(at <= aging + Duration::from_secs(3), "{at:?} {order:?}");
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
    /// Per request: its `max-jobs` share (`u32::MAX` = no client value).
    jobs: Vec<u32>,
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
        let jobs = proptest::collection::vec(prop_oneof![1u32..=5, Just(u32::MAX)], 4);
        (Just(max_jobs), nodes, requests, 0u64..=3, jobs).prop_map(
            |(max_jobs, nodes, requests, stagger, jobs)| {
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
                    jobs,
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
                max_jobs: c.jobs[k],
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
        // A lone request never runs more than its share.
        if c.requests.len() == 1 {
            prop_assert!(peak <= c.jobs[0] as usize, "peak {peak} > -j{}", c.jobs[0]);
        }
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

fn share(account: u64, jobs: u32) -> Share {
    Share { account, jobs }
}

/// Spawn a waiter for `shares` that records `name` when admitted and
/// keeps its grant until told to drop it.
fn waiter(
    pool: &TokenPool,
    name: &'static str,
    shares: Vec<Share>,
    order: &Arc<parking_lot::Mutex<Vec<&'static str>>>,
) -> (
    tokio::task::JoinHandle<()>,
    tokio::sync::oneshot::Sender<()>,
) {
    let pool = pool.clone();
    let order = Arc::clone(order);
    let ticket = pool.ticket();
    let (tx, rx) = tokio::sync::oneshot::channel();
    let h = tokio::spawn(async move {
        let g = pool
            .acquire_shared(ticket, Priority::Interactive, 1, &shares)
            .await;
        order.lock().push(name);
        let _ = rx.await;
        drop(g);
    });
    (h, tx)
}

async fn settle() {
    for _ in 0..8 {
        tokio::task::yield_now().await;
    }
}

/// Decision 40 (c): a request's `max-jobs` N caps its concurrent builds in
/// the daemon-wide pool, even with free slots.
#[tokio::test(start_paused = true)]
async fn request_share_caps_its_builds() {
    let pool = TokenPool::new(4, 4);
    let order = Arc::new(parking_lot::Mutex::new(Vec::new()));
    let (_h1, d1) = waiter(&pool, "a1", vec![share(1, 1)], &order);
    let (_h2, _d2) = waiter(&pool, "a2", vec![share(1, 1)], &order);
    settle().await;
    assert_eq!(*order.lock(), ["a1"]);
    assert_eq!(pool.in_use().0, 1);
    assert_eq!(pool.charged(1), 1);
    assert_eq!(
        pool.wait_reason_for(&[share(1, 1)]),
        Some("waiting for a free build slot")
    );
    assert_eq!(
        pool.wait_reason_for(&[share(2, 1)]),
        Some("waiting for earlier builds to be admitted")
    );
    // Another request is not held back by it.
    let (_h3, _d3) = waiter(&pool, "b1", vec![share(2, 4)], &order);
    settle().await;
    assert_eq!(*order.lock(), ["a1", "b1"]);
    // -j1: the next build of the request starts when its first ends.
    d1.send(()).unwrap();
    settle().await;
    assert_eq!(*order.lock(), ["a1", "b1", "a2"]);
    assert_eq!(pool.charged(1), 1);
    assert_eq!(pool.in_use().0, 2);
    // A share of 0 is never admitted; a share above the pool's max-jobs
    // is held to it.
    assert_eq!(
        pool.wait_reason_for(&[share(3, 0)]),
        Some("waiting for a free build slot")
    );
}

/// Contended slots go to waiting requests in proportion to their N:
/// `-j1` and `-j3` on a pool of 4 run 1 and 3 builds; a slot a request
/// frees goes back to the request with the lowest `used / N`.
#[tokio::test(start_paused = true)]
async fn contended_slots_are_shared_by_weight() {
    let pool = TokenPool::new(4, 4);
    // Hold every slot (not charged to a request) while both queue up.
    let mut blockers = Vec::new();
    for _ in 0..4 {
        blockers.push(pool.acquire(pool.ticket(), Priority::Interactive, 1).await);
    }
    let order = Arc::new(parking_lot::Mutex::new(Vec::new()));
    let mut done = std::collections::HashMap::new();
    // Interleaved arrival, A (N=1) first each time.
    for (a, b) in [("a1", "b1"), ("a2", "b2"), ("a3", "b3"), ("a4", "b4")] {
        let (_, da) = waiter(&pool, a, vec![share(1, 1)], &order);
        let (_, db) = waiter(&pool, b, vec![share(2, 3)], &order);
        done.insert(a, da);
        done.insert(b, db);
    }
    settle().await;
    assert!(order.lock().is_empty());
    for _ in 0..4 {
        drop(blockers.pop());
        settle().await;
    }
    // 0/1 vs 0/3: tie, the larger weight first; then A (0/1 < 1/3); then
    // B while A is at its cap.
    assert_eq!(*order.lock(), ["b1", "a1", "b2", "b3"]);
    assert_eq!((pool.charged(1), pool.charged(2)), (1, 3));
    // B frees a slot: A is at its cap, so B gets it back.
    done.remove("b1").unwrap().send(()).unwrap();
    settle().await;
    assert_eq!(order.lock().last(), Some(&"b4"));
    // A frees its slot: A has the lowest usage, 0/1 vs 3/3.
    done.remove("a1").unwrap().send(()).unwrap();
    settle().await;
    assert_eq!(order.lock().last(), Some(&"a2"));
    assert_eq!((pool.charged(1), pool.charged(2)), (1, 3));
    assert_eq!(pool.in_use().0, 4);
}

/// Without caps binding (N=2 and N=4 on a pool of 4, sum 6 > 4), the
/// slots are split about 2:4, i.e. 1 and 3 when they are all contended.
#[tokio::test(start_paused = true)]
async fn uncapped_shares_split_by_weight() {
    let pool = TokenPool::new(4, 4);
    let mut blockers = Vec::new();
    for _ in 0..4 {
        blockers.push(pool.acquire(pool.ticket(), Priority::Interactive, 1).await);
    }
    let order = Arc::new(parking_lot::Mutex::new(Vec::new()));
    let mut keep = Vec::new();
    for (a, b) in [("a1", "b1"), ("a2", "b2"), ("a3", "b3"), ("a4", "b4")] {
        keep.push(waiter(&pool, a, vec![share(1, 2)], &order));
        keep.push(waiter(&pool, b, vec![share(2, 4)], &order));
    }
    settle().await;
    drop(blockers);
    settle().await;
    assert_eq!(*order.lock(), ["b1", "a1", "b2", "b3"]);
    assert_eq!((pool.charged(1), pool.charged(2)), (1, 3));
}

/// A build two requests want is charged to the one with the lowest
/// normalised usage, so a request at its cap does not block it.
#[tokio::test(start_paused = true)]
async fn shared_builds_are_charged_to_the_request_with_room() {
    let pool = TokenPool::new(4, 4);
    let order = Arc::new(parking_lot::Mutex::new(Vec::new()));
    let (_h1, _d1) = waiter(&pool, "a", vec![share(1, 1)], &order);
    settle().await;
    let (_h2, d2) = waiter(&pool, "ab", vec![share(1, 1), share(2, 2)], &order);
    settle().await;
    assert_eq!(*order.lock(), ["a", "ab"]);
    assert_eq!((pool.charged(1), pool.charged(2)), (1, 1));
    d2.send(()).unwrap();
    settle().await;
    assert_eq!((pool.charged(1), pool.charged(2)), (1, 0));
    // Both below their caps with equal usage 0/… : the larger weight.
    let pool = TokenPool::new(4, 4);
    let (_h3, _d3) = waiter(&pool, "c", vec![share(5, 3), share(4, 2)], &order);
    settle().await;
    assert_eq!((pool.charged(4), pool.charged(5)), (0, 1));
}

/// The global `max-jobs` holds whatever the shares: two requests of
/// N = 4 on a pool of 2 run 2 builds between them.
#[tokio::test(start_paused = true)]
async fn shares_never_exceed_the_pool() {
    let pool = TokenPool::new(2, 2);
    let order = Arc::new(parking_lot::Mutex::new(Vec::new()));
    let mut keep = Vec::new();
    for (i, n) in ["a1", "b1", "a2", "b2", "a3"].into_iter().enumerate() {
        let acct = if i % 2 == 0 { 1 } else { 2 };
        keep.push(waiter(&pool, n, vec![share(acct, 4)], &order));
    }
    settle().await;
    assert_eq!(pool.in_use(), (2, 2));
    assert_eq!(order.lock().len(), 2);
    assert_eq!((pool.charged(1), pool.charged(2)), (1, 1));
}

/// Through the scheduler: a `-j1` request builds its independent
/// derivations one at a time on a pool of 4 (upstream build.sh's `-j1`
/// block, concern 86); `-j1` and `-j3` together run 1 + 3.
#[test]
fn request_max_jobs_through_the_scheduler() {
    rt().block_on(async {
        let w = World::new(4);
        let drvs: Vec<_> = (0..4)
            .map(|i| {
                let n = format!("x{i}");
                w.exec
                    .set(&n, Behaviour::Ok(Duration::from_secs(10), vec![]));
                w.store.drv(&n, &[], &[])
            })
            .collect();
        let one = RequestOptions {
            max_jobs: 1,
            keep_going: true,
            ..RequestOptions::default()
        };
        let res = w
            .sched
            .submit(request(drvs.iter().map(built).collect(), one.clone()))
            .finish()
            .await
            .unwrap();
        assert!(res.iter().all(|r| r.is_some()));
        assert_eq!(w.stats().peak.load(Ordering::SeqCst), 1);

        let w = World::new(4);
        let mk = |p: &str| -> Vec<_> {
            (0..6)
                .map(|i| {
                    let n = format!("{p}{i}");
                    w.exec
                        .set(&n, Behaviour::Ok(Duration::from_secs(10), vec![]));
                    w.store.drv(&n, &[], &[])
                })
                .collect()
        };
        let (a, b) = (mk("a"), mk("b"));
        let three = RequestOptions {
            max_jobs: 3,
            ..one.clone()
        };
        let ha = w.sched.submit(request(a.iter().map(built).collect(), one));
        let hb = w
            .sched
            .submit(request(b.iter().map(built).collect(), three));
        let count = |p: &str| {
            w.stats()
                .started
                .lock()
                .iter()
                .filter(|n| n.starts_with(p))
                .count()
        };
        tokio::time::sleep(Duration::from_secs(5)).await;
        assert_eq!((count("a"), count("b")), (1, 3));
        tokio::time::sleep(Duration::from_secs(10)).await;
        assert_eq!((count("a"), count("b")), (2, 6));
        ha.finish().await.unwrap();
        hb.finish().await.unwrap();
        assert_eq!(w.stats().peak.load(Ordering::SeqCst), 4);
    });
}
