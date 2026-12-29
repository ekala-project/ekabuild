//! Goal-graph semantics against a fake executor and substituter.

mod common;

use std::sync::Arc;
use std::time::Duration;

use common::*;
use ekabuild_core::{
    BuildFailureStatus, BuildStatus, BuildSuccessStatus, DerivedPath, OutputsSpec, StorePath,
};
use ekabuild_sched::{
    BuildEvent, BuildMode, RequestEvent, RequestOptions, RequestResult, Substitute, Target,
    build_paths_error,
};

const S: Duration = Duration::from_secs(1);

fn ok(s: BuildSuccessStatus) -> BuildStatus {
    BuildStatus::Success(s)
}

fn failed(s: BuildFailureStatus) -> BuildStatus {
    BuildStatus::Failure(s)
}

#[tokio::test(start_paused = true)]
async fn diamond_builds_each_once() {
    let w = World::new(4);
    let d = w.store.drv("d", &[], &[]);
    let b = w.store.drv("b", &[&d], &[]);
    let c = w.store.drv("c", &[&d], &[]);
    let a = w.store.drv("a", &[&b, &c], &[]);
    let res = w
        .sched
        .submit(request(vec![built(&a)], RequestOptions::default()))
        .finish()
        .await
        .unwrap();
    let r = res[0].as_ref().unwrap();
    assert_eq!(status(r), ok(BuildSuccessStatus::Built));
    match &r.outcome {
        ekabuild_core::BuildOutcome::Success(s) => {
            assert_eq!(s.built_outputs.len(), 1);
            assert_eq!(s.built_outputs["out"].out_path, out_path("a", "out"));
        }
        ekabuild_core::BuildOutcome::Failure(_) => unreachable!(),
    }
    assert_eq!(r.timings.times_built, 1);
    assert_eq!(r.timings.start_time, NOW);
    for n in ["a", "b", "c", "d"] {
        assert_eq!(w.stats().completed(n), 1, "{n}");
    }
    // b and c ran in parallel.
    assert_eq!(w.stats().peak.load(std::sync::atomic::Ordering::SeqCst), 2);
    assert_eq!(w.sched.live_goals(), 0);
    assert!(w.sched.temp_roots().is_empty());
}

#[tokio::test(start_paused = true)]
async fn already_valid_and_aggregated_status() {
    let w = World::new(1);
    let x = w.store.drv_outputs("x", &["out", "dev"], &[], &[]);
    w.store.add_valid(&out_path("x", "out"));
    // Only `dev` is missing: Built is the smallest common denominator.
    let res = w
        .sched
        .submit(request(vec![built(&x)], RequestOptions::default()))
        .finish()
        .await
        .unwrap();
    let r = res[0].as_ref().unwrap();
    assert_eq!(status(r), ok(BuildSuccessStatus::Built));
    if let ekabuild_core::BuildOutcome::Success(s) = &r.outcome {
        assert_eq!(s.built_outputs.len(), 2);
    }
    assert_eq!(r.timings.times_built, 1);
    // Now everything is valid.
    let res = w
        .sched
        .submit(request(vec![built(&x)], RequestOptions::default()))
        .finish()
        .await
        .unwrap();
    assert_eq!(
        status(res[0].as_ref().unwrap()),
        ok(BuildSuccessStatus::AlreadyValid)
    );
    assert_eq!(w.stats().completed("x"), 1);
}

#[tokio::test(start_paused = true)]
async fn concurrent_requests_share_builds() {
    let w = World::new(4);
    let d = w.store.drv("d", &[], &[]);
    let a = w.store.drv("a", &[&d], &[]);
    let b = w.store.drv("b", &[&d], &[]);
    w.exec
        .set("d", Behaviour::Ok(5 * S, vec!["building d".into()]));
    // Different profiles (keep-going) still share the build of d.
    let h1 = w
        .sched
        .submit(request(vec![built(&a)], RequestOptions::default()));
    let h2 = w
        .sched
        .submit(request(vec![built(&b), built(&a)], keep_going()));
    let h3 = w
        .sched
        .submit(request(vec![built(&a)], RequestOptions::default()));
    let (r1, e1) = h1.finish_with_events().await;
    let (r2, e2) = h2.finish_with_events().await;
    let r3 = h3.finish().await.unwrap();
    for r in r1.unwrap().iter().chain(&r2.unwrap()).chain(&r3) {
        assert_eq!(status(r.as_ref().unwrap()), ok(BuildSuccessStatus::Built));
    }
    for n in ["a", "b", "d"] {
        assert_eq!(w.stats().completed(n), 1, "{n}");
    }
    // Both requests saw d's log, though one build produced it.
    let saw_log = |evs: &[RequestEvent]| {
        evs.iter().any(|e| {
            matches!(e, RequestEvent::Build { drv_path, event: BuildEvent::Log(l) }
                if *drv_path == d && &l[..] == b"building d\n")
        })
    };
    assert!(saw_log(&e1));
    assert!(saw_log(&e2));
    assert_eq!(w.sched.live_goals(), 0);
}

/// Concern 236: a request for a derivation whose outputs another
/// request's unfinished build has already registered (its post-build hook
/// asking for `$DRV_PATH^*`) is answered at once, as upstream's per-client
/// goal would (`checkPathValidity`), instead of joining the shared node and
/// waiting for the build, hook included: the hook waited for itself.
#[tokio::test(start_paused = true)]
async fn registered_outputs_do_not_wait_for_the_running_build() {
    let w = World::new(4);
    let x = w.store.drv_outputs("x", &["out", "dev"], &[], &[]);
    w.exec.set("x", Behaviour::RegisteredThen(100 * S));
    let t0 = tokio::time::Instant::now();
    let h1 = w
        .sched
        .submit(request(vec![built(&x)], RequestOptions::default()));
    tokio::time::sleep(S).await;
    assert!(w.store.is_valid_now(&out_path("x", "out")));
    for targets in [
        vec![built(&x)],
        vec![Target::Path(DerivedPath::Built {
            drv_path: ekabuild_core::SingleDerivedPath::Opaque(x.clone()),
            outputs: OutputsSpec::names(["dev".to_owned()]),
        })],
    ] {
        let res = w
            .sched
            .submit(request(targets, RequestOptions::default()))
            .finish()
            .await
            .unwrap();
        let r = res[0].as_ref().unwrap();
        assert_eq!(status(r), ok(BuildSuccessStatus::AlreadyValid));
        assert!(t0.elapsed() < 2 * S, "waited for the running build");
    }
    let r1 = h1.finish().await.unwrap();
    assert_eq!(
        status(r1[0].as_ref().unwrap()),
        ok(BuildSuccessStatus::Built)
    );
    assert_eq!(w.stats().completed("x"), 1);
    assert_eq!(w.sched.live_goals(), 0);
}

#[tokio::test(start_paused = true)]
async fn without_keep_going_siblings_are_cancelled() {
    let w = World::new(4);
    let f = w.store.drv("f", &[], &[]);
    let slow = w.store.drv("slow", &[], &[]);
    let a = w.store.drv("a", &[&f, &slow], &[]);
    w.exec.set("f", Behaviour::Fail(S, vec!["oops".into()]));
    w.exec.set("slow", Behaviour::Ok(100 * S, vec![]));
    let res = w
        .sched
        .submit(request(vec![built(&a)], RequestOptions::default()))
        .finish()
        .await
        .unwrap();
    let r = res[0].as_ref().unwrap();
    assert_eq!(status(r), failed(BuildFailureStatus::DependencyFailed));
    let a_shown = store_dir().display(&a);
    let a_out = store_dir().display(&out_path("a", "out"));
    assert_eq!(
        plain(&msg(r)),
        format!(
            "Cannot build '{a_shown}'.\nReason: 1 dependency failed.\nOutput paths:\n  {a_out}"
        )
    );
    assert_eq!(w.stats().killed("slow"), 1);
    assert_eq!(w.stats().completed("slow"), 0);
    assert_eq!(w.stats().completed("a"), 0);
    assert_eq!(w.sched.live_goals(), 0);
}

#[tokio::test(start_paused = true)]
async fn with_keep_going_siblings_finish() {
    let w = World::new(4);
    let f = w.store.drv("f", &[], &[]);
    let g = w.store.drv("g", &[], &[]);
    let slow = w.store.drv("slow", &[], &[]);
    let a = w.store.drv("a", &[&f, &g, &slow], &[]);
    w.exec.set("f", Behaviour::Fail(S, vec![]));
    w.exec.set("g", Behaviour::Fail(2 * S, vec![]));
    w.exec.set("slow", Behaviour::Ok(100 * S, vec![]));
    let res = w
        .sched
        .submit(request(vec![built(&a)], keep_going()))
        .finish()
        .await
        .unwrap();
    let r = res[0].as_ref().unwrap();
    assert_eq!(status(r), failed(BuildFailureStatus::DependencyFailed));
    assert!(plain(&msg(r)).contains("Reason: 2 dependencies failed."));
    assert_eq!(w.stats().completed("slow"), 1);
    assert!(w.stats().killed.lock().is_empty());
}

#[tokio::test(start_paused = true)]
async fn top_level_goals_and_keep_going() {
    // Without keep-going the slow goal is cancelled and omitted.
    let w = World::new(4);
    let f = w.store.drv("f", &[], &[]);
    let slow = w.store.drv("slow", &[], &[]);
    w.exec.set("f", Behaviour::Fail(S, vec![]));
    w.exec.set("slow", Behaviour::Ok(100 * S, vec![]));
    let targets = vec![built(&f), built(&slow)];
    let res = w
        .sched
        .submit(request(targets.clone(), RequestOptions::default()))
        .finish()
        .await
        .unwrap();
    assert_eq!(
        status(res[0].as_ref().unwrap()),
        failed(BuildFailureStatus::PermanentFailure)
    );
    assert!(res[1].is_none());
    // `BuildPaths`: the cancelled goal counts as failed too.
    let e = build_paths_error(&store_dir(), &targets, &res).unwrap_err();
    assert_eq!(e.status, None);
    // Names are sorted, as upstream's `StringSet`.
    let mut names = [store_dir().display(&f), store_dir().display(&slow)];
    names.sort();
    assert_eq!(
        plain(&e.msg),
        format!("build of '{}', '{}' failed", names[0], names[1])
    );

    // With keep-going both finish.
    let w = World::new(4);
    let f = w.store.drv("f", &[], &[]);
    let slow = w.store.drv("slow", &[], &[]);
    w.exec.set("f", Behaviour::Fail(S, vec![]));
    w.exec.set("slow", Behaviour::Ok(100 * S, vec![]));
    let targets = vec![built(&f), built(&slow), built(&f)];
    let res = w
        .sched
        .submit(request(targets.clone(), keep_going()))
        .finish()
        .await
        .unwrap();
    assert_eq!(res.len(), 3);
    assert_eq!(
        status(res[1].as_ref().unwrap()),
        ok(BuildSuccessStatus::Built)
    );
    assert_eq!(res[0], res[2]);
    assert_eq!(w.stats().completed("f"), 1);
    assert_eq!(
        w.stats()
            .started
            .lock()
            .iter()
            .filter(|n| *n == "f")
            .count(),
        1
    );
    // A single failed goal re-throws its own error.
    let e = build_paths_error(&store_dir(), &targets, &res).unwrap_err();
    assert_eq!(e.status, Some(BuildFailureStatus::PermanentFailure));
    assert!(plain(&e.msg).starts_with("Cannot build '"));
}

/// `build.sh`'s `cancelled-builds` check (concern 244): `slow`,
/// `depends-on-slow`, `fast-fail` and `depends-on-fail` (which needs
/// `fast-fail^out`), without `keep-going`. `all`: the targets are `^*` (as
/// `nix flake check` asks), else `^out` (`nix build`), where the target
/// `fast-fail^out` is the very goal `depends-on-fail` waits for.
/// `fail_first`: `depends-on-fail`'s goal finishes before the top goal of
/// `fast-fail` (whose start is held back by the store), as tasks on other
/// threads may. Upstream reports only `fast-fail` either way.
async fn cancelled_builds(all: bool, fail_first: bool) -> (World, RequestResult) {
    let w = World::new(4);
    let slow = w.store.drv("slow", &[], &[]);
    let dslow = w.store.drv("depends-on-slow", &[&slow], &[]);
    let fast = w.store.drv("fast-fail", &[], &[]);
    let dfail = w.store.drv("depends-on-fail", &[&fast], &[]);
    w.exec.set("slow", Behaviour::Ok(100 * S, vec![]));
    w.exec.set("fast-fail", Behaviour::Fail(S, vec![]));
    let target = |d: &StorePath| {
        if all {
            built(d)
        } else {
            Target::Path(DerivedPath::built(d.clone(), OutputsSpec::names(["out"])))
        }
    };
    let mut targets = vec![target(&slow), target(&dslow), target(&fast), target(&dfail)];
    if fail_first {
        if all {
            // The request's own validity check of `fast-fail.drv` goes
            // first, then its top goal's, which is held back.
            w.store.slow_once(&fast, 1, 10 * S);
        } else {
            // One goal serves both, so hold back the request instead,
            // asking for `depends-on-fail` first.
            targets.swap(2, 3);
            w.store.slow_once(&fast, 0, 10 * S);
        }
    }
    let res = w
        .sched
        .submit(request(targets, RequestOptions::default()))
        .finish()
        .await;
    (w, res)
}

#[tokio::test(start_paused = true)]
async fn cancelled_builds_are_not_failures() {
    for all in [true, false] {
        for fail_first in [false, true] {
            let (w, res) = cancelled_builds(all, fail_first).await;
            let res = res.unwrap();
            let (fast, dfail) = if fail_first && !all { (3, 2) } else { (2, 3) };
            let case = format!("all: {all}, fail_first: {fail_first}");
            assert_eq!(
                res[fast].as_ref().map(status),
                Some(failed(BuildFailureStatus::PermanentFailure)),
                "{case}"
            );
            assert!(plain(&msg(res[fast].as_ref().unwrap())).contains("fast-fail.drv"));
            // Cancelled: no result, so the client reports no error.
            assert_eq!(res[dfail], None, "{case}");
            assert_eq!(res[0], None, "{case}");
            assert_eq!(res[1], None, "{case}");
            assert_eq!(w.stats().killed("slow"), 1, "{case}");
            assert_eq!(w.stats().completed("depends-on-fail"), 0, "{case}");
            assert_eq!(w.sched.live_goals(), 0, "{case}");
        }
    }
}

#[tokio::test(start_paused = true)]
async fn builder_failure_message_has_log_tail() {
    let w = World::new(1);
    let f = w.store.drv("f", &[], &[]);
    let lines: Vec<String> = (1..=30).map(|i| format!("line {i}")).collect();
    w.exec.set("f", Behaviour::Fail(S, lines));
    let opts = RequestOptions {
        log_lines: 3,
        ..RequestOptions::default()
    };
    let res = w
        .sched
        .submit(request(vec![built(&f)], opts))
        .finish()
        .await
        .unwrap();
    let r = res[0].as_ref().unwrap();
    let shown = store_dir().display(&f);
    let out = store_dir().display(&out_path("f", "out"));
    assert_eq!(
        msg(r),
        format!(
            "Cannot build '\x1b[35;1m{shown}\x1b[0m'.\nReason: \x1b[31;1mbuilder failed with exit code 1\x1b[0m.\
             \nOutput paths:\n  \x1b[35;1m{out}\x1b[0m\
             \nLast 3 log lines:\n> line 28\n> line 29\n> line 30\n\
             For full logs, run:\n  \x1b[1mnix log {shown}\x1b[0m"
        )
    );
    assert_eq!(r.timings.times_built, 1);
}

#[tokio::test(start_paused = true)]
async fn substitutes_before_building() {
    let w = World::new(1);
    let x = w.store.drv("x", &[], &[]);
    let sub = FakeSubst::new("cache", &w.store);
    sub.offer(&out_path("x", "out"), SubstBehaviour::Ok(S));
    let mut req = request(vec![built(&x)], RequestOptions::default());
    req.substituter = Some(sub.clone() as Arc<dyn Substitute>);
    let res = w.sched.submit(req).finish().await.unwrap();
    assert_eq!(
        status(res[0].as_ref().unwrap()),
        ok(BuildSuccessStatus::Substituted)
    );
    assert_eq!(w.stats().completed("x"), 0);
    assert_eq!(sub.calls.lock().len(), 1);
}

#[tokio::test(start_paused = true)]
async fn missing_input_sources_are_substituted() {
    let w = World::new(1);
    let src = sp("source");
    let x = w.store.drv("x", &[], &[&src]);
    // No substituter: the dependency fails with NoSubstituters.
    let res = w
        .sched
        .submit(request(vec![built(&x)], RequestOptions::default()))
        .finish()
        .await
        .unwrap();
    assert_eq!(
        status(res[0].as_ref().unwrap()),
        failed(BuildFailureStatus::DependencyFailed)
    );
    let sub = FakeSubst::new("cache", &w.store);
    sub.offer(&src, SubstBehaviour::Ok(S));
    let mut req = request(vec![built(&x)], RequestOptions::default());
    req.substituter = Some(sub as Arc<dyn Substitute>);
    let res = w.sched.submit(req).finish().await.unwrap();
    assert_eq!(
        status(res[0].as_ref().unwrap()),
        ok(BuildSuccessStatus::Built)
    );
    // `substitute = false` with a missing input is an error.
    let w = World::new(1);
    let x = w.store.drv("x", &[], &[&src]);
    let opts = RequestOptions {
        use_substitutes: false,
        ..RequestOptions::default()
    };
    let e = w
        .sched
        .submit(request(vec![built(&x)], opts))
        .finish()
        .await
        .unwrap_err();
    assert!(plain(&e).contains("does not exist, and substitution is disabled"));
}

#[tokio::test(start_paused = true)]
async fn fallback() {
    for fallback in [false, true] {
        let w = World::new(1);
        let x = w.store.drv("x", &[], &[]);
        let sub = FakeSubst::new("cache", &w.store);
        sub.offer(&out_path("x", "out"), SubstBehaviour::Broken);
        let mut req = request(
            vec![built(&x)],
            RequestOptions {
                fallback,
                ..RequestOptions::default()
            },
        );
        req.substituter = Some(sub as Arc<dyn Substitute>);
        let res = w.sched.submit(req).finish().await.unwrap();
        let r = res[0].as_ref().unwrap();
        if fallback {
            assert_eq!(status(r), ok(BuildSuccessStatus::Built));
            assert_eq!(w.stats().completed("x"), 1);
        } else {
            assert_eq!(status(r), failed(BuildFailureStatus::TransientFailure));
            assert_eq!(
                plain(&msg(r)),
                format!(
                    "some substitutes for the outputs of derivation '{}' failed (usually happens due to networking issues); try '--fallback' to build derivation from source ",
                    store_dir().display(&x)
                )
            );
            assert_eq!(w.stats().completed("x"), 0);
        }
    }
}

#[tokio::test(start_paused = true)]
async fn fallback_is_per_request_on_shared_builds() {
    let w = World::new(1);
    let x = w.store.drv("x", &[], &[]);
    let sub = FakeSubst::new("cache", &w.store);
    sub.offer(&out_path("x", "out"), SubstBehaviour::Broken);
    let mk = |fallback| {
        let mut req = request(
            vec![built(&x)],
            RequestOptions {
                fallback,
                ..RequestOptions::default()
            },
        );
        req.substituter = Some(sub.clone() as Arc<dyn Substitute>);
        req
    };
    let h1 = w.sched.submit(mk(false));
    let h2 = w.sched.submit(mk(true));
    let r1 = h1.finish().await.unwrap();
    let r2 = h2.finish().await.unwrap();
    assert_eq!(
        status(r1[0].as_ref().unwrap()),
        failed(BuildFailureStatus::TransientFailure)
    );
    assert_eq!(
        status(r2[0].as_ref().unwrap()),
        ok(BuildSuccessStatus::Built)
    );
    // One substitution attempt, shared.
    assert_eq!(sub.calls.lock().len(), 1);
}

#[tokio::test(start_paused = true)]
async fn max_jobs_zero() {
    let w = World::new(2);
    let x = w.store.drv("x", &[], &[]);
    let zero = RequestOptions {
        max_jobs: 0,
        ..RequestOptions::default()
    };
    let res = w
        .sched
        .submit(request(vec![built(&x)], zero.clone()))
        .finish()
        .await
        .unwrap();
    let r = res[0].as_ref().unwrap();
    assert_eq!(status(r), failed(BuildFailureStatus::InputRejected));
    assert_eq!(
        plain(&msg(r)),
        format!(
            "Cannot build '{}'.\nReason: local builds are disabled (max-jobs = 0)\nHint: set 'max-jobs' to a non-zero value to enable local builds, or configure remote builders via 'builders'",
            store_dir().display(&x)
        )
    );
    assert_eq!(w.stats().started.lock().len(), 0);

    // Shared with a request that allows local builds: it is built once,
    // and both get it.
    let y = w.store.drv("y", &[], &[]);
    w.exec.set("y", Behaviour::Ok(5 * S, vec![]));
    let h1 = w
        .sched
        .submit(request(vec![built(&y)], RequestOptions::default()));
    tokio::time::sleep(S).await;
    let h0 = w.sched.submit(request(vec![built(&y)], zero));
    let r0 = h0.finish().await.unwrap();
    let r1 = h1.finish().await.unwrap();
    assert_eq!(
        status(r0[0].as_ref().unwrap()),
        ok(BuildSuccessStatus::Built)
    );
    assert_eq!(
        status(r1[0].as_ref().unwrap()),
        ok(BuildSuccessStatus::Built)
    );
    assert_eq!(w.stats().completed("y"), 1);
}

#[tokio::test(start_paused = true)]
async fn wrong_platform_is_rejected() {
    let w = World::new(1);
    let x = w.store.drv("x", &[], &[]);
    w.store.set_platform(&x, "aarch64-linux");
    let res = w
        .sched
        .submit(request(vec![built(&x)], RequestOptions::default()))
        .finish()
        .await
        .unwrap();
    let r = res[0].as_ref().unwrap();
    assert_eq!(status(r), failed(BuildFailureStatus::InputRejected));
    assert!(plain(&msg(r)).contains(
        "Reason: platform mismatch\nRequired system: 'aarch64-linux'\nCurrent system: 'x86_64-linux'"
    ));
}

#[tokio::test(start_paused = true)]
async fn disconnect_cancels_only_unwanted_work() {
    let w = World::new(4);
    let only1 = w.store.drv("only1", &[], &[]);
    let shared = w.store.drv("shared", &[], &[]);
    w.exec.set("only1", Behaviour::Ok(100 * S, vec![]));
    w.exec.set("shared", Behaviour::Ok(100 * S, vec![]));
    let h1 = w.sched.submit(request(
        vec![built(&only1), built(&shared)],
        RequestOptions::default(),
    ));
    let h2 = w
        .sched
        .submit(request(vec![built(&shared)], RequestOptions::default()));
    tokio::time::sleep(10 * S).await;
    assert_eq!(
        w.stats().running.load(std::sync::atomic::Ordering::SeqCst),
        2
    );
    drop(h1);
    tokio::time::sleep(S).await;
    assert_eq!(w.stats().killed("only1"), 1);
    assert_eq!(w.stats().killed("shared"), 0);
    let r2 = h2.finish().await.unwrap();
    assert_eq!(
        status(r2[0].as_ref().unwrap()),
        ok(BuildSuccessStatus::Built)
    );
    assert_eq!(w.stats().completed("shared"), 1);
    assert_eq!(w.sched.live_goals(), 0);
    assert!(w.sched.temp_roots().is_empty());
}

#[tokio::test(start_paused = true)]
async fn disconnect_while_waiting_for_a_slot() {
    let w = World::new(1);
    let busy = w.store.drv("busy", &[], &[]);
    let queued = w.store.drv("queued", &[], &[]);
    w.exec.set("busy", Behaviour::Ok(100 * S, vec![]));
    let h1 = w
        .sched
        .submit(request(vec![built(&busy)], RequestOptions::default()));
    tokio::time::sleep(S).await;
    let h2 = w
        .sched
        .submit(request(vec![built(&queued)], RequestOptions::default()));
    tokio::time::sleep(S).await;
    assert_eq!(w.sched.pool().waiting(), 1);
    drop(h2);
    tokio::time::sleep(S).await;
    assert_eq!(w.sched.pool().waiting(), 0);
    h1.finish().await.unwrap();
    assert_eq!(w.stats().started.lock().as_slice(), ["busy".to_owned()]);
}

#[tokio::test(start_paused = true)]
async fn max_silent_time() {
    let w = World::new(1);
    let x = w.store.drv("x", &[], &[]);
    w.exec.set("x", Behaviour::Hang);
    let opts = RequestOptions {
        max_silent_time: 2,
        ..RequestOptions::default()
    };
    let res = w
        .sched
        .submit(request(vec![built(&x)], opts))
        .finish()
        .await
        .unwrap();
    let r = res[0].as_ref().unwrap();
    assert_eq!(status(r), failed(BuildFailureStatus::TimedOut));
    assert_eq!(msg(r), "timed out after \x1b[35;1m2\x1b[0m seconds");
    assert_eq!(r.timings.start_time, NOW);
    assert_eq!(r.timings.times_built, 0);
    assert_eq!(w.stats().killed("x"), 1);
}

#[tokio::test(start_paused = true)]
async fn build_timeout_beats_a_chatty_builder() {
    let w = World::new(1);
    let x = w.store.drv("x", &[], &[]);
    w.exec.set("x", Behaviour::Spam);
    let opts = RequestOptions {
        max_silent_time: 2,
        build_timeout: 5,
        ..RequestOptions::default()
    };
    let start = tokio::time::Instant::now();
    let res = w
        .sched
        .submit(request(vec![built(&x)], opts))
        .finish()
        .await
        .unwrap();
    let r = res[0].as_ref().unwrap();
    assert_eq!(plain(&msg(r)), "timed out after 5 seconds");
    assert_eq!(start.elapsed(), 5 * S);
}

#[tokio::test(start_paused = true)]
async fn timeouts_follow_the_remaining_requests() {
    let w = World::new(1);
    let x = w.store.drv("x", &[], &[]);
    w.exec.set("x", Behaviour::Hang);
    // An unlimited request keeps the build alive; once it leaves, the
    // other request's 3 s limit applies.
    let h_unlimited = w
        .sched
        .submit(request(vec![built(&x)], RequestOptions::default()));
    let h_limited = w.sched.submit(request(
        vec![built(&x)],
        RequestOptions {
            max_silent_time: 3,
            ..RequestOptions::default()
        },
    ));
    tokio::time::sleep(10 * S).await;
    assert_eq!(w.stats().killed("x"), 0);
    let start = tokio::time::Instant::now();
    drop(h_unlimited);
    let r = h_limited.finish().await.unwrap();
    assert_eq!(
        status(r[0].as_ref().unwrap()),
        failed(BuildFailureStatus::TimedOut)
    );
    // Silent for 10 s already: the limit fires as soon as it applies.
    assert!(start.elapsed() < S);
}

#[tokio::test(start_paused = true)]
async fn log_limit() {
    let w = World::new(1);
    let x = w.store.drv("x", &[], &[]);
    w.exec.set("x", Behaviour::Burst(2000));
    let opts = RequestOptions {
        max_log_size: 1000,
        ..RequestOptions::default()
    };
    let res = w
        .sched
        .submit(request(vec![built(&x)], opts))
        .finish()
        .await
        .unwrap();
    let r = res[0].as_ref().unwrap();
    assert_eq!(status(r), failed(BuildFailureStatus::LogLimitExceeded));
    assert_eq!(
        plain(&msg(r)),
        format!(
            "building derivation '{}' killed after writing more than 1000 bytes of log output",
            store_dir().display(&x)
        )
    );
}

#[tokio::test(start_paused = true)]
async fn lost_runs_are_retried() {
    let w = World::new(1);
    let x = w.store.drv("x", &[], &[]);
    w.exec.set("x", Behaviour::Lost(2));
    let (res, events) = w
        .sched
        .submit(request(vec![built(&x)], RequestOptions::default()))
        .finish_with_events()
        .await;
    assert_eq!(
        status(res.unwrap()[0].as_ref().unwrap()),
        ok(BuildSuccessStatus::Built)
    );
    let warnings = events
        .iter()
        .filter(|e| matches!(e, RequestEvent::Warning(_)))
        .count();
    assert_eq!(warnings, 2);

    let w = World::new(1);
    let x = w.store.drv("x", &[], &[]);
    w.exec.set("x", Behaviour::Lost(10));
    let res = w
        .sched
        .submit(request(vec![built(&x)], RequestOptions::default()))
        .finish()
        .await
        .unwrap();
    assert_eq!(
        status(res[0].as_ref().unwrap()),
        failed(BuildFailureStatus::TransientFailure)
    );
}

#[tokio::test(start_paused = true)]
async fn check_mode() {
    let w = World::new(1);
    let x = w.store.drv("x", &[], &[]);
    let mut req = request(vec![built(&x)], RequestOptions::default());
    req.mode = BuildMode::Check;
    // Not built before: an error, as upstream throws.
    let e = w.sched.submit(req.clone()).finish().await.unwrap_err();
    assert!(plain(&e).starts_with(&format!(
        "some outputs of '{}' are not valid, so checking is not possible",
        store_dir().display(&x)
    )));
    w.store.add_valid(&out_path("x", "out"));
    let res = w.sched.submit(req).finish().await.unwrap();
    let r = res[0].as_ref().unwrap();
    assert_eq!(status(r), ok(BuildSuccessStatus::Built));
    if let ekabuild_core::BuildOutcome::Success(s) = &r.outcome {
        assert_eq!(s.built_outputs["out"].out_path, out_path("x", "out"));
    }
    assert_eq!(w.stats().completed("x"), 1);
}

#[tokio::test(start_paused = true)]
async fn build_derivation_inline() {
    let w = World::new(1);
    let dep = w.store.drv("dep", &[], &[]);
    let x = w.store.drv("x", &[], &[&out_path("dep", "out")]);
    let basic = Arc::new(w.store.basic(&x));
    // The input is missing and nothing can provide it.
    let res = w
        .sched
        .submit(request(
            vec![Target::Derivation {
                drv_path: x.clone(),
                drv: Arc::clone(&basic),
            }],
            RequestOptions::default(),
        ))
        .finish()
        .await
        .unwrap();
    assert_eq!(
        status(res[0].as_ref().unwrap()),
        failed(BuildFailureStatus::DependencyFailed)
    );
    let _ = w
        .sched
        .submit(request(vec![built(&dep)], RequestOptions::default()))
        .finish()
        .await
        .unwrap();
    let res = w
        .sched
        .submit(request(
            vec![Target::Derivation {
                drv_path: x.clone(),
                drv: basic,
            }],
            RequestOptions::default(),
        ))
        .finish()
        .await
        .unwrap();
    assert_eq!(
        status(res[0].as_ref().unwrap()),
        ok(BuildSuccessStatus::Built)
    );
}

#[tokio::test(start_paused = true)]
async fn opaque_paths_and_missing_outputs() {
    let w = World::new(1);
    let p = sp("plain");
    let res = w
        .sched
        .submit(request(
            vec![Target::Path(DerivedPath::Opaque(p.clone()))],
            RequestOptions::default(),
        ))
        .finish()
        .await
        .unwrap();
    let r = res[0].as_ref().unwrap();
    assert_eq!(status(r), failed(BuildFailureStatus::NoSubstituters));
    assert_eq!(
        plain(&msg(r)),
        format!(
            "path '{}' is required, but there is no substituter that can build it",
            store_dir().display(&p)
        )
    );
    w.store.add_valid(&p);
    let res = w
        .sched
        .submit(request(
            vec![Target::Path(DerivedPath::Opaque(p))],
            RequestOptions::default(),
        ))
        .finish()
        .await
        .unwrap();
    assert_eq!(
        status(res[0].as_ref().unwrap()),
        ok(BuildSuccessStatus::AlreadyValid)
    );

    let x = w.store.drv("x", &[], &[]);
    let res = w
        .sched
        .submit(request(
            vec![Target::Path(DerivedPath::built(
                x.clone(),
                OutputsSpec::names(["nope"]),
            ))],
            RequestOptions::default(),
        ))
        .finish()
        .await
        .unwrap();
    let r = res[0].as_ref().unwrap();
    assert_eq!(status(r), failed(BuildFailureStatus::MiscFailure));
    assert_eq!(
        plain(&msg(r)),
        format!(
            "derivation '{}' does not have wanted output 'nope'",
            store_dir().display(&x)
        )
    );
}

/// A request with its own (empty) machine set builds locally without a
/// warning (Decision 27's "builders ignored" warning is gone in M5).
#[tokio::test(start_paused = true)]
async fn own_empty_machine_set_builds_locally() {
    let w = World::new(1);
    let x = w.store.drv("x", &[], &[]);
    let opts = RequestOptions {
        remotes: ekabuild_sched::Remotes::Only(Default::default()),
        ..RequestOptions::default()
    };
    let (res, events) = w
        .sched
        .submit(request(vec![built(&x)], opts))
        .finish_with_events()
        .await;
    assert_eq!(
        status(res.unwrap()[0].as_ref().unwrap()),
        ok(BuildSuccessStatus::Built)
    );
    assert!(
        !events.iter().any(|e| matches!(e, RequestEvent::Warning(_))),
        "{events:?}"
    );
}

#[tokio::test(start_paused = true)]
async fn waiting_events_and_lock_sharing_across_modes() {
    let w = World::new(1);
    let a = w.store.drv("a", &[], &[]);
    let b = w.store.drv("b", &[], &[]);
    w.exec.set("a", Behaviour::Ok(5 * S, vec![]));
    let h1 = w
        .sched
        .submit(request(vec![built(&a)], RequestOptions::default()));
    tokio::time::sleep(S).await;
    let h2 = w
        .sched
        .submit(request(vec![built(&b)], RequestOptions::default()));
    let (_, events) = h2.finish_with_events().await;
    assert!(events.iter().any(|e| matches!(e,
        RequestEvent::Build { event: BuildEvent::Waiting(m), .. } if m == "waiting for a free build slot")));
    h1.finish().await.unwrap();

    // A repair build and a normal one of the same derivation: the second
    // waits for the first's output lock, then finds the output valid.
    let w = World::new(2);
    let c = w.store.drv("c", &[], &[]);
    w.exec.set("c", Behaviour::Ok(5 * S, vec![]));
    let mut repair = request(vec![built(&c)], RequestOptions::default());
    repair.mode = BuildMode::Repair;
    let h1 = w.sched.submit(repair);
    tokio::time::sleep(S).await;
    let h2 = w
        .sched
        .submit(request(vec![built(&c)], RequestOptions::default()));
    let (r2, events) = h2.finish_with_events().await;
    assert!(events.iter().any(|e| matches!(e,
        RequestEvent::Build { event: BuildEvent::Waiting(m), .. } if plain(m).starts_with("waiting for lock on '"))));
    assert_eq!(
        status(r2.unwrap()[0].as_ref().unwrap()),
        ok(BuildSuccessStatus::AlreadyValid)
    );
    let r1 = h1.finish().await.unwrap();
    assert_eq!(
        status(r1[0].as_ref().unwrap()),
        ok(BuildSuccessStatus::Built)
    );
    assert_eq!(w.stats().completed("c"), 1);
}

#[tokio::test(start_paused = true)]
async fn failed_goals_are_shared_while_running_and_retried_after() {
    // f is wanted twice in one request (via a and b) while it runs: one
    // attempt.
    let w = World::new(1);
    let f = w.store.drv("f", &[], &[]);
    let a = w.store.drv("a", &[&f], &[]);
    let b = w.store.drv("b", &[&f], &[]);
    w.exec.set("f", Behaviour::Fail(S, vec![]));
    let res = w
        .sched
        .submit(request(vec![built(&a), built(&b)], keep_going()))
        .finish()
        .await
        .unwrap();
    for r in &res {
        assert_eq!(
            status(r.as_ref().unwrap()),
            failed(BuildFailureStatus::DependencyFailed)
        );
    }
    assert_eq!(w.stats().started.lock().len(), 1);
    // A new request tries again.
    let _ = w
        .sched
        .submit(request(vec![built(&a)], keep_going()))
        .finish()
        .await
        .unwrap();
    assert_eq!(w.stats().started.lock().len(), 2);

    // Within one request, b asks for f only after f failed for a (b's
    // output check is slow): a fresh goal, so f is built again, as
    // upstream's `Worker::removeGoal` drops a finished goal (concern 55).
    let w = World::new(1);
    let f = w.store.drv("f", &[], &[]);
    let a = w.store.drv("a", &[&f], &[]);
    let b = w.store.drv("b", &[&f], &[]);
    w.exec.set("f", Behaviour::Fail(S, vec![]));
    w.store.slow_once(&out_path("b", "out"), 0, 5 * S);
    let res = w
        .sched
        .submit(request(vec![built(&a), built(&b)], keep_going()))
        .finish()
        .await
        .unwrap();
    for r in &res {
        assert_eq!(
            status(r.as_ref().unwrap()),
            failed(BuildFailureStatus::DependencyFailed)
        );
    }
    assert_eq!(w.stats().started.lock().len(), 2);
}

#[tokio::test(start_paused = true)]
async fn results_are_deterministic() {
    async fn run() -> Vec<Option<ekabuild_core::BuildResult>> {
        let w = World::new(3);
        let mut leaves = Vec::new();
        for i in 0..6 {
            let name = format!("leaf{i}");
            let p = w.store.drv(&name, &[], &[]);
            if i % 2 == 0 {
                w.exec.set(
                    &name,
                    Behaviour::Fail(S * (i + 1), vec![format!("leaf {i}")]),
                );
            } else {
                w.exec.set(&name, Behaviour::Ok(S * (7 - i), vec![]));
            }
            leaves.push(p);
        }
        let refs: Vec<&_> = leaves.iter().collect();
        let mid = w.store.drv("mid", &refs[..3], &[]);
        let top = w.store.drv("top", &refs[2..], &[]);
        let mut targets = vec![built(&mid), built(&top)];
        targets.extend(leaves.iter().map(built));
        w.sched
            .submit(request(targets, keep_going()))
            .finish()
            .await
            .unwrap()
    }
    let first = run().await;
    for _ in 0..5 {
        assert_eq!(run().await, first);
    }
}

#[tokio::test(start_paused = true)]
async fn cores_are_shared_at_admission() {
    let w = World::with(4, 8, |_| {});
    let ds: Vec<_> = (0..4)
        .map(|i| {
            let n = format!("j{i}");
            w.exec.set(&n, Behaviour::Ok(10 * S, vec![]));
            w.store.drv(&n, &[], &[])
        })
        .collect();
    let opts = RequestOptions {
        cores: 0,
        ..RequestOptions::default()
    };
    let res = w
        .sched
        .submit(request(ds.iter().map(built).collect(), opts))
        .finish()
        .await
        .unwrap();
    assert!(res.iter().all(|r| r.is_some()));
    let cores: Vec<u32> = w.stats().cores.lock().iter().map(|(_, c)| *c).collect();
    // The first build was alone and got every CPU; the others still got a
    // slot each, with one token.
    assert_eq!(cores, vec![8, 1, 1, 1]);
    assert_eq!(w.sched.pool().in_use(), (0, 0));
}

#[tokio::test(start_paused = true)]
async fn floating_ca_outputs_are_substituted_through_the_build_trace() {
    let w = World::with(0, 1, |c| c.xp.ca_derivations = true);
    let root = w.store.drv_ca("root", &[]);
    let top = w.store.drv_ca("top", &[&root]);
    // What resolving `top` gives, with root's output at `root-ca-out`.
    let root_out = sp("root-ca-out");
    let mut resolved = w.store.drvs.lock().get(&top).unwrap().clone();
    resolved.inputs.drvs.clear();
    resolved.inputs.srcs.insert(root_out.clone());
    let resolved_path = resolved.store_path(&store_dir()).unwrap();
    let top_out = sp("top-ca-out");

    let sub = FakeSubst::new("cache", &w.store);
    sub.offer_trace(&root, "out", &root_out);
    sub.offer_trace(&resolved_path, "out", &top_out);
    sub.offer(&top_out, SubstBehaviour::Ok(Duration::ZERO));
    sub.offer(&root_out, SubstBehaviour::Ok(Duration::ZERO));
    let mut req = request(vec![built(&top)], RequestOptions::default());
    req.substituter = Some(sub.clone() as Arc<dyn Substitute>);
    let res = w.sched.submit(req).finish().await.unwrap();
    let r = res[0].as_ref().unwrap();
    // Nothing was built (no slots) and root's output, needed only to
    // build `top`, was not fetched: resolving needs only its path.
    assert_eq!(status(r), ok(BuildSuccessStatus::Substituted));
    if let ekabuild_core::BuildOutcome::Success(s) = &r.outcome {
        assert_eq!(s.built_outputs["out"].out_path, top_out);
    }
    assert!(w.store.is_valid_now(&top_out));
    assert!(!w.store.is_valid_now(&root_out));
    assert_eq!(*sub.calls.lock(), vec![top_out.clone()]);
    // The entries were registered locally.
    assert_eq!(
        w.store
            .realisations
            .lock()
            .get(&(resolved_path.clone(), "out".to_owned())),
        Some(&top_out)
    );
    assert_eq!(w.stats().completed("top"), 0);

    // Without the entry the build is attempted, and with max-jobs = 0
    // rejected.
    let w2 = World::with(0, 1, |c| c.xp.ca_derivations = true);
    let top2 = w2.store.drv_ca("top", &[]);
    let sub = FakeSubst::new("cache", &w2.store);
    let mut req = request(vec![built(&top2)], RequestOptions::default());
    req.substituter = Some(sub.clone() as Arc<dyn Substitute>);
    let res = w2.sched.submit(req).finish().await.unwrap();
    assert_eq!(
        status(res[0].as_ref().unwrap()),
        failed(BuildFailureStatus::InputRejected)
    );
    assert_eq!(*sub.trace_calls.lock(), vec![(top2, "out".to_owned())]);
}

#[tokio::test(start_paused = true)]
async fn floating_ca_is_resolved() {
    let w = World::with(2, 2, |c| c.xp.ca_derivations = true);
    let dep = w.store.drv("dep", &[], &[]);
    let top = w.store.drv_ca("top", &[&dep]);
    let res = w
        .sched
        .submit(request(vec![built(&top)], RequestOptions::default()))
        .finish()
        .await
        .unwrap();
    let r = res[0].as_ref().unwrap();
    assert_eq!(status(r), ok(BuildSuccessStatus::Built));
    if let ekabuild_core::BuildOutcome::Success(s) = &r.outcome {
        assert_eq!(s.built_outputs["out"].out_path, sp("top-ca-out"));
    }
    // The resolved derivation was written before it was built.
    assert_eq!(w.store.written.lock().len(), 1);
    assert_eq!(w.stats().completed("top"), 1);
    assert_eq!(w.stats().completed("dep"), 1);

    // Again: the resolved derivation's output is known and valid.
    let res = w
        .sched
        .submit(request(vec![built(&top)], RequestOptions::default()))
        .finish()
        .await
        .unwrap();
    assert_eq!(
        status(res[0].as_ref().unwrap()),
        ok(BuildSuccessStatus::ResolvesToAlreadyValid)
    );
    assert_eq!(w.stats().completed("top"), 1);

    // Without the feature it is an error.
    let w = World::new(1);
    let top = w.store.drv_ca("top", &[]);
    let e = w
        .sched
        .submit(request(vec![built(&top)], RequestOptions::default()))
        .finish()
        .await
        .unwrap_err();
    assert!(e.contains("ca-derivations"), "{e}");
}

/// Concern 245 (Decision 38): with one slot, an executor that drops its
/// grant when the builder exits does not free the slot for the next build
/// before the outcome is in, so a build is not admitted until the one
/// before it has registered its outputs.
#[tokio::test(start_paused = true)]
async fn the_slot_is_held_until_registration_completes() {
    let w = World::new(1);
    let a = w.store.drv("a", &[], &[]);
    let b = w.store.drv("b", &[], &[]);
    w.exec.set("a", Behaviour::DropThenOk(10 * S));
    let h = w.sched.submit(request(
        vec![built(&a), built(&b)],
        RequestOptions::default(),
    ));
    let run = tokio::spawn(h.finish());
    tokio::time::sleep(5 * S).await;
    assert_eq!(*w.stats().started.lock(), vec!["a".to_owned()]);
    assert_eq!(w.sched.pool().in_use().0, 1);
    let res = run.await.unwrap().unwrap();
    assert!(
        res.iter()
            .all(|r| r.as_ref().map(status) == Some(ok(BuildSuccessStatus::Built)))
    );
    assert_eq!(
        *w.stats().started.lock(),
        vec!["a".to_owned(), "b".to_owned()]
    );
    assert_eq!(w.sched.pool().in_use(), (0, 0));
}

/// `build.sh`'s `-j1` FOD block (`fod-failing.nix`): x1 fails in
/// "registration" (a hash mismatch) after its builder exited. Upstream
/// frees the slot only after the failure reached the waiting goals, which
/// cancels the others without `keep-going`, so x2 never starts and only
/// x1's failure is reported (concern 245). Directly as targets, and as
/// inputs of x4 (whose input join cancels x3 once x2 failed).
///
/// `exact`: the build admitted first is the first target (x1, resp. x2).
/// That is rank order within the pool's settle window, which a loaded
/// multi-threaded run cannot promise (a target's task may reach the pool
/// after the window); without it, whichever build got the slot must be
/// the only one started and the failure reported.
#[allow(clippy::unwrap_used)]
async fn only_x1_fails(delay: Duration, settle: Duration, exact: bool) {
    let w = World::new(1);
    // As ekabuildd: builds that become ready together are admitted in
    // rank (target) order.
    let _ = w.exec.pool.clone().with_settle(settle);
    let x1 = w.store.drv("x1", &[], &[]);
    let x2 = w.store.drv("x2", &[], &[]);
    let x3 = w.store.drv("x3", &[], &[]);
    let x4 = w.store.drv("x4", &[&x2, &x3], &[]);
    for x in ["x1", "x2", "x3"] {
        w.exec.set(x, Behaviour::DropThenFail(delay));
    }
    let res = w
        .sched
        .submit(request(
            vec![built(&x1), built(&x2), built(&x3), built(&x4)],
            RequestOptions::default(),
        ))
        .finish()
        .await
        .unwrap();
    let started = w.stats().started.lock().clone();
    assert_eq!(started.len(), 1, "{res:?} {started:?}");
    let first = if exact {
        assert_eq!(started, ["x1"]);
        0
    } else {
        ["x1", "x2", "x3"]
            .iter()
            .position(|x| *x == started[0])
            .unwrap()
    };
    for (i, r) in res.iter().enumerate() {
        if i == first {
            assert_eq!(
                r.as_ref().map(status),
                Some(failed(BuildFailureStatus::HashMismatch)),
                "{res:?} {started:?}"
            );
        } else if first > 0 && i == 3 {
            // x4 was not cancelled before its input failed: upstream
            // would not report it, as it was further from the failure
            // (concern 244); either way it never ran.
            assert!(
                r.is_none()
                    || r.as_ref().map(status) == Some(failed(BuildFailureStatus::DependencyFailed)),
                "{res:?} {started:?}"
            );
        } else {
            assert!(r.is_none(), "{res:?} {started:?}");
        }
    }
    assert_eq!(w.sched.live_goals(), 0);
    freed(&w).await;

    // As inputs: x2 fails, x3 is never started.
    let w = World::new(1);
    let _ = w.exec.pool.clone().with_settle(settle);
    let x2 = w.store.drv("x2", &[], &[]);
    let x3 = w.store.drv("x3", &[], &[]);
    let x4 = w.store.drv("x4", &[&x2, &x3], &[]);
    for x in ["x2", "x3"] {
        w.exec.set(x, Behaviour::DropThenFail(delay));
    }
    let res = w
        .sched
        .submit(request(vec![built(&x4)], RequestOptions::default()))
        .finish()
        .await
        .unwrap();
    assert_eq!(
        res[0].as_ref().map(status),
        Some(failed(BuildFailureStatus::DependencyFailed))
    );
    let started = w.stats().started.lock().clone();
    assert_eq!(started.len(), 1, "{started:?}");
    if exact {
        assert_eq!(started, ["x2"]);
    }
    freed(&w).await;
}

/// The slot is free once the last hold is dropped (the last of the tasks
/// the failure travelled through may drop it after the request ended).
async fn freed(w: &World) {
    for _ in 0..1000 {
        if w.sched.pool().in_use() == (0, 0) {
            return;
        }
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
    panic!("the slot is still held: {:?}", w.sched.pool().in_use());
}

#[tokio::test(start_paused = true)]
async fn a_failed_registration_is_reported_before_another_build_starts() {
    only_x1_fails(S, Duration::ZERO, true).await;
    only_x1_fails(Duration::ZERO, Duration::ZERO, true).await;
}

/// The same on the multi-threaded runtime, where the failure travels
/// through tasks on several threads (that no other build starts is not a
/// matter of luck: the slot stays held until the cancelled goals' tasks
/// have stopped, `graph` "Slot holds"; which build is admitted first may
/// be, under load, see [`only_x1_fails`]).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_failed_registration_is_reported_first_on_many_threads() {
    for _ in 0..50 {
        only_x1_fails(Duration::ZERO, Duration::from_millis(20), false).await;
    }
}

/// With `keep-going` nothing is cancelled: the slot goes to the next
/// build once the failure was seen, and every failure is reported.
#[tokio::test(start_paused = true)]
async fn keep_going_does_not_hold_the_slot() {
    let w = World::new(1);
    let x1 = w.store.drv("x1", &[], &[]);
    let x2 = w.store.drv("x2", &[], &[]);
    let x3 = w.store.drv("x3", &[], &[]);
    let x4 = w.store.drv("x4", &[&x2, &x3], &[]);
    for x in ["x1", "x2", "x3"] {
        w.exec.set(x, Behaviour::DropThenFail(S));
    }
    let res = w
        .sched
        .submit(request(
            vec![built(&x1), built(&x2), built(&x3), built(&x4)],
            keep_going(),
        ))
        .finish()
        .await
        .unwrap();
    let st: Vec<_> = res.iter().map(|r| r.as_ref().map(status)).collect();
    assert_eq!(
        st,
        vec![
            Some(failed(BuildFailureStatus::HashMismatch)),
            Some(failed(BuildFailureStatus::HashMismatch)),
            Some(failed(BuildFailureStatus::HashMismatch)),
            Some(failed(BuildFailureStatus::DependencyFailed)),
        ]
    );
    assert_eq!(w.stats().started.lock().len(), 3);
    assert_eq!(w.sched.pool().in_use(), (0, 0));
}
