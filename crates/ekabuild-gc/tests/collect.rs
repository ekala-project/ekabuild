//! `CollectGarbage` semantics against an in-memory store.

mod common;

use std::collections::BTreeSet;
use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use common::{Env, MockStore, full, sp};
use ekabuild_core::StorePath;
use ekabuild_gc::{
    AliveReason, GarbageCollector, GcAction, GcError, GcObserver, GcOptions, GcPaths, GcProgress,
    GcResults, GcStage,
};
use parking_lot::Mutex;

fn gc(env: &Env, store: &MockStore, opts: GcOptions) -> Result<GcResults, GcError> {
    GarbageCollector::new(store, &env.layout, &env.registry, env.settings.clone())
        .collect_garbage(&opts)
}

fn whole(action: GcAction) -> GcOptions {
    GcOptions {
        action,
        ..GcOptions::default()
    }
}

fn specific(action: GcAction, paths: &[&StorePath], delete_referrers: bool) -> GcOptions {
    GcOptions {
        action,
        paths_to_delete: GcPaths::SpecificPaths {
            paths: paths.iter().map(|p| (*p).clone()).collect(),
            delete_referrers,
        },
        ..GcOptions::default()
    }
}

fn set(ps: &[&StorePath]) -> BTreeSet<String> {
    ps.iter().map(|p| full(p)).collect()
}

/// root → a → b; c → b; d alone. Root r is a gcroot.
fn chain() -> (Env, MockStore, [StorePath; 5]) {
    let env = Env::new();
    let store = MockStore::new();
    let (r, a, b, c, d) = (sp(1, "r"), sp(2, "a"), sp(3, "b"), sp(4, "c"), sp(5, "d"));
    store.add(&b, &[], 100);
    store.add(&a, &[&b], 10);
    store.add(&r, &[&a, &r], 1);
    store.add(&c, &[&b], 1000);
    store.add(&d, &[], 5);
    env.root("r", &r);
    (env, store, [r, a, b, c, d])
}

#[test]
fn return_live_and_dead() {
    let (env, store, [r, a, b, c, d]) = chain();
    let live = gc(&env, &store, whole(GcAction::ReturnLive)).expect("gc");
    assert_eq!(live.paths, set(&[&r, &a, &b]));
    assert_eq!(live.bytes_freed, 0);
    let dead = gc(&env, &store, whole(GcAction::ReturnDead)).expect("gc");
    assert_eq!(dead.paths, set(&[&c, &d]));
    assert_eq!(store.valid_set().len(), 5, "nothing deleted");
}

#[test]
fn delete_dead_referrers_first_with_stray_entries() {
    let (env, store, [r, a, b, c, d]) = chain();
    let invalid = sp(6, "half-written");
    {
        let mut s = store.state.lock();
        s.extra.insert(invalid.to_string());
        s.extra.insert("stray.lock".into());
    }
    let res = gc(&env, &store, whole(GcAction::DeleteDead)).expect("gc");
    let mut want = set(&[&c, &d, &invalid]);
    want.insert("/nix/store/stray.lock".into());
    assert_eq!(res.paths, want);
    assert_eq!(res.bytes_freed, 1000 + 5 + 1);
    assert_eq!(store.valid_set(), [r, a, b].into_iter().collect());
}

#[test]
fn max_freed_stops_after_exceeding() {
    let env = Env::new();
    let store = MockStore::new();
    let ps: Vec<_> = (1..=10).map(|i| sp(i, "p")).collect();
    for p in &ps {
        store.add(p, &[], 10);
    }
    let res = gc(
        &env,
        &store,
        GcOptions {
            max_freed: 25,
            ..whole(GcAction::DeleteDead)
        },
    )
    .expect("gc");
    // 10, 20, 30 > 25: stop.
    assert_eq!(res.bytes_freed, 30);
    assert_eq!(res.paths.len(), 3);
    assert_eq!(store.valid_set().len(), 7);

    // maxFreed == 0 on the whole store does nothing, for every action.
    for action in [
        GcAction::ReturnLive,
        GcAction::ReturnDead,
        GcAction::DeleteDead,
    ] {
        let res = gc(
            &env,
            &store,
            GcOptions {
                max_freed: 0,
                ..whole(action)
            },
        )
        .expect("gc");
        assert!(res.paths.is_empty());
    }
}

#[test]
fn delete_specific() {
    let (env, store, [r, a, b, c, d]) = chain();
    // Alive: exact upstream message.
    let err = gc(
        &env,
        &store,
        specific(GcAction::DeleteSpecific, &[&a], false),
    )
    .expect_err("alive");
    assert_eq!(
        err.to_string(),
        format!(
            "Cannot delete path '{}' since it is still alive. To find out why, use: nix-store --query --roots and nix-store --query --referrers",
            full(&a)
        )
    );
    match err {
        GcError::StillAlive {
            reason: Some(AliveReason::Root { root, .. }),
            ..
        } => assert_eq!(root, r),
        other => panic!("unexpected {other:?}"),
    }
    // c is dead but not requested, so b stays: the requested-set check.
    store
        .state
        .lock()
        .valid
        .get_mut(&a)
        .expect("a")
        .refs
        .clear();
    match gc(
        &env,
        &store,
        specific(GcAction::DeleteSpecific, &[&b], false),
    ) {
        Err(GcError::StillAlive {
            reason: Some(AliveReason::NotRequested { path }),
            ..
        }) => assert_eq!(path, c),
        other => panic!("unexpected {other:?}"),
    }
    store
        .state
        .lock()
        .valid
        .get_mut(&a)
        .expect("a")
        .refs
        .push(b.clone());
    // A requested root explains itself.
    match gc(
        &env,
        &store,
        specific(GcAction::DeleteSpecific, &[&r], false),
    ) {
        Err(GcError::StillAlive {
            reason: Some(reason @ AliveReason::Root { .. }),
            ..
        }) => assert!(reason.explain(&store.dir, &r).contains("GC root")),
        other => panic!("unexpected {other:?}"),
    }
    // d is dead: deleted.
    let res = gc(
        &env,
        &store,
        specific(GcAction::DeleteSpecific, &[&d], false),
    )
    .expect("gc");
    assert_eq!(res.paths, set(&[&d]));
    // b is still referenced by a (rooted): requesting b and c together fails.
    let res = gc(
        &env,
        &store,
        specific(GcAction::DeleteSpecific, &[&b, &c], false),
    );
    assert!(res.is_err());
    assert!(store.is_valid(&b));
    // An empty set is a no-op.
    let res = gc(&env, &store, specific(GcAction::DeleteSpecific, &[], false)).expect("gc");
    assert_eq!(res, GcResults::default());
    // Whole store with DeleteSpecific is refused.
    assert_eq!(
        gc(&env, &store, whole(GcAction::DeleteSpecific))
            .expect_err("refused")
            .to_string(),
        "Cannot delete the entire store"
    );
}

#[test]
fn delete_dead_specific_with_referrers() {
    let env = Env::new();
    let store = MockStore::new();
    let (x, y, z) = (sp(1, "x"), sp(2, "y"), sp(3, "z"));
    store.add(&x, &[], 1);
    store.add(&y, &[&x], 2);
    store.add(&z, &[&y], 4);
    // Without deleteReferrers, x survives (y not requested); no error.
    let res = gc(&env, &store, specific(GcAction::DeleteDead, &[&x], false)).expect("gc");
    assert!(res.paths.is_empty());
    // With it, the whole dead referrer closure goes, referrers first.
    let res = gc(&env, &store, specific(GcAction::DeleteDead, &[&x], true)).expect("gc");
    assert_eq!(res.paths, set(&[&x, &y, &z]));
    assert_eq!(
        store.state.lock().deleted,
        vec![z.to_string(), y.to_string(), x.to_string()]
    );
}

#[test]
fn ignore_liveness_keeps_temp_roots_and_refs() {
    let (env, store, [r, a, b, ..]) = chain();
    let session = env.registry.session("1");
    session.add(&a);
    let opts = GcOptions {
        ignore_liveness: true,
        ..specific(GcAction::DeleteSpecific, &[&r], false)
    };
    let res = gc(&env, &store, opts).expect("gc");
    assert_eq!(res.paths, set(&[&r]));
    // a is temp-rooted; b is referenced by a.
    assert!(store.is_valid(&a) && store.is_valid(&b));
}

#[test]
fn keep_derivations_and_outputs() {
    // drv → src; out (deriver drv) is rooted.
    let mut env = Env::new();
    let store = MockStore::new();
    let (drv, src, out, out2) = (sp(1, "x.drv"), sp(2, "src"), sp(3, "out"), sp(4, "out2"));
    store.add(&src, &[], 1);
    store.add(&drv, &[&src], 1);
    store.add(&out, &[], 1);
    store.add(&out2, &[], 1);
    store.set_deriver(&out, &drv);
    store.set_deriver(&out2, &drv);
    env.root("out", &out);

    // Defaults: keep-derivations on → drv (and src) live via out's deriver.
    let live = gc(&env, &store, whole(GcAction::ReturnLive)).expect("gc");
    assert_eq!(live.paths, set(&[&out, &drv, &src]));
    let dead = gc(&env, &store, whole(GcAction::ReturnDead)).expect("gc");
    assert_eq!(dead.paths, set(&[&out2]));

    // Neither: only out.
    env.settings.keep_derivations = false;
    let live = gc(&env, &store, whole(GcAction::ReturnLive)).expect("gc");
    assert_eq!(live.paths, set(&[&out]));

    // keep-outputs: rooting the drv keeps its outputs.
    fs_remove(&env, "out");
    env.root("drv", &drv);
    env.settings.keep_outputs = true;
    let live = gc(&env, &store, whole(GcAction::ReturnLive)).expect("gc");
    assert_eq!(live.paths, set(&[&drv, &src, &out, &out2]));

    // keep-* do not apply to specific paths.
    env.settings.keep_derivations = true;
    let res = gc(
        &env,
        &store,
        specific(GcAction::DeleteDead, &[&out2], false),
    )
    .expect("gc");
    assert_eq!(res.paths, set(&[&out2]));
}

fn fs_remove(env: &Env, name: &str) {
    std::fs::remove_file(env.layout.gcroots_dir().join(name)).expect("rm");
}

#[test]
fn path_in_use_stays_alive() {
    let (env, store, [.., c, d]) = chain();
    store.state.lock().in_use.insert(d.clone());
    let res = gc(&env, &store, whole(GcAction::DeleteDead)).expect("gc");
    assert_eq!(res.paths, set(&[&c]));
    assert!(store.is_valid(&d));
    let err = gc(
        &env,
        &store,
        specific(GcAction::DeleteSpecific, &[&d], false),
    )
    .expect_err("in use");
    assert!(matches!(
        err,
        GcError::StillAlive {
            reason: Some(AliveReason::InUse { .. }),
            ..
        }
    ));
}

#[test]
fn temproots_files_and_sessions_are_roots() {
    let (env, store, [.., c, d]) = chain();
    let session = env.registry.session("7");
    session.add(&c);
    let dir = env.layout.temproots_dir();
    std::fs::create_dir_all(&dir).expect("mkdir");
    let mut f = std::fs::File::create(dir.join("55")).expect("create");
    rustix::fs::flock(&f, rustix::fs::FlockOperation::LockExclusive).expect("flock");
    f.write_all(format!("{}\0", full(&d)).as_bytes())
        .expect("write");
    let res = gc(&env, &store, whole(GcAction::DeleteDead)).expect("gc");
    assert!(res.paths.is_empty());

    let roots = GarbageCollector::new(&store, &env.layout, &env.registry, env.settings.clone())
        .find_roots(false)
        .expect("roots");
    assert_eq!(roots[&c].iter().collect::<Vec<_>>(), vec!["{temp:7}"]);
    assert_eq!(roots[&d].iter().collect::<Vec<_>>(), vec!["{temp:55}"]);
    drop(f);
    drop(session);
    let res = gc(&env, &store, whole(GcAction::DeleteDead)).expect("gc");
    assert_eq!(res.paths, set(&[&c, &d]));
    assert!(!dir.join("55").exists(), "stale file cleaned under gc.lock");
}

#[test]
fn root_registered_during_sweep_survives() {
    // x → y, both dead. While x is being deleted, a session roots y.
    let env = Env::new();
    let store = Arc::new(MockStore::new());
    let (x, y) = (sp(1, "x"), sp(2, "y"));
    store.add(&y, &[], 1);
    store.add(&x, &[&y], 1);
    let session = Arc::new(env.registry.session("late"));
    {
        let session = session.clone();
        let (x, y) = (x.clone(), y.clone());
        *store.on_delete.lock() = Some(Box::new(move |p| {
            if *p == x {
                session.add(&y);
            }
        }));
    }
    let res = gc(&env, &store, whole(GcAction::DeleteDead)).expect("gc");
    assert_eq!(res.paths, set(&[&x]));
    assert!(store.is_valid(&y));
}

#[test]
fn socket_client_waits_for_pending_deletion() {
    // While `x` is being deleted, a C++-style client sends `x` over the
    // gc-socket; its ack must come only after the deletion finished.
    let env = Env::new();
    let store = Arc::new(MockStore::new());
    let x = sp(1, "x");
    store.add(&x, &[], 1);
    let deleted = Arc::new(AtomicBool::new(false));
    let client: Arc<Mutex<Option<std::thread::JoinHandle<bool>>>> = Arc::default();
    {
        let sock = env.layout.gc_socket_path();
        let (deleted, client, xs) = (deleted.clone(), client.clone(), full(&x));
        *store.on_delete.lock() = Some(Box::new(move |_| {
            let deleted2 = deleted.clone();
            let sock = sock.clone();
            let xs = xs.clone();
            *client.lock() = Some(std::thread::spawn(move || {
                let mut s = UnixStream::connect(&sock).expect("connect");
                s.write_all(format!("{xs}\n").as_bytes()).expect("write");
                let mut c = [0u8; 1];
                s.read_exact(&mut c).expect("ack");
                assert_eq!(&c, b"1");
                deleted2.load(Ordering::SeqCst)
            }));
            std::thread::sleep(std::time::Duration::from_millis(100));
            deleted.store(true, Ordering::SeqCst);
        }));
    }
    let res = gc(&env, &store, whole(GcAction::DeleteDead)).expect("gc");
    assert_eq!(res.paths, set(&[&x]));
    let handle = client.lock().take().expect("client spawned");
    assert!(handle.join().expect("join"), "ack only after the deletion");
}

#[test]
fn observer_sees_stages_and_progress() {
    #[derive(Default)]
    struct Obs {
        stages: Mutex<Vec<GcStage>>,
        last: Mutex<GcProgress>,
    }
    impl GcObserver for Obs {
        fn stage(&self, s: GcStage) {
            self.stages.lock().push(s);
        }
        fn progress(&self, p: &GcProgress) {
            *self.last.lock() = *p;
        }
    }
    let (env, store, _) = chain();
    let obs = Obs::default();
    GarbageCollector::new(&store, &env.layout, &env.registry, env.settings.clone())
        .with_observer(&obs)
        .collect_garbage(&whole(GcAction::DeleteDead))
        .expect("gc");
    assert_eq!(
        *obs.stages.lock(),
        vec![
            GcStage::FindGcRoots,
            GcStage::DeleteGarbage,
            GcStage::DeleteUnusedLinks
        ]
    );
    let p = *obs.last.lock();
    assert_eq!(
        (p.deleted_paths, p.freed_bytes, p.alive_paths),
        (2, 1005, 3)
    );
}

mod props {
    use super::*;
    use proptest::prelude::*;

    /// A random DAG: node i may reference nodes < i. Some nodes are rooted.
    fn graph() -> impl Strategy<Value = (Vec<Vec<usize>>, Vec<bool>, Vec<u64>)> {
        (1usize..40).prop_flat_map(|n| {
            let edges = (0..n)
                .map(|i| proptest::collection::vec(0..i.max(1), 0..4.min(i + 1)))
                .collect::<Vec<_>>();
            (
                edges,
                proptest::collection::vec(proptest::bool::weighted(0.15), n),
                proptest::collection::vec(1u64..100, n),
            )
        })
    }

    fn build(
        edges: &[Vec<usize>],
        rooted: &[bool],
        sizes: &[u64],
    ) -> (Env, MockStore, Vec<StorePath>) {
        let env = Env::new();
        let store = MockStore::new();
        let ps: Vec<_> = (0..edges.len()).map(|i| sp(i as u32 + 1, "n")).collect();
        for (i, es) in edges.iter().enumerate() {
            let refs: Vec<&StorePath> = es.iter().filter(|&&j| j < i).map(|&j| &ps[j]).collect();
            store.add(&ps[i], &refs, sizes[i]);
            if rooted[i] {
                env.root(&format!("r{i}"), &ps[i]);
            }
        }
        (env, store, ps)
    }

    fn expected_live(edges: &[Vec<usize>], rooted: &[bool]) -> BTreeSet<usize> {
        let mut live = BTreeSet::new();
        let mut stack: Vec<usize> = (0..edges.len()).filter(|&i| rooted[i]).collect();
        while let Some(i) = stack.pop() {
            if live.insert(i) {
                stack.extend(edges[i].iter().copied().filter(|&j| j < i));
            }
        }
        live
    }

    proptest! {
        #![proptest_config(ProptestConfig { cases: 64, ..ProptestConfig::default() })]

        #[test]
        fn dead_set_is_exact_and_closed((edges, rooted, sizes) in graph()) {
            let (env, store, ps) = build(&edges, &rooted, &sizes);
            let live = expected_live(&edges, &rooted);
            let dead = gc(&env, &store, whole(GcAction::ReturnDead)).expect("gc").paths;
            let alive = gc(&env, &store, whole(GcAction::ReturnLive)).expect("gc").paths;
            for (i, p) in ps.iter().enumerate() {
                let f = full(p);
                // No live path is ever dead; dead and alive partition the store.
                prop_assert_eq!(dead.contains(&f), !live.contains(&i));
                prop_assert_eq!(alive.contains(&f), live.contains(&i));
            }
            // Dead is closed under referrers.
            for (i, es) in edges.iter().enumerate() {
                for &j in es.iter().filter(|&&j| j < i) {
                    if dead.contains(&full(&ps[j])) {
                        prop_assert!(dead.contains(&full(&ps[i])));
                    }
                }
            }
        }

        #[test]
        fn deletion_respects_max_freed_and_order(
            (edges, rooted, sizes) in graph(),
            max_freed in 0u64..2000,
        ) {
            let (env, store, ps) = build(&edges, &rooted, &sizes);
            let live = expected_live(&edges, &rooted);
            let res = gc(&env, &store, GcOptions { max_freed, ..whole(GcAction::DeleteDead) })
                .expect("gc");
            // Every live path survives.
            for &i in &live {
                prop_assert!(store.is_valid(&ps[i]));
            }
            // No surviving path references a deleted one (referrers first).
            for (i, es) in edges.iter().enumerate() {
                if store.is_valid(&ps[i]) {
                    for &j in es.iter().filter(|&&j| j < i) {
                        prop_assert!(store.is_valid(&ps[j]));
                    }
                }
            }
            let freed: u64 = ps
                .iter()
                .enumerate()
                .filter(|(_, p)| res.paths.contains(&full(p)))
                .map(|(i, _)| sizes[i])
                .sum();
            prop_assert_eq!(freed, res.bytes_freed);
            if max_freed == 0 {
                prop_assert!(res.paths.is_empty());
            } else if res.bytes_freed > max_freed {
                // Stopped right after crossing the limit.
                let last = store.state.lock().deleted.last().cloned().expect("deleted");
                let last_size = ps
                    .iter()
                    .position(|p| p.to_string() == last)
                    .map(|i| sizes[i])
                    .expect("known");
                prop_assert!(res.bytes_freed - last_size <= max_freed);
            } else {
                // Not limited: everything dead is gone.
                prop_assert_eq!(store.valid_set().len(), live.len());
            }
        }
    }
}

/// Whether this process bypasses permission checks (root): then a 0700
/// directory is readable and the unreadable-root tests prove nothing.
fn bypasses_permissions() -> bool {
    let t = tempfile::tempdir().expect("tempdir");
    let d = t.path().join("closed");
    std::fs::create_dir(&d).expect("mkdir");
    std::os::unix::fs::symlink("x", d.join("l")).expect("symlink");
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o000)).expect("chmod");
    let ok = std::fs::symlink_metadata(d.join("l")).is_ok();
    std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o700)).expect("chmod");
    ok
}

/// An indirect root whose link sits in a directory the GC cannot search
/// (`/root/result`, a 0700 home; concern 221): a deleting GC deletes
/// nothing and names the root; the read-only actions still answer.
#[test]
fn unreadable_indirect_root_fails_closed() {
    use std::os::unix::fs::PermissionsExt;
    if bypasses_permissions() {
        eprintln!("skipped: running with permission bypass (root)");
        return;
    }
    let (env, store, [r, a, b, c, d]) = chain();
    let home = env.tmp.path().join("home");
    std::fs::create_dir_all(&home).expect("mkdir");
    std::os::unix::fs::symlink(full(&c), home.join("result")).expect("symlink");
    env.layout
        .add_indirect_root(&home.join("result"))
        .expect("indirect root");
    // A dangling indirect root is still removed, as upstream does.
    env.layout
        .add_indirect_root(&env.tmp.path().join("gone/result"))
        .expect("indirect root");
    std::fs::set_permissions(&home, std::fs::Permissions::from_mode(0o000)).expect("chmod");

    let err = gc(&env, &store, whole(GcAction::DeleteDead)).expect_err("must refuse");
    let msg = err.to_string();
    assert!(
        matches!(err, GcError::UnreadableRoots(ref v) if v.len() == 1),
        "{msg}"
    );
    assert!(
        msg.starts_with(&format!(
            "cannot read potential root '{}' (from '",
            home.join("result").display()
        )),
        "{msg}"
    );
    assert!(msg.contains("refusing to delete garbage"), "{msg}");
    assert_eq!(store.valid_set().len(), 5, "nothing deleted");
    let err = gc(
        &env,
        &store,
        specific(GcAction::DeleteSpecific, &[&d], false),
    )
    .expect_err("must refuse");
    assert!(matches!(err, GcError::UnreadableRoots(_)), "{err}");
    assert!(store.is_valid(&d));

    // Read-only actions answer (with a warning): c looks dead.
    let dead = gc(&env, &store, whole(GcAction::ReturnDead)).expect("gc");
    assert_eq!(dead.paths, set(&[&c, &d]));
    let live = gc(&env, &store, whole(GcAction::ReturnLive)).expect("gc");
    assert_eq!(live.paths, set(&[&r, &a, &b]));
    // FindRoots too.
    let roots = GarbageCollector::new(&store, &env.layout, &env.registry, env.settings.clone())
        .find_roots(false)
        .expect("roots");
    assert!(roots.contains_key(&r) && !roots.contains_key(&c));
    // The dangling auto link was removed by the walk.
    let auto: Vec<_> = std::fs::read_dir(env.layout.auto_roots_dir())
        .expect("auto")
        .collect();
    assert_eq!(auto.len(), 1, "{auto:?}");

    // Readable again: c is rooted, d is deleted.
    std::fs::set_permissions(&home, std::fs::Permissions::from_mode(0o755)).expect("chmod");
    let res = gc(&env, &store, whole(GcAction::DeleteDead)).expect("gc");
    assert_eq!(res.paths, set(&[&d]));
    assert!(store.is_valid(&c));
}

/// Concern 223: a GC whose reader bypasses permission checks (root, as
/// upstream's daemon) logs a root even it cannot read and collects its
/// paths, as upstream; one user's FUSE mount cannot block every GC.
#[test]
fn privileged_reader_collects_past_unreadable_root() {
    use std::os::unix::fs::PermissionsExt;
    if bypasses_permissions() {
        eprintln!("skipped: running with permission bypass (root)");
        return;
    }
    let (mut env, store, [_, _, _, c, d]) = chain();
    let fuse = env.tmp.path().join("fuse");
    std::fs::create_dir_all(&fuse).expect("mkdir");
    std::os::unix::fs::symlink(full(&c), fuse.join("result")).expect("symlink");
    env.layout
        .add_indirect_root(&fuse.join("result"))
        .expect("indirect root");
    std::fs::set_permissions(&fuse, std::fs::Permissions::from_mode(0o000)).expect("chmod");
    env.layout.privileged_reader = Some(true);
    let res = gc(&env, &store, whole(GcAction::DeleteDead));
    std::fs::set_permissions(&fuse, std::fs::Permissions::from_mode(0o755)).expect("chmod");
    let res = res.expect("gc");
    assert_eq!(res.paths, set(&[&c, &d]));
    // The indirect root is kept (not dangling), as upstream.
    assert_eq!(
        std::fs::read_dir(env.layout.auto_roots_dir())
            .expect("auto")
            .count(),
        1
    );
}

/// An unreadable directory under `gcroots/` also fails closed.
#[test]
fn unreadable_gcroots_dir_fails_closed() {
    use std::os::unix::fs::PermissionsExt;
    if bypasses_permissions() {
        eprintln!("skipped: running with permission bypass (root)");
        return;
    }
    let (env, store, [_, _, _, c, _]) = chain();
    let dir = env.layout.gcroots_dir().join("per-user/alice");
    std::fs::create_dir_all(&dir).expect("mkdir");
    std::os::unix::fs::symlink(full(&c), dir.join("c")).expect("symlink");
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o000)).expect("chmod");
    let err = gc(&env, &store, whole(GcAction::DeleteDead)).expect_err("must refuse");
    assert!(
        err.to_string()
            .starts_with(&format!("cannot read potential root '{}': ", dir.display())),
        "{err}"
    );
    assert_eq!(store.valid_set().len(), 5);
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).expect("chmod");
}

/// With `ekabuild-roots` (roots daemon with permanent roots), what the
/// daemon cannot read is covered by its complete reply; an incomplete reply
/// is an error.
#[test]
fn roots_daemon_with_permanent_roots_covers_unreadable() {
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::net::UnixListener;
    if bypasses_permissions() {
        eprintln!("skipped: running with permission bypass (root)");
        return;
    }
    let (mut env, store, [_, _, _, c, d]) = chain();
    let home = env.tmp.path().join("home");
    std::fs::create_dir_all(&home).expect("mkdir");
    std::os::unix::fs::symlink(full(&c), home.join("result")).expect("symlink");
    env.layout
        .add_indirect_root(&home.join("result"))
        .expect("indirect root");
    std::fs::set_permissions(&home, std::fs::Permissions::from_mode(0o000)).expect("chmod");

    let sock = env.tmp.path().join("roots.sock");
    env.layout.runtime_roots = ekabuild_gc::RuntimeRoots::RootsDaemonWithPermanent(sock.clone());
    let serve = |reply: String| {
        let listener = UnixListener::bind(&sock).expect("bind");
        std::thread::spawn(move || {
            let (mut s, _) = listener.accept().expect("accept");
            s.write_all(reply.as_bytes()).expect("write");
        })
    };
    // Without the end marker: refused, nothing deleted.
    let t = serve(format!("{}\0", full(&c)));
    let err = gc(&env, &store, whole(GcAction::DeleteDead)).expect_err("incomplete");
    t.join().expect("join");
    assert!(err.to_string().contains("incomplete reply"), "{err}");
    assert_eq!(store.valid_set().len(), 5);
    std::fs::remove_file(&sock).expect("rm");
    // Complete: c is kept (the helper resolved it), d goes.
    let t = serve(format!(
        "{}\0/nix/store/{}\0",
        full(&c),
        ekabuild_gc::roots::COMPLETE_SENTINEL
    ));
    let res = gc(&env, &store, whole(GcAction::DeleteDead)).expect("gc");
    t.join().expect("join");
    assert_eq!(res.paths, set(&[&d]));
    assert!(store.is_valid(&c));
    std::fs::set_permissions(&home, std::fs::Permissions::from_mode(0o755)).expect("chmod");
}
