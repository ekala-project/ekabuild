//! The in-memory whole-store mark (`gc-mark = memory`) against the
//! per-candidate walk (`gc-mark = walk`) on random stores: the same
//! answers (`ReturnLive`, `ReturnDead`, deleted set and order, where
//! `maxFreed` stops, `bytesFreed`) for every action, with and without the
//! store's bulk snapshot, with symmetric and asymmetric deriver/output
//! links, invalid references, valid paths missing from the store dir and
//! temp roots of invalid paths (which disable the seed).

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::collections::BTreeSet;
use std::sync::atomic::Ordering;

use common::*;
use ekabuild_core::StorePath;
use ekabuild_gc::{
    GarbageCollector, GcAction, GcOptions, GcPaths, GcResults, MarkStrategy, TempRootSession,
};
use proptest::prelude::*;

#[derive(Debug, Clone)]
struct Spec {
    /// Per node: is a `.drv`, references (indices below it, or itself),
    /// valid, listed, size.
    nodes: Vec<(bool, Vec<usize>, bool, bool, u64)>,
    /// (output, drv, deriver recorded, listed among the drv's outputs).
    derivers: Vec<(usize, usize, bool, bool)>,
    roots: Vec<usize>,
    temp: Vec<usize>,
    keep_outputs: bool,
    keep_derivations: bool,
    action: GcAction,
    max_freed: u64,
}

fn node_path(i: usize, drv: bool) -> StorePath {
    let name = if drv {
        format!("n{i}.drv")
    } else {
        format!("n{i}")
    };
    sp(u32::try_from(i).unwrap() + 1, &name)
}

fn spec() -> impl Strategy<Value = Spec> {
    (1usize..28).prop_flat_map(|n| {
        let node = |i: usize| {
            (
                prop::bool::weighted(0.3),
                prop::collection::vec(0..=i, 0..4),
                prop::bool::weighted(0.92),
                prop::bool::weighted(0.97),
                1u64..1000,
            )
        };
        let nodes: Vec<_> = (0..n).map(node).collect();
        (
            nodes,
            prop::collection::vec(
                (
                    0..n,
                    0..n,
                    prop::bool::weighted(0.9),
                    prop::bool::weighted(0.9),
                ),
                0..n,
            ),
            prop::collection::vec(0..n, 0..4),
            prop::collection::vec(0..n, 0..3),
            any::<bool>(),
            prop::bool::weighted(0.8),
            prop_oneof![
                Just(GcAction::ReturnLive),
                Just(GcAction::ReturnDead),
                Just(GcAction::DeleteDead),
            ],
            prop_oneof![Just(u64::MAX), 0u64..3000],
        )
            .prop_map(
                |(nodes, derivers, roots, temp, ko, kd, action, max_freed)| Spec {
                    nodes,
                    derivers,
                    roots,
                    temp,
                    keep_outputs: ko,
                    keep_derivations: kd,
                    action,
                    max_freed,
                },
            )
    })
}

struct World {
    env: Env,
    store: MockStore,
    _session: TempRootSession,
}

fn world(s: &Spec, mark: MarkStrategy, snapshot: bool) -> World {
    let env = Env::new();
    let store = MockStore::new();
    store.snapshot.store(snapshot, Ordering::Relaxed);
    let paths: Vec<StorePath> = s
        .nodes
        .iter()
        .enumerate()
        .map(|(i, n)| node_path(i, n.0))
        .collect();
    for (i, (_, refs, valid, listed, size)) in s.nodes.iter().enumerate() {
        let p = &paths[i];
        if *valid {
            let refs: Vec<&StorePath> = refs.iter().map(|r| &paths[*r]).collect();
            store.add(p, &refs, *size);
            if !*listed {
                store.state.lock().hidden.insert(p.clone());
            }
        } else if *listed {
            store.state.lock().extra.insert(p.to_string());
        }
    }
    for (o, d, recorded, listed) in &s.derivers {
        let (o, d) = (&paths[*o], &paths[*d]);
        let mut st = store.state.lock();
        if *recorded && let Some(n) = st.valid.get_mut(o) {
            n.deriver = Some(d.clone());
        }
        if *listed && let Some(n) = st.valid.get_mut(d) {
            n.outputs.push(Some(o.clone()));
        }
    }
    for (k, r) in s.roots.iter().enumerate() {
        env.root(&format!("r{k}"), &paths[*r]);
    }
    let session = env.registry.session("t");
    session.add_all(s.temp.iter().map(|t| &paths[*t]));
    let mut env = env;
    env.settings.keep_outputs = s.keep_outputs;
    env.settings.keep_derivations = s.keep_derivations;
    env.settings.mark = mark;
    World {
        env,
        store,
        _session: session,
    }
}

fn run(w: &World, s: &Spec) -> (Result<GcResults, String>, Vec<String>, BTreeSet<StorePath>) {
    let r = GarbageCollector::new(
        &w.store,
        &w.env.layout,
        &w.env.registry,
        w.env.settings.clone(),
    )
    .collect_garbage(&GcOptions {
        action: s.action,
        ignore_liveness: false,
        paths_to_delete: GcPaths::WholeStore,
        max_freed: s.max_freed,
    })
    .map_err(|e| e.to_string());
    let deleted = w.store.state.lock().deleted.clone();
    (r, deleted, w.store.valid_set())
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 768, ..ProptestConfig::default() })]

    #[test]
    fn in_memory_mark_answers_as_the_walk(s in spec()) {
        let walk = run(&world(&s, MarkStrategy::Walk, false), &s);
        for snapshot in [false, true] {
            let mem = run(&world(&s, MarkStrategy::InMemory, snapshot), &s);
            prop_assert_eq!(&mem, &walk, "snapshot: {}", snapshot);
        }
    }
}

/// A store where every condition of the seed holds: the seed is used, and
/// the answers are still the walk's (also checked above, where most
/// generated stores qualify).
#[test]
fn seeded_mark_on_a_regular_store() {
    let s = Spec {
        nodes: vec![
            (false, vec![], true, true, 10),
            (false, vec![0], true, true, 20),
            (true, vec![0], true, true, 30),
            (false, vec![1, 1], true, true, 40),
            (false, vec![], true, true, 50),
            (true, vec![4], true, true, 60),
        ],
        derivers: vec![(3, 2, true, true), (4, 5, true, true)],
        roots: vec![3],
        temp: vec![],
        keep_outputs: true,
        keep_derivations: true,
        action: GcAction::ReturnLive,
        max_freed: u64::MAX,
    };
    for action in [
        GcAction::ReturnLive,
        GcAction::ReturnDead,
        GcAction::DeleteDead,
    ] {
        let s = Spec {
            action,
            ..s.clone()
        };
        let walk = run(&world(&s, MarkStrategy::Walk, false), &s);
        let mem = run(&world(&s, MarkStrategy::InMemory, true), &s);
        assert_eq!(mem, walk, "{action:?}");
    }
}

/// `auto` picks the walk below the threshold, the snapshot above; both
/// answer the same.
#[test]
fn auto_threshold() {
    let mut nodes = Vec::new();
    for i in 0..80 {
        nodes.push((
            false,
            if i > 0 { vec![i - 1] } else { vec![] },
            true,
            true,
            1,
        ));
    }
    let s = Spec {
        nodes,
        derivers: vec![],
        roots: vec![40],
        temp: vec![],
        keep_outputs: false,
        keep_derivations: true,
        action: GcAction::DeleteDead,
        max_freed: u64::MAX,
    };
    let walk = run(&world(&s, MarkStrategy::Walk, false), &s);
    for threshold in [0, 1000] {
        let auto = run(&world(&s, MarkStrategy::Auto { threshold }, true), &s);
        assert_eq!(auto, walk);
    }
    assert_eq!(walk.1.len(), 39, "{:?}", walk.1);
}
