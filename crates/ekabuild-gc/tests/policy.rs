//! Retention policies (`gc-retention-*`, Decision 42 (j)): each keeps and
//! drops the right dead paths, under both mark strategies; `ReturnDead`
//! agrees with `DeleteDead`; `DeleteSpecific` ignores them; off, nothing
//! changes.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::collections::{BTreeSet, HashMap};
use std::sync::Arc;

use common::*;
use ekabuild_core::StorePath;
use ekabuild_gc::{
    GarbageCollector, GcAction, GcOptions, GcPaths, GcResults, GcRetention, MarkStrategy,
};

const NOW: u64 = 1_000_000;
const HOUR: u64 = 3600;

fn gc(env: &Env, store: &MockStore, action: GcAction) -> GcResults {
    GarbageCollector::new(store, &env.layout, &env.registry, env.settings.clone())
        .collect_garbage(&GcOptions {
            action,
            ignore_liveness: false,
            paths_to_delete: GcPaths::WholeStore,
            max_freed: u64::MAX,
        })
        .unwrap()
}

fn set(ps: &[&StorePath]) -> BTreeSet<String> {
    ps.iter().map(|p| full(p)).collect()
}

fn registered(store: &MockStore, p: &StorePath, t: u64) {
    store.state.lock().valid.get_mut(p).unwrap().reg_time = t;
}

/// A rooted path, and dead ones: `old` (registered 10 h ago), `recent`
/// (1 h ago) referencing `dep` (10 h ago), `used` (10 h ago, last used
/// 30 min ago), `big` (2 h ago, 5000 bytes).
struct Store {
    env: Env,
    store: MockStore,
    live: StorePath,
    old: StorePath,
    recent: StorePath,
    dep: StorePath,
    used: StorePath,
    big: StorePath,
}

fn store(mark: MarkStrategy, retention: GcRetention) -> Store {
    let mut env = Env::new();
    let store = MockStore::new();
    let (live, old, recent, dep, used, big) = (
        sp(1, "live"),
        sp(2, "old"),
        sp(3, "recent"),
        sp(4, "dep"),
        sp(5, "used"),
        sp(6, "big"),
    );
    store.add(&live, &[], 10);
    store.add(&old, &[], 100);
    store.add(&dep, &[], 200);
    store.add(&recent, &[&dep], 300);
    store.add(&used, &[], 400);
    store.add(&big, &[], 5000);
    for (p, t) in [
        (&live, NOW - 10 * HOUR),
        (&old, NOW - 10 * HOUR),
        (&dep, NOW - 10 * HOUR),
        (&recent, NOW - HOUR),
        (&used, NOW - 10 * HOUR),
        (&big, NOW - 2 * HOUR),
    ] {
        registered(&store, p, t);
    }
    env.root("live", &live);
    env.settings.mark = mark;
    env.settings.retention = GcRetention {
        now: Some(NOW),
        ..retention
    };
    let uses: HashMap<String, u64> = [(used.hash_part().to_owned(), NOW - HOUR / 2)].into();
    env.settings.last_uses = Some(Arc::new(uses));
    Store {
        env,
        store,
        live,
        old,
        recent,
        dep,
        used,
        big,
    }
}

const MARKS: [MarkStrategy; 2] = [MarkStrategy::Walk, MarkStrategy::InMemory];

/// Deletes with `retention` and returns what was deleted, after checking
/// that `ReturnDead` listed exactly that and `ReturnLive` the rest.
fn deleted(mark: MarkStrategy, retention: GcRetention) -> (Store, BTreeSet<String>) {
    let s = store(mark, retention);
    let dead = gc(&s.env, &s.store, GcAction::ReturnDead).paths;
    let live = gc(&s.env, &s.store, GcAction::ReturnLive).paths;
    let all: BTreeSet<String> = s.store.valid_set().iter().map(full).collect();
    assert!(dead.is_disjoint(&live));
    assert_eq!(dead.union(&live).cloned().collect::<BTreeSet<_>>(), all);
    let r = gc(&s.env, &s.store, GcAction::DeleteDead);
    assert_eq!(r.paths, dead, "ReturnDead predicts DeleteDead");
    (s, r.paths)
}

#[test]
fn off_by_default_deletes_every_dead_path() {
    assert!(!GcRetention::default().active());
    for mark in MARKS {
        let (s, d) = deleted(mark, GcRetention::default());
        assert_eq!(
            d,
            set(&[&s.old, &s.recent, &s.dep, &s.used, &s.big]),
            "{mark:?}"
        );
    }
}

/// `gc-retention-period`: kept if registered or last used within it, with
/// its references.
#[test]
fn period_keeps_recently_registered_or_used_paths() {
    for mark in MARKS {
        let (s, d) = deleted(
            mark,
            GcRetention {
                period: 3 * HOUR,
                ..GcRetention::default()
            },
        );
        assert_eq!(d, set(&[&s.old]), "{mark:?}");
        for p in [&s.recent, &s.dep, &s.used, &s.big, &s.live] {
            assert!(s.store.is_valid(p), "{p} deleted ({mark:?})");
        }
    }
}

/// `gc-retention-max-size` with a period: newest first, stopping at the
/// first closure that does not fit.
#[test]
fn max_size_caps_the_period() {
    for mark in MARKS {
        // used (400) then recent + dep (500) fit in 1000; big (5000) not.
        let (s, d) = deleted(
            mark,
            GcRetention {
                period: 3 * HOUR,
                max_size: 1000,
                ..GcRetention::default()
            },
        );
        assert_eq!(d, set(&[&s.old, &s.big]), "{mark:?}");
        // 450: only `used` fits; `recent` (with `dep`) would make 900.
        let (s, d) = deleted(
            mark,
            GcRetention {
                period: 3 * HOUR,
                max_size: 450,
                ..GcRetention::default()
            },
        );
        assert_eq!(d, set(&[&s.old, &s.recent, &s.dep, &s.big]), "{mark:?}");
    }
}

/// `gc-retention-max-size` alone: an LRU over every dead path.
#[test]
fn max_size_alone_is_an_lru() {
    for mark in MARKS {
        // By last use: used (−30 min), recent (−1 h, +dep), big (−2 h): the
        // first two closures make 900 bytes, big does not fit.
        let (s, d) = deleted(
            mark,
            GcRetention {
                max_size: 5950,
                ..GcRetention::default()
            },
        );
        assert_eq!(
            d,
            set(&[&s.old]),
            "{mark:?}: 900 + 5000 fit in 5950, old (100) not"
        );
        let (s, d) = deleted(
            mark,
            GcRetention {
                max_size: 900,
                ..GcRetention::default()
            },
        );
        assert_eq!(d, set(&[&s.old, &s.big]), "{mark:?}");
    }
}

/// `gc-retention-unsubstitutable`: only what can be given back goes; a
/// kept path keeps its references even when those could be given back.
#[test]
fn unsubstitutable_keeps_what_cannot_be_given_back() {
    for mark in MARKS {
        let s = store(
            mark,
            GcRetention {
                unsubstitutable: true,
                ..GcRetention::default()
            },
        );
        {
            let mut st = s.store.state.lock();
            st.restorable
                .extend([s.old.clone(), s.dep.clone(), s.big.clone()]);
        }
        let dead = gc(&s.env, &s.store, GcAction::ReturnDead).paths;
        let r = gc(&s.env, &s.store, GcAction::DeleteDead);
        assert_eq!(r.paths, dead);
        assert_eq!(r.paths, set(&[&s.old, &s.big]), "{mark:?}");
        assert!(s.store.is_valid(&s.recent) && s.store.is_valid(&s.dep));
        assert!(s.store.is_valid(&s.used));
    }
}

/// `nix-store --delete` stays exact: policies do not apply to
/// `DeleteSpecific`.
#[test]
fn delete_specific_ignores_policies() {
    for mark in MARKS {
        let s = store(
            mark,
            GcRetention {
                period: 100 * HOUR,
                unsubstitutable: true,
                ..GcRetention::default()
            },
        );
        let r = GarbageCollector::new(
            &s.store,
            &s.env.layout,
            &s.env.registry,
            s.env.settings.clone(),
        )
        .collect_garbage(&GcOptions {
            action: GcAction::DeleteSpecific,
            ignore_liveness: false,
            paths_to_delete: GcPaths::SpecificPaths {
                paths: [s.recent.clone()].into(),
                delete_referrers: false,
            },
            max_freed: u64::MAX,
        })
        .unwrap();
        assert_eq!(r.paths, set(&[&s.recent]), "{mark:?}");
        // And the whole-store run keeps everything dead.
        let r = gc(&s.env, &s.store, GcAction::DeleteDead);
        assert!(r.paths.is_empty(), "{r:?}");
        assert!(s.store.is_valid(&s.live));
    }
}

/// Last use from the registry: a session that temp-rooted a path counts
/// as a use, after the session ended.
#[test]
fn temp_roots_count_as_uses() {
    for mark in MARKS {
        let mut s = store(
            mark,
            GcRetention {
                period: HOUR,
                ..GcRetention::default()
            },
        );
        // Real time: registration far in the past, the use now.
        s.env.settings.retention.now = None;
        s.env.settings.last_uses = None;
        {
            let session = s.env.registry.session("client");
            session.add(&s.old);
        }
        let r = gc(&s.env, &s.store, GcAction::DeleteDead);
        assert!(!r.paths.contains(&full(&s.old)), "{mark:?}: {r:?}");
        assert!(r.paths.contains(&full(&s.recent)));
        assert!(s.env.registry.last_uses().contains_key(s.old.hash_part()));
    }
}
