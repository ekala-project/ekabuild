//! The inventory journal (`ekabuild_store::inventory`): deltas follow
//! registrations, state changes and deletions; the epoch and the journal
//! survive reopening the store; trimming and a foreign epoch give a full
//! answer.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use ekabuild_core::{StorePath, UnkeyedValidPathInfo, ValidPathInfo, nix32};
use ekabuild_db::{Durability, NewPath, PathState};
use ekabuild_store::{Store, StoreConfig};

fn sp(seed: u32, name: &str) -> StorePath {
    let mut h = [0u8; 20];
    h[..4].copy_from_slice(&seed.to_be_bytes());
    StorePath::from_base_name(&format!("{}-{name}", nix32::encode(&h))).unwrap()
}

fn register(store: &Store, p: &StorePath, state: PathState) {
    let info = ValidPathInfo {
        path: p.clone(),
        info: UnkeyedValidPathInfo::new(UnkeyedValidPathInfo::dummy_hash()),
    };
    store
        .db()
        .register_valid_paths(vec![NewPath::new(info, state)], Durability::Relaxed)
        .unwrap();
}

#[test]
fn journal_deltas_survive_reopening() {
    let dir = ekabuild_store::testutil::TestDir::new().unwrap();
    let (a, b, c) = (sp(1, "a"), sp(2, "b"), sp(3, "c"));
    let (epoch, seq) = {
        let store = Store::open(dir.path(), StoreConfig::isolated()).unwrap();
        register(&store, &a, PathState::Materialised);
        // Not valid yet: not in the journal.
        register(&store, &b, PathState::Pending);
        let full = store.inventory_since(0, 0).unwrap();
        assert!(full.full);
        assert_ne!(full.epoch, 0);
        assert_eq!(full.added, vec![a.clone()]);
        assert_eq!(store.inventory_position().unwrap(), (full.epoch, full.seq));
        // Nothing since.
        let d = store.inventory_since(full.epoch, full.seq).unwrap();
        assert!(!d.full && d.added.is_empty() && d.removed.is_empty());
        assert_eq!(d.seq, full.seq);
        // `b` becomes valid, `a` is deleted.
        store
            .db()
            .set_state(b.clone(), PathState::Materialised, Durability::Relaxed)
            .unwrap();
        store
            .db()
            .delete_paths(vec![a.clone()], Durability::Relaxed)
            .unwrap();
        let d = store.inventory_since(full.epoch, full.seq).unwrap();
        assert!(!d.full);
        assert_eq!(d.added, vec![b.clone()]);
        assert_eq!(d.removed, vec![a.clone()]);
        assert_eq!(d.seq, full.seq + 2);
        (d.epoch, d.seq)
    };
    // Reopened (a daemon restart): same epoch, the position still works.
    let store = Store::open(dir.path(), StoreConfig::isolated()).unwrap();
    assert_eq!(store.inventory_position().unwrap(), (epoch, seq));
    register(&store, &c, PathState::Materialised);
    let d = store.inventory_since(epoch, seq).unwrap();
    assert!(!d.full);
    assert_eq!(d.added, vec![c.clone()]);
    // Another epoch, or a position ahead of the journal: everything.
    for (e, s) in [(epoch ^ 1, seq), (epoch, seq + 100)] {
        let f = store.inventory_since(e, s).unwrap();
        assert!(f.full);
        assert_eq!(f.added, vec![b.clone(), c.clone()]);
    }
    // Behind the trimmed floor: everything.
    store.trim_inventory(seq).unwrap();
    assert!(!store.inventory_since(epoch, seq).unwrap().full);
    assert!(store.inventory_since(epoch, seq - 1).unwrap().full);
}
