//! Path inventories (`docs/m5-design.md` §3.1; OR §3.2–3.3, §6 (a)): what
//! each remote holds, and which remote-only outputs exist (Decision 8's
//! `AvailableRemote`).

use std::collections::{BTreeSet, HashMap};
use std::time::Duration;

use ekabuild_core::{DrvOutput, StorePath};
use parking_lot::RwLock;
use tokio::time::Instant;

use crate::executor::ExecutorId;

/// Size and references of a path, from home or a holder's path info.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PathMeta {
    pub nar_size: u64,
    pub references: BTreeSet<StorePath>,
}

/// How an inventory entry was learnt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ObservedSource {
    /// `QueryValidPaths`.
    Probe,
    /// Optimistically, from a staging to the executor.
    Staged,
    /// Optimistically, from a build on the executor.
    Built,
    /// An ekabuildd remote's `InventorySince` delta.
    Delta,
}

#[derive(Debug, Clone, Copy)]
pub struct Observed {
    pub at: Instant,
    pub source: ObservedSource,
}

/// What an inventory says about one path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Presence {
    Present,
    Absent,
    /// Never seen, stale, or from before a lost connection or a new
    /// remote epoch: costed at a 50% prior.
    Unknown,
}

#[derive(Debug, Default)]
struct InvState {
    present: HashMap<[u8; 20], Observed>,
    absent: HashMap<[u8; 20], Instant>,
    /// Entries observed before this instant are unknown (invalidation
    /// without purging).
    valid_since: Option<Instant>,
}

/// One executor's inventory. Nothing here is trusted for correctness:
/// staging always re-queries.
#[derive(Debug, Default)]
pub struct PathInventory {
    state: RwLock<InvState>,
}

impl PathInventory {
    pub fn new() -> Self {
        Self::default()
    }

    /// Paths recorded as present (fresh or not), for the status.
    pub fn len(&self) -> usize {
        self.state.read().present.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// What is known about `path`, with entries older than `ttl` unknown.
    pub fn presence(&self, path: &StorePath, ttl: Duration, now: Instant) -> Presence {
        let st = self.state.read();
        let key = path.hash_bytes();
        let fresh = |at: Instant| {
            st.valid_since.is_none_or(|v| at >= v) && now.saturating_duration_since(at) <= ttl
        };
        match (st.present.get(&key), st.absent.get(&key)) {
            (Some(o), Some(a)) if *a > o.at => {
                if fresh(*a) {
                    Presence::Absent
                } else {
                    Presence::Unknown
                }
            }
            (Some(o), _) if fresh(o.at) => Presence::Present,
            (None, Some(a)) if fresh(*a) => Presence::Absent,
            _ => Presence::Unknown,
        }
    }

    /// Record paths as present.
    pub fn mark_present<'a>(
        &self,
        paths: impl IntoIterator<Item = &'a StorePath>,
        source: ObservedSource,
        now: Instant,
    ) {
        let mut st = self.state.write();
        for p in paths {
            let k = p.hash_bytes();
            st.absent.remove(&k);
            st.present.insert(k, Observed { at: now, source });
        }
    }

    /// Record paths as absent (a probe or a failed staging overwrites).
    pub fn mark_absent<'a>(&self, paths: impl IntoIterator<Item = &'a StorePath>, now: Instant) {
        let mut st = self.state.write();
        for p in paths {
            let k = p.hash_bytes();
            st.present.remove(&k);
            st.absent.insert(k, now);
        }
    }

    /// The result of a probe of `asked`: `valid` present, the rest absent.
    pub fn record_probe(&self, asked: &[StorePath], valid: &BTreeSet<StorePath>, now: Instant) {
        let (yes, no): (Vec<&StorePath>, Vec<&StorePath>) =
            asked.iter().partition(|p| valid.contains(*p));
        self.mark_present(yes, ObservedSource::Probe, now);
        self.mark_absent(no, now);
    }

    /// A lost connection or a new remote epoch: everything known so far
    /// becomes unknown, without purging it.
    pub fn invalidate(&self, now: Instant) {
        self.state.write().valid_since = Some(now);
    }

    /// Paths of `paths` that are unknown or stale and should be probed.
    pub fn to_probe<'a>(
        &self,
        paths: impl IntoIterator<Item = &'a StorePath>,
        ttl: Duration,
        now: Instant,
    ) -> Vec<StorePath> {
        paths
            .into_iter()
            .filter(|p| self.presence(p, ttl, now) == Presence::Unknown)
            .cloned()
            .collect()
    }
}

/// A remote-only output (`AvailableRemote`): valid on its holders, not
/// at home.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Held {
    pub holders: Vec<ExecutorId>,
    pub meta: PathMeta,
    /// The derivation output that produced it, to rebuild it when every
    /// holder is gone (the `Rebuild` transition).
    pub producer: Option<DrvOutput>,
}

/// Every remote-only output the scheduler knows of (§3.1's `holders`).
/// Holders are not GC roots at home.
#[derive(Debug, Default)]
pub struct Holders {
    paths: RwLock<HashMap<StorePath, Held>>,
}

impl Holders {
    pub fn is_empty(&self) -> bool {
        self.paths.read().is_empty()
    }

    /// `path` was built (or found) on `exec`.
    pub fn add(
        &self,
        path: &StorePath,
        exec: &ExecutorId,
        meta: PathMeta,
        producer: Option<DrvOutput>,
    ) {
        let mut m = self.paths.write();
        let e = m.entry(path.clone()).or_insert_with(|| Held {
            holders: Vec::new(),
            meta: meta.clone(),
            producer: producer.clone(),
        });
        if !e.holders.contains(exec) {
            e.holders.push(exec.clone());
        }
        e.meta = meta;
        if producer.is_some() {
            e.producer = producer;
        }
    }

    pub fn get(&self, path: &StorePath) -> Option<Held> {
        self.paths.read().get(path).cloned()
    }

    /// Whether some holder has `path`.
    pub fn holds(&self, path: &StorePath) -> bool {
        self.paths
            .read()
            .get(path)
            .is_some_and(|h| !h.holders.is_empty())
    }

    /// `exec` no longer has `path` (a failed fetch, a GC race).
    pub fn drop_holder(&self, path: &StorePath, exec: &ExecutorId) {
        let mut m = self.paths.write();
        if let Some(h) = m.get_mut(path) {
            h.holders.retain(|e| e != exec);
        }
    }

    /// Forget `path` (it is home now, or lost everywhere).
    pub fn forget(&self, path: &StorePath) -> Option<Held> {
        self.paths.write().remove(path)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(n: &str) -> StorePath {
        StorePath::from_base_name(&format!("{}-{n}", "0".repeat(32))).unwrap()
    }

    #[test]
    fn presence_ttl_and_invalidation() {
        let inv = PathInventory::new();
        let t0 = Instant::now();
        let a = p("a");
        let ttl = Duration::from_secs(600);
        assert_eq!(inv.presence(&a, ttl, t0), Presence::Unknown);
        inv.mark_present([&a], ObservedSource::Probe, t0);
        assert_eq!(inv.presence(&a, ttl, t0), Presence::Present);
        assert_eq!(
            inv.presence(&a, ttl, t0 + Duration::from_secs(601)),
            Presence::Unknown
        );
        inv.mark_absent([&a], t0 + Duration::from_secs(1));
        assert_eq!(
            inv.presence(&a, ttl, t0 + Duration::from_secs(2)),
            Presence::Absent
        );
        inv.mark_present([&a], ObservedSource::Staged, t0 + Duration::from_secs(3));
        inv.invalidate(t0 + Duration::from_secs(4));
        assert_eq!(
            inv.presence(&a, ttl, t0 + Duration::from_secs(5)),
            Presence::Unknown
        );
    }
}
