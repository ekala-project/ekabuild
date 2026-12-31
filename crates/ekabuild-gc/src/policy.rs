//! Retention policies of a whole-store GC (Decision 42 (j)): which dead
//! paths to keep anyway. All off by default, and then nothing here runs.
//!
//! - `gc-retention-period` (seconds, 0 = no age criterion): keep dead
//!   paths last used less than this long ago. A path's **last use** is the
//!   later of its registration time and the last time a client
//!   temp-rooted it ([`crate::TempRootRegistry::last_uses`]: `AddTempRoot`,
//!   every path a session adds, substitutes or builds, the scheduler's
//!   inputs, `gc-socket` clients).
//! - `gc-retention-max-size` (bytes, 0 = no cap): of the paths the period
//!   keeps (every dead path when the period is 0), keep the most recently
//!   used first, counting the NAR size of each newly kept closure, and stop
//!   at the first that does not fit: an LRU cache of this size.
//! - `gc-retention-unsubstitutable`: keep every dead path that nothing can
//!   give back: no configured substituter has it and it does not go to the
//!   cold tier ([`GcStore::restorable`]). The rest is deleted.
//!
//! The kept paths become extra roots of the run, labelled
//! [`RETENTION_ROOT`], so their closures stay (a kept path's references
//! must stay valid) and every action agrees: `ReturnDead` lists what
//! `DeleteDead` deletes. They apply to whole-store runs only (`nix-store
//! --gc`, `--print-dead`/`--print-live`, `nix-collect-garbage`, the
//! auto-GC); `DeleteSpecific` (`nix-store --delete`) and other
//! `SpecificPaths` runs ignore them and stay exact. `maxFreed` still
//! bounds a run, so an auto-GC (`min-free`/`max-free`) may free less than
//! `max-free − free` when the policies keep more: they take precedence over
//! the free-space target.

use std::collections::{HashMap, HashSet};
use std::io::{self, Write as _};
use std::path::Path;

use ekabuild_core::StorePath;
use tracing::debug;

use crate::collect::{GcSettings, GcStore};
use crate::error::BoxError;
use crate::mark::MemGraph;
use crate::roots::Roots;

/// The label of a path kept by a retention policy in the run's root set.
pub const RETENTION_ROOT: &str = "{gc-retention}";

/// `gc-retention-*` (see the module docs).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GcRetention {
    /// `gc-retention-period`, seconds (0: no age criterion).
    pub period: u64,
    /// `gc-retention-max-size`, NAR bytes (0: no cap).
    pub max_size: u64,
    /// `gc-retention-unsubstitutable`.
    pub unsubstitutable: bool,
    /// The time ages are measured from (unix seconds); `None`: now.
    pub now: Option<u64>,
}

impl GcRetention {
    /// Whether any policy is on.
    pub fn active(&self) -> bool {
        self.period > 0 || self.max_size > 0 || self.unsubstitutable
    }
}

/// The dead paths `settings.retention` keeps, given the run's `roots` and
/// the last uses by hash part.
pub(crate) fn retention_roots<S: GcStore + ?Sized>(
    g: &mut MemGraph<'_, S>,
    store: &S,
    roots: &Roots,
    settings: &GcSettings,
    uses: &HashMap<String, u64>,
) -> Result<Vec<StorePath>, BoxError> {
    let policy = &settings.retention;
    let flags = (settings.keep_outputs, settings.keep_derivations);
    let mut live: HashSet<u32> = HashSet::new();
    let starts: Vec<u32> = roots.keys().filter_map(|p| g.node(p)).collect();
    for r in starts {
        g.close(r, &mut live, flags)?;
    }
    let dead: Vec<u32> = (0..g.len())
        .filter(|i| g.is_valid(*i) && !live.contains(i))
        .collect();
    if dead.is_empty() {
        return Ok(Vec::new());
    }
    let mut kept = Vec::new();
    if policy.unsubstitutable {
        let paths: Vec<StorePath> = dead.iter().map(|i| g.path_of(*i).clone()).collect();
        let back = store.restorable(&paths)?;
        for i in &dead {
            if !back.contains(g.path_of(*i)) && !live.contains(i) {
                g.close(*i, &mut live, flags)?;
                kept.push(*i);
            }
        }
        debug!(
            "gc-retention-unsubstitutable keeps {} of {} dead paths",
            kept.len(),
            dead.len()
        );
    }
    if policy.period > 0 || policy.max_size > 0 {
        let now = policy.now.unwrap_or_else(crate::registry::unix_now);
        let last = |i: u32| {
            let p = g.path_of(i);
            let used = uses.get(p.hash_part()).copied().unwrap_or(0);
            g.registration_time(i).max(used)
        };
        let mut recent: Vec<(u64, u32)> = dead
            .iter()
            .filter(|i| !live.contains(i))
            .map(|i| (last(*i), *i))
            .filter(|(t, _)| policy.period == 0 || now.saturating_sub(*t) < policy.period)
            .collect();
        // Most recently used first; ties in store-path order.
        recent.sort_by(|a, b| b.0.cmp(&a.0).then(a.1.cmp(&b.1)));
        let mut bytes = 0u64;
        let before = kept.len();
        for (_, i) in recent {
            if live.contains(&i) {
                continue;
            }
            let added = g.closure_outside(i, &live, flags)?;
            let size: u64 = added.iter().map(|n| g.nar_size(*n)).sum();
            if policy.max_size > 0 && bytes.saturating_add(size) > policy.max_size {
                break;
            }
            bytes += size;
            live.extend(added);
            kept.push(i);
        }
        debug!(
            "gc-retention-period/max-size keep {} dead paths ({bytes} NAR bytes)",
            kept.len() - before
        );
    }
    Ok(kept.into_iter().map(|i| g.path_of(i).clone()).collect())
}

/// Read persisted last uses (`<hash part> <unix seconds>` per line); a
/// missing file is empty, bad lines are skipped.
pub fn read_last_uses(path: &Path) -> io::Result<Vec<(String, u64)>> {
    let text = match std::fs::read_to_string(path) {
        Ok(t) => t,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e),
    };
    Ok(text
        .lines()
        .filter_map(|l| {
            let (h, t) = l.split_once(' ')?;
            Some((h.to_owned(), t.trim().parse().ok()?))
        })
        .collect())
}

/// Persist last uses atomically (a temp file renamed over `path`).
pub fn write_last_uses(path: &Path, uses: &HashMap<String, u64>) -> io::Result<()> {
    let tmp = path.with_extension("tmp");
    {
        let mut f = io::BufWriter::new(std::fs::File::create(&tmp)?);
        let mut v: Vec<_> = uses.iter().collect();
        v.sort();
        for (h, t) in v {
            writeln!(f, "{h} {t}")?;
        }
        f.into_inner().map_err(|e| e.into_error())?.sync_all()?;
    }
    std::fs::rename(&tmp, path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn last_uses_round_trip() {
        let t = tempfile::tempdir().expect("tempdir");
        let p = t.path().join("gc-last-use");
        assert!(read_last_uses(&p).expect("missing").is_empty());
        let m: HashMap<String, u64> = [("a".to_owned(), 5), ("b".to_owned(), 7)].into();
        write_last_uses(&p, &m).expect("write");
        let mut back = read_last_uses(&p).expect("read");
        back.sort();
        assert_eq!(back, [("a".to_owned(), 5), ("b".to_owned(), 7)]);
    }
}
