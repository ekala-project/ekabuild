//! Lender limits, the drain rule and quota accounting
//! (`docs/m6-design.md` §3.2, §3.3).
//!
//! - **Drain** ([`placeable`]): a job goes to a lease only while the lease
//!   is active, more than [`ENDING_WINDOW`] remains, and the job's expected
//!   duration fits: `DRAIN_FACTOR × est(j) < remaining`.
//! - **Disk quota** ([`Quota`]): bytes the lease's pushes, imports and
//!   builds added on the lender. An import with a known size is refused if
//!   it would cross the quota; once the quota is reached, every further
//!   push, import and build is refused. It never evicts anything.

use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use serde::{Deserialize, Serialize};

/// Before expiry, the lease stops taking new jobs (the lender reports it
/// as ending; §3.2's `LeaseEnding`).
pub const ENDING_WINDOW: Duration = Duration::from_secs(5 * 60);

/// A job needs this many times its expected duration left on the lease.
pub const DRAIN_FACTOR: f64 = 1.5;

/// What a lender grants: the authoritative copy is the lender's.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct Limits {
    /// Concurrent builds (`--jobs`), within the lender's own pool.
    pub jobs: u32,
    /// Cores per build (`--cores`); 0: the lender's `cores`.
    pub cores: u32,
    /// Disk quota in bytes (`--disk`); 0: none.
    pub disk: u64,
    /// Upper bounds of the borrower's `max-silent-time` and `timeout`
    /// (seconds; 0: the lender's own settings apply).
    pub max_silent_time: u64,
    pub timeout: u64,
    /// Upper bound of `max-build-log-size` (bytes; 0: the lender's).
    pub max_log_size: u64,
    /// CPU time the lease's builds may use, seconds (`--cpu`; 0: none).
    /// Counted from the builds' cgroups when each ends; once used up, no
    /// new builds are taken (running ones finish).
    #[serde(default)]
    pub cpu_seconds: u64,
}

impl Limits {
    /// `value` capped at `limit`, where 0 means unlimited on either side.
    pub fn cap(value: u64, limit: u64) -> u64 {
        match (value, limit) {
            (_, 0) => value,
            (0, l) => l,
            (v, l) => v.min(l),
        }
    }
}

/// Whether a job with expected duration `est` may be placed on a lease
/// with `remaining` time, `active` (not draining, revoked or ended).
pub fn placeable(active: bool, remaining: Duration, est: Option<Duration>) -> bool {
    if !active || remaining <= ENDING_WINDOW {
        return false;
    }
    est.is_none_or(|e| e.as_secs_f64() * DRAIN_FACTOR < remaining.as_secs_f64())
}

/// A disk quota and what is charged to it.
#[derive(Debug, Default)]
pub struct Quota {
    /// Bytes; 0: none.
    limit: u64,
    used: AtomicU64,
}

impl Quota {
    pub fn new(limit: u64, used: u64) -> Self {
        Self {
            limit,
            used: AtomicU64::new(used),
        }
    }

    pub fn limit(&self) -> u64 {
        self.limit
    }

    pub fn used(&self) -> u64 {
        self.used.load(Ordering::SeqCst)
    }

    /// Whether the quota is reached (nothing more may be added).
    pub fn exhausted(&self) -> bool {
        self.limit != 0 && self.used() >= self.limit
    }

    /// Refuse an addition of `n` bytes that would cross the quota;
    /// otherwise charge it.
    // `fetch_update` is deprecated for `try_update` on newer nightlies (the dev
    // shell's); stable 1.98 has no `try_update`.
    #[allow(deprecated)]
    pub fn try_charge(&self, n: u64) -> Result<(), String> {
        let limit = self.limit;
        self.used
            .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |u| {
                let next = u.saturating_add(n);
                (limit == 0 || next <= limit).then_some(next)
            })
            .map(|_| ())
            .map_err(|u| {
                format!(
                    "the lease's disk quota ({limit} bytes) would be exceeded ({u} used, {n} more)"
                )
            })
    }

    /// Charge `n` bytes that were added already (a build's outputs).
    pub fn charge(&self, n: u64) {
        self.used.fetch_add(n, Ordering::SeqCst);
    }

    /// Refuse anything once the quota is reached.
    pub fn check(&self) -> Result<(), String> {
        if self.exhausted() {
            return Err(format!(
                "the lease's disk quota ({} bytes) is used up ({} bytes)",
                self.limit,
                self.used()
            ));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    const MIN: Duration = Duration::from_secs(60);

    #[test]
    fn drain_arithmetic() {
        // Nothing new in the last five minutes, nor on an inactive lease.
        assert!(!placeable(true, 5 * MIN, None));
        assert!(placeable(true, 5 * MIN + Duration::from_secs(1), None));
        assert!(!placeable(false, 60 * MIN, None));
        // 1.5 × est < remaining.
        assert!(placeable(true, 31 * MIN, Some(20 * MIN)));
        assert!(!placeable(true, 30 * MIN, Some(20 * MIN)));
        assert!(!placeable(true, 29 * MIN, Some(20 * MIN)));
        assert!(placeable(true, 10 * MIN, Some(MIN)));
        // A long job never fits a short lease.
        assert!(!placeable(true, 60 * MIN, Some(60 * MIN)));
    }

    #[test]
    fn quota_accounting() {
        let q = Quota::new(100, 0);
        q.try_charge(60).unwrap();
        assert_eq!(
            q.try_charge(41).unwrap_err(),
            "the lease's disk quota (100 bytes) would be exceeded (60 used, 41 more)"
        );
        q.check().unwrap();
        q.try_charge(40).unwrap();
        assert!(q.exhausted());
        assert_eq!(
            q.check().unwrap_err(),
            "the lease's disk quota (100 bytes) is used up (100 bytes)"
        );
        // A build's outputs are charged after the fact, past the quota.
        q.charge(50);
        assert_eq!(q.used(), 150);
        let none = Quota::new(0, 0);
        none.try_charge(u64::MAX / 2).unwrap();
        none.check().unwrap();
        assert!(!none.exhausted());
    }

    #[test]
    fn caps() {
        assert_eq!(Limits::cap(0, 0), 0);
        assert_eq!(Limits::cap(10, 0), 10);
        assert_eq!(Limits::cap(0, 4), 4);
        assert_eq!(Limits::cap(10, 4), 4);
        assert_eq!(Limits::cap(2, 4), 2);
    }
}
