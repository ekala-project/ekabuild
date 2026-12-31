//! Speculative and duplicate execution (`docs/m7-design.md` §6, M7e;
//! `research/orchestrator.md` §3.6): when a running build gets a second
//! run elsewhere, and the bookkeeping of those runs.
//!
//! Plain policy and counters; the race itself (start, winner, cancel) is
//! the build node's (`nodes.rs`, `run_hedged`).
//!
//! **Policy** (`speculative`, default `off`), within idle capacity only:
//!
//! - `stragglers`: a run past `k ×` its estimate plus a slack (`2×` and
//!   30 s) gets a second run elsewhere when that one is expected to finish
//!   in under half the straggler's expected remaining time. A run past its
//!   estimate has no progress signal, so its remaining time is taken to be
//!   its elapsed time (a heavy-tailed run that has gone `t` is expected to
//!   go about `t` more; LATE uses a progress rate instead, which Nix
//!   builds do not report).
//! - `critical-path`: additionally, a run whose expected remaining time is
//!   within 3% of the longest one running (the head of what everything
//!   else now waits for), when a second executor is idle and expected to
//!   finish within `speculative-critical-slowdown ×` (default 1.5) that
//!   remaining time. The scheduler knows no downstream work per job, so
//!   "critical path" is the running frontier's longest expected remainder
//!   (concern 231). It is a mode of `speculative`, not a placement weight:
//!   it decides which runs get a duplicate on idle capacity and never
//!   changes where a first run is placed; its factor is a setting.
//! - `verified` agreement (Decision 7, concern 162): a run on a `verified`
//!   executor needs a second run on another machine anyway; with any
//!   policy but `off` that run starts at once on idle capacity instead of
//!   after the first one.
//!
//! **Limits:** a hedge takes a slot only where one is free and nobody
//! waits ([`crate::TokenPool::try_acquire`]), never while any pool has a
//! waiter, and is cancelled within a poll once a real build waits in its
//! pool (Decision 22: speculative work never holds a slot a real build
//! wants). At most
//! `speculative-max-share` of the fleet's slots (10%, at least one) run
//! hedges, and fixed-output derivations only as stragglers, at most
//! [`HedgeConfig::fod_max`] at a time (their fetches are network side
//! effects). Never hedged: `--check`/`--rebuild` and `--repair` builds,
//! `__impure` derivations, and derivations requiring the `no-hedge`
//! system feature.

use std::collections::{HashMap, VecDeque};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::Duration;

use parking_lot::Mutex;
use tokio::time::Instant;

use crate::BuildMode;
use crate::executor::ExecutorId;

/// `speculative`: which runs get a second, duplicate run.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Speculative {
    /// Never (M5/M7d behaviour).
    #[default]
    Off,
    /// Runs well past their estimate.
    Stragglers,
    /// Stragglers, and the critical-path head when capacity is idle.
    CriticalPath,
}

impl std::str::FromStr for Speculative {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, String> {
        match s.trim() {
            "off" => Ok(Self::Off),
            "stragglers" => Ok(Self::Stragglers),
            "critical-path" => Ok(Self::CriticalPath),
            _ => Err("expected 'off', 'stragglers' or 'critical-path'".to_owned()),
        }
    }
}

/// The hedging knobs (`docs/m7-design.md` §6).
#[derive(Debug, Clone, PartialEq)]
pub struct HedgeConfig {
    pub mode: Speculative,
    /// `speculative-max-share`: the fraction of the fleet's slots hedges
    /// may hold at once (at least one hedge when not `off`).
    pub max_share: f64,
    /// A straggler is past `factor × est + slack`.
    pub straggler_factor: f64,
    pub straggler_slack: Duration,
    /// A straggler is hedged only when the hedge is expected within this
    /// fraction of its expected remaining time.
    pub straggler_gain: f64,
    /// Critical path: within this fraction of the longest remainder.
    pub critical_window: f64,
    /// Critical path: the hedge is expected within this multiple of the
    /// run's remaining time (`speculative-critical-slowdown`, concern 231;
    /// 1.0 hedges only where the second run is expected to finish first).
    pub critical_slowdown: f64,
    /// `remote-reconnect-cost`: cancelling a run on a stock `ssh-ng`
    /// builder closes its session, so such a race is started only when
    /// the expected saving exceeds this.
    pub reconnect_cost: Duration,
    /// Fixed-output hedges running at once (the network budget).
    pub fod_max: usize,
    /// How often a running build re-checks the policy (and whether a
    /// real job now waits for its hedge's slot).
    pub poll: Duration,
}

impl Default for HedgeConfig {
    fn default() -> Self {
        Self {
            mode: Speculative::Off,
            max_share: 0.1,
            straggler_factor: 2.0,
            straggler_slack: Duration::from_secs(30),
            straggler_gain: 0.5,
            critical_window: 0.03,
            critical_slowdown: 1.5,
            reconnect_cost: Duration::from_secs(10),
            fod_max: 1,
            poll: Duration::from_secs(1),
        }
    }
}

impl HedgeConfig {
    /// Hedges allowed at once on a fleet of `slots` slots.
    pub fn cap(&self, slots: u32) -> usize {
        if self.mode == Speculative::Off {
            return 0;
        }
        let share = self.max_share.clamp(0.0, 1.0) * f64::from(slots);
        // At least one; a share of zero means none.
        if self.max_share <= 0.0 {
            0
        } else {
            (share.floor() as usize).max(1)
        }
    }
}

/// Why a build may not be hedged at all, if it may not.
pub fn excluded(
    mode: BuildMode,
    impure: bool,
    required_features: &std::collections::BTreeSet<String>,
) -> Option<&'static str> {
    if mode == BuildMode::Check {
        return Some("--check/--rebuild compares against one designated build");
    }
    if mode == BuildMode::Repair {
        return Some("--repair");
    }
    if impure {
        return Some("__impure");
    }
    if required_features.contains(NO_HEDGE) {
        return Some("requires the 'no-hedge' feature");
    }
    None
}

/// The system feature that marks a derivation as never hedged.
pub const NO_HEDGE: &str = "no-hedge";

/// Why a hedge is started.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum HedgeWhy {
    Straggler,
    CriticalPath,
    /// The confirming run of a `verified` executor's run.
    Agreement,
}

impl std::fmt::Display for HedgeWhy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Straggler => "straggler",
            Self::CriticalPath => "critical-path",
            Self::Agreement => "agreement",
        })
    }
}

/// A running build as the policy sees it (seconds).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct RunView {
    pub elapsed: f64,
    /// Its expected duration on its executor (`est / speed`), if known.
    pub expected: Option<f64>,
    pub is_fod: bool,
    /// A `verified` executor's run that needs a confirming run.
    pub needs_agreement: bool,
    /// Cancelling one of the two runs costs a reconnect (a stock
    /// `ssh-ng` builder is involved).
    pub costs_reconnect: bool,
}

/// What the fleet looks like to the policy.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct FleetView {
    /// The best idle candidate's expected `T` (staging + run), seconds.
    pub target: f64,
    /// The longest expected remainder among running builds.
    pub top_remaining: f64,
}

/// When a run of expected duration `expected` becomes a straggler.
pub fn straggler_after(cfg: &HedgeConfig, expected: f64) -> f64 {
    cfg.straggler_factor * expected + cfg.straggler_slack.as_secs_f64()
}

/// A run's expected remaining time: the estimate's remainder, or, past
/// the estimate, its elapsed time again.
pub fn remaining(elapsed: f64, expected: f64) -> f64 {
    if elapsed < expected {
        expected - elapsed
    } else {
        elapsed
    }
}

/// Whether `run` should get a second run now, and why. The caller has
/// already found an idle candidate on another machine (`fleet.target`)
/// and checked the cap and that no real job waits.
pub fn decide(cfg: &HedgeConfig, run: &RunView, fleet: &FleetView) -> Option<HedgeWhy> {
    if cfg.mode == Speculative::Off {
        return None;
    }
    if run.needs_agreement && !run.is_fod {
        return Some(HedgeWhy::Agreement);
    }
    let expected = run.expected?;
    if !(expected.is_finite() && expected > 0.0 && fleet.target.is_finite()) {
        return None;
    }
    let reconnect = if run.costs_reconnect {
        cfg.reconnect_cost.as_secs_f64()
    } else {
        0.0
    };
    if run.elapsed >= straggler_after(cfg, expected) {
        let left = remaining(run.elapsed, expected);
        if fleet.target < cfg.straggler_gain * left && left - fleet.target > reconnect {
            return Some(HedgeWhy::Straggler);
        }
        return None;
    }
    if cfg.mode == Speculative::CriticalPath && !run.is_fod {
        let left = remaining(run.elapsed, expected);
        if run.elapsed < expected
            && left > 0.0
            && left >= (1.0 - cfg.critical_window) * fleet.top_remaining
            && fleet.target <= cfg.critical_slowdown * left
            && reconnect == 0.0
        {
            return Some(HedgeWhy::CriticalPath);
        }
    }
    None
}

/// How a hedged build ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HedgeEnd {
    /// The hedge finished first (and passed the import check); the
    /// original run was cancelled.
    HedgeWon,
    /// The original run finished first; the hedge was cancelled.
    PrimaryWon,
    /// Both finished: their outputs were compared (`None`: not
    /// comparable, e.g. a local run, whose NAR hash is not at hand).
    BothFinished { agree: Option<bool> },
    /// A real job needed the hedge's slot.
    Preempted,
    /// The hedge failed or was lost; the original run went on.
    HedgeFailed,
    /// The original run was lost; the hedge carried on alone.
    PrimaryLost,
}

/// One entry of the hedge log (the decision-log assertion of the exit).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HedgeEvent {
    Started {
        drv: String,
        primary: ExecutorId,
        hedge: ExecutorId,
        why: HedgeWhy,
    },
    Ended {
        drv: String,
        hedge: ExecutorId,
        end: HedgeEnd,
    },
    /// The two runs' outputs differed (a reproducibility mismatch).
    Mismatch {
        drv: String,
        a: ExecutorId,
        b: ExecutorId,
        why: String,
    },
    /// Not hedged, for this reason (logged once per build, policy on).
    Excluded { drv: String, why: String },
}

/// Hedge counters.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct HedgeStats {
    pub started: u64,
    pub hedge_won: u64,
    pub primary_won: u64,
    pub both_finished: u64,
    pub mismatches: u64,
    pub preempted: u64,
    pub hedge_failed: u64,
    pub primary_lost: u64,
    /// Seconds of duplicate (loser) run time, in milliseconds.
    pub extra_ms: u64,
}

const EVENTS_KEPT: usize = 1024;

#[derive(Debug, Default)]
struct BookState {
    stats: HedgeStats,
    events: VecDeque<HedgeEvent>,
    /// Running builds with an estimate: `(start, expected seconds)`.
    running: HashMap<u64, (Instant, f64)>,
    next: u64,
}

/// The executor set's hedge bookkeeping: the hedges running (for the cap),
/// the running builds' expected ends (for the critical-path head), the
/// counters and a log. Cloning shares it.
#[derive(Debug, Clone, Default)]
pub struct HedgeBook {
    active: Arc<AtomicUsize>,
    fod_active: Arc<AtomicUsize>,
    peak: Arc<AtomicUsize>,
    state: Arc<Mutex<BookState>>,
    extra_ms: Arc<AtomicU64>,
}

/// A hedge slot under the cap; dropping it frees it.
#[derive(Debug)]
pub struct HedgeSlot {
    active: Arc<AtomicUsize>,
    fod: Option<Arc<AtomicUsize>>,
}

impl Drop for HedgeSlot {
    fn drop(&mut self) {
        self.active.fetch_sub(1, Ordering::SeqCst);
        if let Some(f) = &self.fod {
            f.fetch_sub(1, Ordering::SeqCst);
        }
    }
}

/// A running build registered for the critical-path head; dropping it
/// unregisters it.
#[derive(Debug)]
pub struct RunningGuard {
    state: Arc<Mutex<BookState>>,
    key: u64,
}

impl Drop for RunningGuard {
    fn drop(&mut self) {
        self.state.lock().running.remove(&self.key);
    }
}

impl HedgeBook {
    /// Take a hedge slot if fewer than `cap` hedges run (and, for a
    /// fixed-output derivation, fewer than `fod_max` of those).
    // `fetch_update` is deprecated for `try_update` on newer nightlies (the dev
    // shell's); stable 1.98 has no `try_update`.
    #[allow(deprecated)]
    pub fn try_slot(&self, cap: usize, fod: Option<usize>) -> Option<HedgeSlot> {
        if let Some(max) = fod {
            let ok = self
                .fod_active
                .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |n| {
                    (n < max).then_some(n + 1)
                })
                .is_ok();
            if !ok {
                return None;
            }
        }
        let ok = self
            .active
            .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |n| {
                (n < cap).then_some(n + 1)
            });
        match ok {
            Ok(n) => {
                self.peak.fetch_max(n + 1, Ordering::SeqCst);
                Some(HedgeSlot {
                    active: Arc::clone(&self.active),
                    fod: fod.map(|_| Arc::clone(&self.fod_active)),
                })
            }
            Err(_) => {
                if fod.is_some() {
                    self.fod_active.fetch_sub(1, Ordering::SeqCst);
                }
                None
            }
        }
    }

    /// Hedges running now.
    pub fn active(&self) -> usize {
        self.active.load(Ordering::SeqCst)
    }

    /// The most hedges that ever ran at once.
    pub fn peak(&self) -> usize {
        self.peak.load(Ordering::SeqCst)
    }

    /// Register a running build expected to take `expected` seconds.
    pub fn running(&self, started: Instant, expected: f64) -> RunningGuard {
        let mut st = self.state.lock();
        st.next += 1;
        let key = st.next;
        st.running.insert(key, (started, expected));
        RunningGuard {
            state: Arc::clone(&self.state),
            key,
        }
    }

    /// The longest expected remainder among registered running builds.
    pub fn top_remaining(&self, now: Instant) -> f64 {
        self.state
            .lock()
            .running
            .values()
            .map(|(t, e)| {
                let el = now.saturating_duration_since(*t).as_secs_f64();
                if el < *e { e - el } else { 0.0 }
            })
            .fold(0.0, f64::max)
    }

    pub fn stats(&self) -> HedgeStats {
        let mut s = self.state.lock().stats;
        s.extra_ms = self.extra_ms.load(Ordering::SeqCst);
        s
    }

    /// The most recent hedge events, oldest first.
    pub fn events(&self) -> Vec<HedgeEvent> {
        self.state.lock().events.iter().cloned().collect()
    }

    /// Record duplicate run time (a loser's, or both runs' overlap).
    pub fn add_extra(&self, d: Duration) {
        self.extra_ms.fetch_add(
            u64::try_from(d.as_millis()).unwrap_or(u64::MAX),
            Ordering::SeqCst,
        );
    }

    /// Log an event and count it.
    pub fn record(&self, ev: HedgeEvent) {
        tracing::info!(target: "ekabuild::hedge", "{ev:?}");
        let mut st = self.state.lock();
        match &ev {
            HedgeEvent::Started { .. } => st.stats.started += 1,
            HedgeEvent::Ended { end, .. } => match end {
                HedgeEnd::HedgeWon => st.stats.hedge_won += 1,
                HedgeEnd::PrimaryWon => st.stats.primary_won += 1,
                HedgeEnd::BothFinished { .. } => st.stats.both_finished += 1,
                HedgeEnd::Preempted => st.stats.preempted += 1,
                HedgeEnd::HedgeFailed => st.stats.hedge_failed += 1,
                HedgeEnd::PrimaryLost => st.stats.primary_lost += 1,
            },
            HedgeEvent::Mismatch { .. } => st.stats.mismatches += 1,
            HedgeEvent::Excluded { .. } => {}
        }
        if st.events.len() >= EVENTS_KEPT {
            st.events.pop_front();
        }
        st.events.push_back(ev);
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    fn cfg(mode: Speculative) -> HedgeConfig {
        HedgeConfig {
            mode,
            ..HedgeConfig::default()
        }
    }

    fn run(elapsed: f64, expected: f64) -> RunView {
        RunView {
            elapsed,
            expected: Some(expected),
            is_fod: false,
            needs_agreement: false,
            costs_reconnect: false,
        }
    }

    fn fleet(target: f64, top: f64) -> FleetView {
        FleetView {
            target,
            top_remaining: top,
        }
    }

    #[test]
    fn parses_the_setting() {
        assert_eq!("off".parse(), Ok(Speculative::Off));
        assert_eq!("stragglers".parse(), Ok(Speculative::Stragglers));
        assert_eq!(" critical-path".parse(), Ok(Speculative::CriticalPath));
        assert!("always".parse::<Speculative>().is_err());
    }

    #[test]
    fn off_never_hedges() {
        let c = cfg(Speculative::Off);
        assert_eq!(decide(&c, &run(1000.0, 10.0), &fleet(1.0, 0.0)), None);
        let mut v = run(0.0, 10.0);
        v.needs_agreement = true;
        assert_eq!(decide(&c, &v, &fleet(1.0, 0.0)), None);
        assert_eq!(c.cap(100), 0);
    }

    #[test]
    fn stragglers_after_twice_the_estimate_plus_slack() {
        let c = cfg(Speculative::Stragglers);
        // 10 s expected: a straggler from 50 s.
        assert_eq!(straggler_after(&c, 10.0), 50.0);
        assert_eq!(decide(&c, &run(49.0, 10.0), &fleet(10.0, 0.0)), None);
        // At 50 s it is expected to run 50 s more; a 10 s hedge is < 25.
        assert_eq!(
            decide(&c, &run(50.0, 10.0), &fleet(10.0, 0.0)),
            Some(HedgeWhy::Straggler)
        );
        // A hedge that would take 30 s is not worth it yet.
        assert_eq!(decide(&c, &run(50.0, 10.0), &fleet(30.0, 0.0)), None);
        assert_eq!(
            decide(&c, &run(70.0, 10.0), &fleet(30.0, 0.0)),
            Some(HedgeWhy::Straggler)
        );
        // Without an estimate there are no stragglers.
        let mut v = run(1000.0, 10.0);
        v.expected = None;
        assert_eq!(decide(&c, &v, &fleet(1.0, 0.0)), None);
        // An ssh-ng race must save more than the reconnect (10 s): 10 s
        // left, a 4 s hedge saves only 6.
        let quick = HedgeConfig {
            straggler_slack: Duration::ZERO,
            ..cfg(Speculative::Stragglers)
        };
        let mut v = run(10.0, 5.0);
        assert_eq!(
            decide(&quick, &v, &fleet(4.0, 0.0)),
            Some(HedgeWhy::Straggler)
        );
        v.costs_reconnect = true;
        assert_eq!(decide(&quick, &v, &fleet(4.0, 0.0)), None);
        // Fixed-output derivations are hedged as stragglers.
        let mut v = run(50.0, 10.0);
        v.is_fod = true;
        assert_eq!(decide(&c, &v, &fleet(10.0, 0.0)), Some(HedgeWhy::Straggler));
    }

    #[test]
    fn critical_path_head_only() {
        let c = cfg(Speculative::CriticalPath);
        // 100 s expected, 10 s in: 90 s left; the top remainder is 92 s.
        assert_eq!(
            decide(&c, &run(10.0, 100.0), &fleet(120.0, 92.0)),
            Some(HedgeWhy::CriticalPath)
        );
        // Not within 3% of the head.
        assert_eq!(decide(&c, &run(10.0, 100.0), &fleet(50.0, 200.0)), None);
        // The idle executor is too slow (> 1.5 × 90).
        assert_eq!(decide(&c, &run(10.0, 100.0), &fleet(140.0, 90.0)), None);
        // `stragglers` alone does not hedge the head.
        let s = cfg(Speculative::Stragglers);
        assert_eq!(decide(&s, &run(10.0, 100.0), &fleet(50.0, 90.0)), None);
        // FODs only as stragglers.
        let mut v = run(10.0, 100.0);
        v.is_fod = true;
        assert_eq!(decide(&c, &v, &fleet(50.0, 90.0)), None);
    }

    /// Concern 231: `speculative-critical-slowdown` sets how much slower
    /// than the head's remainder a critical-path hedge may be expected to
    /// be; 1.0 hedges only where the second run is expected to finish
    /// first, and the default stays 1.5.
    #[test]
    fn critical_path_slowdown_is_configurable() {
        let default = cfg(Speculative::CriticalPath);
        assert!((default.critical_slowdown - 1.5).abs() < 1e-9);
        // 90 s left; the idle candidate is expected in 120 s.
        assert_eq!(
            decide(&default, &run(10.0, 100.0), &fleet(120.0, 90.0)),
            Some(HedgeWhy::CriticalPath)
        );
        let strict = HedgeConfig {
            critical_slowdown: 1.0,
            ..default.clone()
        };
        assert_eq!(
            decide(&strict, &run(10.0, 100.0), &fleet(120.0, 90.0)),
            None
        );
        assert_eq!(
            decide(&strict, &run(10.0, 100.0), &fleet(80.0, 90.0)),
            Some(HedgeWhy::CriticalPath)
        );
        // Stragglers are not affected by it.
        assert_eq!(
            decide(&strict, &run(50.0, 10.0), &fleet(10.0, 0.0)),
            Some(HedgeWhy::Straggler)
        );
    }

    #[test]
    fn agreement_runs_start_at_once() {
        let c = cfg(Speculative::Stragglers);
        let mut v = run(0.0, 10.0);
        v.expected = None;
        v.needs_agreement = true;
        assert_eq!(
            decide(&c, &v, &fleet(f64::INFINITY, 0.0)),
            Some(HedgeWhy::Agreement)
        );
    }

    #[test]
    fn exclusions() {
        let none = std::collections::BTreeSet::new();
        assert!(excluded(BuildMode::Check, false, &none).is_some());
        assert!(excluded(BuildMode::Repair, false, &none).is_some());
        assert!(excluded(BuildMode::Normal, true, &none).is_some());
        let nh = std::collections::BTreeSet::from([NO_HEDGE.to_owned()]);
        assert!(excluded(BuildMode::Normal, false, &nh).is_some());
        assert!(excluded(BuildMode::Normal, false, &none).is_none());
    }

    #[test]
    fn the_cap_and_the_fod_budget() {
        let c = cfg(Speculative::Stragglers);
        assert_eq!(c.cap(4), 1);
        assert_eq!(c.cap(40), 4);
        let b = HedgeBook::default();
        let a = b.try_slot(2, None).unwrap();
        let f = b.try_slot(2, Some(1)).unwrap();
        assert!(b.try_slot(2, None).is_none());
        drop(a);
        assert!(b.try_slot(2, Some(1)).is_none(), "one FOD hedge at a time");
        let c2 = b.try_slot(2, None).unwrap();
        assert_eq!(b.active(), 2);
        drop((f, c2));
        assert_eq!(b.active(), 0);
        assert_eq!(b.peak(), 2);
    }

    #[tokio::test(start_paused = true)]
    async fn top_remaining_follows_running_builds() {
        let b = HedgeBook::default();
        let g1 = b.running(Instant::now(), 100.0);
        let _g2 = b.running(Instant::now(), 40.0);
        tokio::time::advance(Duration::from_secs(10)).await;
        assert!((b.top_remaining(Instant::now()) - 90.0).abs() < 1e-6);
        drop(g1);
        assert!((b.top_remaining(Instant::now()) - 30.0).abs() < 1e-6);
    }
}
