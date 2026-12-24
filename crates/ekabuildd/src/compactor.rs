//! Background CAS compaction (`docs/concerns.md` #79).
//!
//! A deleting `CollectGarbage` replies with upstream's result as soon as
//! the path-level run is done; reclaiming CAS pack space
//! (`ekabuild_store::compact`, a full mark per run) happens afterwards on a
//! thread of its own. Requests coalesce: at most one run is in flight and
//! at most one more is queued, so a burst of `nix-store --delete` calls
//! costs at most two runs. The outcome goes to the daemon's log (tracing)
//! and to `<state>/cas/last-compaction`
//! (`ekabuild-store-check last-compaction`).
//!
//! At shutdown [`Compactor::close`] drops the queued run, asks the running
//! one to stop (it checks between steps; an interrupted run is as safe as
//! a crash, which compaction already survives) and waits a bounded time.

use std::sync::atomic::{AtomicBool, AtomicU64};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use crate::state::lock;

/// One compaction run; the flag asks it to stop early.
pub(crate) type Job = Box<dyn FnOnce(&Arc<AtomicBool>) + Send>;

/// What [`Compactor::request`] did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Requested {
    /// No run was in flight: one started.
    Started,
    /// A run is in flight: this one runs after it.
    Queued,
    /// A run is in flight and another queued: that one covers this one.
    Coalesced,
    /// The compactor is closed (shutting down), or no thread could be
    /// started.
    Refused,
}

#[derive(Default)]
struct State {
    running: bool,
    queued: Option<Job>,
    closed: bool,
}

/// Runs compaction jobs one at a time, off the request path.
#[derive(Default)]
pub(crate) struct Compactor {
    state: Mutex<State>,
    idle: Condvar,
    cancel: Arc<AtomicBool>,
    /// Estimated dead bytes (NAR sizes of deleted paths with CAS content)
    /// since the last run started; gates runs after `DeleteSpecific`.
    pub(crate) pending_dead: AtomicU64,
}

impl std::fmt::Debug for Compactor {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let st = lock(&self.state);
        f.debug_struct("Compactor")
            .field("running", &st.running)
            .field("queued", &st.queued.is_some())
            .field("closed", &st.closed)
            .finish_non_exhaustive()
    }
}

impl Compactor {
    /// Runs `job` now on a new thread, or after the run in flight. A job
    /// queued behind a run in flight absorbs later requests (they would do
    /// the same work).
    pub(crate) fn request(self: &Arc<Self>, job: Job) -> Requested {
        let mut st = lock(&self.state);
        if st.closed {
            return Requested::Refused;
        }
        if st.running {
            if st.queued.is_some() {
                return Requested::Coalesced;
            }
            st.queued = Some(job);
            return Requested::Queued;
        }
        st.running = true;
        drop(st);
        let this = Arc::clone(self);
        let spawned = std::thread::Builder::new()
            .name("cas-compact".into())
            .spawn(move || this.work(job));
        match spawned {
            Ok(_) => Requested::Started,
            Err(e) => {
                tracing::warn!("CAS compaction: cannot start a thread: {e}");
                self.finish(&mut lock(&self.state));
                Requested::Refused
            }
        }
    }

    fn finish(&self, st: &mut State) {
        st.running = false;
        self.idle.notify_all();
    }

    fn work(&self, mut job: Job) {
        loop {
            let cancel = Arc::clone(&self.cancel);
            if std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || job(&cancel))).is_err()
            {
                tracing::error!("CAS compaction panicked");
            }
            let mut st = lock(&self.state);
            match st.queued.take() {
                Some(next) if !st.closed => job = next,
                _ => {
                    self.finish(&mut st);
                    return;
                }
            }
        }
    }

    /// Whether a run is in flight.
    #[cfg(test)]
    pub(crate) fn is_running(&self) -> bool {
        lock(&self.state).running
    }

    /// Stops accepting runs and drops the queued one. With `cancel`, asks
    /// the run in flight to stop early. Waits up to `timeout` for it to
    /// end; returns whether it did.
    pub(crate) fn close(&self, cancel: bool, timeout: Duration) -> bool {
        let mut st = lock(&self.state);
        st.closed = true;
        st.queued = None;
        if cancel {
            self.cancel
                .store(true, std::sync::atomic::Ordering::Relaxed);
        }
        let deadline = Instant::now() + timeout;
        while st.running {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return false;
            }
            st = self
                .idle
                .wait_timeout(st, left)
                .unwrap_or_else(|e| e.into_inner())
                .0;
        }
        true
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::mpsc;

    /// A job that counts its runs and blocks until released (or
    /// cancelled).
    fn gated(runs: &Arc<AtomicUsize>, gate: &Arc<Mutex<mpsc::Receiver<()>>>) -> Job {
        let runs = Arc::clone(runs);
        let gate = Arc::clone(gate);
        Box::new(move |cancel: &Arc<AtomicBool>| {
            runs.fetch_add(1, Ordering::SeqCst);
            let rx = lock(&gate);
            while !cancel.load(Ordering::Relaxed) {
                if rx.recv_timeout(Duration::from_millis(10)).is_ok() {
                    return;
                }
            }
        })
    }

    #[test]
    fn requests_coalesce_to_one_running_and_one_queued() {
        let c = Arc::new(Compactor::default());
        let runs = Arc::new(AtomicUsize::new(0));
        let (tx, rx) = mpsc::channel();
        let gate = Arc::new(Mutex::new(rx));
        assert_eq!(c.request(gated(&runs, &gate)), Requested::Started);
        assert_eq!(c.request(gated(&runs, &gate)), Requested::Queued);
        for _ in 0..10 {
            assert_eq!(c.request(gated(&runs, &gate)), Requested::Coalesced);
        }
        // Release the running job, then the queued one.
        tx.send(()).unwrap();
        tx.send(()).unwrap();
        let t0 = Instant::now();
        while c.is_running() {
            assert!(t0.elapsed() < Duration::from_secs(10));
            std::thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(runs.load(Ordering::SeqCst), 2);
        // Idle again: the next request starts a run.
        tx.send(()).unwrap();
        assert_eq!(c.request(gated(&runs, &gate)), Requested::Started);
        assert!(c.close(false, Duration::from_secs(10)));
        assert_eq!(runs.load(Ordering::SeqCst), 3);
    }

    #[test]
    fn request_returns_while_the_run_is_in_flight() {
        let c = Arc::new(Compactor::default());
        let runs = Arc::new(AtomicUsize::new(0));
        let (tx, rx) = mpsc::channel();
        let gate = Arc::new(Mutex::new(rx));
        let t0 = Instant::now();
        assert_eq!(c.request(gated(&runs, &gate)), Requested::Started);
        assert!(t0.elapsed() < Duration::from_secs(1));
        assert!(c.is_running());
        tx.send(()).unwrap();
        assert!(c.close(false, Duration::from_secs(10)));
        assert!(!c.is_running());
    }

    #[test]
    fn close_cancels_the_run_and_drops_the_queued_one() {
        let c = Arc::new(Compactor::default());
        let runs = Arc::new(AtomicUsize::new(0));
        let (_tx, rx) = mpsc::channel();
        let gate = Arc::new(Mutex::new(rx));
        assert_eq!(c.request(gated(&runs, &gate)), Requested::Started);
        assert_eq!(c.request(gated(&runs, &gate)), Requested::Queued);
        let t0 = Instant::now();
        while runs.load(Ordering::SeqCst) == 0 {
            assert!(t0.elapsed() < Duration::from_secs(10));
            std::thread::sleep(Duration::from_millis(5));
        }
        // Never released: only the cancellation ends it.
        assert!(c.close(true, Duration::from_secs(10)));
        assert_eq!(runs.load(Ordering::SeqCst), 1);
        assert_eq!(c.request(gated(&runs, &gate)), Requested::Refused);
    }

    #[test]
    fn a_panicking_run_does_not_wedge_the_compactor() {
        let c = Arc::new(Compactor::default());
        assert_eq!(c.request(Box::new(|_| panic!("boom"))), Requested::Started);
        assert!(c.close(false, Duration::from_secs(10)));
    }
}
