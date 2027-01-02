//! Automatic garbage collection: `min-free`, `max-free` and
//! `min-free-check-interval`, as upstream's `LocalStore::autoGC`
//! (`nix:src/libstore/gc.cc`).
//!
//! When upstream checks:
//! - **before a path is added** (`LocalStore::addToStore` and
//!   `addToStoreFromDump`, which substitution goes through), waiting for a
//!   running auto-GC to finish ([`auto_gc_sync`]: `prepare_add`, `add_dump`
//!   and the batches of `AddMultipleToStore`);
//! - **every 10 seconds while a build request runs** (`Worker::run`'s
//!   background coroutine), without waiting ([`auto_gc_async`] from
//!   `build_ops::run`).
//!
//! What a check does, exactly as upstream: nothing if a check ran less than
//! `min-free-check-interval` seconds ago; otherwise it reads the free space
//! of the real store dir (`statvfs`: `f_bavail * f_frsize`, or the number
//! in the file `_NIX_TEST_FREE_SPACE_FILE` names, upstream's test hook);
//! nothing if that is at least `min-free` or at least `max-free`, or above
//! 97% of what the last auto-GC left; otherwise it starts a GC of dead
//! paths with `maxFreed = max-free − free` (`running auto-GC to free %d
//! bytes`), one at a time. A failed run leaves the last "free after GC"
//! unchanged.
//!
//! With `gc-trash` the run's dead paths are unlinked before the run
//! counts as finished (unlike an explicit GC, which replies first), so the
//! free space measured after it and the adds waiting for it see the
//! freed bytes.
//!
//! Divergences: the daemon is one process, so the check state is
//! daemon-wide, not per client connection; the thresholds are the
//! session's settings (a trusted client may override them, as upstream's
//! per-connection process). The progress line reaches the client of a
//! build request; one started by an add goes to the daemon log, like the
//! GC's other progress lines (concern 76). In coexistence mode `guest` (the
//! C++ daemon collects garbage) nothing runs.

use std::path::{Path, PathBuf};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use ekabuild_config::DaemonSettings;
use ekabuild_wire::daemon as wire;
use ekabuild_wire::worker::GcAction;

use crate::state::{Daemon, lock};

/// Free bytes of the file system holding the real store dir.
pub(crate) type FreeSpace = Arc<dyn Fn(&Path) -> Result<u64, String> + Send + Sync>;

/// Upstream's source of free space: `_NIX_TEST_FREE_SPACE_FILE` (read at
/// every check; `std::stoll` of its contents) if set, else `statvfs`.
pub(crate) fn free_space_source() -> FreeSpace {
    match std::env::var_os("_NIX_TEST_FREE_SPACE_FILE") {
        Some(f) => {
            let f = PathBuf::from(f);
            Arc::new(move |_| {
                let s = std::fs::read_to_string(&f)
                    .map_err(|e| format!("reading '{}': {e}", f.display()))?;
                parse_stoll(&s).ok_or_else(|| format!("stoll: no conversion of '{}'", s.trim()))
            })
        }
        None => Arc::new(|p| {
            let st = rustix::fs::statvfs(p)
                .map_err(|e| format!("getting filesystem info about '{}': {e}", p.display()))?;
            Ok(st.f_bavail.saturating_mul(st.f_frsize))
        }),
    }
}

/// `std::stoll` as upstream uses it here: leading whitespace, an optional
/// sign, digits; the rest is ignored. Negative values wrap like the C++
/// `(uint64_t)` conversion.
fn parse_stoll(s: &str) -> Option<u64> {
    let t = s.trim_start();
    let (neg, rest) = match t.as_bytes().first() {
        Some(b'-') => (true, &t[1..]),
        Some(b'+') => (false, &t[1..]),
        _ => (false, t),
    };
    let digits: &str = &rest[..rest.bytes().take_while(u8::is_ascii_digit).count()];
    let n: i64 = digits.parse().ok()?;
    Some(if neg {
        n.wrapping_neg() as u64
    } else {
        n as u64
    })
}

/// The settings of one check.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Limits {
    pub(crate) min_free: u64,
    pub(crate) max_free: u64,
    pub(crate) check_interval: Duration,
}

impl Limits {
    pub(crate) fn of(s: &DaemonSettings) -> Self {
        Self {
            min_free: s.min_free,
            max_free: s.max_free,
            check_interval: Duration::from_secs(s.min_free_check_interval),
        }
    }
}

#[derive(Debug)]
struct State {
    running: bool,
    /// Finished runs, to wait for the one running.
    runs: u64,
    last_check: Option<Instant>,
    avail_after_gc: u64,
}

/// What a check decided.
enum Begin {
    /// A run is in progress (the number of runs finished before it).
    Busy(u64),
    /// Nothing to do.
    Skip,
    /// A run must start, freeing this many bytes.
    Start(u64),
}

/// The daemon-wide auto-GC state (upstream `LocalStore::State`'s
/// `gcRunning`, `lastGCCheck` and `availAfterGC`).
pub(crate) struct AutoGc {
    free: FreeSpace,
    state: Arc<(Mutex<State>, Condvar)>,
}

impl std::fmt::Debug for AutoGc {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AutoGc").finish_non_exhaustive()
    }
}

impl Default for AutoGc {
    fn default() -> Self {
        Self::new(free_space_source())
    }
}

impl AutoGc {
    pub(crate) fn new(free: FreeSpace) -> Self {
        Self {
            free,
            state: Arc::new((
                Mutex::new(State {
                    running: false,
                    runs: 0,
                    last_check: None,
                    avail_after_gc: u64::MAX,
                }),
                Condvar::new(),
            )),
        }
    }

    fn begin(&self, limits: Limits, store_dir: &Path) -> Begin {
        let mut st = lock(&self.state.0);
        if st.running {
            tracing::debug!("waiting for auto-GC to finish");
            return Begin::Busy(st.runs);
        }
        let now = Instant::now();
        if st
            .last_check
            .is_some_and(|t| now < t + limits.check_interval)
        {
            return Begin::Skip;
        }
        let avail = match (self.free)(store_dir) {
            Ok(a) => a,
            Err(e) => {
                tracing::warn!("{e}");
                return Begin::Skip;
            }
        };
        st.last_check = Some(now);
        if avail >= limits.min_free || avail >= limits.max_free {
            return Begin::Skip;
        }
        if avail as f64 > st.avail_after_gc as f64 * 0.97 {
            return Begin::Skip;
        }
        st.running = true;
        Begin::Start(limits.max_free - avail)
    }

    fn end(state: &(Mutex<State>, Condvar), free: &FreeSpace, store_dir: &Path, ok: bool) {
        // Upstream: `availAfterGC = getAvail()` only after a run that did
        // not throw.
        let after = if ok { free(store_dir).ok() } else { None };
        let mut st = lock(&state.0);
        st.running = false;
        st.last_check = Some(Instant::now());
        if let Some(a) = after {
            st.avail_after_gc = a;
        }
        st.runs += 1;
        state.1.notify_all();
    }

    fn wait(&self, runs: u64) {
        let mut st = lock(&self.state.0);
        while st.running && st.runs == runs {
            st = self.state.1.wait(st).unwrap_or_else(|e| e.into_inner());
        }
    }

    /// `autoGC(true)`: check, run the GC on this thread if needed (`run`
    /// gets `maxFreed` and says whether it succeeded), and wait for a run
    /// another thread started. Returns `maxFreed` of a run this call
    /// started. Blocking.
    pub(crate) fn check_sync(
        &self,
        limits: Limits,
        store_dir: &Path,
        run: impl FnOnce(u64) -> bool,
    ) -> Option<u64> {
        match self.begin(limits, store_dir) {
            Begin::Skip => None,
            Begin::Busy(runs) => {
                self.wait(runs);
                None
            }
            Begin::Start(max_freed) => {
                tracing::info!("running auto-GC to free {max_freed} bytes");
                let ok = run(max_freed);
                Self::end(&self.state, &self.free, store_dir, ok);
                Some(max_freed)
            }
        }
    }

    /// `autoGC(false)`: check, and start the GC on its own thread if
    /// needed, without waiting. Returns `maxFreed` of a run it started.
    pub(crate) fn check_async(
        &self,
        limits: Limits,
        store_dir: &Path,
        run: impl FnOnce(u64) -> bool + Send + 'static,
    ) -> Option<u64> {
        let Begin::Start(max_freed) = self.begin(limits, store_dir) else {
            return None;
        };
        tracing::info!("running auto-GC to free {max_freed} bytes");
        let state = Arc::clone(&self.state);
        let free = Arc::clone(&self.free);
        let dir = store_dir.to_path_buf();
        let spawned = std::thread::Builder::new()
            .name("auto-gc".into())
            .spawn(move || {
                let ok = run(max_freed);
                Self::end(&state, &free, &dir, ok);
            });
        if let Err(e) = spawned {
            tracing::warn!("cannot start the auto-GC: {e}");
            Self::end(&self.state, &self.free, store_dir, false);
            return None;
        }
        Some(max_freed)
    }
}

/// One auto-GC run: a GC of dead paths freeing at least `max_freed` bytes,
/// then (as any deleting GC) a background CAS compaction. Blocking.
fn collect(d: &Daemon, s: &DaemonSettings, max_freed: u64) -> bool {
    let opts = wire::GcOptions {
        action: GcAction::DeleteDead,
        paths: wire::GcPaths::WholeStore,
        ignore_liveness: false,
        max_freed,
    };
    let r = crate::gc::collect_garbage(d, s, opts, None);
    // The run is for free space: its trash (`gc-trash`) is unlinked before
    // the free space after it is measured and the waiting adds go on.
    if let Some(t) = &d.gc_trash {
        t.wait_idle();
    }
    match r {
        Ok((r, cas)) => {
            tracing::info!(
                "auto-GC deleted {} paths, freeing {} bytes",
                r.paths.len(),
                r.bytes_freed
            );
            if let (Some(c), Some(d)) = (cas, d.arc()) {
                crate::gc::schedule_compaction(&d, c);
            }
            true
        }
        Err(e) => {
            tracing::warn!("auto-GC: {}", e.msg);
            false
        }
    }
}

/// Whether this daemon collects garbage at all (not in `guest` mode) and
/// `min-free` is set.
fn enabled(d: &Daemon, s: &DaemonSettings) -> bool {
    s.min_free > 0 && d.gc_interop().is_some()
}

/// `autoGC(true)` with the daemon's settings, before a path is added.
/// Blocking.
pub(crate) fn auto_gc_sync(d: &Daemon) {
    let s = &d.settings;
    if !enabled(d, s) {
        return;
    }
    d.auto_gc
        .check_sync(Limits::of(s), &d.store_dir_path, |max| collect(d, s, max));
}

/// `autoGC(false)` with a session's settings, while its builds run.
/// Returns `maxFreed` of a run it started (for the client's progress
/// line). Blocking (a `statvfs`).
pub(crate) fn auto_gc_async(d: &Arc<Daemon>, s: &Arc<DaemonSettings>) -> Option<u64> {
    if !enabled(d, s) {
        return None;
    }
    let (daemon, settings) = (Arc::clone(d), Arc::clone(s));
    d.auto_gc
        .check_async(Limits::of(s), &d.store_dir_path, move |max| {
            collect(&daemon, &settings, max)
        })
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    fn fake(avail: &Arc<AtomicU64>) -> AutoGc {
        let a = Arc::clone(avail);
        AutoGc::new(Arc::new(move |_| Ok(a.load(Ordering::SeqCst))))
    }

    const LIMITS: Limits = Limits {
        min_free: 1024,
        max_free: 2048,
        check_interval: Duration::ZERO,
    };

    #[test]
    fn triggers_below_min_free_and_frees_up_to_max_free() {
        let avail = Arc::new(AtomicU64::new(1100));
        let gc = fake(&avail);
        let dir = Path::new("/nonexistent");
        // Enough free space: nothing.
        assert_eq!(gc.check_sync(LIMITS, dir, |_| panic!("no GC")), None);
        // Below min-free: a GC freeing max-free − free.
        avail.store(100, Ordering::SeqCst);
        let freed = AtomicU64::new(0);
        let r = gc.check_sync(LIMITS, dir, |max| {
            freed.store(max, Ordering::SeqCst);
            avail.store(1900, Ordering::SeqCst);
            true
        });
        assert_eq!(r, Some(1948));
        assert_eq!(freed.load(Ordering::SeqCst), 1948);
        // Not much below what the last GC left (97%): no new run.
        avail.store(1850, Ordering::SeqCst);
        assert_eq!(gc.check_sync(LIMITS, dir, |_| panic!("no GC")), None);
        // Well below it: again.
        avail.store(500, Ordering::SeqCst);
        assert_eq!(gc.check_sync(LIMITS, dir, |_| true), Some(1548));
        // `min-free = 0` (the default) never runs; nor at or above
        // max-free.
        let off = Limits {
            min_free: 0,
            ..LIMITS
        };
        avail.store(0, Ordering::SeqCst);
        assert_eq!(gc.check_sync(off, dir, |_| panic!("no GC")), None);
        let low_max = Limits {
            max_free: 400,
            ..LIMITS
        };
        avail.store(400, Ordering::SeqCst);
        assert_eq!(gc.check_sync(low_max, dir, |_| panic!("no GC")), None);
    }

    #[test]
    fn check_interval_and_failed_runs() {
        let avail = Arc::new(AtomicU64::new(100));
        let gc = fake(&avail);
        let dir = Path::new("/nonexistent");
        let slow = Limits {
            check_interval: Duration::from_secs(3600),
            ..LIMITS
        };
        // A failed run keeps "free after GC" unknown, so the next check
        // (once the interval allows) runs again.
        assert_eq!(gc.check_sync(LIMITS, dir, |_| false), Some(1948));
        assert_eq!(gc.check_sync(LIMITS, dir, |_| false), Some(1948));
        // Within the interval of the last check: nothing, however low.
        assert_eq!(gc.check_sync(slow, dir, |_| panic!("no GC")), None);
    }

    #[test]
    fn async_runs_once_and_sync_waits_for_it() {
        let avail = Arc::new(AtomicU64::new(100));
        let gc = Arc::new(fake(&avail));
        let dir = Path::new("/nonexistent");
        let (go_tx, go_rx) = std::sync::mpsc::channel::<()>();
        let a = Arc::clone(&avail);
        assert_eq!(
            gc.check_async(LIMITS, dir, move |_| {
                go_rx.recv().unwrap();
                a.store(2000, Ordering::SeqCst);
                true
            }),
            Some(1948)
        );
        // While it runs, an async check starts nothing.
        assert_eq!(gc.check_async(LIMITS, dir, |_| panic!("no GC")), None);
        // A sync check waits for it.
        let waiter = {
            let gc = Arc::clone(&gc);
            std::thread::spawn(move || gc.check_sync(LIMITS, dir, |_| panic!("no second GC")))
        };
        std::thread::sleep(Duration::from_millis(50));
        assert!(!waiter.is_finished());
        go_tx.send(()).unwrap();
        assert_eq!(waiter.join().unwrap(), None);
        assert_eq!(lock(&gc.state.0).avail_after_gc, 2000);
    }

    #[test]
    fn stoll() {
        assert_eq!(parse_stoll("1100\n"), Some(1100));
        assert_eq!(parse_stoll("  42abc"), Some(42));
        assert_eq!(parse_stoll("+7"), Some(7));
        assert_eq!(parse_stoll("-1"), Some(u64::MAX));
        assert_eq!(parse_stoll("x"), None);
    }
}
