//! Group commit for `syncfs(2)`.
//!
//! Every commit makes the trees it wrote durable with `syncfs` (staged
//! data before the publishing renames, the renames before the DB says the
//! paths are valid). `syncfs` flushes the whole filesystem and costs about
//! as much for one path as for a hundred, so concurrent commits (parallel
//! substitutions, builds finishing together) share calls: a caller waits
//! for the first `syncfs` of its filesystem that *starts* after it asked,
//! which covers every write it finished before asking. A call that was
//! already running when it asked does not count, as it may have missed
//! those writes.

use std::collections::HashMap;
use std::io;
use std::os::fd::BorrowedFd;
use std::sync::Arc;

use parking_lot::{Condvar, Mutex};

/// One filesystem's syncs.
#[derive(Debug, Default)]
struct Gate {
    state: Mutex<GateState>,
    done_cv: Condvar,
}

#[derive(Debug, Default)]
struct GateState {
    /// Syncs started so far (the current one, if running, is the last).
    started: u64,
    /// The latest sync that finished successfully.
    done: u64,
    running: bool,
}

impl Gate {
    /// Runs `f` (the sync) unless a sync started after this call finishes
    /// successfully first, in which case its result is shared.
    fn sync(&self, f: impl FnOnce() -> io::Result<()>) -> io::Result<()> {
        let mut st = self.state.lock();
        // The first sync to start from now on covers our writes.
        let need = st.started + 1;
        loop {
            if st.done >= need {
                return Ok(());
            }
            if !st.running {
                break;
            }
            self.done_cv.wait(&mut st);
        }
        st.running = true;
        st.started += 1;
        let mine = st.started;
        drop(st);
        let r = f();
        let mut st = self.state.lock();
        st.running = false;
        if r.is_ok() {
            st.done = st.done.max(mine);
        }
        self.done_cv.notify_all();
        r
    }
}

/// `syncfs` coalescing, per filesystem (`st_dev`).
#[derive(Debug, Default)]
pub(crate) struct SyncFs {
    gates: Mutex<HashMap<u64, Arc<Gate>>>,
    #[cfg(test)]
    calls: std::sync::atomic::AtomicU64,
}

impl SyncFs {
    /// `syncfs(fd)`, shared with concurrent callers on the same filesystem.
    pub(crate) fn sync(&self, fd: BorrowedFd<'_>) -> io::Result<()> {
        let dev = rustix::fs::fstat(fd)?.st_dev;
        let gate = Arc::clone(self.gates.lock().entry(dev).or_default());
        gate.sync(|| {
            #[cfg(test)]
            self.calls
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            rustix::fs::syncfs(fd).map_err(io::Error::from)
        })
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use std::os::fd::AsFd;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::Duration;

    #[test]
    fn sequential_calls_each_sync() {
        let dir = tempfile::tempdir().unwrap();
        let f = std::fs::File::open(dir.path()).unwrap();
        let s = SyncFs::default();
        for _ in 0..3 {
            s.sync(f.as_fd()).unwrap();
        }
        assert_eq!(s.calls.load(Ordering::Relaxed), 3);
    }

    #[test]
    fn concurrent_callers_share_and_wait_for_a_later_sync() {
        let gate = Arc::new(Gate::default());
        let runs = Arc::new(AtomicU64::new(0));
        // A slow sync is running; callers arriving meanwhile must not be
        // satisfied by it, but share the next one.
        let g = Arc::clone(&gate);
        let r = Arc::clone(&runs);
        let first = std::thread::spawn(move || {
            g.sync(|| {
                r.fetch_add(1, Ordering::SeqCst);
                std::thread::sleep(Duration::from_millis(200));
                Ok(())
            })
        });
        std::thread::sleep(Duration::from_millis(50));
        let seen_at_start: Vec<_> = (0..8)
            .map(|_| {
                let g = Arc::clone(&gate);
                let r = Arc::clone(&runs);
                std::thread::spawn(move || {
                    let before = r.load(Ordering::SeqCst);
                    g.sync(|| {
                        r.fetch_add(1, Ordering::SeqCst);
                        std::thread::sleep(Duration::from_millis(50));
                        Ok(())
                    })
                    .unwrap();
                    (before, r.load(Ordering::SeqCst))
                })
            })
            .collect();
        first.join().unwrap().unwrap();
        for h in seen_at_start {
            let (before, after) = h.join().unwrap();
            // At least one sync started after the caller asked.
            assert!(after > before);
        }
        // The eight late callers shared far fewer than eight syncs.
        let total = runs.load(Ordering::SeqCst);
        assert!((2..=5).contains(&total), "{total} syncs");
    }

    #[test]
    fn a_failed_sync_is_not_shared() {
        let gate = Gate::default();
        assert!(gate.sync(|| Err(io::Error::other("boom"))).is_err());
        let mut ran = false;
        gate.sync(|| {
            ran = true;
            Ok(())
        })
        .unwrap();
        assert!(ran);
    }
}
