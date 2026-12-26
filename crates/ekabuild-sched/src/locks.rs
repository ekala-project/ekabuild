//! In-memory output locks (`docs/m3-design.md` §3.1, "Locks").
//!
//! Upstream locks `<output path>.lock` files (or `<drv>.<output>.lock`
//! for outputs without a known path) and polls every
//! `build-poll-interval` (`derivation-building-goal.cc:620-666`). Here the
//! locks live in memory and waiters wake as soon as the holder releases.
//! Two build nodes contend only when they produce the same path: the same
//! derivation in different modes, or two fixed-output derivations with the
//! same output.

use std::collections::HashMap;
use std::sync::Arc;

use ekabuild_core::StorePath;
use parking_lot::Mutex;
use tokio::sync::{Mutex as AsyncMutex, OwnedMutexGuard};

/// What is locked.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub(crate) enum LockKey {
    Path(StorePath),
    /// An output without a known path: `(drv, output)`.
    Output(StorePath, String),
}

#[derive(Debug, Default)]
pub(crate) struct OutputLocks {
    map: Mutex<HashMap<LockKey, Arc<AsyncMutex<()>>>>,
}

type HeldLock = (LockKey, Arc<AsyncMutex<()>>, Option<OwnedMutexGuard<()>>);

/// Held locks, released on drop.
#[derive(Debug)]
pub(crate) struct Held<'a> {
    locks: &'a OutputLocks,
    held: Vec<HeldLock>,
}

impl Drop for Held<'_> {
    fn drop(&mut self) {
        for (_, _, g) in &mut self.held {
            drop(g.take());
        }
        let mut map = self.locks.map.lock();
        for (key, m, _) in self.held.drain(..) {
            // Ours plus the map's: nobody else is waiting.
            if Arc::strong_count(&m) == 2 {
                map.remove(&key);
            }
        }
    }
}

impl OutputLocks {
    fn get(&self, key: &LockKey) -> Arc<AsyncMutex<()>> {
        Arc::clone(self.map.lock().entry(key.clone()).or_default())
    }

    /// Take all `keys`, in sorted order (so two builders of overlapping
    /// sets cannot deadlock). `on_wait` is called once if any lock is
    /// busy.
    pub(crate) async fn lock(&self, mut keys: Vec<LockKey>, on_wait: impl FnOnce()) -> Held<'_> {
        keys.sort();
        keys.dedup();
        let mut held = Held {
            locks: self,
            held: Vec::with_capacity(keys.len()),
        };
        let mut on_wait = Some(on_wait);
        for key in keys {
            let m = self.get(&key);
            let guard = match Arc::clone(&m).try_lock_owned() {
                Ok(g) => g,
                Err(_) => {
                    if let Some(f) = on_wait.take() {
                        f();
                    }
                    Arc::clone(&m).lock_owned().await
                }
            };
            held.held.push((key, m, Some(guard)));
        }
        held
    }

    /// Take the lock on `path` if it is free, without waiting.
    fn try_lock_path(self: &Arc<Self>, path: &StorePath) -> Option<PathLockGuard> {
        let key = LockKey::Path(path.clone());
        let m = self.get(&key);
        match Arc::clone(&m).try_lock_owned() {
            Ok(g) => Some(PathLockGuard {
                locks: Arc::clone(self),
                key,
                m,
                guard: Some(g),
            }),
            Err(_) => {
                self.release_entry(&key, &m);
                None
            }
        }
    }

    /// Take the lock on `path`, blocking the thread until it is free.
    /// Call from a blocking context (not on a runtime worker).
    fn lock_path_blocking(self: &Arc<Self>, path: &StorePath) -> PathLockGuard {
        let key = LockKey::Path(path.clone());
        let m = self.get(&key);
        let guard = Arc::clone(&m).blocking_lock_owned();
        PathLockGuard {
            locks: Arc::clone(self),
            key,
            m,
            guard: Some(guard),
        }
    }

    /// Drops `key`'s map entry if `m` (ours) and the map's are the last
    /// references.
    fn release_entry(&self, key: &LockKey, m: &Arc<AsyncMutex<()>>) {
        let mut map = self.map.lock();
        if Arc::strong_count(m) == 2 {
            map.remove(key);
        }
    }
}

/// The scheduler's output locks as seen by executors: a build that finds
/// its output at a path other than the one it locked (a fixed-output
/// derivation with the wrong hash) try-locks that path before moving the
/// output there (`nix:src/libstore/build/derivation-builder-impl.cc`,
/// "Lock final output path, if not already locked"; NixOS/nix#15846).
#[derive(Debug, Clone)]
pub struct PathLocks(Arc<OutputLocks>);

impl PathLocks {
    /// Locks of a scheduler-less executor (tests): nothing else holds them.
    pub fn standalone() -> Self {
        Self(Arc::default())
    }

    pub(crate) fn new(locks: Arc<OutputLocks>) -> Self {
        Self(locks)
    }

    /// Take the lock on `path` if no build holds it; `None` if one does.
    pub fn try_lock(&self, path: &StorePath) -> Option<PathLockGuard> {
        self.0.try_lock_path(path)
    }

    /// Take the lock on `path`, waiting while a build holds it: the final
    /// path of a floating content-addressed output, which the scheduler
    /// could not lock before the build (its path was not known). Upstream
    /// locks it the same way, waiting (`derivation-builder-impl.cc`, "Lock
    /// final output path, if not already locked"). Blocks the thread: call
    /// from a blocking context (registration runs in `spawn_blocking`).
    pub fn lock_blocking(&self, path: &StorePath) -> PathLockGuard {
        self.0.lock_path_blocking(path)
    }
}

/// A lock taken with [`PathLocks::try_lock`], released on drop.
#[derive(Debug)]
pub struct PathLockGuard {
    locks: Arc<OutputLocks>,
    key: LockKey,
    m: Arc<AsyncMutex<()>>,
    guard: Option<OwnedMutexGuard<()>>,
}

impl Drop for PathLockGuard {
    fn drop(&mut self) {
        drop(self.guard.take());
        self.locks.release_entry(&self.key, &self.m);
    }
}
