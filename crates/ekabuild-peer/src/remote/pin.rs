//! Pins: temp roots on a remote while its inputs and outputs are held
//! there (`docs/m5-design.md` §4.3).
//!
//! One dedicated connection per machine holds the temp roots
//! (`AddTempRoots`, or `QueryValidPaths` with `lock` for
//! `nix-store --serve`); they last as long as the connection. Temp roots
//! cannot be removed one by one, so the live set is re-pinned on a fresh
//! connection every `remote-pin-rotate` and the old connection is closed:
//!
//! - inputs of running jobs are *held* (a [`PinGuard`] per run) and
//!   survive every rotation while held;
//! - outputs with demand are *pinned* ([`Pins::pin`]): a pin lasts until
//!   the rotation after the one following it, so the scheduler re-pins
//!   what it still wants at least once per rotation period; an output
//!   without demand is unpinned at the next rotation.
//!
//! With nothing live, the pin connection is closed at rotation.
//!
//! A single-session machine ([`PinMode::Shared`]) pins on its one pooled
//! connection: the roots then last as long as that connection, and
//! rotation only forgets demand.

use std::collections::{BTreeSet, HashMap};
use std::sync::{Arc, Weak};
use std::time::Duration;

use ekabuild_core::StorePath;
use ekabuild_sched::executor::{Lost, LostAt};
use tokio::time::Instant;

use super::pool::{Connector, Pool, RemoteConn};

struct PinConn {
    conn: Option<RemoteConn>,
    pinned: BTreeSet<StorePath>,
}

#[derive(Default)]
struct Live {
    /// Paths held by running jobs, with their counts.
    held: HashMap<StorePath, usize>,
    /// Pinned outputs and when they were last pinned.
    demand: HashMap<StorePath, Instant>,
}

/// Where pins live.
pub(crate) enum PinMode {
    /// A connection of their own, rotated.
    Dedicated(Connector<Lost>),
    /// The machine's only connection (single session).
    Shared(Pool<Lost>),
}

pub(crate) struct Pins {
    mode: PinMode,
    rotate_every: Duration,
    op_timeout: Duration,
    conn: tokio::sync::Mutex<PinConn>,
    live: parking_lot::Mutex<Live>,
    /// When the current generation started (the last rotation).
    generation: parking_lot::Mutex<Instant>,
}

/// Inputs held for one run; dropping it releases them (they stay pinned
/// until the next rotation).
pub(crate) struct PinGuard {
    pins: Weak<Pins>,
    paths: Vec<StorePath>,
}

impl Drop for PinGuard {
    fn drop(&mut self) {
        if let Some(p) = self.pins.upgrade() {
            let mut l = p.live.lock();
            for q in &self.paths {
                if let Some(n) = l.held.get_mut(q) {
                    *n -= 1;
                    if *n == 0 {
                        l.held.remove(q);
                    }
                }
            }
        }
    }
}

impl Pins {
    pub(crate) fn new(mode: PinMode, rotate_every: Duration, op_timeout: Duration) -> Arc<Self> {
        let pins = Arc::new(Self {
            mode,
            rotate_every,
            op_timeout,
            conn: tokio::sync::Mutex::new(PinConn {
                conn: None,
                pinned: BTreeSet::new(),
            }),
            live: parking_lot::Mutex::new(Live::default()),
            generation: parking_lot::Mutex::new(Instant::now()),
        });
        if let Ok(h) = tokio::runtime::Handle::try_current() {
            let weak = Arc::downgrade(&pins);
            let every = rotate_every.max(Duration::from_secs(1));
            h.spawn(async move {
                loop {
                    tokio::time::sleep(every).await;
                    let Some(p) = weak.upgrade() else {
                        return;
                    };
                    if p.generation.lock().elapsed() >= p.rotate_every
                        && let Err(l) = p.rotate().await
                    {
                        tracing::warn!("re-pinning: {l}");
                    }
                }
            });
        }
        pins
    }

    /// Hold `paths` for a run: pinned now, and kept across rotations until
    /// the guard is dropped.
    pub(crate) async fn hold(self: &Arc<Self>, paths: &[StorePath]) -> Result<PinGuard, Lost> {
        {
            let mut l = self.live.lock();
            for p in paths {
                *l.held.entry(p.clone()).or_insert(0) += 1;
            }
        }
        let guard = PinGuard {
            pins: Arc::downgrade(self),
            paths: paths.to_vec(),
        };
        self.ensure(paths).await?;
        Ok(guard)
    }

    /// Pin `paths` (outputs with demand) until the rotation after next.
    pub(crate) fn pin(self: &Arc<Self>, paths: &[StorePath]) {
        if paths.is_empty() {
            return;
        }
        {
            let now = Instant::now();
            let mut l = self.live.lock();
            for p in paths {
                l.demand.insert(p.clone(), now);
            }
        }
        let me = Arc::clone(self);
        let paths = paths.to_vec();
        if let Ok(h) = tokio::runtime::Handle::try_current() {
            h.spawn(async move {
                if let Err(l) = me.ensure(&paths).await {
                    tracing::warn!("pinning outputs: {l}");
                }
            });
        }
    }

    /// The live set: held paths and outputs pinned since `since`.
    fn live_set(&self, since: Instant) -> BTreeSet<StorePath> {
        let l = self.live.lock();
        l.held
            .keys()
            .cloned()
            .chain(
                l.demand
                    .iter()
                    .filter(|(_, at)| **at >= since)
                    .map(|(p, _)| p.clone()),
            )
            .collect()
    }

    /// Make sure `paths` are pinned on the current connection (opening
    /// one, with the whole live set, if needed).
    async fn ensure(&self, paths: &[StorePath]) -> Result<(), Lost> {
        let connect = match &self.mode {
            PinMode::Dedicated(c) => c,
            PinMode::Shared(pool) => return self.ensure_shared(pool, paths).await,
        };
        let mut st = self.conn.lock().await;
        let fresh = match &st.conn {
            Some(c) => c.is_broken(),
            None => true,
        };
        let want: BTreeSet<StorePath> = if fresh {
            st.conn = None;
            st.pinned.clear();
            let c = connect().await?;
            st.conn = Some(c);
            let since = *self.generation.lock();
            let mut all = self.live_set(since);
            all.extend(paths.iter().cloned());
            all
        } else {
            paths
                .iter()
                .filter(|p| !st.pinned.contains(*p))
                .cloned()
                .collect()
        };
        if want.is_empty() {
            return Ok(());
        }
        let Some(c) = st.conn.as_mut() else {
            return Ok(());
        };
        match tokio::time::timeout(self.op_timeout, c.add_temp_roots(&want)).await {
            Ok(Ok(())) => {
                st.pinned.extend(want);
                Ok(())
            }
            Ok(Err(e)) => {
                let tail = c.stderr();
                st.conn = None;
                Err(Lost::new(
                    LostAt::Connect,
                    super::with_stderr(format!("pinning paths: {e}"), &tail),
                ))
            }
            Err(_) => {
                st.conn = None;
                Err(Lost::new(LostAt::Connect, "pinning paths: timed out"))
            }
        }
    }

    /// [`Self::ensure`] on the shared connection.
    async fn ensure_shared(&self, pool: &Pool<Lost>, paths: &[StorePath]) -> Result<(), Lost> {
        let mut st = self.conn.lock().await;
        let want: BTreeSet<StorePath> = paths
            .iter()
            .filter(|p| !st.pinned.contains(*p))
            .cloned()
            .collect();
        if want.is_empty() {
            return Ok(());
        }
        let mut c = pool.get().await?;
        match tokio::time::timeout(self.op_timeout, c.add_temp_roots(&want)).await {
            Ok(Ok(())) => {
                c.release();
                st.pinned.extend(want);
                Ok(())
            }
            Ok(Err(e)) => Err(Lost::new(
                LostAt::Connect,
                super::with_stderr(format!("pinning paths: {e}"), &c.stderr()),
            )),
            Err(_) => Err(Lost::new(LostAt::Connect, "pinning paths: timed out")),
        }
    }

    /// Start a new generation: re-pin the live set on a fresh connection
    /// and close the old one.
    pub(crate) async fn rotate(&self) -> Result<(), Lost> {
        let prev = {
            let mut g = self.generation.lock();
            std::mem::replace(&mut *g, Instant::now())
        };
        // Outputs not pinned since the previous rotation lose their pin.
        self.live.lock().demand.retain(|_, at| *at >= prev);
        let live = self.live_set(prev);
        let connect = match &self.mode {
            PinMode::Dedicated(c) => c,
            PinMode::Shared(_) => {
                // The roots stay with the connection; only the bookkeeping
                // of what is wanted changes.
                let mut st = self.conn.lock().await;
                st.pinned.retain(|p| live.contains(p));
                return Ok(());
            }
        };
        if live.is_empty() {
            let mut st = self.conn.lock().await;
            st.conn = None;
            st.pinned.clear();
            return Ok(());
        }
        let mut c = connect().await?;
        match tokio::time::timeout(self.op_timeout, c.add_temp_roots(&live)).await {
            Ok(Ok(())) => {}
            Ok(Err(e)) => {
                return Err(Lost::new(
                    LostAt::Connect,
                    super::with_stderr(format!("re-pinning paths: {e}"), &c.stderr()),
                ));
            }
            Err(_) => return Err(Lost::new(LostAt::Connect, "re-pinning paths: timed out")),
        }
        let mut st = self.conn.lock().await;
        // Paths pinned on the old connection meanwhile are live too.
        let extra: BTreeSet<StorePath> = {
            let l = self.live.lock();
            st.pinned
                .iter()
                .filter(|p| {
                    !live.contains(*p) && (l.held.contains_key(*p) || l.demand.contains_key(*p))
                })
                .cloned()
                .collect()
        };
        if !extra.is_empty() {
            let _ = c.add_temp_roots(&extra).await;
        }
        let old = st.conn.replace(c);
        st.pinned = live;
        st.pinned.extend(extra);
        drop(st);
        drop(old);
        Ok(())
    }

    /// What is pinned now.
    pub(crate) async fn pinned(&self) -> BTreeSet<StorePath> {
        self.conn.lock().await.pinned.clone()
    }

    pub(crate) async fn child_pid(&self) -> Option<u32> {
        self.conn
            .lock()
            .await
            .conn
            .as_ref()
            .and_then(|c| c.link.pid())
    }
}
