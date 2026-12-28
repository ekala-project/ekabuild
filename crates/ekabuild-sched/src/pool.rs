//! The daemon-wide token pool (Decision 22, D4 (b)).
//!
//! Upstream gives every client request its own `max-jobs` semaphore
//! (`nix:src/libstore/build/worker.cc`, `Worker::buildSemaphore`), so N
//! clients run N × `max-jobs` builds. Here one pool per executor limits
//! concurrent builds across all clients: `slots` is `max-jobs`, `cpus` is
//! `build-cpus`.
//!
//! **Admission.** Waiters are served strictly in order of priority class
//! (evaluation-blocking first, then interactive, then batch) and then
//! FIFO. A waiter is promoted one class per `aging` interval waited, so
//! batch work is never starved. The head of the queue is admitted as soon
//! as a slot and one CPU token are free.
//!
//! **Cores.** At admission a build gets
//! `w = min(want, max(1, free_cpu / (1 + still_waiting)))` CPU tokens, which
//! become its `NIX_BUILD_CORES`; `want` is the request's effective `cores`
//! (0 = all of `build-cpus`). A lone build gets everything; under load the
//! free CPUs are shared. Admission needs only a free slot: when no CPU
//! token is free a build still gets one, so the pool may hand out up to
//! `slots - 1` tokens more than `cpus` rather than leave slots idle behind
//! a build that took every CPU (a jobserver, D4 (c), would let it give
//! them back).

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use parking_lot::Mutex;
use tokio::sync::{oneshot, watch};
use tokio::time::Instant;

/// Ticket numbers are global, so that a ticket keeps its FIFO position in
/// whichever executor's pool placement sends it to (`docs/m5-design.md`
/// §3.3: one ready-queue order).
static NEXT_SEQ: AtomicU64 = AtomicU64::new(0);

/// The admission order: priority class after aging, then rank, then FIFO.
/// Shared by every pool and by placement's ready queue
/// ([`crate::place::ReadyQueue`]), so the order is defined once.
pub(crate) fn order_key(
    class: Priority,
    since: Instant,
    rank: &[u64],
    seq: u64,
    now: Instant,
    aging: Duration,
) -> (u8, &[u64], u64) {
    let waited = now.saturating_duration_since(since).as_secs() / aging.as_secs().max(1);
    (class.promoted(waited), rank, seq)
}

/// Admission priority class. Lower is served first.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Priority {
    /// A build an evaluation is blocked on (import-from-derivation).
    Evaluation = 0,
    /// A build a user is waiting for.
    #[default]
    Interactive = 1,
    /// Background work.
    Batch = 2,
}

impl Priority {
    fn promoted(self, steps: u64) -> u8 {
        (self as u8).saturating_sub(u8::try_from(steps).unwrap_or(u8::MAX))
    }
}

/// Default aging interval: a waiter moves up one class per minute.
pub const DEFAULT_AGING: Duration = Duration::from_secs(60);

#[derive(Debug)]
struct Waiter {
    seq: u64,
    class: Priority,
    since: Instant,
    cores: u32,
    tx: oneshot::Sender<Grant>,
}

#[derive(Debug)]
struct PoolState {
    slots: u32,
    cpus: u32,
    used_slots: u32,
    used_cpus: u32,
    queue: Vec<Waiter>,
    aging: Duration,
    /// Admission order within a class, by ticket (`set_rank`).
    ranks: std::collections::HashMap<u64, Vec<u64>>,
    settle: Duration,
    /// Told when a slot is released or the limits change (placement ticks).
    listeners: Vec<Arc<watch::Sender<u64>>>,
}

impl PoolState {
    fn notify(&self) {
        for l in &self.listeners {
            l.send_modify(|n| *n = n.wrapping_add(1));
        }
    }
}

/// A pool of build slots and CPU tokens. Cloning shares the pool.
#[derive(Debug, Clone)]
pub struct TokenPool {
    state: Arc<Mutex<PoolState>>,
}

/// A place in the admission queue. Taken once per build and reused when
/// the build re-queues (a lost remote run, a priority change), so it keeps
/// its FIFO position and its age.
#[derive(Debug, Clone, Copy)]
pub struct Ticket {
    seq: u64,
    since: Instant,
}

impl Ticket {
    /// A new place at the back of every pool's queue.
    pub fn new() -> Self {
        Self {
            seq: NEXT_SEQ.fetch_add(1, Ordering::Relaxed) + 1,
            since: Instant::now(),
        }
    }

    pub(crate) fn seq(&self) -> u64 {
        self.seq
    }

    pub(crate) fn since(&self) -> Instant {
        self.since
    }
}

impl Default for Ticket {
    fn default() -> Self {
        Self::new()
    }
}

/// An admitted build: one slot and [`Grant::cores`] CPU tokens. Dropping
/// it returns them, unless the scheduler [latched](Grant::latched) it:
/// then a drop parks the slot until the [`SlotLatch`] goes too, while
/// [`Grant::release`] frees it at once (concern 245, Decision 38).
#[derive(Debug)]
pub struct Grant {
    pool: Arc<Mutex<PoolState>>,
    cores: u32,
    live: bool,
    latch: Option<Arc<Mutex<LatchState>>>,
}

/// The scheduler's side of a [latched](Grant::latched) grant. While it is
/// alive, dropping the [`Grant`] only parks the slot; dropping the latch
/// frees a parked slot (and makes later drops of the grant free it at
/// once). The scheduler keeps it until a failed build's outcome has
/// reached the goals waiting for it, as upstream releases its slot only
/// after posting the notifications (`nix:src/libstore/build/goal.cc:88-96`).
#[derive(Debug)]
pub struct SlotLatch(Arc<Mutex<LatchState>>);

#[derive(Debug, Default)]
struct LatchState {
    /// The latch was dropped: grants release at once.
    open: bool,
    parked: Option<Grant>,
}

impl Drop for SlotLatch {
    fn drop(&mut self) {
        let parked = {
            let mut st = self.0.lock();
            st.open = true;
            st.parked.take()
        };
        drop(parked);
    }
}

impl Grant {
    fn new(pool: &Arc<Mutex<PoolState>>, cores: u32) -> Self {
        Self {
            pool: Arc::clone(pool),
            cores,
            live: true,
            latch: None,
        }
    }

    /// CPU tokens held, the build's `NIX_BUILD_CORES`.
    pub fn cores(&self) -> u32 {
        self.cores
    }

    /// Tie the release of this grant to a [`SlotLatch`]: until the latch
    /// is dropped, dropping the grant (or the executor's run future that
    /// owns it) parks the slot instead of freeing it.
    pub fn latched(mut self) -> (Grant, SlotLatch) {
        let st = Arc::new(Mutex::new(LatchState::default()));
        self.latch = Some(Arc::clone(&st));
        (self, SlotLatch(st))
    }

    /// Free the slot and CPU tokens now, whether or not the grant is
    /// latched: the local executor calls this once the outputs are
    /// registered, before the post-build hook (Decision 38).
    pub fn release(mut self) {
        self.latch = None;
    }
}

impl Drop for Grant {
    fn drop(&mut self) {
        if !self.live {
            return;
        }
        if let Some(latch) = self.latch.take() {
            let mut st = latch.lock();
            if !st.open {
                st.parked = Some(Grant::new(&self.pool, self.cores));
                self.live = false;
                return;
            }
        }
        self.live = false;
        let pool = Arc::clone(&self.pool);
        let mut st = pool.lock();
        st.used_slots -= 1;
        st.used_cpus -= self.cores;
        dispatch(&pool, &mut st);
        st.notify();
    }
}

/// Serve the queue while a slot and a CPU token are free.
fn dispatch(pool: &Arc<Mutex<PoolState>>, st: &mut PoolState) {
    while st.used_slots < st.slots && !st.queue.is_empty() {
        let now = Instant::now();
        let Some(best) = st
            .queue
            .iter()
            .enumerate()
            .min_by_key(|(_, w)| {
                let rank = st.ranks.get(&w.seq).map_or(&[u64::MAX][..], Vec::as_slice);
                order_key(w.class, w.since, rank, w.seq, now, st.aging)
            })
            .map(|(i, _)| i)
        else {
            return;
        };
        let w = st.queue.remove(best);
        st.ranks.remove(&w.seq);
        let free = st.cpus.saturating_sub(st.used_cpus);
        let waiting = u32::try_from(st.queue.len()).unwrap_or(u32::MAX);
        let want = if w.cores == 0 { st.cpus } else { w.cores };
        let share = (free / waiting.saturating_add(1)).max(1);
        let cores = want.min(share).max(1);
        st.used_slots += 1;
        st.used_cpus += cores;
        let grant = Grant::new(pool, cores);
        if let Err(mut g) = w.tx.send(grant) {
            // The waiter went away; undo without re-entering the lock.
            g.live = false;
            st.used_slots -= 1;
            st.used_cpus -= cores;
        }
    }
}

/// Removes a waiter that gave up (its acquire future was dropped).
struct WaitGuard<'a> {
    pool: &'a TokenPool,
    seq: u64,
}

impl Drop for WaitGuard<'_> {
    fn drop(&mut self) {
        let mut st = self.pool.state.lock();
        st.queue.retain(|w| w.seq != self.seq);
        st.ranks.remove(&self.seq);
    }
}

impl TokenPool {
    /// A pool of `slots` concurrent builds sharing `cpus` CPU tokens.
    /// `cpus` is raised to `slots` if lower, so every slot can be used.
    pub fn new(slots: u32, cpus: u32) -> Self {
        Self {
            state: Arc::new(Mutex::new(PoolState {
                slots,
                cpus: cpus.max(slots),
                used_slots: 0,
                used_cpus: 0,
                queue: Vec::new(),
                aging: DEFAULT_AGING,
                ranks: std::collections::HashMap::new(),
                settle: Duration::ZERO,
                listeners: Vec::new(),
            })),
        }
    }

    /// Set the aging interval (see the module docs).
    pub fn with_aging(self, aging: Duration) -> Self {
        self.state.lock().aging = aging;
        self
    }

    /// Wait this long before admitting a build into a free slot, so that
    /// builds that become ready together are admitted in rank order rather
    /// than in the order their tasks happened to run (default: none).
    pub fn with_settle(self, settle: Duration) -> Self {
        self.state.lock().settle = settle;
        self
    }

    /// Order `ticket` by `rank` (lexicographic, lower first) within its
    /// priority class, before tickets without a rank. Forgotten at
    /// admission.
    pub fn set_rank(&self, ticket: Ticket, rank: Vec<u64>) {
        self.state.lock().ranks.insert(ticket.seq, rank);
    }

    /// Bump `tick` whenever a slot is released or the limits change.
    pub fn add_listener(&self, tick: Arc<watch::Sender<u64>>) {
        self.state.lock().listeners.push(tick);
    }

    /// Change the limits (a settings reload). Running builds keep their
    /// grants; admission follows the new limits.
    pub fn set_limits(&self, slots: u32, cpus: u32) {
        let mut st = self.state.lock();
        st.slots = slots;
        st.cpus = cpus.max(slots);
        dispatch(&self.state, &mut st);
        st.notify();
    }

    /// `(slots, cpus)`.
    pub fn limits(&self) -> (u32, u32) {
        let st = self.state.lock();
        (st.slots, st.cpus)
    }

    /// `(slots, cpus)` currently granted.
    pub fn in_use(&self) -> (u32, u32) {
        let st = self.state.lock();
        (st.used_slots, st.used_cpus)
    }

    /// Builds waiting for admission.
    pub fn waiting(&self) -> usize {
        self.state.lock().queue.len()
    }

    /// A new place at the back of the queue (of every pool: ticket
    /// numbers are global).
    pub fn ticket(&self) -> Ticket {
        Ticket::new()
    }

    /// Whether `ticket` is waiting in this pool.
    pub fn is_waiting(&self, ticket: Ticket) -> bool {
        self.state.lock().queue.iter().any(|w| w.seq == ticket.seq)
    }

    /// Why a build would not be admitted right now (`actBuildWaiting`
    /// text), or `None` if it would be.
    pub fn wait_reason(&self) -> Option<&'static str> {
        let st = self.state.lock();
        if st.used_slots >= st.slots {
            Some("waiting for a free build slot")
        } else if !st.queue.is_empty() {
            Some("waiting for earlier builds to be admitted")
        } else {
            None
        }
    }

    /// Admit at once, even beyond the limits: a build that a running build
    /// waits for (recursive Nix), which would otherwise deadlock when that
    /// build holds the last slot. It takes the CPU tokens that are free
    /// (at least one, at most `cores`; 0 = all).
    pub fn acquire_nested(&self, cores: u32) -> Grant {
        let mut st = self.state.lock();
        let free = st.cpus.saturating_sub(st.used_cpus);
        let want = if cores == 0 { st.cpus } else { cores };
        let cores = want.min(free).max(1);
        st.used_slots += 1;
        st.used_cpus += cores;
        Grant::new(&self.state, cores)
    }

    /// Admit at once if a slot is free and nobody waits, else `None`: a
    /// speculative run (`docs/m7-design.md` §6) uses only spare capacity
    /// and never overtakes a waiting build. CPU tokens as for a lone
    /// waiter (at least one, at most `cores`; 0 = all that are free).
    pub fn try_acquire(&self, cores: u32) -> Option<Grant> {
        let mut st = self.state.lock();
        if st.used_slots >= st.slots || !st.queue.is_empty() {
            return None;
        }
        let free = st.cpus.saturating_sub(st.used_cpus);
        let want = if cores == 0 { st.cpus } else { cores };
        let cores = want.min(free).max(1);
        st.used_slots += 1;
        st.used_cpus += cores;
        Some(Grant::new(&self.state, cores))
    }

    /// Wait for admission. `cores` is the build's effective `cores`
    /// setting (0 = all). Cancel-safe: dropping the future leaves the queue.
    pub async fn acquire(&self, ticket: Ticket, class: Priority, cores: u32) -> Grant {
        let (rx, settle) = {
            let mut st = self.state.lock();
            let (tx, rx) = oneshot::channel();
            st.queue.push(Waiter {
                seq: ticket.seq,
                class,
                since: ticket.since,
                cores,
                tx,
            });
            let settle = st.settle;
            if settle.is_zero() {
                dispatch(&self.state, &mut st);
            }
            (rx, settle)
        };
        let _guard = WaitGuard {
            pool: self,
            seq: ticket.seq,
        };
        let mut rx = rx;
        if !settle.is_zero() {
            tokio::select! {
                g = &mut rx => if let Ok(g) = g { return g },
                () = tokio::time::sleep(settle) => {
                    let mut st = self.state.lock();
                    dispatch(&self.state, &mut st);
                }
            }
        }
        match (&mut rx).await {
            Ok(g) => g,
            // Only reachable if the waiter was removed without a grant,
            // which nothing does while this future is alive.
            Err(_) => futures::future::pending().await,
        }
    }
}
