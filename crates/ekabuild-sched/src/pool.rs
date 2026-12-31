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
//!
//! **Request shares (Decision 40 (c), concern 86).** A waiter may carry
//! [`Share`]s: one per client request interested in the build, with that
//! request's `max-jobs` N as both its cap and its weight (a request without
//! a client value uses the global `max-jobs`). Every admitted build is
//! *attributed* to exactly one of its shares, and a share never has more
//! than `min(N, slots)` builds attributed at once, so a `-j1` request runs
//! its local builds one at a time (as upstream's per-`Worker` semaphore,
//! `nix:src/libstore/build/worker.cc`), while the pool's own `slots` and
//! CPU tokens stay the only global bound. A waiter whose every share is at
//! its cap is skipped; a waiter without shares is not limited per request.
//!
//! The attribution rule, deterministic and stateless: among the waiter's
//! shares below their cap, the one with the smallest normalised usage
//! `used / weight` (ties: the larger weight, then the smaller account id,
//! which is the older request). A build two requests share is thus
//! charged to the one with more room, and stays charged to it until the
//! grant is released, even if that request goes away first.
//!
//! The admission order becomes: priority class after aging, then the
//! normalised usage of the share the build would be charged to (lowest
//! first, so free slots go to waiting requests in proportion to their N:
//! weighted fair share), then rank, then FIFO. With one request, or
//! without shares, this is the order above.
//!
//! **Memory admission (Decision 42 (e), off by default).** With a
//! [`MemoryGate`] set, a waiter may carry an estimate of its build's peak
//! memory (from the build history, `memory.peak` of past runs). It is
//! admitted only while that estimate fits in
//! `available - headroom - reserved`, where `available` is the probe's
//! free memory (`MemAvailable`), `headroom` the gate's
//! (`build-memory-headroom`), and `reserved` the part of the running
//! builds' estimates they do not use yet: their sum minus what the builds
//! use now (the builds' cgroup `memory.current`), or the whole sum when
//! that is unknown. A waiter that does not fit is passed over, and the
//! next one in admission order may take the slot. A waiter without an
//! estimate is admitted as without a gate, and a build is always admitted
//! when nothing else runs in the pool, however large its estimate, so a
//! build too big for the machine still runs (alone) and nothing
//! deadlocks. A waiter passed over for memory for one aging interval
//! stops the waiters with estimates behind it from overtaking it, so
//! memory drains for it. Memory is not a pool event, so waiters with an
//! estimate re-check every [`MemoryGate::recheck`].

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
    /// The protocol has no flag for it: ekabuildd assigns it by a
    /// conservative heuristic (Decision 42 (d), `request_priority` in
    /// `ekabuildd/src/build_ops.rs`). It comes before the fair share
    /// between requests, and aging bounds how long it can hold back the
    /// other classes (module docs).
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

/// What memory admission reads (module docs, Decision 42 (e)). ekabuildd
/// implements it over `/proc/meminfo` and the builds' cgroup; it is called
/// with the pool locked, only while a waiter with an estimate is
/// considered, so it must be cheap (a few small reads).
pub trait MemoryProbe: Send + Sync + std::fmt::Debug + 'static {
    /// Memory free for new work now, in bytes (`MemAvailable`); `None`
    /// when unknown, which admits as without a gate.
    fn available(&self) -> Option<u64>;
    /// What the running builds use now, in bytes (the builds root's
    /// `memory.current`); `None` when unknown.
    fn builds_using(&self) -> Option<u64>;
}

/// Memory admission for a pool (module docs).
#[derive(Debug, Clone)]
pub struct MemoryGate {
    pub probe: Arc<dyn MemoryProbe>,
    /// Bytes kept free: a build is admitted only if its estimate fits
    /// below `available - headroom - reserved`.
    pub headroom: u64,
    /// How often a waiter with an estimate re-checks while it waits.
    pub recheck: Duration,
}

/// Default [`MemoryGate::recheck`].
pub const DEFAULT_MEMORY_RECHECK: Duration = Duration::from_secs(1);

/// A client request's share of a pool (module docs, Decision 40 (c)).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Share {
    /// Identifies the request (the scheduler's request id).
    pub account: u64,
    /// The request's `max-jobs` N: at most this many builds attributed to
    /// it at once (further capped by the pool's slots), and its weight
    /// when slots are contended. 0 never admits.
    pub jobs: u32,
}

/// `used / weight`, compared as a fraction (weight ≥ 1).
#[derive(Debug, Clone, Copy)]
struct Norm {
    used: u32,
    weight: u32,
}

impl Norm {
    fn cmp(self, o: Norm) -> std::cmp::Ordering {
        (u64::from(self.used) * u64::from(o.weight))
            .cmp(&(u64::from(o.used) * u64::from(self.weight)))
            // Ties: the larger weight first.
            .then(o.weight.cmp(&self.weight))
    }
}

#[derive(Debug)]
struct Waiter {
    seq: u64,
    class: Priority,
    since: Instant,
    cores: u32,
    /// Sorted by account; empty = not limited per request.
    shares: Vec<Share>,
    /// Estimated peak memory, bytes (memory admission).
    mem: Option<u64>,
    /// When memory admission first passed this waiter over.
    mem_blocked: Option<Instant>,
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
    /// Builds attributed to each request share (only non-zero entries).
    accounts: std::collections::HashMap<u64, u32>,
    /// Memory admission, if on.
    memory: Option<MemoryGate>,
    /// Estimated peak memory of the running builds that had one, by grant.
    reserved: std::collections::HashMap<u64, u64>,
    next_grant: u64,
}

impl PoolState {
    /// The share a build of `shares` would be charged to now, with its
    /// normalised usage: `None` if every share is at its cap. A waiter
    /// without shares is charged to nobody (`Some(None)`).
    fn charge(&self, shares: &[Share]) -> Option<(Option<u64>, Norm)> {
        if shares.is_empty() {
            return Some((
                None,
                Norm {
                    used: 0,
                    weight: u32::MAX,
                },
            ));
        }
        let mut best: Option<(u64, Norm)> = None;
        for sh in shares {
            let cap = sh.jobs.min(self.slots);
            let used = self.accounts.get(&sh.account).copied().unwrap_or(0);
            if used >= cap {
                continue;
            }
            let n = Norm { used, weight: cap };
            let better = match &best {
                None => true,
                Some((a, b)) => n.cmp(*b).then(sh.account.cmp(a)).is_lt(),
            };
            if better {
                best = Some((sh.account, n));
            }
        }
        best.map(|(a, n)| (Some(a), n))
    }

    fn charge_account(&mut self, account: Option<u64>) {
        if let Some(a) = account {
            *self.accounts.entry(a).or_insert(0) += 1;
        }
    }

    fn uncharge_account(&mut self, account: Option<u64>) {
        if let Some(a) = account
            && let std::collections::hash_map::Entry::Occupied(mut e) = self.accounts.entry(a)
        {
            *e.get_mut() = e.get().saturating_sub(1);
            if *e.get() == 0 {
                e.remove();
            }
        }
    }

    fn notify(&self) {
        for l in &self.listeners {
            l.send_modify(|n| *n = n.wrapping_add(1));
        }
    }

    /// The part of the running builds' estimates they do not use yet,
    /// given what they use now (module docs).
    fn mem_reserved(&self, using: Option<u64>) -> u64 {
        let sum: u64 = self.reserved.values().fold(0, |a, b| a.saturating_add(*b));
        sum.saturating_sub(using.unwrap_or(0))
    }

    fn release_mem(&mut self, id: Option<u64>) {
        if let Some(id) = id {
            self.reserved.remove(&id);
        }
    }
}

/// What the probe said, read at most once per dispatch.
#[derive(Default)]
struct MemView(Option<(Option<u64>, Option<u64>)>);

impl MemView {
    /// Whether a build estimated at `est` bytes fits now.
    fn fits(&mut self, st: &PoolState, gate: &MemoryGate, est: u64) -> bool {
        let (available, using) = *self
            .0
            .get_or_insert_with(|| (gate.probe.available(), gate.probe.builds_using()));
        let Some(available) = available else {
            return true;
        };
        let free = available
            .saturating_sub(gate.headroom)
            .saturating_sub(st.mem_reserved(using));
        est <= free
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
    /// The request share this build is charged to (module docs).
    account: Option<u64>,
    /// Its entry in the pool's reserved memory (memory admission).
    mem: Option<u64>,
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
    fn new(pool: &Arc<Mutex<PoolState>>, cores: u32, account: Option<u64>) -> Self {
        Self {
            pool: Arc::clone(pool),
            cores,
            account,
            mem: None,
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
                let mut parked = Grant::new(&self.pool, self.cores, self.account);
                parked.mem = self.mem;
                st.parked = Some(parked);
                self.live = false;
                return;
            }
        }
        self.live = false;
        let pool = Arc::clone(&self.pool);
        let mut st = pool.lock();
        st.used_slots -= 1;
        st.used_cpus -= self.cores;
        st.uncharge_account(self.account);
        st.release_mem(self.mem);
        dispatch(&pool, &mut st);
        st.notify();
    }
}

/// Serve the queue while a slot is free and some waiter's request has
/// room under its share, and (memory admission) its estimate fits
/// (module docs).
fn dispatch(pool: &Arc<Mutex<PoolState>>, st: &mut PoolState) {
    let mut mem = MemView::default();
    while st.used_slots < st.slots && !st.queue.is_empty() {
        let now = Instant::now();
        let mut cands: Vec<(usize, Option<u64>, Norm)> = st
            .queue
            .iter()
            .enumerate()
            .filter_map(|(i, w)| st.charge(&w.shares).map(|(a, n)| (i, a, n)))
            .collect();
        cands.sort_by(|(a, _, an), (b, _, bn)| {
            let key = |w: &Waiter| {
                let rank = st.ranks.get(&w.seq).map_or(&[u64::MAX][..], Vec::as_slice);
                order_key(w.class, w.since, rank, w.seq, now, st.aging)
            };
            let (ka, kb) = (key(&st.queue[*a]), key(&st.queue[*b]));
            ka.0.cmp(&kb.0)
                .then(an.cmp(*bn))
                .then((ka.1, ka.2).cmp(&(kb.1, kb.2)))
        });
        // The first in order that may run now: one without an estimate,
        // or whose estimate fits, or any when the pool is empty.
        let mut pick = None;
        let mut passed_over = Vec::new();
        let mut barrier = false;
        for (i, account, _) in cands {
            let w = &st.queue[i];
            let gated = match (&st.memory, w.mem) {
                (Some(g), Some(est)) if st.used_slots > 0 => Some((g, est)),
                _ => None,
            };
            let Some((gate, est)) = gated else {
                pick = Some((i, account));
                break;
            };
            if barrier {
                continue;
            }
            if mem.fits(st, gate, est) {
                pick = Some((i, account));
                break;
            }
            passed_over.push(i);
            if w.mem_blocked
                .is_some_and(|t| now.saturating_duration_since(t) >= st.aging)
            {
                barrier = true;
            }
        }
        for i in passed_over {
            st.queue[i].mem_blocked.get_or_insert(now);
        }
        let Some((best, account)) = pick else {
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
        st.charge_account(account);
        let mem_id = match (&st.memory, w.mem) {
            (Some(_), Some(est)) => {
                st.next_grant += 1;
                st.reserved.insert(st.next_grant, est);
                Some(st.next_grant)
            }
            _ => None,
        };
        let mut grant = Grant::new(pool, cores, account);
        grant.mem = mem_id;
        if let Err(mut g) = w.tx.send(grant) {
            // The waiter went away; undo without re-entering the lock.
            g.live = false;
            st.used_slots -= 1;
            st.used_cpus -= cores;
            st.uncharge_account(account);
            st.release_mem(mem_id);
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
                accounts: std::collections::HashMap::new(),
                memory: None,
                reserved: std::collections::HashMap::new(),
                next_grant: 0,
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

    /// Turn memory admission on (`Some`) or off (module docs, Decision 42
    /// (e)). Running builds keep their grants; turning it on counts only
    /// builds admitted from now on as reserved.
    pub fn set_memory_gate(&self, gate: Option<MemoryGate>) {
        let mut st = self.state.lock();
        st.memory = gate;
        dispatch(&self.state, &mut st);
        st.notify();
    }

    /// Whether memory admission is on.
    pub fn memory_gated(&self) -> bool {
        self.state.lock().memory.is_some()
    }

    /// Estimated peak memory of the running builds admitted with one.
    pub fn memory_reserved(&self) -> u64 {
        let st = self.state.lock();
        st.reserved.values().fold(0, |a, b| a.saturating_add(*b))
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

    /// Builds currently charged to request share `account`.
    pub fn charged(&self, account: u64) -> u32 {
        self.state
            .lock()
            .accounts
            .get(&account)
            .copied()
            .unwrap_or(0)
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
        self.wait_reason_for(&[])
    }

    /// [`TokenPool::wait_reason`] for a build with these request
    /// [`Share`]s: a build whose requests are all at their `max-jobs` also
    /// waits for a free build slot (theirs).
    pub fn wait_reason_for(&self, shares: &[Share]) -> Option<&'static str> {
        self.wait_reason_with(shares, None)
    }

    /// [`TokenPool::wait_reason_for`] for a build with this estimated peak
    /// memory: under memory admission, one that does not fit waits for
    /// free memory.
    pub fn wait_reason_with(&self, shares: &[Share], mem: Option<u64>) -> Option<&'static str> {
        let st = self.state.lock();
        if st.used_slots >= st.slots || st.charge(shares).is_none() {
            Some("waiting for a free build slot")
        } else if let (Some(gate), Some(est)) = (&st.memory, mem)
            && st.used_slots > 0
            && !MemView::default().fits(&st, gate, est)
        {
            Some("waiting for free memory")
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
        Grant::new(&self.state, cores, None)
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
        Some(Grant::new(&self.state, cores, None))
    }

    /// Wait for admission. `cores` is the build's effective `cores`
    /// setting (0 = all). Cancel-safe: dropping the future leaves the queue.
    /// Not limited per request: see [`TokenPool::acquire_shared`].
    pub async fn acquire(&self, ticket: Ticket, class: Priority, cores: u32) -> Grant {
        self.acquire_shared(ticket, class, cores, &[]).await
    }

    /// [`TokenPool::acquire`] for a build wanted by the requests in
    /// `shares` (module docs, Decision 40 (c)): admitted only while one of
    /// them is below its `max-jobs`, and charged to one of those.
    pub async fn acquire_shared(
        &self,
        ticket: Ticket,
        class: Priority,
        cores: u32,
        shares: &[Share],
    ) -> Grant {
        self.acquire_with(ticket, class, cores, shares, None).await
    }

    /// [`TokenPool::acquire_shared`] for a build with an estimated peak
    /// memory of `mem` bytes: under memory admission it also waits until
    /// that fits (module docs). Without a gate, `mem` is ignored.
    pub async fn acquire_with(
        &self,
        ticket: Ticket,
        class: Priority,
        cores: u32,
        shares: &[Share],
        mem: Option<u64>,
    ) -> Grant {
        let mut shares = shares.to_vec();
        shares.sort_unstable();
        shares.dedup_by_key(|s| s.account);
        let (rx, settle, recheck) = {
            let mut st = self.state.lock();
            let (tx, rx) = oneshot::channel();
            st.queue.push(Waiter {
                seq: ticket.seq,
                class,
                since: ticket.since,
                cores,
                shares,
                mem,
                mem_blocked: None,
                tx,
            });
            let settle = st.settle;
            if settle.is_zero() {
                dispatch(&self.state, &mut st);
            }
            let recheck = st
                .memory
                .as_ref()
                .filter(|_| mem.is_some())
                .map(|g| g.recheck.max(Duration::from_millis(10)));
            (rx, settle, recheck)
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
        if let Some(every) = recheck {
            // Free memory changes without pool events.
            loop {
                tokio::select! {
                    g = &mut rx => match g {
                        Ok(g) => return g,
                        Err(_) => futures::future::pending::<()>().await,
                    },
                    () = tokio::time::sleep(every) => {
                        let mut st = self.state.lock();
                        dispatch(&self.state, &mut st);
                    }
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
