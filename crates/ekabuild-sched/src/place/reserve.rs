//! The builder side of `ekabuild-reserve-1` (`docs/m7-design.md` §5.2,
//! M7d WP13; `research/orchestrator.md` §2.2, §7.1): a grant table with
//! weighted dominant-resource-fair (DRF) admission across orchestrators.
//!
//! Plain data and arithmetic over a caller-supplied clock (`now` is any
//! monotonic [`Duration`] since a fixed origin), so the daemon
//! (`ekabuildd::reserve`) and the placement simulator
//! (`ekabuild-placesim fairshare`) run the same policy.
//!
//! # Model
//!
//! - An orchestrator **reserves** one slot (plus, optionally, memory) for
//!   a job shape. The reservation is **queued** until the builder has room
//!   and the DRF order picks it, then **granted**: the slot is held for it
//!   until `expires` (`ttl` after the grant). The orchestrator **binds** a
//!   job to a grant (late binding: the job is chosen when the slot is
//!   there, not when the reservation was made); the slot is then held
//!   until the build ends (**release**). It may **cancel** at any time.
//! - A queued reservation stays queued only while its orchestrator asks
//!   about it ([`DrfQueue::status`]) at least every `ttl`; an orchestrator
//!   that dies holds nothing past `ttl`.
//! - **Weighted DRF:** a reservation's dominant share is the larger of
//!   its slots over the builder's slots and its memory over the builder's
//!   memory (memory only when both are known). Each orchestrator has a
//!   virtual time, the dominant-share-seconds it was granted divided by
//!   its weight (`peer-share`): start-time fair queueing, charged at the
//!   grant with the job's estimate and corrected to the time actually
//!   held when the slot comes back. Whenever room frees, the orchestrator
//!   with the least virtual time (then the least held dominant share over
//!   its weight) gets its oldest queued reservation that fits. An
//!   orchestrator that becomes active starts at the least virtual time of
//!   the active ones, so idling banks no credit. Over a backlogged run each
//!   one's share of the dominant resource follows its weight, also when
//!   the weights are finer than one slot (instantaneous DRF would give a
//!   weight-1 orchestrator a whole slot whenever it holds none).
//!   **Work-conserving:** while a slot is free and any queued reservation
//!   fits, one is granted.
//! - **Local clients keep strict priority** (Decision 6): grants never use
//!   the slots local builds hold, nor the `local-reserved-slots` kept for
//!   them.
//! - Tokens carry the table's **epoch** (random per daemon start): a token
//!   of another epoch is [`Refusal::Restarted`], so an orchestrator
//!   re-reserves after a builder restart.

use std::collections::{BTreeMap, HashMap};
use std::time::Duration;

/// The default time an unused grant (or an unpolled queued reservation)
/// is kept.
pub const DEFAULT_RESERVE_TTL: Duration = Duration::from_secs(10);
/// The longest `ttl` a request may ask for.
pub const MAX_RESERVE_TTL: Duration = Duration::from_secs(300);
/// The shortest.
pub const MIN_RESERVE_TTL: Duration = Duration::from_millis(100);
/// Queued reservations per orchestrator, by default.
pub const DEFAULT_MAX_QUEUED: usize = 1024;

/// A reservation's handle: the table's epoch and a sequence number.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Token {
    pub epoch: u64,
    pub id: u64,
}

/// What one reservation holds once granted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Demand {
    /// Build slots (1 for one build).
    pub slots: u32,
    /// Bytes of memory (0: not stated; memory is then not considered).
    pub memory: u64,
}

impl Default for Demand {
    fn default() -> Self {
        Self {
            slots: 1,
            memory: 0,
        }
    }
}

/// The builder's resources.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Capacity {
    pub slots: u32,
    /// Bytes (0: unknown; memory is then not considered).
    pub memory: u64,
}

/// Why a request was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    /// The token is of an earlier daemon start: re-reserve.
    Restarted,
    /// The reservation expired, was cancelled or released, or never
    /// existed here.
    Expired,
    /// Binding a reservation that is still queued.
    NotGranted,
    /// The orchestrator has too many queued reservations.
    QueueFull,
    /// The demand exceeds what the builder has at all.
    TooLarge,
}

impl Refusal {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Restarted => "restarted",
            Self::Expired => "expired",
            Self::NotGranted => "not granted",
            Self::QueueFull => "queue full",
            Self::TooLarge => "too large",
        }
    }
}

/// A reservation's state as its orchestrator sees it.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum State {
    /// The slot is held for it until `expires` (on the table's clock).
    Granted { expires: Duration },
    /// Waiting: `position` (1-based, approximate) and an estimated wait.
    Queued { position: u32, eta: Duration },
    /// A job is bound to it and runs.
    Bound,
}

/// One orchestrator's share, for visibility (`ReserveStatus`, logs).
#[derive(Debug, Clone, PartialEq)]
pub struct Share {
    pub orchestrator: String,
    pub weight: f64,
    /// Granted, not yet bound.
    pub granted: u32,
    /// Bound (running).
    pub bound: u32,
    pub queued: u32,
    /// Held slots and memory.
    pub held: Demand,
    /// The dominant share (0..=1), not divided by the weight.
    pub dominant: f64,
}

/// The table's tunables.
#[derive(Debug, Clone, PartialEq)]
pub struct DrfConfig {
    pub capacity: Capacity,
    /// `local-reserved-slots`: slots never granted to reservations.
    pub local_reserved: u32,
    /// `peer-share`: weight per orchestrator (node id).
    pub weights: HashMap<String, f64>,
    /// Weight of orchestrators not in `weights`.
    pub default_weight: f64,
    /// Queued reservations per orchestrator.
    pub max_queued: usize,
    /// `remote-orchestrator-max-slots` (Decision 6): the most slots one
    /// orchestrator holds (granted or bound) at once; 0: no cap. A
    /// reservation past it stays queued, even while slots are free, until
    /// one of its orchestrator's slots comes back.
    pub max_slots: u32,
}

impl Default for DrfConfig {
    fn default() -> Self {
        Self {
            capacity: Capacity {
                slots: 1,
                memory: 0,
            },
            local_reserved: 0,
            weights: HashMap::new(),
            default_weight: 1.0,
            max_queued: DEFAULT_MAX_QUEUED,
            max_slots: 0,
        }
    }
}

impl DrfConfig {
    /// The weight of `orch` (always > 0).
    pub fn weight(&self, orch: &str) -> f64 {
        let w = self
            .weights
            .get(orch)
            .copied()
            .unwrap_or(self.default_weight);
        if w.is_finite() && w > 0.0 { w } else { 1.0 }
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
enum Phase {
    /// Dropped unless polled by `deadline`. With `bind`, a job is bound
    /// already and starts when granted ([`DrfQueue::bind_when_granted`]).
    Queued {
        deadline: Duration,
        bind: bool,
    },
    Granted {
        at: Duration,
        expires: Duration,
    },
    Bound {
        at: Duration,
    },
}

impl Phase {
    fn queued(&self) -> bool {
        matches!(self, Self::Queued { .. })
    }

    /// When the slot was granted, if it is held.
    fn held_since(&self) -> Option<Duration> {
        match *self {
            Self::Queued { .. } => None,
            Self::Granted { at, .. } | Self::Bound { at } => Some(at),
        }
    }
}

#[derive(Debug, Clone)]
struct Entry {
    orch: String,
    demand: Demand,
    /// Expected run time (for queue `eta`s, and charged at the grant).
    est: Duration,
    /// Whether the orchestrator stated `est`; if not, it is replaced by
    /// [`DrfQueue::typical_hold`] at the grant.
    stated: bool,
    ttl: Duration,
    phase: Phase,
}

/// What [`DrfQueue::tick`] changed.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Tick {
    /// Grants and queued reservations dropped (unused, or unpolled).
    pub expired: Vec<Token>,
    /// Reservations granted.
    pub granted: Vec<Token>,
}

/// The grant table. See the module docs.
#[derive(Debug, Clone)]
pub struct DrfQueue {
    cfg: DrfConfig,
    epoch: u64,
    next: u64,
    /// By id: ids grow, so iteration is arrival order.
    entries: BTreeMap<u64, Entry>,
    /// Slots held by local (non-reserved) builds.
    local: u32,
    /// Virtual time per orchestrator (see the module docs).
    vtime: HashMap<String, f64>,
    /// Grants since the last [`DrfQueue::take_granted`].
    granted: Vec<Token>,
    /// Totals since creation.
    stats: Counters,
    /// How long bound slots were held, per orchestrator and over all
    /// (moving averages, seconds): [`DrfQueue::typical_hold`].
    holds: HashMap<String, f64>,
    hold_all: Option<f64>,
}

/// Counters over the table's life.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Counters {
    pub reserved: u64,
    pub granted: u64,
    pub bound: u64,
    pub cancelled: u64,
    pub expired: u64,
}

impl DrfQueue {
    pub fn new(cfg: DrfConfig, epoch: u64) -> Self {
        Self {
            cfg,
            epoch,
            next: 1,
            entries: BTreeMap::new(),
            local: 0,
            vtime: HashMap::new(),
            granted: Vec::new(),
            stats: Counters::default(),
            holds: HashMap::new(),
            hold_all: None,
        }
    }

    /// What to charge at the grant for a reservation that states no
    /// estimate: how long `orch`'s bound slots were held recently, else
    /// anyone's, else `None` (the caller's default).
    ///
    /// The charge is corrected to the time actually held at the release,
    /// but until then it counts: with a fixed 60 s default and jobs of a
    /// few seconds, the in-flight charges (60 s over the weight per held
    /// slot) outweighed the time actually used for minutes, and a 2:1
    /// pair of orchestrators got their slots in about the inverse ratio
    /// (`bench-fairshare`, concern 241).
    pub fn typical_hold(&self, orch: &str) -> Option<Duration> {
        self.holds
            .get(orch)
            .or(self.hold_all.as_ref())
            .map(|s| Duration::from_secs_f64(s.max(0.001)))
    }

    fn learn_hold(&mut self, orch: &str, secs: f64) {
        const ALPHA: f64 = 0.2;
        let ewma = |old: Option<f64>| old.map_or(secs, |o| o + ALPHA * (secs - o));
        let v = ewma(self.holds.get(orch).copied());
        if self.holds.len() < 4096 || self.holds.contains_key(orch) {
            self.holds.insert(orch.to_owned(), v);
        }
        self.hold_all = Some(ewma(self.hold_all));
    }

    pub fn epoch(&self) -> u64 {
        self.epoch
    }

    pub fn config(&self) -> &DrfConfig {
        &self.cfg
    }

    pub fn counters(&self) -> Counters {
        self.stats
    }

    /// Change the capacity (a reload, or `max-jobs` known late). Grants
    /// already made stand.
    pub fn set_capacity(&mut self, c: Capacity, now: Duration) {
        self.cfg.capacity = c;
        self.tick(now);
    }

    /// Slots local builds hold now (Decision 6: they come first).
    pub fn set_local(&mut self, in_use: u32, now: Duration) {
        self.local = in_use;
        self.tick(now);
    }

    fn token(&self, id: u64) -> Token {
        Token {
            epoch: self.epoch,
            id,
        }
    }

    fn entry_id(&self, t: Token) -> Result<u64, Refusal> {
        if t.epoch != self.epoch {
            return Err(Refusal::Restarted);
        }
        if self.entries.contains_key(&t.id) {
            Ok(t.id)
        } else {
            Err(Refusal::Expired)
        }
    }

    /// Reserve `demand` for `orch`. Granted at once when there is room and
    /// no one with a smaller weighted share is waiting.
    pub fn reserve(
        &mut self,
        orch: &str,
        demand: Demand,
        est: Duration,
        ttl: Duration,
        now: Duration,
    ) -> Result<(Token, State), Refusal> {
        self.reserve_with(orch, demand, est, true, ttl, now)
    }

    /// [`Self::reserve`] for a reservation that states no estimate: it is
    /// charged [`Self::typical_hold`] when granted, or `fallback` while the
    /// table has seen no bound slot released.
    pub fn reserve_unstated(
        &mut self,
        orch: &str,
        demand: Demand,
        fallback: Duration,
        ttl: Duration,
        now: Duration,
    ) -> Result<(Token, State), Refusal> {
        let est = self.typical_hold(orch).unwrap_or(fallback);
        self.reserve_with(orch, demand, est, false, ttl, now)
    }

    fn reserve_with(
        &mut self,
        orch: &str,
        demand: Demand,
        est: Duration,
        stated: bool,
        ttl: Duration,
        now: Duration,
    ) -> Result<(Token, State), Refusal> {
        self.expire(now);
        let demand = Demand {
            slots: demand.slots.max(1),
            memory: demand.memory,
        };
        let cap = self.cfg.capacity;
        // Slots kept for local clients are never granted.
        let usable = cap.slots.saturating_sub(self.cfg.local_reserved);
        if demand.slots > usable || (cap.memory > 0 && demand.memory > cap.memory) {
            return Err(Refusal::TooLarge);
        }
        let queued = self
            .entries
            .values()
            .filter(|e| e.orch == orch && matches!(e.phase, Phase::Queued { .. }))
            .count();
        if queued >= self.cfg.max_queued {
            return Err(Refusal::QueueFull);
        }
        let ttl = ttl.clamp(MIN_RESERVE_TTL, MAX_RESERVE_TTL);
        self.activate(orch);
        let id = self.next;
        self.next += 1;
        self.entries.insert(
            id,
            Entry {
                orch: orch.to_owned(),
                demand,
                est,
                stated,
                ttl,
                phase: Phase::Queued {
                    deadline: now + ttl,
                    bind: false,
                },
            },
        );
        self.stats.reserved += 1;
        self.schedule(now);
        let t = self.token(id);
        let st = self.state_of(id).ok_or(Refusal::Expired)?;
        Ok((t, st))
    }

    /// The state of `t`; a queued reservation's deadline moves to
    /// `now + ttl` (the orchestrator is alive).
    pub fn status(&mut self, t: Token, now: Duration) -> Result<State, Refusal> {
        self.tick(now);
        let id = self.entry_id(t)?;
        if let Some(e) = self.entries.get_mut(&id)
            && let Phase::Queued { deadline, .. } = &mut e.phase
        {
            *deadline = now + e.ttl;
        }
        self.state_of(id).ok_or(Refusal::Expired)
    }

    /// Keep a queued `t` queued (its deadline moves to `now + ttl`)
    /// without expiring or granting anything: what a `ReserveStatus` poll
    /// does to the deadline, for callers that poll many at once.
    pub fn touch(&mut self, t: Token, now: Duration) {
        if let Ok(id) = self.entry_id(t)
            && let Some(e) = self.entries.get_mut(&id)
            && let Phase::Queued { deadline, .. } = &mut e.phase
        {
            *deadline = now + e.ttl;
        }
    }

    /// Bind a job to the grant `t`: it holds its slot until
    /// [`DrfQueue::release`].
    pub fn bind(&mut self, t: Token, now: Duration) -> Result<(), Refusal> {
        self.tick(now);
        let id = self.entry_id(t)?;
        let e = self.entries.get_mut(&id).ok_or(Refusal::Expired)?;
        match e.phase {
            Phase::Granted { at, .. } => {
                e.phase = Phase::Bound { at };
                self.stats.bound += 1;
                Ok(())
            }
            Phase::Bound { .. } => Ok(()),
            Phase::Queued { .. } => Err(Refusal::NotGranted),
        }
    }

    /// Bind a job to `t` now if it is granted, else as soon as it is: a
    /// queued reservation then goes straight to [`State::Bound`] when the
    /// DRF order picks it, with no round trip between the grant and the
    /// bind (the slot is never held idle). For reservations on a single
    /// builder, where late binding has nothing to choose. It must still be
    /// polled to stay queued. Its state after the call.
    pub fn bind_when_granted(&mut self, t: Token, now: Duration) -> Result<State, Refusal> {
        self.tick(now);
        let id = self.entry_id(t)?;
        if let Some(e) = self.entries.get_mut(&id) {
            match &mut e.phase {
                Phase::Queued { bind, .. } => *bind = true,
                Phase::Granted { at, .. } => {
                    e.phase = Phase::Bound { at: *at };
                    self.stats.bound += 1;
                }
                Phase::Bound { .. } => {}
            }
        }
        self.state_of(id).ok_or(Refusal::Expired)
    }

    /// Withdraw `t` (any state). Whether it existed.
    pub fn cancel(&mut self, t: Token, now: Duration) -> bool {
        let ok = self.entry_id(t).is_ok_and(|id| {
            let bound = self
                .entries
                .get(&id)
                .is_some_and(|e| matches!(e.phase, Phase::Bound { .. }));
            if !bound {
                self.stats.cancelled += 1;
            }
            self.remove(id, now)
        });
        self.tick(now);
        ok
    }

    /// The bound job ended: free its slot. Whether it existed.
    pub fn release(&mut self, t: Token, now: Duration) -> bool {
        let ok = self.entry_id(t).is_ok_and(|id| self.remove(id, now));
        self.tick(now);
        ok
    }

    /// Drop entry `id`, correcting its orchestrator's virtual time from
    /// the estimate charged at the grant to the time actually held.
    fn remove(&mut self, id: u64, now: Duration) -> bool {
        let Some(e) = self.entries.remove(&id) else {
            return false;
        };
        if let Some(at) = e.phase.held_since() {
            let held = now.saturating_sub(at).as_secs_f64();
            if matches!(e.phase, Phase::Bound { .. }) {
                self.learn_hold(&e.orch, held);
            }
            let dv =
                self.dominant(e.demand) * (held - e.est.as_secs_f64()) / self.cfg.weight(&e.orch);
            if let Some(v) = self.vtime.get_mut(&e.orch) {
                *v += dv;
            }
        }
        true
    }

    /// `orch` reserves: if it had nothing here, it starts at the least
    /// virtual time of the orchestrators that do (no banked credit).
    ///
    /// Their virtual times without what their held slots were charged in
    /// advance (the estimates, corrected at the release): those charges
    /// are provisional, and copying them into a newcomer's virtual time
    /// made them permanent. With M5's 60 s default estimate and jobs of a
    /// few seconds, the first orchestrator to be granted a slot kept a
    /// lead of 60 s over its weight for the whole run (`bench-fairshare`,
    /// concern 241).
    fn activate(&mut self, orch: &str) {
        let active = |o: &str| self.entries.values().any(|e| e.orch == o);
        if active(orch) {
            return;
        }
        let advance = |o: &str| -> f64 {
            self.entries
                .values()
                .filter(|e| e.orch == o && e.phase.held_since().is_some())
                .map(|e| self.dominant(e.demand) * e.est.as_secs_f64() / self.cfg.weight(o))
                .sum()
        };
        let floor = self
            .vtime
            .iter()
            .filter(|(o, _)| active(o))
            .map(|(o, v)| *v - advance(o))
            .fold(f64::INFINITY, f64::min);
        if self.vtime.len() > 4096 {
            // Forget idle orchestrators (they restart at the floor).
            let keep: std::collections::HashSet<String> =
                self.entries.values().map(|e| e.orch.clone()).collect();
            self.vtime.retain(|o, _| keep.contains(o));
        }
        let v = self.vtime.entry(orch.to_owned()).or_insert(0.0);
        if floor.is_finite() {
            *v = v.max(floor);
        }
    }

    /// An orchestrator's virtual time (tests, visibility).
    pub fn virtual_time(&self, orch: &str) -> f64 {
        self.vtime.get(orch).copied().unwrap_or(0.0)
    }

    /// Expire what is due and grant what fits.
    pub fn tick(&mut self, now: Duration) -> Tick {
        let expired = self.expire(now);
        let before = self.granted.len();
        self.schedule(now);
        Tick {
            expired,
            granted: self.granted[before..].to_vec(),
        }
    }

    /// Grants since the last call.
    pub fn take_granted(&mut self) -> Vec<Token> {
        std::mem::take(&mut self.granted)
    }

    /// The earliest time something expires, if anything can.
    pub fn next_deadline(&self) -> Option<Duration> {
        self.entries
            .values()
            .filter_map(|e| match e.phase {
                Phase::Queued { deadline, .. } => Some(deadline),
                Phase::Granted { expires, .. } => Some(expires),
                Phase::Bound { .. } => None,
            })
            .min()
    }

    /// The orchestrator a reservation belongs to.
    pub fn owner(&self, t: Token) -> Option<&str> {
        let id = self.entry_id(t).ok()?;
        self.entries.get(&id).map(|e| e.orch.as_str())
    }

    /// The state of `t` for display (`QueryActiveBuilds`, concern 228):
    /// unlike [`DrfQueue::status`] it neither ticks the table nor moves a
    /// queued reservation's deadline.
    pub fn peek(&self, t: Token) -> Result<State, Refusal> {
        let id = self.entry_id(t)?;
        self.state_of(id).ok_or(Refusal::Expired)
    }

    /// Reservations granted or bound.
    pub fn held(&self) -> Demand {
        let mut d = Demand {
            slots: 0,
            memory: 0,
        };
        for e in self.entries.values() {
            if !e.phase.queued() {
                d.slots += e.demand.slots;
                d.memory += e.demand.memory;
            }
        }
        d
    }

    /// Reservations bound to running jobs.
    pub fn bound(&self) -> u32 {
        self.entries
            .values()
            .filter(|e| matches!(e.phase, Phase::Bound { .. }))
            .map(|e| e.demand.slots)
            .sum()
    }

    /// Queued reservations.
    pub fn queued(&self) -> usize {
        self.entries.values().filter(|e| e.phase.queued()).count()
    }

    /// Slots and memory free for grants now.
    pub fn free(&self) -> Capacity {
        let held = self.held();
        let cap = self.cfg.capacity;
        let local = self.local.max(self.cfg.local_reserved);
        Capacity {
            slots: cap.slots.saturating_sub(local).saturating_sub(held.slots),
            memory: cap.memory.saturating_sub(held.memory),
        }
    }

    /// Every orchestrator with something here, by name.
    pub fn shares(&self) -> Vec<Share> {
        let mut by: BTreeMap<&str, Share> = BTreeMap::new();
        for e in self.entries.values() {
            let s = by.entry(e.orch.as_str()).or_insert_with(|| Share {
                orchestrator: e.orch.clone(),
                weight: self.cfg.weight(&e.orch),
                granted: 0,
                bound: 0,
                queued: 0,
                held: Demand {
                    slots: 0,
                    memory: 0,
                },
                dominant: 0.0,
            });
            match e.phase {
                Phase::Queued { .. } => s.queued += 1,
                Phase::Granted { .. } => s.granted += 1,
                Phase::Bound { .. } => s.bound += 1,
            }
            if !e.phase.queued() {
                s.held.slots += e.demand.slots;
                s.held.memory += e.demand.memory;
            }
        }
        let mut out: Vec<Share> = by.into_values().collect();
        for s in &mut out {
            s.dominant = self.dominant(s.held);
        }
        out
    }

    fn dominant(&self, held: Demand) -> f64 {
        let cap = self.cfg.capacity;
        let slots = if cap.slots > 0 {
            f64::from(held.slots) / f64::from(cap.slots)
        } else {
            0.0
        };
        let mem = if cap.memory > 0 {
            held.memory as f64 / cap.memory as f64
        } else {
            0.0
        };
        slots.max(mem)
    }

    fn state_of(&self, id: u64) -> Option<State> {
        let e = self.entries.get(&id)?;
        Some(match e.phase {
            Phase::Granted { expires, .. } => State::Granted { expires },
            Phase::Bound { .. } => State::Bound,
            Phase::Queued { .. } => {
                // Approximate: queued work that arrived earlier, spread
                // over the slots.
                let mut position = 1u32;
                let mut ahead = Duration::ZERO;
                for (i, o) in &self.entries {
                    if *i >= id {
                        break;
                    }
                    if o.phase.queued() {
                        position += 1;
                        ahead += o.est;
                    }
                }
                let slots = self.cfg.capacity.slots.max(1);
                State::Queued {
                    position,
                    eta: ahead / slots,
                }
            }
        })
    }

    fn expire(&mut self, now: Duration) -> Vec<Token> {
        let due: Vec<u64> = self
            .entries
            .iter()
            .filter(|(_, e)| match e.phase {
                Phase::Queued { deadline, .. } => deadline <= now,
                Phase::Granted { expires, .. } => expires <= now,
                Phase::Bound { .. } => false,
            })
            .map(|(i, _)| *i)
            .collect();
        for i in &due {
            self.remove(*i, now);
        }
        self.stats.expired += due.len() as u64;
        due.into_iter().map(|i| self.token(i)).collect()
    }

    /// Grant queued reservations in weighted DRF order while they fit.
    fn schedule(&mut self, now: Duration) {
        loop {
            let free = self.free();
            if free.slots == 0 {
                return;
            }
            let mem_known = self.cfg.capacity.memory > 0;
            let fits =
                |d: &Demand| d.slots <= free.slots && (!mem_known || d.memory <= free.memory);
            // Per orchestrator: held resources and its oldest queued
            // reservation that fits (within its slot cap).
            let mut held: HashMap<&str, Demand> = HashMap::new();
            for e in self.entries.values() {
                if !e.phase.queued() {
                    let h = held.entry(e.orch.as_str()).or_insert(Demand {
                        slots: 0,
                        memory: 0,
                    });
                    h.slots += e.demand.slots;
                    h.memory += e.demand.memory;
                }
            }
            let cap = self.cfg.max_slots;
            let under_cap = |o: &str, d: &Demand| {
                cap == 0 || held.get(o).map_or(0, |h| h.slots) + d.slots <= cap
            };
            let mut head: HashMap<&str, u64> = HashMap::new();
            for (i, e) in &self.entries {
                if e.phase.queued() && fits(&e.demand) && under_cap(&e.orch, &e.demand) {
                    head.entry(e.orch.as_str()).or_insert(*i);
                }
            }
            let pick = head
                .iter()
                .map(|(o, i)| {
                    let h = held.get(o).copied().unwrap_or(Demand {
                        slots: 0,
                        memory: 0,
                    });
                    let w = self.cfg.weight(o);
                    (self.virtual_time(o), self.dominant(h) / w, *i)
                })
                .min_by(|a, b| {
                    a.0.total_cmp(&b.0)
                        .then(a.1.total_cmp(&b.1))
                        .then(a.2.cmp(&b.2))
                })
                .map(|(_, _, i)| i);
            let Some(id) = pick else {
                return;
            };
            let typical = self
                .entries
                .get(&id)
                .filter(|e| !e.stated)
                .and_then(|e| self.typical_hold(&e.orch));
            let Some(e) = self.entries.get_mut(&id) else {
                return;
            };
            if let Some(t) = typical {
                e.est = t;
            }
            e.phase = match e.phase {
                Phase::Queued { bind: true, .. } => {
                    self.stats.bound += 1;
                    Phase::Bound { at: now }
                }
                _ => Phase::Granted {
                    at: now,
                    expires: now + e.ttl,
                },
            };
            let (orch, demand, est) = (e.orch.clone(), e.demand, e.est);
            let dv = self.dominant(demand) * est.as_secs_f64() / self.cfg.weight(&orch);
            *self.vtime.entry(orch).or_insert(0.0) += dv;
            self.stats.granted += 1;
            let t = self.token(id);
            self.granted.push(t);
        }
    }
}

/// Sparrow-style late binding on the orchestrator (`docs/m7-design.md`
/// §5.2): a job reserves on its best two candidates when their `T` is
/// within [`LATE_BINDING_TIE`] of each other (otherwise on the best one),
/// binds the first grant and cancels the other reservations.
pub const LATE_BINDING_TIE: f64 = 0.10;

/// The candidates a job reserves on: indices into `costs` (`T` per
/// candidate, lower is better), best first.
pub fn reservation_targets(costs: &[f64]) -> Vec<usize> {
    let mut order: Vec<usize> = (0..costs.len()).filter(|&i| costs[i].is_finite()).collect();
    order.sort_by(|&a, &b| costs[a].total_cmp(&costs[b]).then(a.cmp(&b)));
    match order.as_slice() {
        [] => Vec::new(),
        [only] => vec![*only],
        [a, b, ..] => {
            let (ta, tb) = (costs[*a], costs[*b]);
            if tb <= ta + ta.abs() * LATE_BINDING_TIE {
                vec![*a, *b]
            } else {
                vec![*a]
            }
        }
    }
}

/// One job's outstanding reservations on several builders, and which one
/// it binds (late binding).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LateBinding<B> {
    pending: Vec<(B, Token)>,
    bound: Option<(B, Token)>,
}

impl<B: Clone + PartialEq> LateBinding<B> {
    pub fn new(reservations: Vec<(B, Token)>) -> Self {
        Self {
            pending: reservations,
            bound: None,
        }
    }

    /// A reservation made after the others (its token came later).
    pub fn add(&mut self, builder: B, token: Token) {
        self.pending.push((builder, token));
    }

    /// A grant for `token` on `builder` arrived. The first one binds and
    /// the rest are returned for cancelling; later ones are returned
    /// themselves (cancel them too).
    pub fn granted(&mut self, builder: &B, token: Token) -> Granted<B> {
        let i = self
            .pending
            .iter()
            .position(|(b, t)| b == builder && *t == token);
        let Some(i) = i else {
            return Granted::Stale;
        };
        let (b, t) = self.pending.remove(i);
        if self.bound.is_some() {
            return Granted::Cancel(vec![(b, t)]);
        }
        self.bound = Some((b.clone(), t));
        Granted::Bind {
            builder: b,
            token: t,
            cancel: std::mem::take(&mut self.pending),
        }
    }

    /// A reservation was refused or expired: forget it. Whether none is
    /// left (the job must reserve again).
    pub fn lost(&mut self, builder: &B, token: Token) -> bool {
        self.pending.retain(|(b, t)| !(b == builder && *t == token));
        self.bound.is_none() && self.pending.is_empty()
    }

    pub fn bound(&self) -> Option<&(B, Token)> {
        self.bound.as_ref()
    }

    pub fn pending(&self) -> &[(B, Token)] {
        &self.pending
    }
}

/// What a grant means for a [`LateBinding`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Granted<B> {
    /// Bind the job here and cancel `cancel`.
    Bind {
        builder: B,
        token: Token,
        cancel: Vec<(B, Token)>,
    },
    /// Already bound elsewhere: cancel these.
    Cancel(Vec<(B, Token)>),
    /// Not one of this job's reservations.
    Stale,
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use proptest::prelude::*;

    const S: Duration = Duration::from_secs(1);

    fn q(slots: u32, weights: &[(&str, f64)]) -> DrfQueue {
        DrfQueue::new(
            DrfConfig {
                capacity: Capacity { slots, memory: 0 },
                weights: weights.iter().map(|(k, v)| ((*k).to_owned(), *v)).collect(),
                ..DrfConfig::default()
            },
            7,
        )
    }

    fn one() -> Demand {
        Demand::default()
    }

    #[test]
    fn grants_while_free_then_queues() {
        let mut t = q(2, &[]);
        let ttl = DEFAULT_RESERVE_TTL;
        let (a, sa) = t.reserve("o1", one(), S, ttl, Duration::ZERO).unwrap();
        let (_, sb) = t.reserve("o1", one(), S, ttl, Duration::ZERO).unwrap();
        let (c, sc) = t.reserve("o2", one(), S, ttl, Duration::ZERO).unwrap();
        assert!(matches!(sa, State::Granted { expires } if expires == ttl));
        assert!(matches!(sb, State::Granted { .. }));
        assert!(matches!(sc, State::Queued { position: 1, .. }), "{sc:?}");
        assert_eq!(t.take_granted().len(), 2);
        // Bind a, then release it: c is granted.
        t.bind(a, S).unwrap();
        assert_eq!(t.bound(), 1);
        assert!(t.release(a, 2 * S));
        assert!(matches!(t.status(c, 2 * S).unwrap(), State::Granted { .. }));
        assert_eq!(t.take_granted(), vec![c]);
        // Binding a queued reservation is refused.
        let (d, _) = t.reserve("o3", one(), S, ttl, 2 * S).unwrap();
        assert_eq!(t.bind(d, 2 * S), Err(Refusal::NotGranted));
    }

    /// `remote-orchestrator-max-slots` (Decision 6): an orchestrator holds
    /// at most `max_slots`, even with slots free; the others still get
    /// theirs.
    #[test]
    fn orchestrators_are_capped() {
        let mut t = DrfQueue::new(
            DrfConfig {
                capacity: Capacity {
                    slots: 4,
                    memory: 0,
                },
                max_slots: 1,
                ..DrfConfig::default()
            },
            7,
        );
        let ttl = DEFAULT_RESERVE_TTL;
        let z = Duration::ZERO;
        let (a1, s1) = t.reserve("o1", one(), S, ttl, z).unwrap();
        let (a2, s2) = t.reserve("o1", one(), S, ttl, z).unwrap();
        let (b1, s3) = t.reserve("o2", one(), S, ttl, z).unwrap();
        assert!(matches!(s1, State::Granted { .. }));
        assert!(matches!(s2, State::Queued { .. }), "{s2:?}");
        assert!(matches!(s3, State::Granted { .. }));
        assert_eq!(t.take_granted(), vec![a1, b1]);
        // o1's slot comes back: its next one is granted.
        t.bind(a1, S).unwrap();
        assert!(t.release(a1, 2 * S));
        assert!(matches!(
            t.status(a2, 2 * S).unwrap(),
            State::Granted { .. }
        ));
    }

    #[test]
    fn bind_when_granted_starts_without_a_round_trip() {
        let mut t = q(1, &[]);
        let (a, _) = t.reserve("o1", one(), S, S * 10, Duration::ZERO).unwrap();
        let (b, _) = t.reserve("o2", one(), S, S * 10, Duration::ZERO).unwrap();
        // Still queued after the bind; it must keep being polled.
        assert!(matches!(
            t.bind_when_granted(b, Duration::ZERO),
            Ok(State::Queued { .. })
        ));
        // A granted one is bound at once.
        assert_eq!(t.bind_when_granted(a, S), Ok(State::Bound));
        t.take_granted();
        t.release(a, 2 * S);
        // b goes straight to bound: no grant to bind, no slot held idle.
        assert_eq!(t.take_granted(), vec![b]);
        assert_eq!(t.status(b, 2 * S), Ok(State::Bound));
        assert_eq!(t.bound(), 1);
        assert_eq!(t.counters().bound, 2);
    }

    #[test]
    fn unused_grants_and_unpolled_queues_expire() {
        let mut t = q(1, &[]);
        let ttl = Duration::from_secs(10);
        let (a, _) = t.reserve("o1", one(), S, ttl, Duration::ZERO).unwrap();
        let (b, sb) = t.reserve("o2", one(), S, ttl, Duration::ZERO).unwrap();
        assert!(matches!(sb, State::Queued { .. }));
        // b is polled at 9 s, so it outlives its first deadline.
        assert!(matches!(
            t.status(b, Duration::from_secs(9)).unwrap(),
            State::Queued { .. }
        ));
        assert_eq!(t.next_deadline(), Some(Duration::from_secs(10)));
        // a's grant expires unused at 10 s; b is granted then.
        let tick = t.tick(Duration::from_secs(10));
        assert_eq!(tick.expired, vec![a]);
        assert_eq!(tick.granted, vec![b]);
        assert_eq!(t.bind(a, Duration::from_secs(10)), Err(Refusal::Expired));
        // An unpolled queued reservation is dropped after its ttl.
        let (c, _) = t
            .reserve("o3", one(), S, ttl, Duration::from_secs(10))
            .unwrap();
        t.bind(b, Duration::from_secs(11)).unwrap();
        let tick = t.tick(Duration::from_secs(20));
        assert_eq!(tick.expired, vec![c]);
        // A bound reservation never expires.
        assert_eq!(t.status(b, Duration::from_secs(1000)), Ok(State::Bound));
        assert_eq!(t.counters().expired, 2);
    }

    #[test]
    fn tokens_of_another_epoch_are_restarted() {
        let mut t = q(1, &[]);
        let (a, _) = t.reserve("o", one(), S, S, Duration::ZERO).unwrap();
        let mut t2 = DrfQueue::new(t.config().clone(), 8);
        assert_eq!(t2.bind(a, Duration::ZERO), Err(Refusal::Restarted));
        assert_eq!(t2.status(a, Duration::ZERO), Err(Refusal::Restarted));
        assert!(!t2.cancel(a, Duration::ZERO));
        assert!(t.cancel(a, Duration::ZERO));
        assert_eq!(t.status(a, Duration::ZERO), Err(Refusal::Expired));
    }

    #[test]
    fn local_builds_come_first() {
        let mut t = q(4, &[]);
        t.cfg.local_reserved = 1;
        t.set_local(2, Duration::ZERO);
        for _ in 0..3 {
            t.reserve("o", one(), S, S * 10, Duration::ZERO).unwrap();
        }
        // 4 slots, 2 local: 2 grants.
        assert_eq!(t.take_granted().len(), 2);
        t.set_local(0, S);
        // local-reserved-slots keeps one back.
        assert_eq!(t.take_granted().len(), 1);
        assert_eq!(t.free().slots, 0);
        // Everything reserved for local clients: too large.
        let mut z = q(1, &[]);
        z.cfg.local_reserved = 1;
        assert_eq!(
            z.reserve("o", one(), S, S, Duration::ZERO),
            Err(Refusal::TooLarge)
        );
    }

    #[test]
    fn weights_order_grants() {
        // 3 slots; o1 weight 2, o2 weight 1, both backlogged: o1 gets 2.
        let mut t = q(3, &[("o1", 2.0)]);
        let mut toks = Vec::new();
        for _ in 0..5 {
            toks.push(t.reserve("o2", one(), S, S * 60, Duration::ZERO).unwrap().0);
        }
        for _ in 0..5 {
            toks.push(t.reserve("o1", one(), S, S * 60, Duration::ZERO).unwrap().0);
        }
        // o2 arrived first and took all three. o1 arrived while those
        // were only charged in advance, so it starts level with o2's
        // settled time (concern 241) and, as they end, catches up: 3 slot-s
        // of o2's are 1.5 of o1's at weight 2, so o1 gets all three.
        for g in t.take_granted() {
            t.bind(g, S).unwrap();
            t.release(g, S);
        }
        let mut held: HashMap<String, u32> = HashMap::new();
        for g in t.take_granted() {
            *held.entry(t.owner(g).unwrap().to_owned()).or_default() += 1;
        }
        assert_eq!(held.get("o1"), Some(&3), "{held:?}");
        // Then, level, they share 2:1.
        let o1_held: Vec<Token> = toks[5..8].to_vec();
        for g in &o1_held {
            t.release(*g, S * 2);
        }
        let mut held: HashMap<String, u32> = HashMap::new();
        for g in t.take_granted() {
            *held.entry(t.owner(g).unwrap().to_owned()).or_default() += 1;
        }
        assert_eq!(held.get("o1"), Some(&2), "{held:?}");
        assert_eq!(held.get("o2"), Some(&1), "{held:?}");
        let sh = t.shares();
        assert_eq!(sh.len(), 2);
        assert!((sh[0].dominant - 2.0 / 3.0).abs() < 1e-9, "{sh:?}");
        assert_eq!(sh[0].weight, 2.0);
    }

    #[test]
    fn a_newcomer_does_not_inherit_advance_charges() {
        // Concern 240: o1 holds a slot charged 60 s in advance; o2 arriving
        // now starts at o1's settled virtual time (0), not at 60.
        let mut t = q(2, &[]);
        let (a, _) = t
            .reserve("o1", one(), S * 60, S * 60, Duration::ZERO)
            .unwrap();
        t.bind(a, Duration::ZERO).unwrap();
        assert_eq!(t.virtual_time("o1"), 60.0 / 2.0);
        t.reserve("o2", one(), S * 60, S * 60, Duration::ZERO)
            .unwrap();
        // Granted at once (a free slot), charged its own advance only.
        assert_eq!(t.virtual_time("o2"), 30.0);
        // When both end after a second, both are charged what they held.
        for g in t.take_granted() {
            let _ = t.bind(g, Duration::ZERO);
        }
        t.release(a, S);
        assert!((t.virtual_time("o1") - 0.5).abs() < 1e-9);
    }

    #[test]
    fn unstated_estimates_are_learnt() {
        let mut t = q(1, &[]);
        assert_eq!(t.typical_hold("o1"), None);
        let (a, _) = t
            .reserve_unstated("o1", one(), S * 60, S * 60, Duration::ZERO)
            .unwrap();
        t.bind(a, Duration::ZERO).unwrap();
        assert_eq!(t.take_granted(), vec![a]);
        assert_eq!(t.virtual_time("o1"), 60.0);
        // Queued behind it, while nothing was learnt yet.
        let (b, _) = t
            .reserve_unstated("o1", one(), S * 60, S * 60, Duration::ZERO)
            .unwrap();
        t.release(a, S * 2);
        assert_eq!(t.typical_hold("o1"), Some(S * 2));
        // Granted now: charged the learnt 2 s, not the 60 s fallback.
        assert_eq!(t.take_granted(), vec![b]);
        assert!(
            (t.virtual_time("o1") - 4.0).abs() < 1e-9,
            "{}",
            t.virtual_time("o1")
        );
        // Others start from what anyone held.
        assert_eq!(t.typical_hold("o2"), Some(S * 2));
    }

    #[test]
    fn memory_is_a_dominant_resource() {
        // 4 slots, 16 GiB. o-mem asks 8 GiB per job: its dominant share is
        // memory, so with equal weights it gets 1 slot to o-cpu's 2 or 3.
        let gib = 1u64 << 30;
        let mut t = DrfQueue::new(
            DrfConfig {
                capacity: Capacity {
                    slots: 4,
                    memory: 16 * gib,
                },
                ..DrfConfig::default()
            },
            1,
        );
        let big = Demand {
            slots: 1,
            memory: 8 * gib,
        };
        let small = Demand {
            slots: 1,
            memory: gib,
        };
        for _ in 0..4 {
            t.reserve("mem", big, S, S * 60, Duration::ZERO).unwrap();
            t.reserve("cpu", small, S, S * 60, Duration::ZERO).unwrap();
        }
        let sh = t.shares();
        let mem = sh.iter().find(|s| s.orchestrator == "mem").unwrap();
        let cpu = sh.iter().find(|s| s.orchestrator == "cpu").unwrap();
        assert_eq!(mem.granted, 1, "{sh:?}");
        assert_eq!(cpu.granted, 3, "{sh:?}");
        // Too large for the builder at all.
        assert_eq!(
            t.reserve(
                "mem",
                Demand {
                    slots: 1,
                    memory: 17 * gib
                },
                S,
                S,
                Duration::ZERO
            ),
            Err(Refusal::TooLarge)
        );
    }

    #[test]
    fn work_conserving_when_the_light_one_is_idle() {
        // o1 (weight 9) has nothing queued: o2 gets every slot.
        let mut t = q(4, &[("o1", 9.0)]);
        for _ in 0..6 {
            t.reserve("o2", one(), S, S * 60, Duration::ZERO).unwrap();
        }
        assert_eq!(t.take_granted().len(), 4);
        assert_eq!(t.free().slots, 0);
    }

    #[test]
    fn queue_limit_per_orchestrator() {
        let mut t = q(1, &[]);
        t.cfg.max_queued = 2;
        for _ in 0..3 {
            t.reserve("o", one(), S, S * 60, Duration::ZERO).unwrap();
        }
        assert_eq!(
            t.reserve("o", one(), S, S * 60, Duration::ZERO),
            Err(Refusal::QueueFull)
        );
        assert!(t.reserve("p", one(), S, S * 60, Duration::ZERO).is_ok());
    }

    #[test]
    fn late_binding_binds_the_first_grant() {
        assert_eq!(reservation_targets(&[10.0, 10.5, 30.0]), vec![0, 1]);
        assert_eq!(reservation_targets(&[10.0, 12.0]), vec![0]);
        assert_eq!(reservation_targets(&[f64::INFINITY, 3.0]), vec![1]);
        assert!(reservation_targets(&[]).is_empty());
        let a = Token { epoch: 1, id: 1 };
        let b = Token { epoch: 2, id: 9 };
        let mut lb = LateBinding::new(vec![("b1", a), ("b2", b)]);
        assert_eq!(lb.granted(&"b1", b), Granted::Stale);
        assert_eq!(
            lb.granted(&"b2", b),
            Granted::Bind {
                builder: "b2",
                token: b,
                cancel: vec![("b1", a)]
            }
        );
        assert_eq!(lb.bound(), Some(&("b2", b)));
        assert!(lb.pending().is_empty());
        let mut lb = LateBinding::new(vec![("b1", a), ("b2", b)]);
        assert!(!lb.lost(&"b1", a));
        assert!(lb.lost(&"b2", b));
    }

    /// Run `n` backlogged orchestrators with `weights` on a table of
    /// `slots` slots, jobs of random length, until `horizon`; the slot-time
    /// each one held.
    fn run_backlogged(slots: u32, weights: &[f64], lens: &[u64], horizon: u64) -> Vec<f64> {
        let names: Vec<String> = (0..weights.len()).map(|i| format!("o{i}")).collect();
        let mut t = q(
            slots,
            &names
                .iter()
                .zip(weights)
                .map(|(n, w)| (n.as_str(), *w))
                .collect::<Vec<_>>(),
        );
        let ttl = MAX_RESERVE_TTL;
        let mut running: Vec<(u64, Token, usize)> = Vec::new(); // end ms
        let mut held = vec![0.0f64; weights.len()];
        let mut k = 0usize;
        let mut now = 0u64;
        // Keep 2 × slots reservations queued per orchestrator.
        let top_up = |t: &mut DrfQueue, now: u64| {
            for n in &names {
                let have = t
                    .shares()
                    .iter()
                    .find(|s| &s.orchestrator == n)
                    .map_or(0, |s| s.queued);
                for _ in have..2 * slots {
                    t.reserve(n, one(), S, ttl, Duration::from_millis(now))
                        .unwrap();
                }
            }
        };
        top_up(&mut t, now);
        while now < horizon {
            for g in t.take_granted() {
                let o: usize = t.owner(g).unwrap()[1..].parse().unwrap();
                t.bind(g, Duration::from_millis(now)).unwrap();
                let len = lens[k % lens.len()];
                k += 1;
                running.push((now + len, g, o));
            }
            // Next end.
            let Some((i, _)) = running.iter().enumerate().min_by_key(|(_, r)| r.0) else {
                break;
            };
            let (end, tok, o) = running.swap_remove(i);
            // Integrate held slot-time over [now, end).
            let dt = (end.min(horizon) - now) as f64;
            for r in &running {
                held[r.2] += dt;
            }
            held[o] += dt;
            now = end;
            t.release(tok, Duration::from_millis(now));
            // Keep polling (queued ttl) and backlogged.
            top_up(&mut t, now);
        }
        held
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(32))]

        /// Over a long run with every orchestrator backlogged, each one's
        /// share of slot-time is within ε of its weight's share.
        #[test]
        fn shares_follow_weights(
            slots in 2u32..12,
            weights in proptest::collection::vec(1u32..5, 2..4),
            lens in proptest::collection::vec(200u64..5000, 1..16),
        ) {
            let w: Vec<f64> = weights.iter().map(|&x| f64::from(x)).collect();
            let held = run_backlogged(slots, &w, &lens, 2_000_000);
            let total: f64 = held.iter().sum();
            let wsum: f64 = w.iter().sum();
            for (h, wi) in held.iter().zip(&w) {
                let share = h / total;
                let target = wi / wsum;
                prop_assert!(
                    (share - target).abs() <= 0.05 * target,
                    "share {share:.3} vs target {target:.3} (slots {slots}, weights {w:?}, held {held:?})"
                );
            }
        }

        /// Nothing is ever granted beyond capacity, and grants are
        /// work-conserving.
        #[test]
        fn never_overcommits(
            ops in proptest::collection::vec((0u8..5, 0u8..3, 1u64..20_000), 1..200),
            slots in 1u32..6,
        ) {
            let mut t = q(slots, &[("o0", 3.0)]);
            let mut toks: Vec<Token> = Vec::new();
            let mut now = 0u64;
            for (op, o, dt) in ops {
                now += dt;
                let n = Duration::from_millis(now);
                match op {
                    0 | 1 => {
                        if let Ok((tok, _)) = t.reserve(&format!("o{o}"), one(), S, S * 5, n) {
                            toks.push(tok);
                        }
                    }
                    2 => {
                        if let Some(tok) = toks.get(usize::from(o) * 7 % toks.len().max(1)) {
                            let _ = t.bind(*tok, n);
                        }
                    }
                    3 => {
                        if let Some(tok) = toks.pop() {
                            t.release(tok, n);
                        }
                    }
                    _ => {
                        t.tick(n);
                    }
                }
                prop_assert!(t.held().slots <= slots);
                prop_assert!(t.free().slots == 0 || t.queued() == 0, "idle slot with a queue");
            }
        }
    }
}
