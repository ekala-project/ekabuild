//! The cost model (`docs/m5-design.md` §3.2; OR §3.4 restricted to M5's
//! signals) and the selection rule (§3.3). Seconds throughout; plain
//! arithmetic, no I/O.

use std::time::Duration;

use crate::executor::ExecutorId;

/// Placement tunables. The daemon fills these from `ekabuild-config`
/// (WP2/WP6); the defaults are the design's.
#[derive(Debug, Clone, PartialEq)]
pub struct PlaceConfig {
    /// `remote-inventory-ttl`.
    pub inventory_ttl: Duration,
    /// Near-ties within this fraction of the best go to a power-of-two
    /// choice weighted by free slots.
    pub tie: f64,
    /// `remote-max-delay`: the absolute part of the delay cap.
    pub max_delay: Duration,
    /// Bounded-load slack `ε` and weight `λ`.
    pub epsilon: f64,
    pub lambda: f64,
    /// Expected duration of a job without history.
    pub default_est: Duration,
    /// Placement re-evaluation debounce (a tick).
    pub debounce: Duration,
    /// Expected output size of a job without history, for `B`.
    pub out_bytes_prior: u64,
    /// Probability that an unknown inventory entry is present.
    pub unknown_present: f64,
    /// Circuit breaker: `disabled_until = now + base · 2^n`, capped.
    pub backoff_base: Duration,
    pub backoff_cap: Duration,
    /// `remote-quarantine` after a failed import check.
    pub quarantine: Duration,
    /// `keep-intermediates`: remote outputs copied home in the background
    /// without home demand (§4.2).
    pub keep_intermediates: KeepIntermediates,
    /// `remote-trusted-only`: derivation-name globs (`*`, `?`) that stay
    /// on `trusted` executors (§5.1).
    pub trusted_only: Vec<String>,
    /// `remote-transient-retries`: re-runs on another executor after a
    /// remote `TransientFailure` (§6).
    pub transient_retries: u32,
    /// `remote-chunk-affinity`: use chunk samples for peers' missing bytes
    /// when there are enough (M6c); otherwise always `narSize × (1 − ρ)`.
    pub chunk_affinity: bool,
    /// `placement-estimates` (`docs/m7-design.md` §5.1): `est(j)` from the
    /// build history, the relative delay cap, and recording finished
    /// builds. `Off` (the default until M7d's exit) is M5's behaviour.
    pub estimates: super::estimate::Estimates,
    /// `speculative` and its knobs (`docs/m7-design.md` §6, M7e). `Off`
    /// (the default until M7e's exit) never starts a second run.
    pub hedge: super::hedge::HedgeConfig,
    /// Late binding (`peer-reservations`, `docs/m7-design.md` §5.2, M7d):
    /// a job whose best two reservation-capable remotes near-tie
    /// ([`super::reserve::reservation_targets`]) reserves on both and runs
    /// where the first grant comes from. Off (the default): one machine
    /// per job, as before.
    pub late_binding: bool,
    /// `remote-defer-substitution` (`docs/m5-design.md` WP10, upstream
    /// issue #13475): an input that a substituter has and that is not
    /// valid at home is not substituted at home before its consumer is
    /// placed; a remote that substitutes ([`RemoteExecutor::substitutes`])
    /// fetches it itself ([`StageSource::SelfSubstitute`]), and it is
    /// substituted at home only when the consumer is placed at home, on a
    /// remote that does not substitute, or when the remote could not get
    /// it. Off (the default): upstream's order, inputs first at home.
    ///
    /// [`RemoteExecutor::substitutes`]: crate::executor::RemoteExecutor::substitutes
    /// [`StageSource::SelfSubstitute`]: super::StageSource::SelfSubstitute
    pub defer_substitution: bool,
    /// `remote-query-missing-threshold` (`docs/m5-design.md` §3.1): for
    /// input closures larger than this many NAR bytes, machines that
    /// substitute (`builders-use-substitutes`) are asked `QueryMissing`;
    /// what they would substitute is fetched by them
    /// ([`StageSource::SelfSubstitute`](super::StageSource::SelfSubstitute))
    /// and costed at its download size ([`CostInput::subst_bytes`]).
    pub query_missing_threshold: u64,
}

/// `keep-intermediates` (`docs/m5-design.md` §4.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum KeepIntermediates {
    /// Home demand only (Decision 8).
    #[default]
    None,
    /// Also outputs whose NAR is at most this many bytes.
    Small(u64),
    /// Every remote output.
    All,
}

impl KeepIntermediates {
    /// Whether an output of `nar_size` bytes is copied home anyway.
    pub fn keeps(self, nar_size: u64) -> bool {
        match self {
            Self::None => false,
            Self::Small(max) => nar_size <= max,
            Self::All => true,
        }
    }
}

impl PlaceConfig {
    /// Whether derivation `name` matches a `remote-trusted-only` glob.
    pub fn is_trusted_only(&self, name: &str) -> bool {
        self.trusted_only.iter().any(|g| glob_match(g, name))
    }
}

/// `*` (any run) and `?` (one character) glob matching.
fn glob_match(glob: &str, s: &str) -> bool {
    let (g, t): (Vec<char>, Vec<char>) = (glob.chars().collect(), s.chars().collect());
    let (mut gi, mut ti) = (0, 0);
    let mut star: Option<(usize, usize)> = None;
    while ti < t.len() {
        if gi < g.len() && (g[gi] == '?' || g[gi] == t[ti]) {
            gi += 1;
            ti += 1;
        } else if gi < g.len() && g[gi] == '*' {
            star = Some((gi, ti));
            gi += 1;
        } else if let Some((sg, st)) = star {
            gi = sg + 1;
            ti = st + 1;
            star = Some((sg, st + 1));
        } else {
            return false;
        }
    }
    g[gi..].iter().all(|c| *c == '*')
}

impl Default for PlaceConfig {
    fn default() -> Self {
        Self {
            inventory_ttl: Duration::from_secs(600),
            tie: 0.05,
            max_delay: Duration::from_secs(600),
            epsilon: 0.25,
            lambda: 1.0,
            default_est: Duration::from_secs(60),
            debounce: Duration::from_millis(50),
            out_bytes_prior: 16 << 20,
            unknown_present: 0.5,
            backoff_base: Duration::from_secs(15),
            backoff_cap: Duration::from_secs(600),
            quarantine: Duration::from_secs(3600),
            keep_intermediates: KeepIntermediates::None,
            trusted_only: Vec::new(),
            transient_retries: 2,
            chunk_affinity: true,
            estimates: super::estimate::Estimates::Off,
            hedge: super::hedge::HedgeConfig::default(),
            late_binding: false,
            defer_substitution: false,
            query_missing_threshold: 256 << 20,
        }
    }
}

/// An exponentially weighted moving average with a prior.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Ewma {
    value: f64,
    alpha: f64,
    samples: u32,
}

impl Ewma {
    pub fn new(prior: f64, alpha: f64) -> Self {
        Self {
            value: prior,
            alpha,
            samples: 0,
        }
    }

    pub fn update(&mut self, x: f64) {
        if x.is_finite() {
            self.value += self.alpha * (x - self.value);
            self.samples = self.samples.saturating_add(1);
        }
    }

    pub fn get(&self) -> f64 {
        self.value
    }

    /// Replace the value with a persisted one learnt from `samples`.
    pub fn seed(&mut self, value: f64, samples: u32) {
        if value.is_finite() {
            self.value = value;
            self.samples = samples;
        }
    }

    pub fn samples(&self) -> u32 {
        self.samples
    }
}

/// Transfer calibration of one executor (learnt by the executor from its
/// stagings and copy-backs, §3.2 "Calibration").
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ExecStats {
    /// Fixed cost of a staging round, seconds (prior 0.3 s).
    pub c_fixed: f64,
    /// Per missing path, seconds (prior 10 ms; 5 ms for `ssh-ng` batches).
    pub c_path: f64,
    /// Home → executor, bytes per second (prior 100 Mbit/s).
    pub bw_in: f64,
    /// Executor → home, bytes per second.
    pub bw_out: f64,
    /// NAR bytes per byte on the wire (stock remotes).
    pub link_compression: f64,
    /// `ρ(e)`: measured CAS dedup on past stagings (ekabuildd remotes; 0
    /// for stock ones).
    pub dedup: f64,
}

impl Default for ExecStats {
    fn default() -> Self {
        Self {
            c_fixed: 0.3,
            c_path: 0.010,
            bw_in: 12.5e6,
            bw_out: 12.5e6,
            link_compression: 1.0,
            dedup: 0.0,
        }
    }
}

/// What `T(j, e)` is computed from, for one candidate.
#[derive(Debug, Clone, PartialEq)]
pub struct CostInput {
    /// `e` can admit the job now.
    pub free_slot: bool,
    /// Until the earliest running job on `e` is expected to end, seconds.
    pub earliest_end: f64,
    /// Placed but not started work ahead of the job on `e`, seconds.
    pub queued_work: f64,
    pub slots: u32,
    /// Expected missing paths and NAR bytes (unknown entries weighted by
    /// [`PlaceConfig::unknown_present`]).
    pub missing_paths: f64,
    /// Of those, the NAR bytes that come over home's link (from home, or
    /// relayed through it), at [`ExecStats::bw_in`].
    pub missing_bytes: f64,
    /// Seconds to fetch the rest directly from the peers holding them,
    /// each at its own pair's throughput `bw(e'→e)` (`docs/m6-design.md`
    /// §4.1): home's uplink does not bound them.
    pub peer_secs: f64,
    /// Bytes the executor downloads from its own substituters for the
    /// missing inputs its `QueryMissing` said it would substitute
    /// (`downloadSize` share), at [`ExecStats::bw_in`] (no `bw(cache→e)`
    /// is learnt): not over home's link, and not in `missing_bytes`.
    pub subst_bytes: f64,
    /// Seconds added to `W` from the remote's own report of its load
    /// (`Ping`, concern 169 (b)): its slots taken by others, too little
    /// free disk. 0 without a report.
    pub load_wait: f64,
    /// Seconds added to `R` from the same report: the share of the run
    /// spent stalled under CPU, memory or I/O pressure. Not part of `W`:
    /// a stall happens during the run, after staging, so it must not hide
    /// `S` in `max(W, S)` (concern 370). 0 without a report.
    pub load_stall: f64,
    /// M6c (`docs/m6-design.md` §5): the chunk-sample estimate of the CAS
    /// bytes (stored, so already compressed) that come over home's link
    /// for the missing inputs that have samples. When set, those inputs
    /// are not in `missing_bytes` (which keeps the NAR bytes of missing
    /// inputs without samples, at `ρ(e)`), and the estimate is used as is
    /// (`dedup = 0`): it already counts only the chunks `e` lacks.
    pub missing_cas_bytes: Option<f64>,
    pub stats: ExecStats,
    /// `est(j)`, seconds.
    pub est: f64,
    /// `speed(e)`: the measured ratio est/actual (speedFactor as prior).
    pub speed: f64,
    /// Charged cores over cores, at least 1.
    pub crowding: f64,
    /// Output bytes to copy home on the critical path (0 at home).
    pub copy_back_bytes: f64,
    /// Probability that a run on `e` is not lost.
    pub p_success: f64,
    /// `e`'s share of the placed work among the eligible executors.
    pub share: f64,
    pub n_eligible: usize,
}

/// The terms of `T(j, e)`, seconds.
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct Cost {
    pub w: f64,
    pub s: f64,
    pub r: f64,
    pub b: f64,
    pub pi: f64,
}

impl Cost {
    /// `max(W, S) + R + B + Π`.
    pub fn total(&self) -> f64 {
        self.w.max(self.s) + self.r + self.b + self.pi
    }
}

/// `T(j, e)` (§3.2).
pub fn cost(i: &CostInput, cfg: &PlaceConfig) -> Cost {
    let w = if i.free_slot {
        0.0
    } else {
        i.earliest_end.max(0.0) + i.queued_work.max(0.0) / f64::from(i.slots.max(1))
    } + i.load_wait.max(0.0);
    let cas = i.missing_cas_bytes.unwrap_or(0.0).max(0.0);
    let s = if i.missing_paths <= 0.0
        && i.missing_bytes <= 0.0
        && i.peer_secs <= 0.0
        && cas <= 0.0
        && i.subst_bytes <= 0.0
    {
        0.0
    } else {
        let bytes = i.missing_bytes.max(0.0) * (1.0 - i.stats.dedup.clamp(0.0, 1.0))
            / i.stats.link_compression.max(f64::MIN_POSITIVE)
            + cas;
        i.stats.c_fixed
            + i.missing_paths.max(0.0) * i.stats.c_path
            + (bytes + i.subst_bytes.max(0.0)) / i.stats.bw_in.max(1.0)
            + i.peer_secs.max(0.0)
    };
    let r = i.est.max(0.0) / i.speed.max(1e-3) * i.crowding.max(1.0) + i.load_stall.max(0.0);
    let b = i.copy_back_bytes.max(0.0) / i.stats.bw_out.max(1.0);
    let n = i.n_eligible.max(1) as f64;
    let p = i.p_success.clamp(0.01, 1.0);
    let pi = (1.0 / p - 1.0) * r + cfg.lambda * (i.share - (1.0 + cfg.epsilon) / n).max(0.0) * r;
    Cost { w, s, r, b, pi }
}

/// PSI pressure (`some avg10`) below this is noise and adds nothing to `W`.
pub const PSI_FLOOR: f64 = 0.10;

/// What a remote's own load report (`Ping`, concern 169 (b)) adds to its
/// cost, seconds.
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct LoadCost {
    /// Added to `W`:
    /// - full although this daemon's pool for it has a free slot (its
    ///   other clients or orchestrators took them): `(queued + 1) × est₀ /
    ///   (2 × slots)`, the expected wait for one of its slots, each running
    ///   build being half done on average (`est₀`: the expected duration of
    ///   a job without history);
    /// - free space on its store (or build directory) below the bytes the
    ///   job would add there (`ship_bytes` + the output prior):
    ///   `remote-max-delay`, so the job goes elsewhere when anything else
    ///   can take it. A free size of 0 is "unknown" (the remote could not
    ///   stat it).
    pub wait: f64,
    /// Added to `R`: pressure `p = max(cpu, memory, io)` above
    /// [`PSI_FLOOR`]: `R × (p − floor)`, the share of the run spent
    /// stalled. It slows the run, which starts after staging; in `W` it
    /// would overlap (hide) `S` and, on a loaded host, erase the affinity
    /// of the machine that holds the inputs (concern 370).
    pub stall: f64,
    /// The remote is full although this daemon's pool for it has a free
    /// slot.
    pub full: bool,
}

/// The cost a remote's load report adds (see [`LoadCost`]); `free_here`:
/// this daemon's pool for it has a free slot.
pub fn load_wait(
    l: &crate::executor::RemoteLoad,
    free_here: bool,
    ship_bytes: f64,
    r: f64,
    cfg: &PlaceConfig,
) -> LoadCost {
    let full = free_here && l.slots_total > 0 && l.slots_free == 0;
    let mut wait = 0.0;
    if full {
        wait +=
            (l.queued as f64 + 1.0) * cfg.default_est.as_secs_f64() / (2.0 * l.slots_total as f64);
    }
    let p = l.psi_cpu.max(l.psi_mem).max(l.psi_io).clamp(0.0, 1.0);
    let stall = if p > PSI_FLOOR {
        r.max(0.0) * (p - PSI_FLOOR)
    } else {
        0.0
    };
    let out = cfg.out_bytes_prior as f64;
    let short = |free: u64, need: f64| free > 0 && (free as f64) < need;
    if short(l.free_store, ship_bytes.max(0.0) + out) || short(l.free_build, out) {
        wait += cfg.max_delay.as_secs_f64();
    }
    LoadCost { wait, stall, full }
}

/// One candidate of a selection.
#[derive(Debug, Clone, PartialEq)]
pub struct Scored {
    pub exec: ExecutorId,
    pub cost: Cost,
    pub free_slots: u32,
}

/// The outcome of a selection: indexes into the candidates.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Choice {
    pub chosen: usize,
    pub runner_up: Option<usize>,
}

/// §3.3 steps 2 and 4: argmin `T`; near-ties go to a power-of-two choice
/// weighted by free slots (`salt` makes it reproducible); delay cap: if
/// the chosen `W` exceeds `max_delay` and the runner-up waits less, the
/// runner-up. (The design's `max(2 × T(runner-up), max_delay)` could never
/// fire, since `T ≥ W` for the argmin: concern 141.) The job's estimate is
/// not known here: see [`choose_for`].
pub fn choose(cands: &[Scored], cfg: &PlaceConfig, salt: u64) -> Option<Choice> {
    choose_for(cands, cfg, salt, false)
}

/// Below this, the relative delay cap never fires, seconds.
pub const DELAY_FLOOR: f64 = 30.0;

/// [`choose`] for a job whose `est(j)` came from the build history
/// (`estimated`). Under [`Estimates::History`](super::estimate::Estimates)
/// the delay cap is then relative to the job (concern 141): a job does not
/// wait more than `max(DELAY_FLOOR, 2 × R)` on the chosen executor (and
/// never more than `max_delay`) when the runner-up waits less and costs at
/// most twice as much. A short job is not held back for a fast machine by
/// a queue of long ones whose estimates may be off; a long job may still
/// wait up to `max_delay` for one.
pub fn choose_for(
    cands: &[Scored],
    cfg: &PlaceConfig,
    salt: u64,
    estimated: bool,
) -> Option<Choice> {
    if cands.is_empty() {
        return None;
    }
    let mut order: Vec<usize> = (0..cands.len()).collect();
    order.sort_by(|&a, &b| {
        cands[a]
            .cost
            .total()
            .total_cmp(&cands[b].cost.total())
            .then(a.cmp(&b))
    });
    let best = cands[order[0]].cost.total();
    // A near-tie must also be near in `max(W, S)`: the window is relative
    // to `T`, which `R` dominates, so without this a candidate that must
    // ship inputs (or wait) for a few seconds ties with one that holds
    // them, and the free-slot choice gives the affinity away (seen in the
    // M5 benchmark with the 60 s default estimate).
    let ws = |i: usize| cands[i].cost.w.max(cands[i].cost.s);
    let ws_best = ws(order[0]);
    let ws_limit = ws_best + ws_best.abs() * cfg.tie + NEAR_TIE_ABS;
    let ties: Vec<usize> = order
        .iter()
        .copied()
        .take_while(|&i| cands[i].cost.total() <= best + best.abs() * cfg.tie)
        .filter(|&i| ws(i) <= ws_limit || cands[i].cost.total() < best)
        .collect();
    let mut chosen = order[0];
    if ties.len() > 1 {
        let h1 = mix(salt);
        let h2 = mix(h1);
        let n = ties.len() as u64;
        let a = ties[usize::try_from(h1 % n).unwrap_or(0)];
        let mut b = ties[usize::try_from(h2 % n).unwrap_or(0)];
        if a == b {
            b = ties[usize::try_from((h2 + 1) % n).unwrap_or(0)];
        }
        chosen = match cands[a].free_slots.cmp(&cands[b].free_slots) {
            std::cmp::Ordering::Greater => a,
            std::cmp::Ordering::Less => b,
            std::cmp::Ordering::Equal => {
                if cands[b].cost.total() < cands[a].cost.total() {
                    b
                } else {
                    a
                }
            }
        };
    }
    let runner_up = order.iter().copied().find(|&i| i != chosen);
    if let Some(r) = runner_up {
        let w = cands[chosen].cost.w;
        let relative = estimated && cfg.estimates == super::estimate::Estimates::History;
        let cap = if relative {
            (2.0 * cands[chosen].cost.r).max(DELAY_FLOOR)
        } else {
            f64::INFINITY
        };
        let relative_fires = w > cap
            && cands[r].cost.total() <= 2.0 * cands[chosen].cost.total()
            && cands[r].cost.w < w;
        if relative_fires || (w > cfg.max_delay.as_secs_f64() && cands[r].cost.w < w) {
            return Some(Choice {
                chosen: r,
                runner_up: Some(chosen),
            });
        }
    }
    Some(Choice { chosen, runner_up })
}

/// Chunk-level placement (M6c) may only move a job away from the
/// path-level (M5) choice when it ships at most this fraction of the
/// path-level choice's bytes ...
pub const CHUNK_SAVING: f64 = 0.9;
/// ... and at least this many bytes fewer.
pub const CHUNK_SAVING_ABS: f64 = (1 << 20) as f64;

/// Decision 35's E4 rule for chunk-level affinity (M6c): `path` and
/// `chunk` score the same candidates, in the same order, without and with
/// chunk samples (`docs/m6-design.md` §5); `bytes` is the chunk-level
/// estimate of the bytes each candidate would be sent, `None` where it has
/// no usable sample estimate for all its missing inputs (NAR sizes at `ρ`
/// are not comparable with stored CAS bytes). The chunk-level choice is
/// taken only when it agrees with the path-level one, or when both have
/// estimates and it ships clearly fewer bytes ([`CHUNK_SAVING`],
/// [`CHUNK_SAVING_ABS`]); otherwise the path-level choice stands. Chunk
/// samples thus only add affinity (they find where the content already
/// is); they never make shipping to another executor look cheaper than M5
/// would. Without this rule, chunk-level costs (stored, compressed bytes
/// against `narSize × (1 − ρ)`) traded home-link bytes for a little wall
/// clock with short jobs (`placesim affinity`: more bytes than path-level
/// on 3 of 5 seeds, the exact oracle too). Returns the choice and whether
/// it is the chunk-level one.
pub fn choose_guarded(
    path: &[Scored],
    chunk: &[Scored],
    bytes: &[Option<f64>],
    cfg: &PlaceConfig,
    salt: u64,
    estimated: bool,
) -> Option<(Choice, bool)> {
    let p = choose_for(path, cfg, salt, estimated)?;
    let Some(c) = choose_for(chunk, cfg, salt, estimated) else {
        return Some((p, false));
    };
    if c.chosen == p.chosen {
        return Some((c, true));
    }
    let at = |i: usize| bytes.get(i).copied().flatten().map(|b| b.max(0.0));
    match (at(p.chosen), at(c.chosen)) {
        (Some(theirs), Some(ours))
            if ours <= theirs * CHUNK_SAVING && ours + CHUNK_SAVING_ABS <= theirs =>
        {
            Some((c, true))
        }
        _ => Some((p, false)),
    }
}

/// Seconds of `max(W, S)` by which near-tied candidates may differ.
const NEAR_TIE_ABS: f64 = 0.5;

/// SplitMix64.
fn mix(x: u64) -> u64 {
    let mut z = x.wrapping_add(0x9e37_79b9_7f4a_7c15);
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    z ^ (z >> 31)
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn input() -> CostInput {
        CostInput {
            free_slot: true,
            earliest_end: 0.0,
            queued_work: 0.0,
            slots: 1,
            missing_paths: 0.0,
            missing_bytes: 0.0,
            peer_secs: 0.0,
            subst_bytes: 0.0,
            load_wait: 0.0,
            load_stall: 0.0,
            missing_cas_bytes: None,
            stats: ExecStats::default(),
            est: 60.0,
            speed: 1.0,
            crowding: 1.0,
            copy_back_bytes: 0.0,
            p_success: 1.0,
            share: 0.0,
            n_eligible: 2,
        }
    }

    /// Concern 370: two machines on equally loaded hosts (same PSI) differ
    /// only in that one holds the 8 MiB input. The stall must not hide the
    /// other's staging (`max(W, S)`), which made them tie and the choice a
    /// coin flip.
    #[test]
    fn pressure_does_not_hide_staging() {
        let cfg = PlaceConfig::default();
        let busy = crate::executor::RemoteLoad {
            slots_free: 1,
            slots_total: 1,
            psi_cpu: 0.6,
            ..Default::default()
        };
        let l = load_wait(&busy, true, 8e6, 60.0, &cfg);
        let holder = CostInput {
            load_wait: l.wait,
            load_stall: l.stall,
            ..input()
        };
        let stager = CostInput {
            missing_paths: 1.0,
            missing_bytes: 8e6,
            ..holder.clone()
        };
        let (h, s) = (cost(&holder, &cfg), cost(&stager, &cfg));
        assert!(h.w == 0.0 && (h.r - 90.0).abs() < 1e-9, "{h:?}");
        assert!(s.total() > h.total() + 0.5, "{h:?} {s:?}");
        let cands = [scored("stager", &stager, 1), scored("holder", &holder, 1)];
        for salt in 0..64 {
            assert_eq!(choose(&cands, &cfg, salt).map(|c| c.chosen), Some(1));
        }
    }

    #[test]
    fn load_reports_add_to_the_wait() {
        let cfg = PlaceConfig::default();
        let idle = crate::executor::RemoteLoad {
            slots_free: 2,
            slots_total: 4,
            free_store: 10 << 30,
            free_build: 10 << 30,
            ..Default::default()
        };
        assert_eq!(load_wait(&idle, true, 1e6, 60.0, &cfg), LoadCost::default());
        // Full although our pool has room: (queued + 1) × 60 / (2 × 4).
        let full = crate::executor::RemoteLoad {
            slots_free: 0,
            queued: 3,
            ..idle
        };
        let l = load_wait(&full, true, 0.0, 60.0, &cfg);
        assert_eq!((l.wait, l.full), (30.0, true));
        // Full by our own jobs: the queue model already counts them.
        assert_eq!(
            load_wait(&full, false, 0.0, 60.0, &cfg),
            LoadCost::default()
        );
        // Pressure below the floor is noise; above it, R × (p − floor),
        // added to `R`, not `W`.
        let quiet = crate::executor::RemoteLoad {
            psi_cpu: 0.05,
            ..idle
        };
        assert_eq!(
            load_wait(&quiet, true, 0.0, 60.0, &cfg),
            LoadCost::default()
        );
        let busy = crate::executor::RemoteLoad {
            psi_mem: 0.6,
            ..idle
        };
        let l = load_wait(&busy, true, 0.0, 60.0, &cfg);
        assert!((l.stall - 30.0).abs() < 1e-9 && l.wait == 0.0, "{l:?}");
        // Short of disk: `remote-max-delay`; 0 is unknown.
        let tight = crate::executor::RemoteLoad {
            free_store: 1 << 20,
            ..idle
        };
        assert_eq!(load_wait(&tight, true, 2e6, 60.0, &cfg).wait, 600.0);
        let unknown = crate::executor::RemoteLoad {
            free_store: 0,
            free_build: 0,
            ..idle
        };
        assert_eq!(load_wait(&unknown, true, 1e12, 60.0, &cfg).wait, 0.0);
    }

    fn scored(name: &str, i: &CostInput, free: u32) -> Scored {
        Scored {
            exec: ExecutorId(name.into()),
            cost: cost(i, &PlaceConfig::default()),
            free_slots: free,
        }
    }

    #[test]
    fn affinity_bytes_vs_load_vs_speed() {
        let cfg = PlaceConfig::default();
        // A has the inputs; B must receive 1 GB (80 s at 100 Mbit/s).
        let a = input();
        let b = CostInput {
            missing_paths: 100.0,
            missing_bytes: 1e9,
            ..input()
        };
        let c = choose(&[scored("a", &a, 1), scored("b", &b, 1)], &cfg, 0).unwrap();
        assert_eq!(c.chosen, 0);
        // A busy for 5 minutes: shipping to B wins.
        let a_busy = CostInput {
            free_slot: false,
            earliest_end: 300.0,
            ..input()
        };
        let c = choose(&[scored("a", &a_busy, 0), scored("b", &b, 1)], &cfg, 0).unwrap();
        assert_eq!(c.chosen, 1);
        // B four times as fast: worth the shipping for a 10-minute job.
        let a_long = CostInput {
            est: 600.0,
            ..input()
        };
        let b_fast = CostInput {
            est: 600.0,
            speed: 4.0,
            ..b.clone()
        };
        let c = choose(&[scored("a", &a_long, 1), scored("b", &b_fast, 1)], &cfg, 0).unwrap();
        assert_eq!(c.chosen, 1);
    }

    #[test]
    fn wait_and_ship_overlap() {
        let cfg = PlaceConfig::default();
        // Staging (80 s) during a 60 s wait costs max(W, S), not the sum.
        let i = CostInput {
            free_slot: false,
            earliest_end: 60.0,
            missing_paths: 1.0,
            missing_bytes: 1e9 - 0.31 * 12.5e6,
            ..input()
        };
        let c = cost(&i, &cfg);
        assert!((c.w - 60.0).abs() < 1e-9);
        assert!((c.total() - (c.s + 60.0)).abs() < 1e-9);
        assert!(c.s > c.w);
    }

    /// Concern 141 under `placement-estimates = history`: a short job with
    /// an estimate does not wait more than `max(30 s, 2 × R)` for a fast
    /// machine when another can start it at most 2× slower; a long one
    /// waits; without an estimate only `max_delay` caps.
    #[test]
    fn relative_delay_cap_with_estimates() {
        let cfg = PlaceConfig {
            estimates: super::super::estimate::Estimates::History,
            ..PlaceConfig::default()
        };
        // Fast machine busy for 50 s, R = 20 / 4 = 5 s: T = 55; the slow
        // one (speed 0.25) is free: T = 80.
        let fast_busy = |est: f64| CostInput {
            free_slot: false,
            earliest_end: 50.0,
            est,
            speed: 4.0,
            ..input()
        };
        let slow_free = |est: f64| CostInput {
            est,
            speed: 0.25,
            ..input()
        };
        let pick = |est: f64, estimated: bool, cfg: &PlaceConfig| {
            let c = [
                scored("fast", &fast_busy(est), 0),
                scored("slow", &slow_free(est), 1),
            ];
            choose_for(&c, cfg, 0, estimated).unwrap().chosen
        };
        assert_eq!(pick(20.0, true, &cfg), 1, "short: not held back");
        assert_eq!(pick(20.0, false, &cfg), 0, "no estimate: argmin");
        assert_eq!(pick(20.0, true, &PlaceConfig::default()), 0, "off");
        // A long job (R = 150 s on fast): waiting 50 s is within 2 × R.
        assert_eq!(pick(600.0, true, &cfg), 0, "long: waits for fast");
        // The runner-up more than 2× worse: wait (T 55 vs 160).
        assert_eq!(pick(40.0, true, &cfg), 0);
        // `max_delay` still caps a long job.
        let tight = PlaceConfig {
            max_delay: Duration::from_secs(40),
            ..cfg.clone()
        };
        assert_eq!(pick(600.0, true, &tight), 1);
    }

    #[test]
    fn delay_cap_takes_runner_up() {
        let cfg = PlaceConfig {
            max_delay: Duration::from_secs(10),
            ..PlaceConfig::default()
        };
        // a: wait 20 s, then a 1 s run (T = 21); b: free, 30 s (T = 30).
        let busy = CostInput {
            free_slot: false,
            earliest_end: 20.0,
            est: 1.0,
            ..input()
        };
        let free = CostInput {
            est: 30.0,
            ..input()
        };
        let c = choose(&[scored("a", &busy, 0), scored("b", &free, 1)], &cfg, 0).unwrap();
        assert_eq!(
            c,
            Choice {
                chosen: 1,
                runner_up: Some(0)
            }
        );
        // Under the cap, the argmin stays.
        let cfg = PlaceConfig::default();
        let c = choose(&[scored("a", &busy, 0), scored("b", &free, 1)], &cfg, 0).unwrap();
        assert_eq!(c.chosen, 0);
    }

    #[test]
    fn near_ties_prefer_free_slots() {
        let cfg = PlaceConfig::default();
        let a = input();
        let b = CostInput {
            est: 61.0,
            ..input()
        };
        for salt in 0..32 {
            let c = choose(&[scored("a", &a, 1), scored("b", &b, 4)], &cfg, salt).unwrap();
            assert_eq!(c.chosen, 1);
        }
    }

    #[test]
    fn near_ties_keep_affinity() {
        let cfg = PlaceConfig::default();
        // Both free; `a` holds the inputs, `b` must ship 2 s worth (T is
        // within 5% because R = 60 s dominates). `b` has more free slots.
        let a = input();
        let b = CostInput {
            missing_paths: 1.0,
            missing_bytes: 1.7 * 12.5e6,
            ..input()
        };
        for salt in 0..32 {
            let c = choose(&[scored("a", &a, 1), scored("b", &b, 4)], &cfg, salt).unwrap();
            assert_eq!(c.chosen, 0);
        }
        // A busy holder against a free one that ships a little: still a
        // tie, decided by free slots (W, not S, separates them).
        let busy = CostInput {
            free_slot: false,
            earliest_end: 1.0,
            ..input()
        };
        let ship = CostInput {
            missing_paths: 1.0,
            missing_bytes: 0.5 * 12.5e6,
            ..input()
        };
        for salt in 0..32 {
            let c = choose(&[scored("a", &busy, 0), scored("b", &ship, 1)], &cfg, salt).unwrap();
            assert_eq!(c.chosen, 1);
        }
    }

    /// Decision 35's E4: chunk samples only move a job off the path-level
    /// choice towards clearly fewer bytes.
    #[test]
    fn chunk_level_only_moves_towards_fewer_bytes() {
        let cfg = PlaceConfig::default();
        // `a` holds the inputs but is busy for 10 s; `b` is free.
        // Path-level costs `b` at the NAR size (200 MB: 16 s), chunk-level
        // at its compressed missing chunks (50 MB: 4 s).
        let a = CostInput {
            free_slot: false,
            earliest_end: 10.0,
            ..input()
        };
        let b_path = CostInput {
            missing_paths: 10.0,
            missing_bytes: 200e6,
            ..input()
        };
        let b_chunk = CostInput {
            missing_paths: 10.0,
            missing_cas_bytes: Some(50e6),
            ..input()
        };
        let path = [scored("a", &a, 0), scored("b", &b_path, 1)];
        let chunk = [scored("a", &a, 0), scored("b", &b_chunk, 1)];
        assert_eq!(choose(&path, &cfg, 0).unwrap().chosen, 0);
        assert_eq!(choose(&chunk, &cfg, 0).unwrap().chosen, 1);
        // `b` would be sent more than `a` (nothing): the path-level choice.
        let bytes = [Some(0.0), Some(50e6)];
        let (c, chunked) = choose_guarded(&path, &chunk, &bytes, &cfg, 0, false).unwrap();
        assert_eq!((c.chosen, chunked), (0, false));
        // No usable estimate for one of them: the path-level choice.
        let (c, chunked) =
            choose_guarded(&path, &chunk, &[None, Some(0.0)], &cfg, 0, false).unwrap();
        assert_eq!((c.chosen, chunked), (0, false));
        // Chunk-level finds that `b` lacks far less than `a`: it moves.
        let bytes = [Some(150e6), Some(50e6)];
        let (c, chunked) = choose_guarded(&path, &chunk, &bytes, &cfg, 0, false).unwrap();
        assert_eq!((c.chosen, chunked), (1, true));
        // ... but not for a saving under 10% or 1 MiB.
        for bytes in [[Some(52e6), Some(50e6)], [Some(1.5e6), Some(0.6e6)]] {
            let (c, _) = choose_guarded(&path, &chunk, &bytes, &cfg, 0, false).unwrap();
            assert_eq!(c.chosen, 0, "{bytes:?}");
        }
        // Agreement: the chunk-level choice (and its costs).
        let (c, chunked) = choose_guarded(&chunk, &chunk, &[None, None], &cfg, 0, false).unwrap();
        assert_eq!((c.chosen, chunked), (1, true));
    }

    #[test]
    fn peer_transfers_do_not_use_homes_uplink() {
        let cfg = PlaceConfig::default();
        // 1 GB: 80 s over home's 100 Mbit/s, 8 s from a peer at 1 Gbit/s.
        let relayed = CostInput {
            missing_paths: 1.0,
            missing_bytes: 1e9,
            ..input()
        };
        let direct = CostInput {
            missing_paths: 1.0,
            peer_secs: 1e9 / 125e6,
            ..input()
        };
        let (r, d) = (cost(&relayed, &cfg), cost(&direct, &cfg));
        assert!((r.s - d.s - 72.0).abs() < 1e-6, "{r:?} {d:?}");
        assert!(d.s > 8.0);
        let c = choose(
            &[scored("r", &relayed, 1), scored("d", &direct, 1)],
            &cfg,
            0,
        )
        .unwrap();
        assert_eq!(c.chosen, 1);
    }

    #[test]
    fn flaky_and_overloaded_cost_more() {
        let cfg = PlaceConfig::default();
        let base = cost(&input(), &cfg).total();
        let flaky = cost(
            &CostInput {
                p_success: 0.5,
                ..input()
            },
            &cfg,
        );
        assert!(flaky.total() > base);
        let hot = cost(
            &CostInput {
                share: 0.9,
                ..input()
            },
            &cfg,
        );
        assert!(hot.total() > base);
    }

    proptest! {
        /// §8.4: monotone in W and S.
        #[test]
        fn monotone_in_wait_and_ship(
            end in 0.0f64..1e4, extra in 0.0f64..1e4,
            bytes in 0.0f64..1e10, more in 0.0f64..1e10, est in 0.0f64..1e4,
        ) {
            let cfg = PlaceConfig::default();
            let i = CostInput { free_slot: false, earliest_end: end, missing_paths: 1.0,
                missing_bytes: bytes, est, ..input() };
            let j = CostInput { earliest_end: end + extra, ..i.clone() };
            let k = CostInput { missing_bytes: bytes + more, ..i.clone() };
            prop_assert!(cost(&j, &cfg).total() >= cost(&i, &cfg).total());
            prop_assert!(cost(&k, &cfg).total() >= cost(&i, &cfg).total());
        }
    }
}
