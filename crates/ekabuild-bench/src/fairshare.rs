//! `ekabuild-placesim fairshare`: M7d's `bench-fairshare`, simulator part
//! (`docs/m7-design.md` §5.2): 2–3 orchestrators with different
//! `peer-share` weights share two builders.
//!
//! Three builder policies:
//!
//! - **fifo** (no reservations; what ekabuildd builders do today): each
//!   orchestrator keeps at most `slots` jobs outstanding per builder (its
//!   machine `max-jobs`), sends a ready job to the builder where it has
//!   fewest outstanding, and the builder runs what arrives in arrival
//!   order;
//! - **drf**: each ready job is reserved on one builder (`ReserveSlot`)
//!   and bound at once (`ReserveBind` while queued, then the build), as
//!   ekabuildd orchestrators do; the builder starts it when the weighted
//!   DRF order of the real grant table
//!   (`ekabuild_sched::place::reserve::DrfQueue`) grants it;
//! - **drf+late**: each job reserves on both builders (Sparrow late
//!   binding: the builders are identical, so their `T` near-tie), binds
//!   the first grant (`ReserveBind` after the grant) and cancels the
//!   other.
//!
//! Messages take `rtt / 2` each way; under drf+late a grant holds its
//! slot idle until the bind arrives. Queued reservations are kept alive by polling, as
//! orchestrators do. There is no data movement: this measures admission
//! only (placement's affinity is `sweep`'s and `estimates`' business).
//!
//! Metrics, per scenario and policy:
//!
//! - under **saturation** (every orchestrator has a ready job not
//!   running), each orchestrator's share of the slot-seconds that ran,
//!   against its weight's share: the largest relative deviation and Jain's
//!   index over `share / target` (1 is perfectly proportional);
//! - makespan per orchestrator (its last result back home);
//! - **idle slot-seconds** while the builder's queue was non-empty (the
//!   design's metric: a work-conservation loss; granted-but-unbound slots
//!   count as idle), and while any orchestrator had a ready job waiting
//!   (also counts the round trip before a new job reaches a builder);
//! - **churn**: cancels per bound job.

use std::cmp::Reverse;
use std::collections::{BTreeSet, BinaryHeap, HashMap};
use std::time::Duration;

use clap::Args;
use ekabuild_sched::place::reserve::{
    Capacity, Demand, DrfConfig, DrfQueue, MAX_RESERVE_TTL, State, Token,
};

#[derive(Debug, Clone, Args)]
pub(crate) struct FairshareArgs {
    /// Slots per builder.
    #[arg(long, default_value_t = 4)]
    slots: u32,
    /// Round trip between an orchestrator and a builder, seconds.
    #[arg(long, default_value_t = 0.05)]
    rtt: f64,
    /// Jobs per fan-out orchestrator.
    #[arg(long, default_value_t = 400)]
    jobs: usize,
    #[arg(long, default_value_t = 1)]
    seed: u64,
    /// Reservations an orchestrator keeps per builder, in multiples of
    /// its slots (ekabuildd today: 1, the machine's `max-jobs`).
    #[arg(long, default_value_t = 1)]
    depth: u32,
    /// The estimate orchestrators state with each reservation, seconds;
    /// `0`: none, as ekabuildd orchestrators today, and the builder
    /// charges what the orchestrator's slots were held lately
    /// (`DrfQueue::typical_hold`), else 60 s; unset: each job's exact run
    /// time.
    #[arg(long)]
    est: Option<f64>,
}

/// One job of an orchestrator's workload.
#[derive(Debug, Clone)]
pub(crate) struct SJob {
    run: f64,
    deps: Vec<usize>,
}

#[derive(Debug, Clone)]
pub(crate) struct Orch {
    name: String,
    weight: f64,
    jobs: Vec<SJob>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Mode {
    Fifo,
    Drf,
    DrfLate,
}

impl Mode {
    fn name(self) -> &'static str {
        match self {
            Self::Fifo => "fifo",
            Self::Drf => "drf",
            Self::DrfLate => "drf+late",
        }
    }
}

/// A tiny deterministic generator (no `rand` in the workspace).
struct Lcg(u64);

impl Lcg {
    fn next(&mut self) -> f64 {
        self.0 = self
            .0
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        (self.0 >> 11) as f64 / (1u64 << 53) as f64
    }
}

/// `n` independent jobs of `lo..hi` seconds.
pub(crate) fn fan_out(n: usize, lo: f64, hi: f64, seed: u64) -> Vec<SJob> {
    let mut g = Lcg(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1);
    (0..n)
        .map(|_| SJob {
            run: lo + (hi - lo) * g.next(),
            deps: Vec::new(),
        })
        .collect()
}

/// W1: `chains` chains of `stages` builds of `run` seconds.
pub(crate) fn pipeline(chains: usize, stages: usize, run: f64) -> Vec<SJob> {
    let mut jobs = Vec::new();
    for _ in 0..chains {
        for s in 0..stages {
            let deps = if s == 0 {
                Vec::new()
            } else {
                vec![jobs.len() - 1]
            };
            jobs.push(SJob { run, deps });
        }
    }
    jobs
}

#[derive(Debug, Clone, PartialEq)]
pub(crate) struct Report {
    pub(crate) mode: Mode,
    /// Per orchestrator: share of saturated run slot-seconds, target.
    pub(crate) shares: Vec<(f64, f64)>,
    pub(crate) saturated: f64,
    pub(crate) jain: f64,
    pub(crate) max_dev: f64,
    pub(crate) makespans: Vec<f64>,
    pub(crate) idle: f64,
    /// Idle slot-seconds while any orchestrator had a ready job waiting.
    pub(crate) idle_any: f64,
    pub(crate) bound: u64,
    pub(crate) cancels: u64,
}

impl Report {
    pub(crate) fn churn(&self) -> f64 {
        if self.bound == 0 {
            0.0
        } else {
            self.cancels as f64 / self.bound as f64
        }
    }
}

#[derive(Debug, Clone)]
enum Ev {
    /// FIFO: a job reaches builder `b`.
    Arrive { b: usize, o: usize, j: usize },
    /// A reservation for job `j` reaches `b`.
    Reserve { b: usize, o: usize, j: usize },
    /// A grant reaches orchestrator `o`.
    Grant { o: usize, b: usize, t: Token },
    /// A bind reaches `b`.
    Bind {
        b: usize,
        o: usize,
        j: usize,
        t: Token,
    },
    /// A cancel reaches `b`.
    Cancel { b: usize, t: Token },
    /// A run ends on `b`.
    End {
        b: usize,
        o: usize,
        j: usize,
        t: Option<Token>,
    },
    /// The result reaches `o`.
    Done { o: usize, j: usize },
    /// Orchestrators poll their queued reservations.
    Poll,
}

/// Time-ordered events (bit patterns of non-negative `f64`s order as
/// the values), FIFO among equal times.
#[derive(Default)]
struct Events {
    heap: BinaryHeap<Reverse<(u64, usize)>>,
    evs: Vec<Option<Ev>>,
}

impl Events {
    fn push(&mut self, t: f64, e: Ev) {
        self.evs.push(Some(e));
        self.heap
            .push(Reverse((t.max(0.0).to_bits(), self.evs.len() - 1)));
    }

    fn pop(&mut self) -> Option<(f64, Ev)> {
        loop {
            let Reverse((t, i)) = self.heap.pop()?;
            if let Some(e) = self.evs.get_mut(i).and_then(Option::take) {
                return Some((f64::from_bits(t), e));
            }
        }
    }
}

struct Builder {
    slots: u32,
    running: u32,
    fifo: std::collections::VecDeque<(usize, usize)>,
    table: DrfQueue,
    /// Token -> (orchestrator, job).
    tokens: HashMap<Token, (usize, usize)>,
}

struct OState {
    left_deps: Vec<usize>,
    dependents: Vec<Vec<usize>>,
    /// Ready, not yet sent (FIFO) or reserved (DRF).
    ready: BTreeSet<usize>,
    /// Ready and not running yet (demand), for saturation.
    waiting: BTreeSet<usize>,
    out: Vec<u32>,
    reserved: HashMap<usize, Vec<(usize, Token)>>,
    bound: BTreeSet<usize>,
    done: usize,
    makespan: f64,
    ran: f64,
}

/// Run `orchs` on `builders` builders of `slots` slots under `mode`.
pub(crate) fn simulate(
    orchs: &[Orch],
    builders: usize,
    slots: u32,
    rtt: f64,
    mode: Mode,
    depth: u32,
    est: Option<f64>,
) -> Report {
    let half = rtt / 2.0;
    let weights: HashMap<String, f64> = orchs.iter().map(|o| (o.name.clone(), o.weight)).collect();
    let mut bs: Vec<Builder> = (0..builders)
        .map(|i| Builder {
            slots,
            running: 0,
            fifo: Default::default(),
            table: DrfQueue::new(
                DrfConfig {
                    capacity: Capacity { slots, memory: 0 },
                    weights: weights.clone(),
                    max_queued: usize::MAX,
                    ..DrfConfig::default()
                },
                i as u64 + 1,
            ),
            tokens: HashMap::new(),
        })
        .collect();
    let mut os: Vec<OState> = orchs
        .iter()
        .map(|o| {
            let mut dependents = vec![Vec::new(); o.jobs.len()];
            for (j, job) in o.jobs.iter().enumerate() {
                for &d in &job.deps {
                    dependents[d].push(j);
                }
            }
            let left_deps: Vec<usize> = o.jobs.iter().map(|j| j.deps.len()).collect();
            let ready: BTreeSet<usize> = (0..o.jobs.len()).filter(|&j| left_deps[j] == 0).collect();
            OState {
                left_deps,
                dependents,
                waiting: ready.clone(),
                ready,
                out: vec![0; builders],
                reserved: HashMap::new(),
                bound: BTreeSet::new(),
                done: 0,
                makespan: 0.0,
                ran: 0.0,
            }
        })
        .collect();
    let mut q = Events::default();
    let dur = |s: f64| Duration::from_secs_f64(s.max(0.0));
    let mut now = 0.0f64;
    let mut last = 0.0f64;
    let n_o = orchs.len();
    // Saturated run slot-seconds per orchestrator, and idle slot-seconds.
    let mut sat_run = vec![0.0f64; n_o];
    let mut saturated = 0.0f64;
    let mut idle = 0.0f64;
    let mut idle_any = 0.0f64;
    let mut running_of = vec![0u32; n_o];
    let (mut bound_n, mut cancels) = (0u64, 0u64);
    let total_slots = slots as f64 * builders as f64;
    let mut polled = false;

    // Dispatch what each orchestrator can.
    macro_rules! dispatch {
        ($o:expr) => {{
            let o: usize = $o;
            // FIFO: the machine's `max-jobs`; reservations may queue
            // `depth` times that on the builder.
            let cap = if mode == Mode::Fifo {
                slots
            } else {
                slots * depth.max(1)
            };
            let st = &mut os[o];
            let mut sent = Vec::new();
            for &j in st.ready.iter() {
                // Builders with room for this orchestrator, fewest first.
                let mut cands: Vec<usize> = (0..builders).filter(|&b| st.out[b] < cap).collect();
                if cands.is_empty() {
                    break;
                }
                cands.sort_by_key(|&b| (st.out[b], b));
                let targets: Vec<usize> = match mode {
                    Mode::Fifo | Mode::Drf => vec![cands[0]],
                    Mode::DrfLate => cands.into_iter().take(2).collect(),
                };
                for &b in &targets {
                    st.out[b] += 1;
                }
                sent.push((j, targets));
            }
            for (j, targets) in sent {
                os[o].ready.remove(&j);
                for b in targets {
                    let e = match mode {
                        Mode::Fifo => Ev::Arrive { b, o, j },
                        _ => Ev::Reserve { b, o, j },
                    };
                    q.push(now + half, e);
                }
            }
        }};
    }
    // Send grants the builder's table made.
    macro_rules! grants {
        ($b:expr) => {{
            let b: usize = $b;
            for t in bs[b].table.take_granted() {
                let Some(&(o, j)) = bs[b].tokens.get(&t) else {
                    continue;
                };
                if bs[b].table.status(t, dur(now)) == Ok(State::Bound) {
                    // Bound when granted: the build was waiting here.
                    os[o].bound.insert(j);
                    os[o].reserved.remove(&j);
                    bound_n += 1;
                    bs[b].running += 1;
                    running_of[o] += 1;
                    os[o].waiting.remove(&j);
                    let end = now + orchs[o].jobs[j].run;
                    q.push(
                        end,
                        Ev::End {
                            b,
                            o,
                            j,
                            t: Some(t),
                        },
                    );
                } else {
                    q.push(now + half, Ev::Grant { o, b, t });
                }
            }
        }};
    }
    for o in 0..n_o {
        dispatch!(o);
    }
    if mode != Mode::Fifo {
        q.push(5.0, Ev::Poll);
    }
    while let Some((t, ev)) = q.pop() {
        now = t;
        // Integrate the state since the last event.
        let dt = now - last;
        if dt > 0.0 {
            let any_waiting = os.iter().any(|s| !s.waiting.is_empty());
            let all_waiting = os.iter().all(|s| !s.waiting.is_empty());
            let busy: u32 = bs.iter().map(|b| b.running).sum();
            if any_waiting {
                idle_any += (total_slots - f64::from(busy)) * dt;
            }
            for b in &bs {
                if !b.fifo.is_empty() || b.table.queued() > 0 {
                    idle += f64::from(b.slots - b.running) * dt;
                }
            }
            if all_waiting {
                saturated += dt;
                for (o, r) in running_of.iter().enumerate() {
                    sat_run[o] += f64::from(*r) * dt;
                }
            }
            last = now;
        }
        match ev {
            Ev::Arrive { b, o, j } => {
                bs[b].fifo.push_back((o, j));
                while bs[b].running < bs[b].slots {
                    let Some((o2, j2)) = bs[b].fifo.pop_front() else {
                        break;
                    };
                    bs[b].running += 1;
                    running_of[o2] += 1;
                    os[o2].waiting.remove(&j2);
                    let end = now + orchs[o2].jobs[j2].run;
                    q.push(
                        end,
                        Ev::End {
                            b,
                            o: o2,
                            j: j2,
                            t: None,
                        },
                    );
                }
            }
            Ev::Reserve { b, o, j } => {
                let r = match est {
                    Some(e) if e <= 0.0 => bs[b].table.reserve_unstated(
                        &orchs[o].name,
                        Demand::default(),
                        Duration::from_secs(60),
                        MAX_RESERVE_TTL,
                        dur(now),
                    ),
                    _ => bs[b].table.reserve(
                        &orchs[o].name,
                        Demand::default(),
                        dur(est.unwrap_or(orchs[o].jobs[j].run)),
                        MAX_RESERVE_TTL,
                        dur(now),
                    ),
                };
                if let Ok((t, _)) = r {
                    bs[b].tokens.insert(t, (o, j));
                    os[o].reserved.entry(j).or_default().push((b, t));
                    if mode == Mode::Drf {
                        // One candidate: `ReserveBind` and the build follow
                        // the reservation at once; it starts when granted.
                        let _ = bs[b].table.bind_when_granted(t, dur(now));
                    }
                }
                grants!(b);
            }
            Ev::Grant { o, b, t } => {
                let Some(&(_, j)) = bs[b].tokens.get(&t) else {
                    continue;
                };
                let st = &mut os[o];
                if st.bound.contains(&j) {
                    // Late binding: the job went elsewhere first, and this
                    // twin's cancel is already on its way (the slot idles
                    // until it arrives).
                    continue;
                }
                st.bound.insert(j);
                bound_n += 1;
                let others: Vec<(usize, Token)> = st
                    .reserved
                    .remove(&j)
                    .unwrap_or_default()
                    .into_iter()
                    .filter(|x| x.1 != t)
                    .collect();
                for (b2, t2) in others {
                    st.out[b2] -= 1;
                    cancels += 1;
                    q.push(now + half, Ev::Cancel { b: b2, t: t2 });
                }
                q.push(now + half, Ev::Bind { b, o, j, t });
                dispatch!(o);
            }
            Ev::Bind { b, o, j, t } => {
                if bs[b].table.bind(t, dur(now)).is_ok() {
                    bs[b].running += 1;
                    running_of[o] += 1;
                    os[o].waiting.remove(&j);
                    let end = now + orchs[o].jobs[j].run;
                    q.push(
                        end,
                        Ev::End {
                            b,
                            o,
                            j,
                            t: Some(t),
                        },
                    );
                } else {
                    // Expired before the bind arrived: reserve again.
                    os[o].bound.remove(&j);
                    os[o].out[b] -= 1;
                    os[o].ready.insert(j);
                    dispatch!(o);
                }
                grants!(b);
            }
            Ev::Cancel { b, t } => {
                bs[b].table.cancel(t, dur(now));
                bs[b].tokens.remove(&t);
                grants!(b);
            }
            Ev::End { b, o, j, t } => {
                bs[b].running -= 1;
                running_of[o] -= 1;
                os[o].ran += orchs[o].jobs[j].run;
                if let Some(t) = t {
                    bs[b].table.release(t, dur(now));
                    bs[b].tokens.remove(&t);
                    grants!(b);
                } else {
                    while bs[b].running < bs[b].slots {
                        let Some((o2, j2)) = bs[b].fifo.pop_front() else {
                            break;
                        };
                        bs[b].running += 1;
                        running_of[o2] += 1;
                        os[o2].waiting.remove(&j2);
                        let end = now + orchs[o2].jobs[j2].run;
                        q.push(
                            end,
                            Ev::End {
                                b,
                                o: o2,
                                j: j2,
                                t: None,
                            },
                        );
                    }
                }
                os[o].out[b] -= 1;
                q.push(now + half, Ev::Done { o, j });
            }
            Ev::Done { o, j } => {
                let st = &mut os[o];
                st.done += 1;
                st.makespan = now;
                for d in st.dependents[j].clone() {
                    st.left_deps[d] -= 1;
                    if st.left_deps[d] == 0 {
                        st.ready.insert(d);
                        st.waiting.insert(d);
                    }
                }
                dispatch!(o);
            }
            Ev::Poll => {
                for b in bs.iter_mut() {
                    let toks: Vec<Token> = b.tokens.keys().copied().collect();
                    for t in toks {
                        b.table.touch(t, dur(now));
                    }
                }
                polled = true;
                if os.iter().zip(orchs).any(|(s, o)| s.done < o.jobs.len()) {
                    q.push(now + 5.0, Ev::Poll);
                }
            }
        }
    }
    let _ = polled;
    let total: f64 = sat_run.iter().sum();
    let wsum: f64 = orchs.iter().map(|o| o.weight).sum();
    let shares: Vec<(f64, f64)> = orchs
        .iter()
        .zip(&sat_run)
        .map(|(o, r)| (if total > 0.0 { r / total } else { 0.0 }, o.weight / wsum))
        .collect();
    let xs: Vec<f64> = shares.iter().map(|(s, t)| s / t).collect();
    let jain = {
        let s: f64 = xs.iter().sum();
        let s2: f64 = xs.iter().map(|x| x * x).sum();
        if s2 > 0.0 {
            s * s / (xs.len() as f64 * s2)
        } else {
            0.0
        }
    };
    let max_dev = xs.iter().map(|x| (x - 1.0).abs()).fold(0.0, f64::max);
    Report {
        mode,
        shares,
        saturated,
        jain,
        max_dev,
        makespans: os.iter().map(|s| s.makespan).collect(),
        idle,
        idle_any,
        bound: bound_n,
        cancels,
    }
}

/// The benchmark's scenarios: name and orchestrators.
pub(crate) fn scenarios(jobs: usize, seed: u64) -> Vec<(&'static str, Vec<Orch>)> {
    let o = |name: &str, weight: f64, jobs: Vec<SJob>| Orch {
        name: name.to_owned(),
        weight,
        jobs,
    };
    vec![
        (
            "S1 two fan-outs, weights 2:1",
            vec![
                o("o1", 2.0, fan_out(jobs, 1.0, 10.0, seed)),
                o("o2", 1.0, fan_out(jobs, 1.0, 10.0, seed + 1)),
            ],
        ),
        (
            "S2 three fan-outs, weights 1:1:2",
            vec![
                o("o1", 1.0, fan_out(jobs, 1.0, 10.0, seed + 2)),
                o("o2", 1.0, fan_out(jobs, 1.0, 10.0, seed + 3)),
                o("o3", 2.0, fan_out(jobs, 1.0, 10.0, seed + 4)),
            ],
        ),
        (
            "S3 three fan-outs, weights 3:2:1, short jobs",
            vec![
                o("o1", 3.0, fan_out(jobs, 0.5, 2.0, seed + 5)),
                o("o2", 2.0, fan_out(jobs, 0.5, 2.0, seed + 6)),
                o("o3", 1.0, fan_out(jobs, 0.5, 2.0, seed + 7)),
            ],
        ),
        (
            "S4 W1 pipeline vs 500-job fan-out, weights 1:1",
            vec![
                o("w1", 1.0, pipeline(2, 3, 5.0)),
                o("fan", 1.0, fan_out(500, 1.0, 1.0, seed + 8)),
            ],
        ),
        (
            "S5 one orchestrator (W1 + fan-out)",
            vec![o("solo", 1.0, {
                let mut v = pipeline(2, 3, 5.0);
                v.extend(fan_out(jobs, 1.0, 10.0, seed + 9));
                v
            })],
        ),
    ]
}

pub(crate) fn run(a: &FairshareArgs) {
    println!(
        "2 builders x {} slots, rtt {} s, reservation depth {}; shares are of run slot-seconds while every orchestrator had a ready job waiting\n",
        a.slots, a.rtt, a.depth
    );
    let mut exit_shares = true;
    let mut fifo_unfair = false;
    let mut idle_ok = true;
    let mut churn_ok = true;
    let mut solo_ok = true;
    let mut late_solo = 1.0;
    for (name, orchs) in scenarios(a.jobs, a.seed) {
        println!("### {name}\n");
        println!(
            "| policy | saturated s | shares (target) | max dev | Jain | makespans s | idle slot-s (queue / any waiting) | churn |"
        );
        println!("|---|---|---|---|---|---|---|---|");
        let reps: Vec<Report> = [Mode::Fifo, Mode::Drf, Mode::DrfLate]
            .into_iter()
            .map(|m| simulate(&orchs, 2, a.slots, a.rtt, m, a.depth, a.est))
            .collect();
        for r in &reps {
            println!(
                "| {} | {:.0} | {} | {:.1}% | {:.4} | {} | {:.1} / {:.0} | {:.2} |",
                r.mode.name(),
                r.saturated,
                r.shares
                    .iter()
                    .zip(&orchs)
                    .map(|((s, t), o)| format!("{} {:.3} ({:.3})", o.name, s, t))
                    .collect::<Vec<_>>()
                    .join(", "),
                r.max_dev * 100.0,
                r.jain,
                r.makespans
                    .iter()
                    .map(|m| format!("{m:.1}"))
                    .collect::<Vec<_>>()
                    .join(" / "),
                r.idle,
                r.idle_any,
                r.churn()
            );
        }
        println!();
        let fifo = &reps[0];
        if orchs.len() > 1 && orchs.iter().any(|o| o.weight != orchs[0].weight) {
            for r in &reps[1..] {
                exit_shares &= r.max_dev <= 0.10;
            }
            fifo_unfair |= fifo.max_dev > 0.10;
        }
        for r in &reps[1..] {
            if r.mode == Mode::Drf {
                idle_ok &= r.idle <= fifo.idle + 1e-6;
            }
            churn_ok &= r.churn() <= 1.0 + 1e-9;
            if orchs.len() == 1 {
                // "No regression": within 2% of FIFO's makespan.
                let ok = r.makespans[0] <= fifo.makespans[0] * 1.02;
                if r.mode == Mode::Drf {
                    solo_ok &= ok;
                } else {
                    late_solo = r.makespans[0] / fifo.makespans[0];
                }
            }
        }
    }
    println!("exit (docs/m7-design.md §5.2):");
    println!("- shares within ±10% of weights under saturation (drf, drf+late): {exit_shares}");
    println!("- FIFO measurably not: {fifo_unfair}");
    println!("- one orchestrator, makespan within 2% of FIFO (drf): {solo_ok}");
    println!("  (drf+late, one orchestrator: {late_solo:.3}x FIFO's makespan)");
    println!("- idle slot-seconds with a queue <= FIFO (drf): {idle_ok}");
    println!("- churn <= 1 cancel per bound job: {churn_ok}");
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    #[test]
    fn drf_follows_weights_and_fifo_does_not() {
        let orchs = vec![
            Orch {
                name: "a".into(),
                weight: 2.0,
                jobs: fan_out(200, 1.0, 10.0, 1),
            },
            Orch {
                name: "b".into(),
                weight: 1.0,
                jobs: fan_out(200, 1.0, 10.0, 2),
            },
        ];
        let fifo = simulate(&orchs, 2, 4, 0.05, Mode::Fifo, 1, None);
        let drf = simulate(&orchs, 2, 4, 0.05, Mode::Drf, 1, None);
        let late = simulate(&orchs, 2, 4, 0.05, Mode::DrfLate, 1, None);
        assert!(fifo.max_dev > 0.2, "{fifo:?}");
        assert!(drf.max_dev < 0.10, "{drf:?}");
        assert!(late.max_dev < 0.10, "{late:?}");
        assert!(drf.saturated > 100.0, "{drf:?}");
        assert_eq!(drf.cancels, 0);
        assert!(late.churn() <= 1.0, "{late:?}");
        assert_eq!(drf.bound, 400);
    }

    #[test]
    fn everything_finishes() {
        for (_, orchs) in scenarios(50, 3) {
            for m in [Mode::Fifo, Mode::Drf, Mode::DrfLate] {
                let r = simulate(&orchs, 2, 2, 0.05, m, 2, None);
                assert!(r.makespans.iter().all(|m| *m > 0.0), "{r:?}");
                if m != Mode::Fifo {
                    let jobs: usize = orchs.iter().map(|o| o.jobs.len()).sum();
                    assert_eq!(r.bound as usize, jobs, "{m:?}");
                }
            }
        }
    }
}
