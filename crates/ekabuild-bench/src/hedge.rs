//! `ekabuild-placesim hedge`: speculative execution (M7e,
//! `docs/m7-design.md` §6) on modelled fleets with injected stragglers,
//! against `speculative = off`.
//!
//! The decisions are the scheduler's own ([`ekabuild_sched::place::hedge`]:
//! `decide`, the cap); the rest is a small time-stepped model:
//!
//! - jobs (a DAG) start FIFO when ready, on the free slot with the best
//!   expected time (`est / speed(e)`, history-exact estimates and learnt
//!   speeds as with `placement-estimates = history`); no transfers are
//!   modelled;
//! - a run's work is `run` seconds at speed 1, done at the machine's
//!   *actual* speed, which may differ from the prior (a machine throttled
//!   mid-run, like `cpu.max` at 10%) and is divided by 5 for a run that
//!   draws the occasional slowdown;
//! - a hedge starts only on a free slot while no ready job waits, under
//!   the cap; a ready job that finds no free slot pre-empts a hedge; the
//!   first run to finish wins and the other is cancelled;
//! - CPU is slot-seconds held, hedges included.

use clap::Args;
use ekabuild_sched::place::HedgeConfig;
use ekabuild_sched::place::Speculative;
use ekabuild_sched::place::hedge::{FleetView, RunView, decide};

#[derive(Debug, Args)]
pub(crate) struct HedgeArgs {
    /// Runs per scenario (seeds).
    #[arg(long, default_value_t = 200)]
    seeds: u64,
    /// Probability of the occasional 5× slowdown per run.
    #[arg(long, default_value_t = 0.05)]
    slow_p: f64,
    /// When the throttled builder drops to 10% (seconds into W1).
    #[arg(long, default_value_t = 30.0)]
    throttle_at: f64,
    /// W1 stage run time, seconds at speed 1.
    #[arg(long, default_value_t = 60.0)]
    stage: f64,
}

#[derive(Debug, Clone)]
struct Machine {
    slots: u32,
    /// What the scheduler believes (`speedFactor`, learnt speed).
    prior: f64,
    /// Actual speed before and after `throttle`.
    speed: f64,
    throttle: Option<(f64, f64)>,
}

impl Machine {
    /// `_name` documents the fleet only.
    fn new(_name: &str, slots: u32, speed: f64) -> Self {
        Self {
            slots,
            prior: speed,
            speed,
            throttle: None,
        }
    }

    fn speed_at(&self, t: f64) -> f64 {
        match self.throttle {
            Some((at, s)) if t >= at => s,
            _ => self.speed,
        }
    }
}

#[derive(Debug, Clone)]
struct Job {
    run: f64,
    deps: Vec<usize>,
}

fn pipeline(chains: usize, stages: usize, run: f64) -> Vec<Job> {
    let mut jobs = Vec::new();
    for _ in 0..chains {
        for s in 0..stages {
            let deps = if s == 0 { vec![] } else { vec![jobs.len() - 1] };
            jobs.push(Job { run, deps });
        }
    }
    jobs
}

fn fan_out(n: usize, run: f64) -> Vec<Job> {
    (0..n).map(|_| Job { run, deps: vec![] }).collect()
}

/// splitmix64.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> f64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^= z >> 31;
        (z >> 11) as f64 / (1u64 << 53) as f64
    }
}

#[derive(Debug, Clone)]
struct Run {
    job: usize,
    exec: usize,
    start: f64,
    /// Work left, seconds at speed 1 (slowdowns included).
    left: f64,
    hedge: bool,
}

#[derive(Debug, Clone, Copy, Default)]
struct Outcome {
    makespan: f64,
    cpu: f64,
    hedges: u32,
    hedge_wins: u32,
}

const DT: f64 = 0.25;

fn simulate(fleet: &[Machine], jobs: &[Job], cfg: &HedgeConfig, slow_p: f64, seed: u64) -> Outcome {
    let mut rng = Rng(seed);
    // The slowdown each (job, attempt) draws is fixed per seed, so `off`
    // and the hedging modes see the same stragglers.
    let slow: Vec<[bool; 2]> = jobs
        .iter()
        .map(|_| [rng.next() < slow_p, rng.next() < slow_p])
        .collect();
    let slots: u32 = fleet.iter().map(|m| m.slots).sum();
    let cap = cfg.cap(slots);
    let mut done = vec![false; jobs.len()];
    let mut started = vec![false; jobs.len()];
    let mut running: Vec<Run> = Vec::new();
    let mut out = Outcome::default();
    let mut t = 0.0;
    // `speed(e)` as the scheduler learns it (EWMA 0.2 of est/actual; the
    // local machine is the unit and does not learn).
    let mut speed: Vec<f64> = fleet.iter().map(|m| m.prior).collect();
    let learn = |speed: &mut Vec<f64>, e: usize, est: f64, took: f64| {
        if e != 0 && took > 0.0 {
            speed[e] = 0.8 * speed[e] + 0.2 * (est / took).clamp(0.1, 10.0);
        }
    };
    let busy = |running: &[Run], e: usize| running.iter().filter(|r| r.exec == e).count() as u32;
    while done.iter().any(|d| !d) {
        // Ready jobs, FIFO.
        let ready: Vec<usize> = (0..jobs.len())
            .filter(|&j| !started[j] && jobs[j].deps.iter().all(|&d| done[d]))
            .collect();
        let mut waiting = 0;
        for j in ready {
            let free = |running: &[Run]| {
                (0..fleet.len())
                    .filter(|&e| busy(running, e) < fleet[e].slots)
                    .min_by(|&a, &b| speed[b].total_cmp(&speed[a]))
            };
            let mut e = free(&running);
            if e.is_none() {
                // Real work pre-empts a hedge.
                if let Some(k) = running.iter().position(|r| r.hedge) {
                    out.cpu += t - running[k].start;
                    running.swap_remove(k);
                    e = free(&running);
                }
            }
            let Some(e) = e else {
                waiting += 1;
                continue;
            };
            started[j] = true;
            let f = if slow[j][0] { 5.0 } else { 1.0 };
            running.push(Run {
                job: j,
                exec: e,
                start: t,
                left: jobs[j].run * f,
                hedge: false,
            });
        }
        // Hedges: idle capacity only.
        if cfg.mode != Speculative::Off && waiting == 0 {
            let now_top = running
                .iter()
                .filter(|r| !r.hedge)
                .map(|r| {
                    let exp = jobs[r.job].run / speed[r.exec];
                    (exp - (t - r.start)).max(0.0)
                })
                .fold(0.0, f64::max);
            let mut k = 0;
            while k < running.len() {
                let hedges = running.iter().filter(|r| r.hedge).count();
                let r = running[k].clone();
                k += 1;
                if r.hedge || hedges >= cap || running.iter().any(|o| o.hedge && o.job == r.job) {
                    continue;
                }
                let Some(target) = (0..fleet.len())
                    .filter(|&e| e != r.exec && busy(&running, e) < fleet[e].slots)
                    .min_by(|&a, &b| speed[b].total_cmp(&speed[a]))
                else {
                    continue;
                };
                let run = RunView {
                    elapsed: t - r.start,
                    expected: Some(jobs[r.job].run / speed[r.exec]),
                    is_fod: false,
                    needs_agreement: false,
                    costs_reconnect: false,
                };
                let fv = FleetView {
                    target: jobs[r.job].run / speed[target],
                    top_remaining: now_top,
                };
                if decide(cfg, &run, &fv).is_some() {
                    let f = if slow[r.job][1] { 5.0 } else { 1.0 };
                    running.push(Run {
                        job: r.job,
                        exec: target,
                        start: t,
                        left: jobs[r.job].run * f,
                        hedge: true,
                    });
                    out.hedges += 1;
                }
            }
        }
        // Advance.
        t += DT;
        for r in &mut running {
            r.left -= DT * fleet[r.exec].speed_at(t);
        }
        // Finishers win; their twins are cancelled.
        let mut finished: Vec<usize> = running
            .iter()
            .filter(|r| r.left <= 0.0)
            .map(|r| r.job)
            .collect();
        finished.sort_unstable();
        finished.dedup();
        for j in finished {
            if done[j] {
                continue;
            }
            done[j] = true;
            if running
                .iter()
                .any(|r| r.job == j && r.hedge && r.left <= 0.0)
                && !running
                    .iter()
                    .any(|r| r.job == j && !r.hedge && r.left <= 0.0)
            {
                out.hedge_wins += 1;
            }
            for r in running.iter().filter(|r| r.job == j) {
                out.cpu += t - r.start;
                // The winner teaches its speed; a cancelled straggler its
                // expected total, `2 × elapsed` (`run_hedged`).
                let took = t - r.start;
                if r.left <= 0.0 {
                    learn(&mut speed, r.exec, jobs[j].run, took);
                } else if !r.hedge && took >= jobs[j].run / speed[r.exec] {
                    learn(&mut speed, r.exec, jobs[j].run, 2.0 * took);
                }
            }
            running.retain(|r| r.job != j);
            out.makespan = t;
        }
        if t > 1e6 {
            break;
        }
    }
    out
}

fn quantile(xs: &mut [f64], q: f64) -> f64 {
    xs.sort_by(f64::total_cmp);
    let k = ((q * xs.len() as f64).ceil() as usize).clamp(1, xs.len()) - 1;
    xs[k]
}

struct Scenario {
    name: &'static str,
    fleet: Vec<Machine>,
    jobs: Vec<Job>,
    slow_p: f64,
}

pub(crate) fn run(a: &HedgeArgs) {
    // The remote benchmark's fleet; `b2` is a little faster, so W1's
    // chains start there.
    let bench = |b2_throttle: Option<(f64, f64)>| {
        let mut b2 = Machine::new("b2", 2, 1.25);
        b2.throttle = b2_throttle.map(|(at, f)| (at, f * 1.25));
        vec![
            Machine::new("local", 2, 1.0),
            Machine::new("b1", 2, 1.0),
            b2,
        ]
    };
    // A heterogeneous fleet with one machine slower than it claims.
    let hetero = || {
        let mut slow = Machine::new("slow", 2, 1.0);
        slow.speed = 0.4;
        vec![
            Machine::new("local", 2, 1.0),
            Machine::new("fast", 4, 2.0),
            Machine::new("mid", 2, 1.0),
            slow,
        ]
    };
    let scenarios = [
        Scenario {
            name: "W1, b2 throttled to 10%",
            fleet: bench(Some((a.throttle_at, 0.1))),
            jobs: pipeline(2, 6, a.stage),
            slow_p: 0.0,
        },
        Scenario {
            name: "W1, occasional 5x",
            fleet: bench(None),
            jobs: pipeline(2, 6, a.stage),
            slow_p: a.slow_p,
        },
        Scenario {
            name: "W3 hetero, slow machine + 5x",
            fleet: hetero(),
            jobs: fan_out(200, 10.0),
            slow_p: a.slow_p,
        },
        Scenario {
            name: "W1, no stragglers",
            fleet: bench(None),
            jobs: pipeline(2, 6, a.stage),
            slow_p: 0.0,
        },
        Scenario {
            name: "W3, no stragglers",
            fleet: vec![
                Machine::new("local", 2, 1.0),
                Machine::new("fast", 4, 2.0),
                Machine::new("mid", 2, 1.0),
            ],
            jobs: fan_out(200, 10.0),
            slow_p: 0.0,
        },
    ];
    println!(
        "| workload | speculative | makespan p50 s | p95 s | speed-up p50/p95 | CPU slot-s | extra CPU | hedges | hedge wins |"
    );
    println!("|---|---|---|---|---|---|---|---|---|");
    for s in &scenarios {
        let mut base: Option<(f64, f64, f64)> = None;
        for (label, mode, slowdown) in [
            ("off", Speculative::Off, 1.5),
            ("stragglers", Speculative::Stragglers, 1.5),
            ("critical-path", Speculative::CriticalPath, 1.5),
            ("critical-path, ≤1.0×", Speculative::CriticalPath, 1.0),
        ] {
            let cfg = HedgeConfig {
                mode,
                critical_slowdown: slowdown,
                ..HedgeConfig::default()
            };
            let outs: Vec<Outcome> = (0..a.seeds)
                .map(|seed| simulate(&s.fleet, &s.jobs, &cfg, s.slow_p, seed + 1))
                .collect();
            let mut ms: Vec<f64> = outs.iter().map(|o| o.makespan).collect();
            let (p50, p95) = (quantile(&mut ms, 0.5), quantile(&mut ms, 0.95));
            let cpu = outs.iter().map(|o| o.cpu).sum::<f64>() / outs.len() as f64;
            let hedges = outs.iter().map(|o| o.hedges).sum::<u32>() as f64 / outs.len() as f64;
            let wins = outs.iter().map(|o| o.hedge_wins).sum::<u32>() as f64 / outs.len() as f64;
            let (b50, b95, bcpu) = *base.get_or_insert((p50, p95, cpu));
            println!(
                "| {} | {} | {p50:.1} | {p95:.1} | {:.2}× / {:.2}× | {cpu:.0} | {:+.1}% | {hedges:.1} | {wins:.1} |",
                s.name,
                label,
                b50 / p50,
                b95 / p95,
                (cpu / bcpu - 1.0) * 100.0,
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg(mode: Speculative) -> HedgeConfig {
        HedgeConfig {
            mode,
            ..HedgeConfig::default()
        }
    }

    #[test]
    fn off_runs_every_job_once() {
        let fleet = vec![Machine::new("a", 2, 1.0)];
        let o = simulate(&fleet, &fan_out(4, 10.0), &cfg(Speculative::Off), 0.0, 1);
        assert!((o.makespan - 20.0).abs() < 0.5, "{o:?}");
        assert!((o.cpu - 40.0).abs() < 1.0, "{o:?}");
        assert_eq!(o.hedges, 0);
    }

    #[test]
    fn a_throttled_builder_is_raced() {
        let mut b = Machine::new("b", 1, 1.0);
        b.throttle = Some((0.0, 0.1));
        let fleet = vec![b, Machine::new("a", 1, 1.0)];
        // Two 10 s jobs: one lands on the throttled machine (100 s).
        let jobs = fan_out(2, 10.0);
        let off = simulate(&fleet, &jobs, &cfg(Speculative::Off), 0.0, 1);
        let on = simulate(&fleet, &jobs, &cfg(Speculative::Stragglers), 0.0, 1);
        assert!(off.makespan > 90.0, "{off:?}");
        // A straggler from 50 s, done 10 s later elsewhere.
        assert!(on.makespan < 65.0, "{on:?}");
        assert_eq!((on.hedges, on.hedge_wins), (1, 1));
    }
}
