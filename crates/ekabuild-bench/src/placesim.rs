//! `ekabuild-placesim`: offline checks of the M5 placement cost model
//! (`docs/m5-design.md` §3.2–3.3 and §8.3 "Simulator", WP9).
//!
//! Two tools, no VMs:
//!
//! - **`log`** reads ekabuildd decision logs (the `place <drv> -> <exec>
//!   T=… [W=… S=… R=… B=… Π=…] alt=<exec2> T2=…` lines of
//!   `ekabuild::place=debug`, e.g. the benchmark's `place.log`) and
//!   summarises them: decisions per executor, near-ties, how often a job
//!   was placed where it had to ship inputs although the runner-up had
//!   them.
//! - **`sweep`** simulates the benchmark's workloads (W1 pipeline, W3
//!   fan-out, W4 cold big inputs; `conformance/bench/remote/workloads.nix`)
//!   on a modelled fleet with the *real* cost function and selection rule
//!   (`ekabuild_sched::place::{cost, choose}`), over a grid of `ε`, `λ`,
//!   the near-tie window and the delay cap, next to upstream's hook rule
//!   (least `load / speedFactor` with a free slot, every output copied
//!   home). It reports makespan and bytes over the home link.
//!
//! The model is deliberately small: one shared home link (FIFO, both
//! directions), builder-to-builder relays through home, staging before
//! the run on the chosen executor, copy-back of requested outputs (all
//! outputs for the hook rule). Waiting jobs are re-placed at every event,
//! as the scheduler re-evaluates tentative assignments.

use std::collections::BTreeMap;
use std::io::BufRead;
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

use clap::{Parser, Subcommand};

mod affinity;
mod estimates;
mod fairshare;
mod hedge;
use ekabuild_sched::executor::ExecutorId;
use ekabuild_sched::place::{Cost, CostInput, ExecStats, PlaceConfig, Scored, choose_for, cost};
use estimates::Learner;

// ---------------------------------------------------------------------------
// Decision logs

/// One parsed `place` line.
#[derive(Debug, Clone, PartialEq)]
struct Logged {
    drv: String,
    exec: String,
    t: f64,
    cost: Cost,
    alt: Option<(String, f64)>,
}

/// Parse the decision in `line` (anything before `place ` is ignored:
/// journal prefixes, log levels).
fn parse_line(line: &str) -> Option<Logged> {
    let rest = &line[line.find("place ")? + "place ".len()..];
    let (drv, rest) = rest.split_once(" -> ")?;
    let (exec, rest) = rest.split_once(" T=")?;
    let (t, rest) = rest.split_once(" [")?;
    let (terms, rest) = rest.split_once(']')?;
    let mut c = Cost::default();
    for kv in terms.split_whitespace() {
        let (k, v) = kv.split_once('=')?;
        let v: f64 = v.parse().ok()?;
        match k {
            "W" => c.w = v,
            "S" => c.s = v,
            "R" => c.r = v,
            "B" => c.b = v,
            "Π" => c.pi = v,
            _ => return None,
        }
    }
    let alt = match rest.trim().strip_prefix("alt=") {
        Some(a) => {
            let (e, t2) = a.split_once(" T2=")?;
            Some((e.to_owned(), t2.trim().parse().ok()?))
        }
        None => None,
    };
    Some(Logged {
        drv: drv.to_owned(),
        exec: exec.to_owned(),
        t: t.parse().ok()?,
        cost: c,
        alt,
    })
}

/// A summary of decision logs.
#[derive(Debug, Default, PartialEq)]
struct LogStats {
    decisions: usize,
    per_exec: BTreeMap<String, usize>,
    /// The runner-up was within `tie` of the chosen `T`.
    near_ties: usize,
    /// The chosen executor had to ship inputs (`S > 0`) and the
    /// runner-up's `T` was not higher than the chosen one plus `tie`:
    /// candidates where affinity may have been traded for slots.
    shipped_near_tie: usize,
    /// Mean `S` and `R` of the chosen executors.
    mean_s: f64,
    mean_r: f64,
}

fn log_stats(ds: &[Logged], tie: f64) -> LogStats {
    let mut st = LogStats {
        decisions: ds.len(),
        ..LogStats::default()
    };
    for d in ds {
        *st.per_exec.entry(d.exec.clone()).or_default() += 1;
        st.mean_s += d.cost.s;
        st.mean_r += d.cost.r;
        if let Some((_, t2)) = &d.alt
            && *t2 <= d.t * (1.0 + tie)
        {
            st.near_ties += 1;
            if d.cost.s > 0.0 {
                st.shipped_near_tie += 1;
            }
        }
    }
    if !ds.is_empty() {
        st.mean_s /= ds.len() as f64;
        st.mean_r /= ds.len() as f64;
    }
    st
}

// ---------------------------------------------------------------------------
// Model

/// One executor of the modelled fleet. Index 0 is home (local).
#[derive(Debug, Clone)]
struct Exec {
    name: String,
    slots: u32,
    /// Actual speed (run time divides by it).
    speed: f64,
    /// The scheduler's prior for `speed(e)` (the machine's speedFactor).
    prior: f64,
}

/// One derivation.
#[derive(Debug, Clone)]
struct Job {
    /// The derivation (its `.drv` hash part, for the history) and name.
    drv: String,
    name: String,
    /// Run time at speed 1, seconds.
    run: f64,
    /// The scheduler's `est(j)`, seconds.
    est: f64,
    deps: Vec<usize>,
    out_bytes: f64,
    /// Bytes of home-only inputs (sources, toolchains).
    home_inputs: f64,
    home_input_paths: f64,
    /// Jobs with the same key read the same home-only inputs: once staged
    /// to an executor they are present there (its inventory), as for W1's
    /// shared toolchain.
    home_key: String,
    requested: bool,
}

#[derive(Debug, Clone, Default)]
struct Workload {
    jobs: Vec<Job>,
}

const MIB: f64 = 1048576.0;

impl Workload {
    /// W1: `chains` × `stages`, each stage writing `mib` MiB except the
    /// last (small, requested); every stage reads the toolchain.
    fn pipeline(chains: usize, stages: usize, mib: f64, run: f64, est: f64, tool_mib: f64) -> Self {
        let mut jobs = Vec::new();
        for c in 0..chains {
            for s in 0..stages {
                let last = s + 1 == stages;
                jobs.push(Job {
                    drv: format!("w1-c{c}-s{s}"),
                    name: format!("stage{s}-1.0"),
                    run,
                    est,
                    deps: if s == 0 { vec![] } else { vec![jobs.len() - 1] },
                    out_bytes: if last { 1024.0 } else { mib * MIB },
                    home_inputs: tool_mib * MIB,
                    home_input_paths: 2.0,
                    home_key: "toolchain".into(),
                    requested: last,
                });
            }
        }
        Self { jobs }
    }

    /// W3: `n` tiny independent requested builds.
    fn fan_out(n: usize, run: f64, est: f64) -> Self {
        Self {
            jobs: (0..n)
                .map(|i| Job {
                    drv: format!("w3-{i}"),
                    name: "fan-1.0".into(),
                    run,
                    est,
                    deps: vec![],
                    out_bytes: 512.0,
                    home_inputs: 0.0,
                    home_input_paths: 0.0,
                    home_key: format!("w3-{i}"),
                    requested: true,
                })
                .collect(),
        }
    }

    /// W4: one build over `mib` MiB of home-only inputs.
    fn big_inputs(mib: f64, run: f64, est: f64) -> Self {
        Self {
            jobs: vec![Job {
                drv: "w4".into(),
                name: "big-1.0".into(),
                run,
                est,
                deps: vec![],
                out_bytes: 512.0,
                home_inputs: mib * MIB,
                home_input_paths: 4.0,
                home_key: "w4".into(),
                requested: true,
            }],
        }
    }
}

// `PlaceConfig` is large (M7e's hedge knobs); a handful of these exist.
#[allow(clippy::large_enum_variant)]
#[derive(Debug, Clone)]
enum Policy {
    /// ekabuildd: `T(j, e)` and `choose` with this configuration; lazy
    /// copy-back of requested outputs only.
    Cost(PlaceConfig),
    /// The C++ build hook: the remote machine with a free slot and the
    /// least `load / speedFactor`, else local if it has a slot; every
    /// output is copied home before dependents start.
    Upstream,
}

#[derive(Debug, Clone, Default, PartialEq)]
struct Outcome {
    makespan: f64,
    home_bytes: f64,
    /// Jobs run per executor.
    runs: BTreeMap<String, u32>,
}

/// The shared home link: transfers queue FIFO.
struct Link {
    bw: f64,
    free_at: f64,
    bytes: f64,
}

impl Link {
    /// A transfer of `bytes` requested at `t`; returns its end.
    fn send(&mut self, t: f64, bytes: f64) -> f64 {
        if bytes <= 0.0 {
            return t;
        }
        let start = t.max(self.free_at);
        self.free_at = start + bytes / self.bw;
        self.bytes += bytes;
        self.free_at
    }
}

struct Running {
    end: f64,
    exec: usize,
    est_end: f64,
}

fn simulate(fleet: &[Exec], wl: &Workload, policy: &Policy, home_bw: f64) -> Outcome {
    simulate_with(fleet, wl, policy, home_bw, &mut Learner::new(fleet, false))
}

/// [`simulate`], with `learner` supplying `est(j)` and `speed(e)` and
/// learning from the runs (`placement-estimates = history`) or not.
fn simulate_with(
    fleet: &[Exec],
    wl: &Workload,
    policy: &Policy,
    home_bw: f64,
    learner: &mut Learner,
) -> Outcome {
    let n = wl.jobs.len();
    let mut link = Link {
        bw: home_bw,
        free_at: 0.0,
        bytes: 0.0,
    };
    // Where each job's output is valid, and when it became available there.
    let mut held: Vec<BTreeMap<usize, f64>> = vec![BTreeMap::new(); n];
    // Home-only inputs (by `home_key`) staged to each executor.
    let mut homes: std::collections::BTreeSet<(&str, usize)> = Default::default();
    let mut done = vec![false; n];
    let mut started = vec![false; n];
    let mut running: Vec<Running> = Vec::new();
    // Per job: when its result is usable by dependents (Upstream: at home).
    let mut usable_at = vec![f64::INFINITY; n];
    let mut makespan: f64 = 0.0;
    let mut runs: BTreeMap<String, u32> = BTreeMap::new();
    let mut t = 0.0;
    let mut placed_seq: u64 = 0;
    loop {
        learner.flush(t);
        // Finish what ended by `t`.
        let mut i = 0;
        while i < running.len() {
            if running[i].end <= t + 1e-9 {
                running.swap_remove(i);
            } else {
                i += 1;
            }
        }
        // Place the ready jobs, FIFO. Work tentatively placed on a busy
        // executor earlier in this pass is ahead of later jobs there (the
        // ready queue's `queued_ahead`).
        let mut waiting_on = vec![0.0f64; fleet.len()];
        for j in 0..n {
            if started[j] {
                continue;
            }
            let job = &wl.jobs[j];
            if !job
                .deps
                .iter()
                .all(|&d| done[d] && usable_at[d] <= t + 1e-9)
            {
                continue;
            }
            let busy = |e: usize, running: &[Running]| {
                running.iter().filter(|r| r.exec == e).count() as u32
            };
            let choice = match policy {
                Policy::Upstream => {
                    let remote = (1..fleet.len())
                        .filter(|&e| busy(e, &running) < fleet[e].slots)
                        .min_by(|&a, &b| {
                            let la = f64::from(busy(a, &running)) / fleet[a].speed;
                            let lb = f64::from(busy(b, &running)) / fleet[b].speed;
                            la.total_cmp(&lb)
                        });
                    remote.or_else(|| (busy(0, &running) < fleet[0].slots).then_some(0))
                }
                Policy::Cost(cfg) => {
                    let input_bytes = job.home_inputs
                        + job.deps.iter().map(|&d| wl.jobs[d].out_bytes).sum::<f64>();
                    let (est, estimated) = learner.estimate(job, input_bytes, cfg);
                    let total_running = running.len().max(1) as f64;
                    let scored: Vec<Scored> = (0..fleet.len())
                        .map(|e| {
                            let used = busy(e, &running);
                            let (mut paths, mut bytes) = (0.0, 0.0);
                            if e != 0 && !homes.contains(&(job.home_key.as_str(), e)) {
                                paths += job.home_input_paths;
                                bytes += job.home_inputs;
                            }
                            for &d in &job.deps {
                                if !held[d].contains_key(&e) {
                                    paths += 1.0;
                                    bytes += wl.jobs[d].out_bytes;
                                }
                            }
                            let earliest_end = running
                                .iter()
                                .filter(|r| r.exec == e)
                                .map(|r| (r.est_end - t).max(0.0))
                                .fold(f64::INFINITY, f64::min);
                            let input = CostInput {
                                free_slot: used < fleet[e].slots,
                                earliest_end: if earliest_end.is_finite() {
                                    earliest_end
                                } else {
                                    0.0
                                },
                                queued_work: waiting_on[e],
                                slots: fleet[e].slots,
                                missing_paths: paths,
                                missing_bytes: bytes,
                                peer_secs: 0.0,
                                subst_bytes: 0.0,
                                load_wait: 0.0,
                                load_stall: 0.0,
                                missing_cas_bytes: None,
                                stats: ExecStats {
                                    bw_in: home_bw,
                                    bw_out: home_bw,
                                    ..ExecStats::default()
                                },
                                est,
                                speed: learner.speed(e),
                                crowding: 1.0,
                                copy_back_bytes: 0.0,
                                p_success: 1.0,
                                share: f64::from(used) / total_running,
                                n_eligible: fleet.len(),
                            };
                            Scored {
                                exec: ExecutorId(fleet[e].name.clone()),
                                cost: cost(&input, cfg),
                                free_slots: fleet[e].slots.saturating_sub(used),
                            }
                        })
                        .collect();
                    placed_seq += 1;
                    let c = choose_for(&scored, cfg, placed_seq, estimated).map(|c| c.chosen);
                    if let Some(e) = c
                        && busy(e, &running) >= fleet[e].slots
                    {
                        waiting_on[e] += est / learner.speed(e);
                    }
                    c.filter(|&e| busy(e, &running) < fleet[e].slots)
                }
            };
            let Some(e) = choice else {
                continue;
            };
            // Stage what `e` lacks: home inputs, then dependencies (relayed
            // through home when only another builder has them).
            let mut ready = t;
            if e != 0 && homes.insert((job.home_key.as_str(), e)) {
                ready = ready.max(link.send(t, job.home_inputs));
            }
            for &d in &job.deps {
                if held[d].contains_key(&e) {
                    continue;
                }
                let bytes = wl.jobs[d].out_bytes;
                let at_home = held[d].contains_key(&0);
                // Fetched home, or staged from home: one crossing.
                let arrive = if e == 0 || at_home {
                    link.send(t, bytes)
                } else {
                    // e' -> home -> e, not registered at home.
                    let first = link.send(t, bytes);
                    link.send(first, bytes)
                };
                held[d].insert(e, arrive);
                ready = ready.max(arrive);
            }
            let end = ready + job.run / fleet[e].speed;
            let input_bytes =
                job.home_inputs + job.deps.iter().map(|&d| wl.jobs[d].out_bytes).sum::<f64>();
            let est = match policy {
                Policy::Cost(cfg) => learner.estimate(job, input_bytes, cfg).0,
                Policy::Upstream => job.est,
            };
            running.push(Running {
                end,
                exec: e,
                est_end: ready + est / learner.speed(e),
            });
            learner.started(fleet, job, e, ready, end, input_bytes, est);
            started[j] = true;
            done[j] = true; // its outputs exist from `end` on
            *runs.entry(fleet[e].name.clone()).or_default() += 1;
            held[j].insert(e, end);
            let copy_home = e != 0 && (job.requested || matches!(policy, Policy::Upstream));
            let home_at = if copy_home {
                link.send(end, job.out_bytes)
            } else {
                end
            };
            if copy_home {
                held[j].insert(0, home_at);
            }
            usable_at[j] = match policy {
                Policy::Upstream => home_at,
                Policy::Cost(_) => end,
            };
            makespan = makespan.max(if job.requested { home_at } else { end });
        }
        if started.iter().all(|s| *s) {
            break;
        }
        // Next event: a run ending, or a dependency becoming usable.
        let next = running
            .iter()
            .map(|r| r.end)
            .chain(
                usable_at
                    .iter()
                    .copied()
                    .filter(|&u| u > t + 1e-9 && u.is_finite()),
            )
            .fold(f64::INFINITY, f64::min);
        if !next.is_finite() {
            break; // nothing can ever start (no slots): leave it unfinished
        }
        t = next;
    }
    for r in &running {
        makespan = makespan.max(r.end);
    }
    learner.flush(f64::INFINITY);
    Outcome {
        makespan,
        home_bytes: link.bytes,
        runs,
    }
}

/// The benchmark fleet: home (2 slots, also builds) and two builders with
/// `builder_slots` each.
fn bench_fleet(home_slots: u32, builder_slots: u32) -> Vec<Exec> {
    vec![
        Exec {
            name: "local".into(),
            slots: home_slots,
            speed: 1.0,
            prior: 1.0,
        },
        Exec {
            name: "b1".into(),
            slots: builder_slots,
            speed: 1.0,
            prior: 1.0,
        },
        Exec {
            name: "b2".into(),
            slots: builder_slots,
            speed: 1.0,
            prior: 1.0,
        },
    ]
}

// ---------------------------------------------------------------------------
// CLI

#[derive(Debug, Parser)]
#[command(
    name = "ekabuild-placesim",
    about = "Offline checks of the M5 placement cost model"
)]
struct Args {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Debug, Subcommand)]
enum Cmd {
    /// E4 (M6c): chunk-level vs path-level affinity after a mass rebuild,
    /// on two generations of the channel fixture.
    Affinity(affinity::AffinityArgs),
    /// M7d: placement with build-history estimates vs without, after a
    /// warm-up round (`docs/m7-design.md` §5.1).
    Estimates(estimates::EstimatesArgs),
    /// M7d: reservations and weighted DRF fair share across 2–3
    /// orchestrators sharing two builders, against FIFO
    /// (`docs/m7-design.md` §5.2, `bench-fairshare`).
    Fairshare(fairshare::FairshareArgs),
    /// M7e: speculative execution with injected stragglers, against
    /// `speculative = off` (`docs/m7-design.md` §6, `bench-hedge`).
    Hedge(hedge::HedgeArgs),
    /// Summarise decision logs (`place …` lines).
    Log {
        files: Vec<PathBuf>,
        /// The near-tie window.
        #[arg(long, default_value_t = 0.05)]
        tie: f64,
    },
    /// Simulate the benchmark workloads over a grid of tunables.
    Sweep {
        #[arg(long, default_value_t = 2)]
        chains: usize,
        #[arg(long, default_value_t = 3)]
        stages: usize,
        #[arg(long, default_value_t = 200.0)]
        mib: f64,
        #[arg(long, default_value_t = 100.0)]
        toolchain_mib: f64,
        #[arg(long, default_value_t = 1024.0)]
        big_mib: f64,
        #[arg(long, default_value_t = 200)]
        fan: usize,
        /// Run time of a pipeline stage / the big build, seconds.
        #[arg(long, default_value_t = 5.0)]
        run: f64,
        /// Run time of a fan-out build, seconds.
        #[arg(long, default_value_t = 1.0)]
        fan_run: f64,
        /// The scheduler's estimate; 0 = exact (learnt history). ekabuildd
        /// without history uses 60 s.
        #[arg(long, default_value_t = 0.0)]
        est: f64,
        /// Home link, Mbit/s.
        #[arg(long, default_value_t = 100.0)]
        mbit: f64,
        #[arg(long, default_value_t = 2)]
        home_slots: u32,
        #[arg(long, default_value_t = 2)]
        builder_slots: u32,
    },
}

fn main() -> ExitCode {
    let args = Args::parse();
    match args.cmd {
        Cmd::Affinity(a) => match affinity::run(&a) {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("ekabuild-placesim: {e}");
                ExitCode::FAILURE
            }
        },
        Cmd::Estimates(a) => {
            estimates::run(&a);
            ExitCode::SUCCESS
        }
        Cmd::Fairshare(a) => {
            fairshare::run(&a);
            ExitCode::SUCCESS
        }
        Cmd::Hedge(a) => {
            hedge::run(&a);
            ExitCode::SUCCESS
        }
        Cmd::Log { files, tie } => {
            let mut ds = Vec::new();
            for f in files {
                let file = match std::fs::File::open(&f) {
                    Ok(file) => file,
                    Err(e) => {
                        eprintln!("ekabuild-placesim: {}: {e}", f.display());
                        return ExitCode::FAILURE;
                    }
                };
                for line in std::io::BufReader::new(file).lines().map_while(Result::ok) {
                    if let Some(d) = parse_line(&line) {
                        ds.push(d);
                    }
                }
            }
            let st = log_stats(&ds, tie);
            println!("decisions: {}", st.decisions);
            for (e, n) in &st.per_exec {
                println!("  {e}: {n}");
            }
            println!(
                "near-ties (runner-up within {:.0}%): {}",
                tie * 100.0,
                st.near_ties
            );
            println!(
                "  of which the chosen executor shipped inputs: {}",
                st.shipped_near_tie
            );
            println!("mean S {:.3} s, mean R {:.3} s", st.mean_s, st.mean_r);
            ExitCode::SUCCESS
        }
        Cmd::Sweep {
            chains,
            stages,
            mib,
            toolchain_mib,
            big_mib,
            fan,
            run,
            fan_run,
            est,
            mbit,
            home_slots,
            builder_slots,
        } => {
            let pick = |r: f64| if est > 0.0 { est } else { r };
            let workloads = [
                (
                    "w1",
                    Workload::pipeline(chains, stages, mib, run, pick(run), toolchain_mib),
                ),
                ("w3", Workload::fan_out(fan, fan_run, pick(fan_run))),
                ("w4", Workload::big_inputs(big_mib, run, pick(run))),
            ];
            let fleet = bench_fleet(home_slots, builder_slots);
            let bw = mbit * 1e6 / 8.0;
            println!("| policy | ε | λ | tie | max delay | w1 s | w1 MB | w3 s | w4 s | w4 MB |");
            println!("|---|---|---|---|---|---|---|---|---|---|");
            let row = |name: &str, p: &Policy, cfg: Option<&PlaceConfig>| {
                let o: Vec<Outcome> = workloads
                    .iter()
                    .map(|(_, w)| simulate(&fleet, w, p, bw))
                    .collect();
                let (e, l, ti, d) =
                    cfg.map_or(("-".into(), "-".into(), "-".into(), "-".into()), |c| {
                        (
                            format!("{}", c.epsilon),
                            format!("{}", c.lambda),
                            format!("{}", c.tie),
                            format!("{}", c.max_delay.as_secs()),
                        )
                    });
                println!(
                    "| {name} | {e} | {l} | {ti} | {d} | {:.1} | {:.0} | {:.1} | {:.1} | {:.0} |",
                    o[0].makespan,
                    o[0].home_bytes / 1e6,
                    o[1].makespan,
                    o[2].makespan,
                    o[2].home_bytes / 1e6
                );
            };
            row("upstream hook", &Policy::Upstream, None);
            for epsilon in [0.0, 0.25, 1.0] {
                for lambda in [0.0, 1.0, 4.0] {
                    for tie in [0.0, 0.05, 0.2] {
                        for delay in [10, 600] {
                            let cfg = PlaceConfig {
                                epsilon,
                                lambda,
                                tie,
                                max_delay: Duration::from_secs(delay),
                                ..PlaceConfig::default()
                            };
                            row("cost", &Policy::Cost(cfg.clone()), Some(&cfg));
                        }
                    }
                }
            }
            ExitCode::SUCCESS
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use ekabuild_sched::place::Decision;

    #[test]
    fn parses_the_decision_log_format() {
        let d = Decision {
            drv: "/nix/store/x-a.drv".into(),
            exec: ExecutorId("ssh-ng://root@b1?remote-program=ekabuildd".into()),
            cost: Cost {
                w: 1.0,
                s: 2.5,
                r: 3.0,
                b: 0.0,
                pi: 0.25,
            },
            alt: Some((ExecutorId("local".into()), 9.25)),
        };
        let line = format!("Dec 26 home ekabuildd[7]: DEBUG {d}");
        let p = parse_line(&line).unwrap();
        assert_eq!(p.drv, "/nix/store/x-a.drv");
        assert_eq!(p.exec, "ssh-ng://root@b1?remote-program=ekabuildd");
        assert!((p.t - 5.75).abs() < 1e-9);
        assert_eq!(p.cost, d.cost);
        assert_eq!(p.alt, Some(("local".into(), 9.25)));
        let no_alt = Decision { alt: None, ..d };
        assert_eq!(parse_line(&no_alt.to_string()).unwrap().alt, None);
        assert!(parse_line("accepted connection from pid 1").is_none());
    }

    #[test]
    fn log_stats_count_near_ties_that_shipped() {
        let mk = |s: f64, t2: f64| Logged {
            drv: "d".into(),
            exec: "local".into(),
            t: 60.0 + s,
            cost: Cost {
                s,
                r: 60.0,
                ..Cost::default()
            },
            alt: Some(("b1".into(), t2)),
        };
        let st = log_stats(&[mk(2.0, 60.0), mk(0.0, 61.0), mk(0.0, 90.0)], 0.05);
        assert_eq!(st.decisions, 3);
        assert_eq!(st.near_ties, 2);
        assert_eq!(st.shipped_near_tie, 1);
    }

    #[test]
    fn the_hook_rule_ping_pongs_and_the_cost_model_does_not() {
        let fleet = bench_fleet(2, 2);
        let w1 = Workload::pipeline(2, 3, 200.0, 5.0, 5.0, 100.0);
        let bw = 12.5e6;
        let up = simulate(&fleet, &w1, &Policy::Upstream, bw);
        let ek = simulate(&fleet, &w1, &Policy::Cost(PlaceConfig::default()), bw);
        // Every intermediate (4 × 200 MiB) comes home under the hook rule.
        assert!(up.home_bytes >= 4.0 * 200.0 * MIB, "{up:?}");
        assert!(ek.home_bytes < up.home_bytes / 2.0, "{ek:?} vs {up:?}");
        assert!(ek.makespan < up.makespan, "{ek:?} vs {up:?}");
        assert_eq!(ek.runs.values().sum::<u32>(), 6);
    }

    #[test]
    fn cold_big_inputs_stay_home_under_the_cost_model() {
        let fleet = bench_fleet(2, 2);
        let w4 = Workload::big_inputs(1024.0, 5.0, 5.0);
        let ek = simulate(&fleet, &w4, &Policy::Cost(PlaceConfig::default()), 12.5e6);
        assert_eq!(ek.runs.get("local"), Some(&1), "{ek:?}");
        assert_eq!(ek.home_bytes, 0.0);
        let up = simulate(&fleet, &w4, &Policy::Upstream, 12.5e6);
        assert!(up.makespan > 80.0, "{up:?}");
    }

    #[test]
    fn fan_out_uses_every_slot() {
        let fleet = bench_fleet(2, 2);
        let w3 = Workload::fan_out(60, 1.0, 1.0);
        let ek = simulate(&fleet, &w3, &Policy::Cost(PlaceConfig::default()), 12.5e6);
        assert_eq!(ek.runs.values().sum::<u32>(), 60);
        // 60 one-second builds on 6 slots: about 10 s.
        assert!(ek.makespan < 15.0, "{ek:?}");
        assert_eq!(ek.runs.len(), 3, "{ek:?}");
    }
}
