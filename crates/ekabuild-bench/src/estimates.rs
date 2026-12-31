//! `ekabuild-placesim estimates`: M7d's benchmark (`docs/m7-design.md`
//! §5.1). The M5 workloads (W1 pipeline, W3 fan-out, W4 cold big inputs)
//! plus a mixed one (W5: a few long builds among many short ones) on the
//! D1 fleet and on a heterogeneous one whose fast builder's speedFactor
//! is unknown (prior 1, actually 3×), with `placement-estimates = off`
//! (every job 60 s, speeds at their priors) and `history` (the real
//! estimator and speed learning of `ekabuild_sched::place`, after one
//! warm-up round). Run times vary by ±20% per round; round 2 builds new
//! derivations of the same families unless `--same-drvs`.

use clap::Args;
use ekabuild_sched::place::{
    BuildRecord, Estimates, Ewma, HistoryBook, HistoryKey, HistoryRows, PlaceConfig, estimate,
    speed_reference,
};

use super::{Exec, Job, MIB, Outcome, Policy, Workload, bench_fleet, simulate_with};

const SYSTEM: &str = "x86_64-linux";

struct Pending {
    end: f64,
    key: HistoryKey,
    exec: usize,
    machine: String,
    took: f64,
    input_bytes: u64,
    rows: HistoryRows,
    speed_before: f64,
}

/// `est(j)` and `speed(e)` as ekabuildd computes them, and what it learns.
pub(crate) struct Learner {
    history: bool,
    book: HistoryBook,
    speeds: Vec<Ewma>,
    pending: Vec<Pending>,
    /// `|R − actual| / actual` of every run started.
    pub(crate) errors: Vec<f64>,
}

fn key(job: &Job) -> HistoryKey {
    HistoryKey::new(&job.drv, &job.name, SYSTEM)
}

impl Learner {
    pub(crate) fn new(fleet: &[Exec], history: bool) -> Self {
        Self {
            history,
            book: HistoryBook::default(),
            speeds: fleet.iter().map(|e| Ewma::new(e.prior, 0.2)).collect(),
            pending: Vec::new(),
            errors: Vec::new(),
        }
    }

    pub(crate) fn speed(&self, e: usize) -> f64 {
        self.speeds.get(e).map_or(1.0, Ewma::get)
    }

    /// `est(j)` in seconds and whether it came from the history.
    pub(crate) fn estimate(&self, job: &Job, input_bytes: f64, cfg: &PlaceConfig) -> (f64, bool) {
        if !self.history {
            return (job.est, false);
        }
        match estimate(&self.book.rows(&key(job)), input_bytes as u64) {
            Some(e) => (e.secs, true),
            None => (cfg.default_est.as_secs_f64(), false),
        }
    }

    /// Job `job` was admitted on `e` and runs from `ready` to `end`.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn started(
        &mut self,
        fleet: &[Exec],
        job: &Job,
        e: usize,
        ready: f64,
        end: f64,
        input_bytes: f64,
        est: f64,
    ) {
        let actual = end - ready;
        if actual > 0.0 {
            self.errors
                .push((est / self.speed(e) - actual).abs() / actual);
        }
        if self.history {
            let key = key(job);
            self.pending.push(Pending {
                end,
                rows: self.book.rows(&key),
                key,
                exec: e,
                machine: fleet[e].name.clone(),
                // The run itself: the simulator's FIFO link books copy-backs
                // ahead, so `ready − t` is not a staging time (ekabuildd
                // measures from admission, leftover staging included).
                took: end - ready,
                input_bytes: input_bytes as u64,
                speed_before: self.speed(e),
            });
        }
    }

    /// Record the runs that ended by `t` (`build_node` after a success).
    pub(crate) fn flush(&mut self, t: f64) {
        let mut i = 0;
        while i < self.pending.len() {
            if self.pending[i].end > t + 1e-9 {
                i += 1;
                continue;
            }
            let p = self.pending.swap_remove(i);
            let s = &mut self.speeds[p.exec];
            // Local is the unit (`speed = 1`), as in `ExecutorSet::ran`.
            if let Some(r) = speed_reference(&p.rows, &p.machine)
                && p.took > 0.0
                && p.exec != 0
            {
                s.update((r / p.took).clamp(0.1, 10.0));
            }
            self.book.record(BuildRecord {
                key: p.key,
                machine: p.machine,
                secs: p.took,
                norm: p.took * p.speed_before,
                input_bytes: p.input_bytes,
                speed: s.get(),
                speed_samples: s.samples(),
                peak_mem: 0,
            });
        }
    }

    /// Start a new round: errors are per round.
    fn next_round(&mut self) {
        self.errors.clear();
    }
}

#[derive(Debug, Args)]
pub(crate) struct EstimatesArgs {
    /// Round 2 rebuilds the same derivations (a replay) instead of new
    /// ones of the same families (a version bump).
    #[arg(long)]
    same_drvs: bool,
    /// Home link, Mbit/s.
    #[arg(long, default_value_t = 100.0)]
    mbit: f64,
    /// Rounds of warm-up before the measured one.
    #[arg(long, default_value_t = 1)]
    warmup: usize,
}

/// SplitMix64.
fn mix(x: u64) -> u64 {
    let mut z = x.wrapping_add(0x9e37_79b9_7f4a_7c15);
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    z ^ (z >> 31)
}

fn jitter(drv: &str, round: usize) -> f64 {
    let h = drv.bytes().fold(round as u64, |h, b| mix(h ^ u64::from(b)));
    0.8 + 0.4 * ((h >> 11) as f64 / (1u64 << 53) as f64)
}

/// Round `r` of `wl`: run times jittered; new derivations unless `same`.
fn round(wl: &Workload, r: usize, same: bool) -> Workload {
    let mut w = wl.clone();
    for j in &mut w.jobs {
        j.run *= jitter(&j.drv, r);
        if !same {
            j.drv = format!("{}-r{r}", j.drv);
        }
    }
    w
}

/// W5: `long` builds of `long_run` s among `short` of `short_run` s, all
/// independent and requested, interleaved.
fn mixed(long: usize, long_run: f64, short: usize, short_run: f64, est: f64) -> Workload {
    let mut jobs = Vec::new();
    let every = (short / long.max(1)).max(1);
    let (mut l, mut s) = (0, 0);
    while l < long || s < short {
        if l < long && (s % every == 0 || s >= short) {
            jobs.push(job(
                format!("w5-l{l}"),
                format!("long{l}-1.0"),
                long_run,
                est,
            ));
            l += 1;
        }
        if s < short {
            jobs.push(job(format!("w5-s{s}"), "short-2.1".into(), short_run, est));
            s += 1;
        }
    }
    Workload { jobs }
}

fn job(drv: String, name: String, run: f64, est: f64) -> Job {
    Job {
        home_key: drv.clone(),
        drv,
        name,
        run,
        est,
        deps: vec![],
        out_bytes: 4096.0,
        home_inputs: MIB,
        home_input_paths: 1.0,
        requested: true,
    }
}

fn hetero_fleet() -> Vec<Exec> {
    let mut f = bench_fleet(2, 2);
    f[2].name = "b2-fast".into();
    f[2].speed = 3.0;
    f
}

fn median(v: &[f64]) -> f64 {
    let mut v = v.to_vec();
    if v.is_empty() {
        return f64::NAN;
    }
    v.sort_by(f64::total_cmp);
    v[v.len() / 2]
}

/// One fleet × workload: the measured round under `off` and `history`.
pub(crate) fn compare(
    fleet: &[Exec],
    wl: &Workload,
    bw: f64,
    warmup: usize,
    same: bool,
) -> [(Outcome, f64); 2] {
    let mut out = Vec::new();
    for history in [false, true] {
        let cfg = PlaceConfig {
            estimates: if history {
                Estimates::History
            } else {
                Estimates::Off
            },
            ..PlaceConfig::default()
        };
        let policy = Policy::Cost(cfg);
        let mut l = Learner::new(fleet, history);
        for r in 0..warmup {
            simulate_with(fleet, &round(wl, r, same), &policy, bw, &mut l);
        }
        l.next_round();
        let o = simulate_with(fleet, &round(wl, warmup, same), &policy, bw, &mut l);
        out.push((o, median(&l.errors)));
    }
    let h = out.pop().unwrap_or_default();
    let o = out.pop().unwrap_or_default();
    [o, h]
}

pub(crate) fn run(a: &EstimatesArgs) {
    let bw = a.mbit * 1e6 / 8.0;
    let est = 60.0;
    let workloads = [
        ("W1", Workload::pipeline(2, 3, 200.0, 5.0, est, 100.0)),
        ("W3", Workload::fan_out(200, 1.0, est)),
        ("W4", Workload::big_inputs(1024.0, 5.0, est)),
        ("W5", mixed(6, 300.0, 60, 5.0, est)),
    ];
    let fleets = [("D1", bench_fleet(2, 2)), ("hetero", hetero_fleet())];
    println!(
        "| fleet | workload | off s | off MB | history s | history MB | median err off | median err history |"
    );
    println!("|---|---|---|---|---|---|---|---|");
    for (fname, fleet) in &fleets {
        for (wname, wl) in &workloads {
            let [(o, eo), (h, eh)] = compare(fleet, wl, bw, a.warmup, a.same_drvs);
            println!(
                "| {fname} | {wname} | {:.1} | {:.0} | {:.1} | {:.0} | {:.0}% | {:.0}% |",
                o.makespan,
                o.home_bytes / 1e6,
                h.makespan,
                h.home_bytes / 1e6,
                eo * 100.0,
                eh * 100.0
            );
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    /// The M7d exit on the simulator: no regression on W1, W3, W4, and
    /// the estimate's median error ≤ 30% after one warm-up round.
    #[test]
    fn history_does_not_regress_and_is_accurate() {
        for fleet in [bench_fleet(2, 2), hetero_fleet()] {
            for wl in [
                Workload::pipeline(2, 3, 200.0, 5.0, 60.0, 100.0),
                Workload::fan_out(60, 1.0, 60.0),
                Workload::big_inputs(1024.0, 5.0, 60.0),
                mixed(4, 300.0, 40, 5.0, 60.0),
            ] {
                let [(o, _), (h, err)] = compare(&fleet, &wl, 12.5e6, 1, false);
                assert!(h.makespan <= o.makespan * 1.05, "{o:?} vs {h:?}");
                assert!(h.home_bytes <= o.home_bytes * 1.05 + 1e6, "{o:?} vs {h:?}");
                assert!(err <= 0.30, "median error {err}");
            }
        }
    }

    /// On the heterogeneous fleet, the long builds of W5 go to the fast
    /// builder once its speed is learnt.
    #[test]
    fn long_jobs_find_the_fast_builder() {
        let fleet = hetero_fleet();
        let wl = mixed(4, 300.0, 40, 5.0, 60.0);
        let [(o, _), (h, _)] = compare(&fleet, &wl, 12.5e6, 1, false);
        assert!(h.makespan < o.makespan, "{o:?} vs {h:?}");
    }
}
