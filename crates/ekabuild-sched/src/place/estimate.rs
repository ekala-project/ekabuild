//! Build-time estimates (`docs/m7-design.md` §5.1, M7d WP12; concern 175):
//! `est(j)` for the cost model's `R` from the build history, and what a
//! finished build records into it.
//!
//! - **Keys** ([`HistoryKey`]): the `.drv` path's hash part (the same
//!   derivation built again), the *family* (pname plus the major version,
//!   `gcc-13`), then the pname, each with the `system`. Names split as
//!   upstream's `DrvName` does (`nix:src/libexpr/names.cc`): the version
//!   starts at the first `-` followed by a non-letter.
//! - **Normalised times**: a run that took `t` on an executor of speed
//!   `s` is recorded as `t × s`, the time on a speed-1 machine; `R`
//!   divides by the candidate's speed again.
//! - **Speeds** ([`speed_reference`]): `speed(e)` (an EWMA per executor,
//!   its `speedFactor` as prior) learns `reference / actual`, where the
//!   reference is the median of the same derivation's (else family's)
//!   runs on *other* executors.
//! - **Estimator** ([`estimate`]): the median of the newest runs at the
//!   most specific key that has any, then a *size prior* (the median
//!   seconds per input byte of recent runs, times the job's input
//!   closure bytes) once enough runs have sizes. Otherwise none: the
//!   caller uses `default_est`.
//! - **Peak memory** ([`memory_estimate`], Decision 42 (e), concern 227):
//!   every run also records its build cgroup's `memory.peak` (0 when
//!   unknown); the estimate is the largest known peak of the newest runs
//!   at the most specific key that has any. Memory admission
//!   (`build-memory-admission`) and reservations on remote builders use it.
//! - The store keeps the rows (`ekabuild-store/src/history.rs`, migrations
//!   v6 and v9); [`HistoryBook`] is the same thing in memory, for tests and
//!   the placement simulator.

use std::collections::VecDeque;

/// `placement-estimates`: whether placement uses the build history.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Estimates {
    /// Every job is `default_est` (M5 behaviour); nothing is recorded.
    #[default]
    Off,
    /// Estimates from the build history; every finished build is recorded.
    History,
}

/// Newest runs used per key, and the store's bound per `(system, pname)`.
pub const DRV_RUNS: usize = 8;
pub const FAMILY_RUNS: usize = 16;
pub const PNAME_RUNS: usize = 32;
/// Recent runs with known input sizes used for the size prior.
pub const SIZED_RUNS: usize = 256;
/// The size prior needs at least this many of them.
pub const MIN_SIZED: usize = 16;
/// Estimates are clamped to this range, seconds.
pub const MIN_EST: f64 = 0.1;
pub const MAX_EST: f64 = 24.0 * 3600.0;

/// Upstream's `DrvName` split: `(pname, version)`; the version is empty if
/// no `-` is followed by a non-letter (`nix:src/libexpr/names.cc`).
pub fn split_name(name: &str) -> (&str, &str) {
    let b = name.as_bytes();
    for i in 0..b.len() {
        if b[i] == b'-' && i + 1 < b.len() && !b[i + 1].is_ascii_alphabetic() {
            return (&name[..i], &name[i + 1..]);
        }
    }
    (name, "")
}

/// The family of a derivation name: pname plus the version's first
/// component (`gcc-13.2.0` → `gcc-13`), or the pname alone.
pub fn family(name: &str) -> String {
    let (pname, version) = split_name(name);
    let major = version
        .split(['.', '-', '+', '_'])
        .next()
        .unwrap_or_default();
    if major.is_empty() {
        pname.to_owned()
    } else {
        format!("{pname}-{major}")
    }
}

/// What a job's history is looked up by.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct HistoryKey {
    /// The `.drv` path's hash part.
    pub drv: String,
    pub pname: String,
    pub family: String,
    pub system: String,
}

impl HistoryKey {
    /// The key of derivation `name` (its `.drv` hash part `drv_hash`).
    pub fn new(drv_hash: &str, name: &str, system: &str) -> Self {
        Self {
            drv: drv_hash.to_owned(),
            pname: split_name(name).0.to_owned(),
            family: family(name),
            system: system.to_owned(),
        }
    }
}

/// One past run: normalised seconds, the executor it ran on, and its peak
/// memory.
#[derive(Debug, Clone, PartialEq)]
pub struct PastRun {
    pub norm: f64,
    pub machine: String,
    /// Peak memory, bytes (0: unknown).
    pub peak_mem: u64,
}

impl PastRun {
    pub fn new(norm: f64, machine: impl Into<String>) -> Self {
        Self {
            norm,
            machine: machine.into(),
            peak_mem: 0,
        }
    }

    /// With the run's peak memory (bytes, 0: unknown).
    pub fn with_peak(mut self, peak_mem: u64) -> Self {
        self.peak_mem = peak_mem;
        self
    }
}

/// Past runs matching a [`HistoryKey`], newest first: at each key (at
/// most [`DRV_RUNS`], [`FAMILY_RUNS`], [`PNAME_RUNS`]), and recent
/// `(normalised seconds, input bytes)` of any job with a known size (at
/// most [`SIZED_RUNS`]).
#[derive(Debug, Clone, Default, PartialEq)]
pub struct HistoryRows {
    pub drv: Vec<PastRun>,
    pub family: Vec<PastRun>,
    pub pname: Vec<PastRun>,
    pub sized: Vec<(f64, u64)>,
}

/// Which key an estimate came from, most specific first.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum EstimateSource {
    Drv,
    Family,
    Pname,
    Size,
}

/// `est(j)`: normalised seconds (at speed 1).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Estimate {
    pub secs: f64,
    /// The 90th percentile of the same runs (the size prior: `secs`).
    pub p90: f64,
    /// Runs it is based on.
    pub n: usize,
    pub source: EstimateSource,
}

impl Estimate {
    pub fn duration(&self) -> std::time::Duration {
        std::time::Duration::from_secs_f64(self.secs.clamp(MIN_EST, MAX_EST))
    }
}

/// The `q`-quantile (nearest rank) of `xs`, which must not be empty.
fn quantile(xs: &[f64], q: f64) -> f64 {
    let mut v: Vec<f64> = xs.iter().copied().filter(|x| x.is_finite()).collect();
    if v.is_empty() {
        return 0.0;
    }
    v.sort_by(f64::total_cmp);
    let k = ((q * v.len() as f64).ceil() as usize).clamp(1, v.len()) - 1;
    v[k]
}

/// The median (the mean of the middle two for an even count).
fn median(xs: &[f64]) -> f64 {
    let mut v: Vec<f64> = xs.iter().copied().filter(|x| x.is_finite()).collect();
    if v.is_empty() {
        return 0.0;
    }
    v.sort_by(f64::total_cmp);
    let n = v.len();
    if n % 2 == 1 {
        v[n / 2]
    } else {
        (v[n / 2 - 1] + v[n / 2]) / 2.0
    }
}

fn norms<'a>(runs: impl Iterator<Item = &'a PastRun>, keep: usize) -> Vec<f64> {
    runs.map(|r| r.norm)
        .filter(|x| x.is_finite() && *x >= 0.0)
        .take(keep)
        .collect()
}

/// The reference duration to learn `machine`'s speed from
/// (`speed ← reference / actual`): the median of the same derivation's
/// runs on *other* executors, else of its family's. Runs on `machine`
/// itself are left out: they were normalised by the speed being learnt,
/// so they would only confirm it.
pub fn speed_reference(rows: &HistoryRows, machine: &str) -> Option<f64> {
    for (runs, keep) in [(&rows.drv, DRV_RUNS), (&rows.family, FAMILY_RUNS)] {
        let xs = norms(runs.iter().filter(|r| r.machine != machine), keep);
        if !xs.is_empty() {
            return Some(median(&xs).clamp(MIN_EST, MAX_EST));
        }
    }
    None
}

/// The estimate for a job with `rows` of history and `input_bytes` of
/// input closure (0: unknown), or `None` (use `default_est`).
pub fn estimate(rows: &HistoryRows, input_bytes: u64) -> Option<Estimate> {
    let levels = [
        (&rows.drv, DRV_RUNS, EstimateSource::Drv),
        (&rows.family, FAMILY_RUNS, EstimateSource::Family),
        (&rows.pname, PNAME_RUNS, EstimateSource::Pname),
    ];
    for (runs, keep, source) in levels {
        let xs = norms(runs.iter(), keep);
        if !xs.is_empty() {
            return Some(Estimate {
                secs: median(&xs).clamp(MIN_EST, MAX_EST),
                p90: quantile(&xs, 0.9).clamp(MIN_EST, MAX_EST),
                n: xs.len(),
                source,
            });
        }
    }
    if input_bytes == 0 {
        return None;
    }
    let rates: Vec<f64> = rows
        .sized
        .iter()
        .take(SIZED_RUNS)
        .filter(|(s, b)| *b > 0 && s.is_finite() && *s >= 0.0)
        .map(|(s, b)| s / *b as f64)
        .collect();
    if rates.len() < MIN_SIZED {
        return None;
    }
    let secs = (median(&rates) * input_bytes as f64).clamp(MIN_EST, MAX_EST);
    Some(Estimate {
        secs,
        p90: secs,
        n: rates.len(),
        source: EstimateSource::Size,
    })
}

/// The estimated peak memory of a job with `rows` of history, bytes: the
/// largest known `memory.peak` among the newest runs at the most specific
/// key (derivation, family, pname) that has one. A peak is a safety
/// bound, so the largest rather than the median; `None` if no run has one.
pub fn memory_estimate(rows: &HistoryRows) -> Option<u64> {
    [
        (&rows.drv, DRV_RUNS),
        (&rows.family, FAMILY_RUNS),
        (&rows.pname, PNAME_RUNS),
    ]
    .into_iter()
    .find_map(|(runs, keep)| {
        runs.iter()
            .take(keep)
            .map(|r| r.peak_mem)
            .filter(|&m| m > 0)
            .max()
    })
}

/// A finished build, as recorded into the history.
#[derive(Debug, Clone, PartialEq)]
pub struct BuildRecord {
    pub key: HistoryKey,
    /// The executor's id (`local`, a machine URI, `lease:<id>`).
    pub machine: String,
    /// Wall time, seconds.
    pub secs: f64,
    /// `secs × speed(machine)`.
    pub norm: f64,
    /// Input closure NAR bytes (0: unknown).
    pub input_bytes: u64,
    /// The machine's learnt speed after this run, and its sample count,
    /// persisted so a restart keeps them.
    pub speed: f64,
    pub speed_samples: u32,
    /// The build cgroup's `memory.peak`, bytes (0: unknown).
    pub peak_mem: u64,
}

/// The build history in memory, bounded like the store's: tests and
/// `ekabuild-placesim`.
#[derive(Debug, Clone, Default)]
pub struct HistoryBook {
    /// Newest last.
    runs: VecDeque<BuildRecord>,
}

impl HistoryBook {
    /// At most this many runs are kept overall.
    pub const MAX_RUNS: usize = 100_000;

    pub fn record(&mut self, r: BuildRecord) {
        // Keep the newest `PNAME_RUNS` per (system, pname).
        let same = |x: &BuildRecord| x.key.system == r.key.system && x.key.pname == r.key.pname;
        let n = self.runs.iter().filter(|x| same(x)).count();
        if n >= PNAME_RUNS
            && let Some(i) = self.runs.iter().position(same)
        {
            self.runs.remove(i);
        }
        self.runs.push_back(r);
        while self.runs.len() > Self::MAX_RUNS {
            self.runs.pop_front();
        }
    }

    pub fn rows(&self, key: &HistoryKey) -> HistoryRows {
        let mut rows = HistoryRows::default();
        for r in self.runs.iter().rev() {
            if r.key.system == key.system {
                let run = || PastRun::new(r.norm, r.machine.clone()).with_peak(r.peak_mem);
                if r.key.drv == key.drv && rows.drv.len() < DRV_RUNS {
                    rows.drv.push(run());
                }
                if r.key.family == key.family && rows.family.len() < FAMILY_RUNS {
                    rows.family.push(run());
                }
                if r.key.pname == key.pname && rows.pname.len() < PNAME_RUNS {
                    rows.pname.push(run());
                }
            }
            if r.input_bytes > 0 && rows.sized.len() < SIZED_RUNS {
                rows.sized.push((r.norm, r.input_bytes));
            }
        }
        rows
    }

    /// The last recorded speed of each machine.
    pub fn speeds(&self) -> Vec<(String, f64, u32)> {
        let mut out: Vec<(String, f64, u32)> = Vec::new();
        for r in self.runs.iter().rev() {
            if !out.iter().any(|(m, _, _)| *m == r.machine) {
                out.push((r.machine.clone(), r.speed, r.speed_samples));
            }
        }
        out
    }

    pub fn len(&self) -> usize {
        self.runs.len()
    }

    pub fn is_empty(&self) -> bool {
        self.runs.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rec(drv: &str, name: &str, norm: f64, bytes: u64) -> BuildRecord {
        BuildRecord {
            key: HistoryKey::new(drv, name, "x86_64-linux"),
            machine: "local".into(),
            secs: norm,
            norm,
            input_bytes: bytes,
            speed: 1.0,
            speed_samples: 0,
            peak_mem: 0,
        }
    }

    #[test]
    fn names_split_like_upstream() {
        assert_eq!(split_name("hello-2.12.1"), ("hello", "2.12.1"));
        assert_eq!(split_name("gcc-wrapper-13.2.0"), ("gcc-wrapper", "13.2.0"));
        assert_eq!(
            split_name("python3.11-requests-2.31"),
            ("python3.11-requests", "2.31")
        );
        assert_eq!(split_name("stdenv-linux"), ("stdenv-linux", ""));
        assert_eq!(split_name("foo-"), ("foo-", ""));
        assert_eq!(family("gcc-13.2.0"), "gcc-13");
        assert_eq!(family("linux-6.6.1-rc2"), "linux-6");
        assert_eq!(family("stdenv-linux"), "stdenv-linux");
        assert_eq!(family("source"), "source");
    }

    #[test]
    fn falls_back_from_drv_to_family_to_pname_to_size() {
        let mut b = HistoryBook::default();
        let k = HistoryKey::new("aaa", "gcc-13.2.0", "x86_64-linux");
        assert_eq!(estimate(&b.rows(&k), 1 << 30), None);
        b.record(rec("zzz", "gcc-12.3.0", 1000.0, 0));
        let e = estimate(&b.rows(&k), 0).unwrap();
        assert_eq!((e.source, e.secs), (EstimateSource::Pname, 1000.0));
        b.record(rec("yyy", "gcc-13.1.0", 600.0, 0));
        let e = estimate(&b.rows(&k), 0).unwrap();
        assert_eq!((e.source, e.secs), (EstimateSource::Family, 600.0));
        b.record(rec("aaa", "gcc-13.2.0", 500.0, 0));
        b.record(rec("aaa", "gcc-13.2.0", 520.0, 0));
        b.record(rec("aaa", "gcc-13.2.0", 2000.0, 0));
        let e = estimate(&b.rows(&k), 0).unwrap();
        // The median resists the outlier; p90 sees it.
        assert_eq!(
            (e.source, e.secs, e.p90, e.n),
            (EstimateSource::Drv, 520.0, 2000.0, 3)
        );
        b.record(rec("aaa", "gcc-13.2.0", 540.0, 0));
        assert_eq!(estimate(&b.rows(&k), 0).unwrap().secs, 530.0);
        // Another system knows nothing.
        let other = HistoryKey::new("aaa", "gcc-13.2.0", "aarch64-linux");
        assert_eq!(estimate(&b.rows(&other), 0), None);
    }

    #[test]
    fn size_prior_needs_enough_sized_runs() {
        let mut b = HistoryBook::default();
        let k = HistoryKey::new("new", "unseen-1.0", "x86_64-linux");
        for i in 0..MIN_SIZED - 1 {
            // 10 s per MiB.
            b.record(rec(&format!("d{i}"), &format!("p{i}-1"), 10.0, 1 << 20));
        }
        assert_eq!(estimate(&b.rows(&k), 8 << 20), None);
        b.record(rec("dx", "px-1", 20.0, 2 << 20));
        let e = estimate(&b.rows(&k), 8 << 20).unwrap();
        assert_eq!(e.source, EstimateSource::Size);
        assert!((e.secs - 80.0).abs() < 1e-9, "{e:?}");
        // Unknown size: no prior.
        assert_eq!(estimate(&b.rows(&k), 0), None);
    }

    #[test]
    fn history_is_bounded_per_pname() {
        let mut b = HistoryBook::default();
        for i in 0..PNAME_RUNS + 10 {
            b.record(rec(&format!("d{i}"), "hello-2.12", i as f64, 0));
        }
        b.record(rec("o", "other-1", 1.0, 0));
        assert_eq!(b.len(), PNAME_RUNS + 1);
        let rows = b.rows(&HistoryKey::new("x", "hello-2.12", "x86_64-linux"));
        // Newest first.
        assert_eq!(rows.pname[0].norm, (PNAME_RUNS + 9) as f64);
        assert_eq!(rows.family.len(), FAMILY_RUNS);
    }

    #[test]
    fn speed_reference_ignores_the_machines_own_runs() {
        let rows = HistoryRows {
            drv: vec![PastRun::new(5.0, "b")],
            family: vec![PastRun::new(6.0, "b"), PastRun::new(10.0, "local")],
            ..HistoryRows::default()
        };
        assert_eq!(speed_reference(&rows, "b"), Some(10.0));
        assert_eq!(speed_reference(&rows, "local"), Some(5.0));
        let own = HistoryRows {
            drv: vec![PastRun::new(5.0, "b")],
            ..HistoryRows::default()
        };
        assert_eq!(speed_reference(&own, "b"), None);
    }

    #[test]
    fn estimates_are_clamped_and_ignore_garbage() {
        let rows = HistoryRows {
            drv: [f64::NAN, -1.0, 0.0]
                .into_iter()
                .map(|x| PastRun::new(x, "m"))
                .collect(),
            ..HistoryRows::default()
        };
        let e = estimate(&rows, 0).unwrap();
        assert_eq!(e.secs, MIN_EST);
        assert_eq!(e.duration(), std::time::Duration::from_secs_f64(MIN_EST));
    }

    /// Decision 42 (e): the largest known peak at the most specific key
    /// that has one; unknown peaks (0) are skipped.
    #[test]
    fn memory_estimate_takes_the_largest_peak_at_the_closest_key() {
        let mut b = HistoryBook::default();
        let k = HistoryKey::new("aaa", "gcc-13.2.0", "x86_64-linux");
        assert_eq!(memory_estimate(&b.rows(&k)), None);
        let with = |drv: &str, name: &str, peak: u64| BuildRecord {
            peak_mem: peak,
            ..rec(drv, name, 10.0, 0)
        };
        b.record(with("zzz", "gcc-12.3.0", 9 << 30));
        assert_eq!(memory_estimate(&b.rows(&k)), Some(9 << 30));
        b.record(with("yyy", "gcc-13.1.0", 4 << 30));
        b.record(with("xxx", "gcc-13.1.1", 5 << 30));
        assert_eq!(memory_estimate(&b.rows(&k)), Some(5 << 30));
        // A run of the derivation itself without a known peak does not
        // count; one with a peak wins over the family.
        b.record(with("aaa", "gcc-13.2.0", 0));
        assert_eq!(memory_estimate(&b.rows(&k)), Some(5 << 30));
        b.record(with("aaa", "gcc-13.2.0", 2 << 30));
        assert_eq!(memory_estimate(&b.rows(&k)), Some(2 << 30));
    }
}
