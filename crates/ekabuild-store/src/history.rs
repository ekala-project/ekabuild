//! Build history (`docs/m7-design.md` §5.1, M7d WP12; concern 175): the
//! durations of finished builds, for placement's `est(j)`, and the
//! learnt speed of each executor (**store migration v6**,
//! `build-history`).
//!
//! - **`build_history`**: one row per finished build: the `.drv` hash
//!   part, pname, family (pname plus major version), system, the executor
//!   it ran on, wall seconds, and *normalised* seconds (`secs × speed` of
//!   that executor at the time: the time on a speed-1 machine), plus the
//!   input closure's NAR bytes when known. **Bounded**: the newest
//!   [`PNAME_RUNS`] per `(system, pname)` and [`MAX_RUNS`] overall.
//! - **`build_machines`**: each executor's learnt speed (est/actual, an
//!   EWMA kept by the scheduler) and sample count, so a restart keeps it.
//! - **`peak_mem`** (**store migration v10**, `build-history-memory`,
//!   Decision 42 (e), concern 227): the build cgroup's `memory.peak` in
//!   bytes, 0 when unknown (a remote run, no cgroup, or a row from before
//!   v10). Memory admission estimates a build's peak from it.
//!
//! The estimator itself (fallbacks, medians, the size prior) is
//! `ekabuild_sched::place::estimate`; this module stores rows and reads
//! the newest ones per key ([`Store::build_history`]).

use rusqlite::params;

use crate::error::StoreError;
use crate::store::Store;

/// Newest runs kept per `(system, pname)`.
pub const PNAME_RUNS: usize = 32;
/// Runs kept overall.
pub const MAX_RUNS: i64 = 100_000;
/// Newest runs returned per key.
pub const DRV_RUNS: usize = 8;
pub const FAMILY_RUNS: usize = 16;
/// Recent runs with input sizes returned (the size prior).
pub const SIZED_RUNS: usize = 256;

/// The schema of the build history (store migration v6).
pub(crate) const HISTORY_SCHEMA: &str = r#"
create table build_history (
    id          integer primary key autoincrement,
    drv         text    not null,               -- .drv hash part
    pname       text    not null,
    family      text    not null,               -- pname-<major>
    system      text    not null,
    machine     text    not null,               -- executor id
    secs        real    not null check (secs >= 0),
    norm        real    not null check (norm >= 0),
    input_bytes integer not null default 0 check (input_bytes >= 0),
    at          integer not null                -- unix seconds
);
create index build_history_drv on build_history (drv, id);
create index build_history_family on build_history (system, family, id);
create index build_history_pname on build_history (system, pname, id);
create index build_history_sized on build_history (id) where input_bytes > 0;

create table build_machines (
    machine text    primary key,
    speed   real    not null check (speed > 0),
    samples integer not null default 0 check (samples >= 0),
    at      integer not null
) without rowid;
"#;

/// Store migration v10: the peak memory of each run (module docs).
pub(crate) const HISTORY_MEMORY_SCHEMA: &str = r#"
alter table build_history add column peak_mem integer not null default 0 check (peak_mem >= 0);
"#;

/// A finished build (`ekabuild_sched::place::BuildRecord`).
#[derive(Debug, Clone, PartialEq)]
pub struct BuildRun {
    pub drv: String,
    pub pname: String,
    pub family: String,
    pub system: String,
    pub machine: String,
    pub secs: f64,
    pub norm: f64,
    pub input_bytes: u64,
    /// The machine's learnt speed after the run, and its samples.
    pub speed: f64,
    pub speed_samples: u32,
    /// The run's peak memory, bytes (0: unknown).
    pub peak_mem: u64,
}

/// The newest runs matching a key, newest first: `(normalised seconds,
/// machine, peak memory bytes or 0)` (`ekabuild_sched::place::HistoryRows`).
#[derive(Debug, Clone, Default, PartialEq)]
pub struct HistoryRuns {
    pub drv: Vec<(f64, String, u64)>,
    pub family: Vec<(f64, String, u64)>,
    pub pname: Vec<(f64, String, u64)>,
    /// `(normalised seconds, input bytes)` of recent runs of any job.
    pub sized: Vec<(f64, u64)>,
}

/// A persisted machine speed.
#[derive(Debug, Clone, PartialEq)]
pub struct MachineSpeed {
    pub machine: String,
    pub speed: f64,
    pub samples: u32,
}

fn unix_now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
}

fn finite(x: f64) -> f64 {
    if x.is_finite() { x.max(0.0) } else { 0.0 }
}

impl Store {
    /// Record a finished build, keeping the history bounded, and the
    /// machine's speed.
    pub fn record_build(&self, run: &BuildRun) -> Result<(), StoreError> {
        let run = run.clone();
        let now = unix_now();
        self.db()
            .write(ekabuild_db::Durability::Relaxed, move |t| {
                let c = t.conn();
                c.prepare_cached(
                    "insert into build_history \
                     (drv, pname, family, system, machine, secs, norm, input_bytes, at, peak_mem) \
                     values (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
                )?
                .execute(params![
                    run.drv,
                    run.pname,
                    run.family,
                    run.system,
                    run.machine,
                    finite(run.secs),
                    finite(run.norm),
                    i64::try_from(run.input_bytes).unwrap_or(i64::MAX),
                    now,
                    i64::try_from(run.peak_mem).unwrap_or(i64::MAX),
                ])?;
                let id = c.last_insert_rowid();
                // The newest `PNAME_RUNS` of this (system, pname).
                c.prepare_cached(
                    "delete from build_history where system = ?1 and pname = ?2 and id <= \
                     (select id from build_history where system = ?1 and pname = ?2 \
                      order by id desc limit 1 offset ?3)",
                )?
                .execute(params![
                    run.system,
                    run.pname,
                    i64::try_from(PNAME_RUNS).unwrap_or(i64::MAX)
                ])?;
                // And `MAX_RUNS` overall (ids grow by one per run).
                c.prepare_cached("delete from build_history where id <= ?1")?
                    .execute(params![id - MAX_RUNS])?;
                if run.speed.is_finite() && run.speed > 0.0 {
                    c.prepare_cached(
                        "insert into build_machines (machine, speed, samples, at) \
                         values (?1, ?2, ?3, ?4) on conflict (machine) do update set \
                         speed = excluded.speed, samples = excluded.samples, at = excluded.at",
                    )?
                    .execute(params![
                        run.machine,
                        run.speed,
                        run.speed_samples,
                        now
                    ])?;
                }
                Ok(())
            })?;
        Ok(())
    }

    /// The newest runs of derivation `drv` (hash part), of `family` and of
    /// `pname` on `system`, and recent sized runs.
    pub fn build_history(
        &self,
        drv: &str,
        family: &str,
        pname: &str,
        system: &str,
    ) -> Result<HistoryRuns, StoreError> {
        let lim = |n: usize| i64::try_from(n).unwrap_or(i64::MAX);
        Ok(self.db().read(|r| {
            let c = r.conn();
            type Runs = Vec<(f64, String, u64)>;
            let norms = |sql: &str, p: &[&dyn rusqlite::ToSql]| -> Result<Runs, _> {
                let mut stmt = c.prepare_cached(sql)?;
                let rows = stmt.query_map(p, |r| {
                    Ok((
                        r.get::<_, f64>(0)?,
                        r.get::<_, String>(1)?,
                        u64::try_from(r.get::<_, i64>(2)?).unwrap_or(0),
                    ))
                })?;
                rows.collect::<Result<Vec<_>, _>>()
            };
            let drv = norms(
                "select norm, machine, peak_mem from build_history where drv = ?1 and system = ?2 \
                 order by id desc limit ?3",
                &[&drv, &system, &lim(DRV_RUNS)],
            )?;
            let family = norms(
                "select norm, machine, peak_mem from build_history where system = ?1 and family = ?2 \
                 order by id desc limit ?3",
                &[&system, &family, &lim(FAMILY_RUNS)],
            )?;
            let pname = norms(
                "select norm, machine, peak_mem from build_history where system = ?1 and pname = ?2 \
                 order by id desc limit ?3",
                &[&system, &pname, &lim(PNAME_RUNS)],
            )?;
            let mut stmt = c.prepare_cached(
                "select norm, input_bytes from build_history where input_bytes > 0 \
                 order by id desc limit ?1",
            )?;
            let sized = stmt
                .query_map(params![lim(SIZED_RUNS)], |r| {
                    Ok((
                        r.get::<_, f64>(0)?,
                        u64::try_from(r.get::<_, i64>(1)?).unwrap_or(0),
                    ))
                })?
                .collect::<Result<Vec<_>, _>>()?;
            Ok(HistoryRuns {
                drv,
                family,
                pname,
                sized,
            })
        })?)
    }

    /// The persisted learnt speed of every machine.
    pub fn machine_speeds(&self) -> Result<Vec<MachineSpeed>, StoreError> {
        Ok(self.db().read(|r| {
            let mut stmt = r
                .conn()
                .prepare_cached("select machine, speed, samples from build_machines")?;
            let rows = stmt.query_map([], |r| {
                Ok(MachineSpeed {
                    machine: r.get(0)?,
                    speed: r.get(1)?,
                    samples: u32::try_from(r.get::<_, i64>(2)?).unwrap_or(u32::MAX),
                })
            })?;
            Ok(rows.collect::<Result<Vec<_>, _>>()?)
        })?)
    }

    /// Rows in the build history (tests, status).
    pub fn build_history_len(&self) -> Result<u64, StoreError> {
        Ok(self.db().read(|r| {
            let n: i64 = r
                .conn()
                .query_row("select count(*) from build_history", [], |r| r.get(0))?;
            Ok(u64::try_from(n).unwrap_or(0))
        })?)
    }
}
