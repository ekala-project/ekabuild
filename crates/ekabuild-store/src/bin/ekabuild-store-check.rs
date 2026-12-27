//! `ekabuild-store-check`: M1 exit-criteria tool for ekabuild-store.
//!
//! ```text
//! ekabuild-store-check dump-verify (--all | --paths FILE...) [--jobs N] [--out FILE]
//! ekabuild-store-check import --state DIR (--paths FILE... | --closure PATH...) [--jobs N]
//! ekabuild-store-check render-verify --state DIR
//! ekabuild-store-check materialise --state DIR --store-dir DIR --paths FILE... [--limit N]
//! ekabuild-store-check check --state DIR [--store-dir DIR]
//! ekabuild-store-check stats --state DIR
//! ekabuild-store-check compact --state DIR [--dry-run] [--retention-period DUR] [--retention-max-size N] [--dead-percent P]
//! ekabuild-store-check last-compaction --state DIR
//! ekabuild-store-check forget --state DIR --paths FILE...
//! ekabuild-store-check crash-loop N --state DIR --store-dir DIR --paths FILE... [--max-delay-ms MS] [--power-loss]
//! ekabuild-store-check import-nix-db [--nix-state DIR] [--state DIR] [--jobs N] [--batch N] [--accept-failures] [--no-systemd]
//! ekabuild-store-check export-validity --to DIR [--state DIR] [--nix-db PATH]
//! ```
//!
//! Common options: `--nix-db PATH` (default `/nix/var/nix/db/db.sqlite`,
//! always opened read-only), `--nix-store DIR` (default `/nix/store`, only
//! ever read), `--ingest-threads N` (intra-path parallel ingest workers; 0
//! is sequential; default: one per CPU). Paths files hold one store path
//! (or base name) per line.
//!
//! Coexistence: by default the store is **isolated** (no Nix state dir is
//! consulted, no lock taken). `--nix-state DIR` opens it under the
//! coexistence policy against that Nix state dir, with `--mode
//! auto|guest|owner` (default auto) and `--no-systemd` to skip the
//! systemd query; `--nix-store` is then the shared store dir that guest
//! mode never writes.
//!
//! `crash-loop --power-loss`: after each SIGKILL, packs and the WAL are
//! also truncated to random lengths at or above their last durable extent
//! (see `ekabuild_store::powerloss`) before the store is reopened and
//! checked.
//!
//! `compact`: CAS object reclamation (`ekabuild_store::compact`) with the
//! daemon's defaults unless overridden (`DUR`: seconds or `s/m/h/d/w`;
//! `N`: bytes with `K/M/G/T`). It needs the state dir's lock, so stop the
//! daemon first (a running daemon compacts in the background after a
//! deleting GC). `last-compaction` prints the outcome of the latest run,
//! the daemon's or `compact`'s; it takes no lock, so it works while the
//! daemon runs.
//! `forget` unregisters paths from the state dir only (no store dir is
//! touched); a cas-only path still referenced by others keeps its row but
//! loses its content (root node). For measuring compaction.
//!
//! Safety: the tool never writes under `/nix`; `--state` and `--store-dir`
//! are refused there. Two exceptions serve owner mode on the real store
//! (docs/release-readiness.md §4):
//!
//! - `import-nix-db`, the owner-mode takeover (concern 210): opens the
//!   daemon's state (`--state`, default `<nix-state>/ekabuild`) in **owner**
//!   mode against `--nix-state` (default `/nix/var/nix`), so it holds the
//!   `big-lock` fence and the state lock exactly as ekabuildd would, then
//!   adopts every path valid in Nix's `db.sqlite` in place
//!   (`Store::takeover_import`: no copy, signatures, CA fields and
//!   realisations kept; resumable). Run it as the daemon's user (the owner
//!   of the state dir), with the daemon stopped. Never writes `db.sqlite`.
//! - `export-validity`, for the rollback to C++ Nix (concern 211): reads the
//!   daemon's DB read-only (the daemon may run) and writes, under `--to`,
//!   `validity.dump` for `nix-store --load-db` (only the paths C++ Nix's
//!   `db.sqlite` lacks or has with other contents: `--load-db` resets
//!   signatures and CA fields of every path it lists) and `cache/`, a
//!   narinfo-only binary cache with every valid path's signatures and CA,
//!   for `nix store copy-sigs --all -s file://<to>/cache`.

use std::collections::{BTreeSet, HashSet, VecDeque};
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use ekabuild_coexist::{DetectOptions, NixStateDir, Requested};
use ekabuild_core::{HashFormat, StoreDir, StorePath, ValidPathInfo};
use ekabuild_db::nixdb::{NixDb, NixDbOptions};
use ekabuild_store::check::check_invariants;
use ekabuild_store::objects::list_packs;
use ekabuild_store::powerloss::simulate_power_loss;
use ekabuild_store::{
    Coexistence, CompactOptions, INCOMPLETE_MARKER, ImportOptions, ImportProgress, NarDigest,
    NixCoexist, Store, StoreConfig, TakeoverOptions, dump_digest, read_cas_substitution,
    read_last_compaction, remove_tree,
};
use parking_lot::Mutex;
use rayon::prelude::*;

type Res<T> = Result<T, String>;

#[derive(Debug, Default)]
struct Args {
    positional: Vec<String>,
    all: bool,
    paths: Vec<PathBuf>,
    closure: Vec<String>,
    state: Option<PathBuf>,
    store_dir: Option<PathBuf>,
    nix_db: PathBuf,
    nix_store: PathBuf,
    jobs: Option<usize>,
    out: Option<PathBuf>,
    limit: Option<usize>,
    max_delay_ms: u64,
    chunk: usize,
    seed: Option<u64>,
    ingest_threads: Option<usize>,
    parallel_min_mib: Option<u64>,
    intra_path: Option<bool>,
    power_loss: bool,
    sync_log: bool,
    nix_state: Option<PathBuf>,
    mode: Option<String>,
    no_systemd: bool,
    dry_run: bool,
    retention_period: Option<u64>,
    retention_max_size: Option<u64>,
    dead_percent: Option<u8>,
    batch: Option<usize>,
    accept_failures: bool,
    to: Option<PathBuf>,
    nix_db_set: bool,
}

fn parse_args(mut it: impl Iterator<Item = String>) -> Res<Args> {
    let mut a = Args {
        nix_db: PathBuf::from("/nix/var/nix/db/db.sqlite"),
        nix_store: PathBuf::from("/nix/store"),
        max_delay_ms: 6000,
        chunk: 40,
        ..Args::default()
    };
    while let Some(arg) = it.next() {
        let mut val = || it.next().ok_or_else(|| format!("{arg} needs a value"));
        match arg.as_str() {
            "--all" => a.all = true,
            "--paths" => a.paths.push(val()?.into()),
            "--closure" => a.closure.push(val()?),
            "--state" => a.state = Some(val()?.into()),
            "--store-dir" => a.store_dir = Some(val()?.into()),
            "--nix-db" => {
                a.nix_db = val()?.into();
                a.nix_db_set = true;
            }
            "--batch" => a.batch = Some(num(&val()?)?),
            "--accept-failures" => a.accept_failures = true,
            "--to" => a.to = Some(val()?.into()),
            "--nix-store" => a.nix_store = val()?.into(),
            "--jobs" => a.jobs = Some(num(&val()?)?),
            "--out" => a.out = Some(val()?.into()),
            "--limit" => a.limit = Some(num(&val()?)?),
            "--max-delay-ms" => a.max_delay_ms = num(&val()?)? as u64,
            "--chunk" => a.chunk = num(&val()?)?,
            "--seed" => a.seed = Some(num(&val()?)? as u64),
            "--ingest-threads" => a.ingest_threads = Some(num(&val()?)?),
            "--parallel-min-mib" => a.parallel_min_mib = Some(num(&val()?)? as u64),
            "--intra-path" => {
                a.intra_path = match val()?.as_str() {
                    "auto" => None,
                    "always" => Some(true),
                    "never" => Some(false),
                    v => return Err(format!("--intra-path {v}: expected auto, always or never")),
                }
            }
            "--power-loss" => a.power_loss = true,
            "--sync-log" => a.sync_log = true,
            "--nix-state" => a.nix_state = Some(val()?.into()),
            "--mode" => a.mode = Some(val()?),
            "--no-systemd" => a.no_systemd = true,
            "--dry-run" => a.dry_run = true,
            "--retention-period" => {
                a.retention_period = Some(duration_arg(&val()?)?);
            }
            "--retention-max-size" => {
                a.retention_max_size = Some(size_arg(&val()?)?);
            }
            "--dead-percent" => {
                let v = val()?;
                a.dead_percent = Some(
                    v.parse()
                        .ok()
                        .filter(|p| (1..=100).contains(p))
                        .ok_or_else(|| format!("--dead-percent {v}: expected 1-100"))?,
                );
            }
            s if s.starts_with("--") => return Err(format!("unknown option {s}")),
            _ => a.positional.push(arg),
        }
    }
    Ok(a)
}

fn num(s: &str) -> Res<usize> {
    s.parse().map_err(|e| format!("'{s}': {e}"))
}

/// Refuses any path under `/nix` for writable state.
fn safe_dir(p: &Path, what: &str) -> Res<PathBuf> {
    std::fs::create_dir_all(p).map_err(|e| format!("{}: {e}", p.display()))?;
    let c = std::fs::canonicalize(p).map_err(|e| format!("{}: {e}", p.display()))?;
    if c.starts_with("/nix") {
        return Err(format!(
            "refusing to use {} as {what}: it is under /nix",
            c.display()
        ));
    }
    Ok(c)
}

fn open_nix(a: &Args) -> Res<NixDb> {
    let sd = a
        .nix_store
        .to_str()
        .ok_or("--nix-store must be UTF-8")?
        .to_owned();
    NixDb::open(
        &a.nix_db,
        NixDbOptions {
            store_dir: StoreDir::new(&sd),
            ..NixDbOptions::default()
        },
    )
    .map_err(|e| format!("opening {}: {e}", a.nix_db.display()))
}

fn parse_path(sd: &StoreDir, line: &str) -> Res<StorePath> {
    let line = line.trim();
    if line.starts_with('/') {
        sd.parse_path(line).map_err(|e| format!("'{line}': {e}"))
    } else {
        StorePath::from_base_name(line).map_err(|e| format!("'{line}': {e}"))
    }
}

fn read_paths(a: &Args) -> Res<Vec<StorePath>> {
    let sd = StoreDir::new(a.nix_store.to_str().ok_or("--nix-store must be UTF-8")?);
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for f in &a.paths {
        let text = std::fs::read_to_string(f).map_err(|e| format!("{}: {e}", f.display()))?;
        for line in text.lines().filter(|l| !l.trim().is_empty()) {
            let p = parse_path(&sd, line)?;
            if seen.insert(p.clone()) {
                out.push(p);
            }
        }
    }
    Ok(out)
}

/// The closure of `roots` according to Nix's DB.
fn closure(nix: &NixDb, sd: &StoreDir, roots: &[String]) -> Res<Vec<StorePath>> {
    let mut seen: BTreeSet<StorePath> = BTreeSet::new();
    let mut queue: VecDeque<StorePath> = VecDeque::new();
    for r in roots {
        let p = if r.starts_with('/') {
            // Resolve symlinks such as /run/current-system (read-only).
            let c = std::fs::canonicalize(r).map_err(|e| format!("{r}: {e}"))?;
            let c = c.to_str().ok_or("non-UTF-8 path")?.to_owned();
            parse_path(sd, &c)?
        } else {
            parse_path(sd, r)?
        };
        if seen.insert(p.clone()) {
            queue.push_back(p);
        }
    }
    while !queue.is_empty() {
        let batch: Vec<StorePath> = queue.drain(..).collect();
        for row in nix.paths_by_name(&batch).map_err(|e| e.to_string())? {
            for r in &row.info.info.references {
                if seen.insert(r.clone()) {
                    queue.push_back(r.clone());
                }
            }
        }
    }
    Ok(seen.into_iter().collect())
}

fn gib(b: u64) -> f64 {
    b as f64 / (1u64 << 30) as f64
}

fn store_config(a: &Args, state: &Path) -> Res<StoreConfig> {
    let mut cfg = StoreConfig::isolated();
    if let Some(n) = a.ingest_threads {
        cfg = cfg.with_ingest_threads(n);
    }
    if let Some(m) = a.parallel_min_mib {
        cfg = cfg.with_parallel_ingest_min(m << 20);
    }
    if a.sync_log {
        cfg = cfg.with_sync_log(state.join(SYNC_LOG_DIR));
    }
    if let Some(ns) = &a.nix_state {
        let mode = match a.mode.as_deref().unwrap_or("auto") {
            "auto" => Requested::Auto,
            "guest" => Requested::Guest,
            "owner" => Requested::Owner,
            m => return Err(format!("--mode {m}: expected auto, guest or owner")),
        };
        let detect = DetectOptions {
            systemd: !a.no_systemd,
            ..DetectOptions::default()
        };
        cfg = cfg.with_coexist(Coexistence::Nix(
            NixCoexist::new(NixStateDir::new(ns), mode)
                .with_store_dir(&a.nix_store)
                .with_detect(detect),
        ));
    } else if a.mode.is_some() {
        return Err("--mode needs --nix-state".into());
    }
    Ok(cfg)
}

/// Where `--sync-log` keeps the durable-extent notes, inside the state dir.
const SYNC_LOG_DIR: &str = "sync-log";

fn open_store(a: &Args) -> Res<Store> {
    let state = a.state.as_ref().ok_or("--state is required")?;
    let state = safe_dir(state, "state dir")?;
    let store = Store::open(&state, store_config(a, &state)?).map_err(|e| e.to_string())?;
    if a.nix_state.is_some() {
        eprintln!("store mode: {}", store.mode());
        for w in store.coexist_warnings() {
            eprintln!("  warning: {w}");
        }
    }
    let r = store.recovery_on_open();
    eprintln!(
        "open: index checked against {} packs in {:.2} s",
        r.packs,
        r.elapsed.as_secs_f64()
    );
    if r.repaired() {
        eprintln!(
            "recovery on open: dropped {} index rows past the end of packs {:?}; \
             {} paths reset to no content",
            r.rows_dropped,
            r.short_packs,
            r.paths_reset.len()
        );
    }
    Ok(store)
}

fn pool(a: &Args) -> Res<()> {
    if let Some(j) = a.jobs {
        rayon::ThreadPoolBuilder::new()
            .num_threads(j)
            .build_global()
            .map_err(|e| e.to_string())?;
    }
    Ok(())
}

/// Prints `f()` to stderr every `every` until dropped.
struct Ticker {
    stop: Arc<AtomicBool>,
    handle: Option<std::thread::JoinHandle<()>>,
}

impl Ticker {
    fn new(every: Duration, f: impl Fn() -> String + Send + 'static) -> Self {
        let stop = Arc::new(AtomicBool::new(false));
        let s = Arc::clone(&stop);
        let handle = std::thread::spawn(move || {
            let mut last = Instant::now();
            while !s.load(Ordering::Relaxed) {
                std::thread::sleep(Duration::from_millis(200));
                if last.elapsed() >= every {
                    eprintln!("{}", f());
                    last = Instant::now();
                }
            }
        });
        Self {
            stop,
            handle: Some(handle),
        }
    }
}

impl Drop for Ticker {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

// ---------------------------------------------------------------------------

fn cmd_dump_verify(a: &Args) -> Res<bool> {
    pool(a)?;
    let nix = open_nix(a)?;
    let t0 = Instant::now();
    let mut rows: Vec<(StorePath, NarDigest)> = Vec::new();
    if a.all {
        nix.for_each_path(5000, |r| {
            rows.push((
                r.info.path,
                NarDigest {
                    hash: r.info.info.nar_hash,
                    size: r.info.info.nar_size,
                },
            ));
            Ok(())
        })
        .map_err(|e| e.to_string())?;
    } else {
        let paths = read_paths(a)?;
        for chunk in paths.chunks(1000) {
            for r in nix.paths_by_name(chunk).map_err(|e| e.to_string())? {
                rows.push((
                    r.info.path,
                    NarDigest {
                        hash: r.info.info.nar_hash,
                        size: r.info.info.nar_size,
                    },
                ));
            }
        }
    }
    drop(nix);
    rows.sort_by_key(|x| std::cmp::Reverse(x.1.size));
    let total = rows.len() as u64;
    let total_bytes: u64 = rows.iter().map(|r| r.1.size).sum();
    eprintln!(
        "dump-verify: {total} paths, {:.1} GiB of NAR (metadata read in {:.1?})",
        gib(total_bytes),
        t0.elapsed()
    );

    let done = Arc::new(AtomicU64::new(0));
    let bytes = Arc::new(AtomicU64::new(0));
    let start = Instant::now();
    let ticker = {
        let (done, bytes) = (Arc::clone(&done), Arc::clone(&bytes));
        Ticker::new(Duration::from_secs(15), move || {
            let b = bytes.load(Ordering::Relaxed);
            let s = start.elapsed().as_secs_f64();
            format!(
                "  {}/{total} paths, {:.1}/{:.1} GiB, {:.0} MiB/s, {:.0} s",
                done.load(Ordering::Relaxed),
                gib(b),
                gib(total_bytes),
                b as f64 / (1 << 20) as f64 / s,
                s
            )
        })
    };
    let mismatches = Mutex::new(Vec::new());
    let errors = Mutex::new(Vec::new());
    rows.par_iter().with_max_len(1).for_each(|(p, want)| {
        let fs = a.nix_store.join(p.base_name());
        match dump_digest(&fs) {
            Ok(got) if got == *want => {}
            Ok(got) => mismatches
                .lock()
                .push(format!("{}\texpected {want}\tgot {got}", fs.display())),
            Err(e) => errors.lock().push(format!("{}\t{e}", fs.display())),
        }
        done.fetch_add(1, Ordering::Relaxed);
        bytes.fetch_add(want.size, Ordering::Relaxed);
    });
    drop(ticker);
    let elapsed = start.elapsed();
    let mut mismatches = mismatches.into_inner();
    let mut errors = errors.into_inner();
    mismatches.sort();
    errors.sort();
    let matched = total - mismatches.len() as u64 - errors.len() as u64;
    println!(
        "dump-verify: {total} paths, {:.1} GiB NAR, {:.1} s ({:.0} MiB/s): \
         {matched} matched, {} mismatched, {} errors",
        gib(total_bytes),
        elapsed.as_secs_f64(),
        total_bytes as f64 / (1 << 20) as f64 / elapsed.as_secs_f64(),
        mismatches.len(),
        errors.len()
    );
    for m in &mismatches {
        println!("MISMATCH {m}");
    }
    for e in &errors {
        println!("ERROR {e}");
    }
    if let Some(out) = &a.out {
        let mut f = std::fs::File::create(out).map_err(|e| format!("{}: {e}", out.display()))?;
        for m in &mismatches {
            writeln!(f, "MISMATCH {m}").map_err(|e| e.to_string())?;
        }
        for e in &errors {
            writeln!(f, "ERROR {e}").map_err(|e| e.to_string())?;
        }
    }
    Ok(mismatches.is_empty() && errors.is_empty())
}

fn cmd_import(a: &Args) -> Res<bool> {
    let nix = open_nix(a)?;
    let sd = nix.store_dir().clone();
    let mut paths = read_paths(a)?;
    if !a.closure.is_empty() {
        let mut have: HashSet<StorePath> = paths.iter().cloned().collect();
        for p in closure(&nix, &sd, &a.closure)? {
            if have.insert(p.clone()) {
                paths.push(p);
            }
        }
    }
    let store = open_store(a)?;
    let progress = Arc::new(ImportProgress::default());
    let n = paths.len();
    let start = Instant::now();
    let ticker = {
        let p = Arc::clone(&progress);
        Ticker::new(Duration::from_secs(15), move || {
            let b = p.nar_bytes.load(Ordering::Relaxed);
            format!(
                "  {}/{n} paths, {} failed, {:.2} GiB ingested, {:.0} MiB/s",
                p.done.load(Ordering::Relaxed),
                p.failed.load(Ordering::Relaxed),
                gib(b),
                b as f64 / (1 << 20) as f64 / start.elapsed().as_secs_f64()
            )
        })
    };
    let mut opts = ImportOptions::default();
    if let Some(j) = a.jobs {
        opts.jobs = j;
    }
    opts.intra_path = a.intra_path;
    opts.progress = Some(progress);
    let r = store
        .import_from_nix(&nix, &a.nix_store, &paths, &opts)
        .map_err(|e| e.to_string())?;
    drop(ticker);
    let secs = r.elapsed.as_secs_f64();
    println!(
        "import: {} requested, {} metadata rows imported, {} ingested, {} already present, \
         {} failed; {:.2} GiB NAR, {} files, {} new objects, {:.2} GiB new pack bytes; \
         {:.1} s, {:.0} MiB/s",
        r.requested,
        r.metadata_imported,
        r.ingested,
        r.already_present,
        r.failed.len(),
        gib(r.nar_bytes),
        r.files,
        r.new_objects,
        gib(r.new_bytes),
        secs,
        r.nar_bytes as f64 / (1 << 20) as f64 / secs.max(1e-9)
    );
    for f in &r.failed {
        println!(
            "FAILED {}\t{}\texpected {}\tgot {}",
            f.path,
            f.reason,
            f.expected.as_ref().map_or("-".into(), |d| d.to_string()),
            f.actual.as_ref().map_or("-".into(), |d| d.to_string())
        );
    }
    print_stats(&store)?;
    Ok(true)
}

fn print_stats(store: &Store) -> Res<()> {
    let packs = list_packs(store.objects().packs_dir()).map_err(|e| e.to_string())?;
    let mut pack_bytes = 0u64;
    for (_, p) in &packs {
        pack_bytes += std::fs::metadata(p).map_err(|e| e.to_string())?.len();
    }
    let paths = store.paths_with_content().map_err(|e| e.to_string())?;
    let mut nar = 0u64;
    for p in &paths {
        if let Some(r) = store.path_record(p).map_err(|e| e.to_string())? {
            nar += r.info.info.nar_size;
        }
    }
    let objects = store.indexed_objects().map_err(|e| e.to_string())?;
    let raw: u64 = objects.iter().map(|o| u64::from(o.location.raw_len)).sum();
    let db = std::fs::metadata(store.db().path()).map_or(0, |m| m.len());
    println!(
        "stats: {} paths with content, {:.2} GiB logical (NAR); {} packs, {:.2} GiB \
         ({:.1}% of logical); {} objects, {:.2} GiB raw after dedup; DB {:.1} MiB",
        paths.len(),
        gib(nar),
        packs.len(),
        gib(pack_bytes),
        100.0 * pack_bytes as f64 / nar.max(1) as f64,
        objects.len(),
        gib(raw),
        db as f64 / (1 << 20) as f64
    );
    println!(
        "cold tier: {} paths",
        store.cold_path_count().map_err(|e| e.to_string())?
    );
    match read_cas_substitution(store.state_dir()).map_err(|e| e.to_string())? {
        Some((time, summary)) => println!("CAS substitution (daemon, at {time}): {summary}"),
        None => println!("CAS substitution: none recorded"),
    }
    Ok(())
}

fn cmd_render_verify(a: &Args) -> Res<bool> {
    pool(a)?;
    let store = open_store(a)?;
    let paths = store.paths_with_content().map_err(|e| e.to_string())?;
    let start = Instant::now();
    let bytes = AtomicU64::new(0);
    let bad = Mutex::new(Vec::new());
    paths.par_iter().with_max_len(1).for_each(|p| {
        let want = match store.path_record(p) {
            Ok(Some(r)) => NarDigest {
                hash: r.info.info.nar_hash,
                size: r.info.info.nar_size,
            },
            Ok(None) => return bad.lock().push(format!("{p}: not registered")),
            Err(e) => return bad.lock().push(format!("{p}: {e}")),
        };
        match store.nar_digest(p) {
            Ok(got) if got == want => {
                bytes.fetch_add(got.size, Ordering::Relaxed);
            }
            Ok(got) => bad
                .lock()
                .push(format!("{p}: expected {want}, rendered {got}")),
            Err(e) => bad.lock().push(format!("{p}: {e}")),
        }
    });
    let bad = bad.into_inner();
    let secs = start.elapsed().as_secs_f64();
    let b = bytes.load(Ordering::Relaxed);
    println!(
        "render-verify: {} paths, {} byte-identical ({:.2} GiB NAR), {} bad; {:.1} s, {:.0} MiB/s",
        paths.len(),
        paths.len() - bad.len(),
        gib(b),
        bad.len(),
        secs,
        b as f64 / (1 << 20) as f64 / secs.max(1e-9)
    );
    for x in &bad {
        println!("BAD {x}");
    }
    let failures = store.ingest_failures().map_err(|e| e.to_string())?;
    if !failures.is_empty() {
        println!("recorded ingest failures (not rendered, no content):");
        for f in failures {
            println!("  {}\t{}", f.base_name, f.reason);
        }
    }
    Ok(bad.is_empty())
}

fn cmd_materialise(a: &Args) -> Res<bool> {
    pool(a)?;
    let target = safe_dir(
        a.store_dir.as_ref().ok_or("--store-dir is required")?,
        "store dir",
    )?;
    let store = open_store(a)?;
    let mut paths = read_paths(a)?;
    if let Some(l) = a.limit {
        paths.truncate(l);
    }
    let start = Instant::now();
    let r = store
        .materialise(&paths, &target)
        .map_err(|e| e.to_string())?;
    let secs = start.elapsed().as_secs_f64();
    println!(
        "materialise: {} requested, {} materialised, {} already, {} adopted, {} failed; \
         {} files ({:.2} GiB), {} symlinks, {} dirs; {:.2} s ({:.0} MiB/s)",
        paths.len(),
        r.materialised.len(),
        r.already.len(),
        r.adopted.len(),
        r.failed.len(),
        r.files,
        gib(r.bytes),
        r.symlinks,
        r.dirs,
        secs,
        r.bytes as f64 / (1 << 20) as f64 / secs.max(1e-9)
    );
    for f in &r.failed {
        println!("FAILED {}\t{}", f.path, f.reason);
    }
    // Verify every materialised path against its narHash.
    let vstart = Instant::now();
    let mut done: Vec<&StorePath> = r.materialised.iter().collect();
    done.extend(r.already.iter());
    done.extend(r.adopted.iter());
    let bad = Mutex::new(Vec::new());
    done.par_iter().for_each(|p| {
        let rec = match store.path_record(p) {
            Ok(Some(r)) => r,
            _ => return bad.lock().push(format!("{p}: no record")),
        };
        let want = NarDigest {
            hash: rec.info.info.nar_hash,
            size: rec.info.info.nar_size,
        };
        match dump_digest(&target.join(p.base_name())) {
            Ok(got) if got == want => {}
            Ok(got) => bad
                .lock()
                .push(format!("{p}: expected {want}, on disk {got}")),
            Err(e) => bad.lock().push(format!("{p}: {e}")),
        }
    });
    let bad = bad.into_inner();
    println!(
        "materialise verify: {} paths dumped from {}, {} match narHash, {} bad ({:.1} s)",
        done.len(),
        target.display(),
        done.len() - bad.len(),
        bad.len(),
        vstart.elapsed().as_secs_f64()
    );
    for b in &bad {
        println!("BAD {b}");
    }
    Ok(bad.is_empty() && r.failed.is_empty())
}

fn cmd_check(a: &Args) -> Res<bool> {
    pool(a)?;
    let store = open_store(a)?;
    let target = match &a.store_dir {
        Some(d) => Some(safe_dir(d, "store dir")?),
        None => None,
    };
    let start = Instant::now();
    let r = check_invariants(&store, target.as_deref()).map_err(|e| e.to_string())?;
    println!(
        "check: integrity {:?}, {} paths rendered, {} objects read, {} materialised checked, \
         staging cleaned on open: {}, leftovers now: {}; {} problems ({:.1} s)",
        r.integrity,
        r.paths_rendered,
        r.objects_read,
        r.materialised_checked,
        store.staging_cleaned_on_open(),
        r.staging_leftovers,
        r.problems.len(),
        start.elapsed().as_secs_f64()
    );
    for p in &r.problems {
        println!("PROBLEM {p}");
    }
    Ok(r.is_clean())
}

fn cmd_compact(a: &Args) -> Res<bool> {
    let store = open_store(a)?;
    let mut opts = CompactOptions::default().with_dry_run(a.dry_run);
    if let Some(p) = a.retention_period {
        opts = opts.with_retention_period(Duration::from_secs(p));
    }
    if let Some(n) = a.retention_max_size {
        opts = opts.with_retention_max_bytes(n);
    }
    if let Some(p) = a.dead_percent {
        opts = opts.with_min_dead_percent(p);
    }
    let r = store.compact_objects(&opts).map_err(|e| e.to_string())?;
    if !a.dry_run {
        store
            .record_last_compaction(&r.summary())
            .map_err(|e| e.to_string())?;
    }
    println!(
        "{}{}",
        if a.dry_run { "dry run: " } else { "" },
        r.summary()
    );
    println!(
        "compact: {} packs ({:.1} MiB), {} objects: {} live ({:.1} MiB), {} retained \
         ({:.1} MiB, {} roots, {} over budget, {} expired); mark {:.2} s",
        r.packs,
        r.pack_bytes as f64 / f64::from(1u32 << 20),
        r.objects,
        r.live_objects,
        r.live_bytes as f64 / f64::from(1u32 << 20),
        r.retained_objects,
        r.retained_bytes as f64 / f64::from(1u32 << 20),
        r.retained_roots,
        r.roots_over_budget,
        r.roots_expired,
        r.mark_time.as_secs_f64(),
    );
    print_stats(&store)?;
    Ok(r.skipped.is_none())
}

fn cmd_last_compaction(a: &Args) -> Res<bool> {
    let state = a.state.as_ref().ok_or("--state is required")?;
    match read_last_compaction(state).map_err(|e| e.to_string())? {
        Some((time, summary)) => {
            let ago = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_secs())
                .saturating_sub(u64::try_from(time).unwrap_or(0));
            println!("last compaction: {ago} s ago (at {time}): {summary}");
            Ok(true)
        }
        None => {
            println!("last compaction: none recorded");
            Ok(true)
        }
    }
}

fn cmd_forget(a: &Args) -> Res<bool> {
    let store = open_store(a)?;
    let mut todo = read_paths(a)?;
    let mut forgotten = 0u64;
    // Referrers first: retry what is still in use while passes progress.
    loop {
        let before = forgotten;
        let mut left = Vec::new();
        for p in todo {
            match store
                .db()
                .delete_paths(vec![p.clone()], ekabuild_db::Durability::Relaxed)
            {
                Ok(n) => forgotten += n,
                Err(ekabuild_db::DbError::PathInUse { .. }) => left.push(p),
                Err(e) => return Err(e.to_string()),
            }
        }
        if left.is_empty() || forgotten == before {
            // Still referenced (e.g. by imported metadata-only rows): drop
            // the content of cas-only ones, keeping their registration.
            let mut dropped = 0usize;
            for p in &left {
                let cas_only = matches!(
                    store.path_record(p).map_err(|e| e.to_string())?,
                    Some(r) if r.state == ekabuild_db::PathState::CasOnly && r.root.is_some()
                );
                if cas_only {
                    let p = p.clone();
                    store
                        .db()
                        .write(ekabuild_db::Durability::Relaxed, move |t| {
                            t.set_root(&p, None)
                        })
                        .map_err(|e| e.to_string())?;
                    dropped += 1;
                }
            }
            println!(
                "forget: {forgotten} paths unregistered; {dropped} still referenced, content \
                 dropped (cas-only); {} left alone",
                left.len() - dropped
            );
            return Ok(true);
        }
        todo = left;
    }
}

/// Seconds, or with an `s`, `m`, `h`, `d` or `w` suffix (as the daemon's
/// `cas-retention-period`).
fn duration_arg(v: &str) -> Res<u64> {
    let (num, mult) = match v.as_bytes().last() {
        Some(b's') => (&v[..v.len() - 1], 1),
        Some(b'm') => (&v[..v.len() - 1], 60),
        Some(b'h') => (&v[..v.len() - 1], 3600),
        Some(b'd') => (&v[..v.len() - 1], 86_400),
        Some(b'w') => (&v[..v.len() - 1], 604_800),
        _ => (v, 1u64),
    };
    num.parse::<u64>()
        .ok()
        .and_then(|n| n.checked_mul(mult))
        .ok_or_else(|| format!("'{v}': expected seconds or a number with s/m/h/d/w"))
}

/// Bytes, with an optional `K`, `M`, `G` or `T` suffix.
fn size_arg(v: &str) -> Res<u64> {
    let (num, shift) = match v.as_bytes().last().map(u8::to_ascii_uppercase) {
        Some(b'K') => (&v[..v.len() - 1], 10),
        Some(b'M') => (&v[..v.len() - 1], 20),
        Some(b'G') => (&v[..v.len() - 1], 30),
        Some(b'T') => (&v[..v.len() - 1], 40),
        _ => (v, 0u32),
    };
    num.parse::<u64>()
        .ok()
        .and_then(|n| n.checked_mul(1u64 << shift))
        .ok_or_else(|| format!("'{v}': expected bytes, optionally with K/M/G/T"))
}

/// A layout-independent digest of the store's content: the sorted object
/// keys (with raw lengths) and the sorted root nodes, for comparing two
/// stores built from the same input in different ways.
fn cmd_content_digest(a: &Args) -> Res<bool> {
    let store = open_store(a)?;
    let mut objects: Vec<(u8, [u8; 32], u32)> = store
        .indexed_objects()
        .map_err(|e| e.to_string())?
        .iter()
        .map(|o| (o.kind as u8, *o.digest.as_bytes(), o.location.raw_len))
        .collect();
    objects.sort_unstable();
    let mut h = blake3::Hasher::new();
    for (k, d, l) in &objects {
        h.update(&[*k]);
        h.update(d);
        h.update(&l.to_le_bytes());
    }
    let objects_digest = h.finalize();
    let paths = store.paths_with_content().map_err(|e| e.to_string())?;
    let mut h = blake3::Hasher::new();
    for p in &paths {
        let root = store.root_node(p).map_err(|e| e.to_string())?;
        h.update(format!("{p} {root:?}\n").as_bytes());
    }
    println!(
        "content-digest: {} objects {}, {} paths with content {}",
        objects.len(),
        objects_digest.to_hex(),
        paths.len(),
        h.finalize().to_hex()
    );
    Ok(true)
}

/// The crash-loop child: import and materialise the paths chunk by chunk.
fn cmd_crash_child(a: &Args) -> Res<bool> {
    let nix = open_nix(a)?;
    let target = safe_dir(
        a.store_dir.as_ref().ok_or("--store-dir is required")?,
        "store dir",
    )?;
    let store = open_store(a)?;
    let paths = read_paths(a)?;
    let mut opts = ImportOptions::default();
    if let Some(j) = a.jobs {
        opts.jobs = j;
    }
    for (i, chunk) in paths.chunks(a.chunk.max(1)).enumerate() {
        store
            .import_from_nix(&nix, &a.nix_store, chunk, &opts)
            .map_err(|e| e.to_string())?;
        // Materialise every other chunk, so both states occur.
        if i % 2 == 1 {
            continue;
        }
        let r = store
            .materialise(chunk, &target)
            .map_err(|e| e.to_string())?;
        // Paths whose import failed (modified on disk) have no content;
        // anything else is a bug.
        if let Some(f) = r.failed.iter().find(|f| !f.reason.contains("no content")) {
            return Err(format!("materialise {}: {}", f.path, f.reason));
        }
    }
    Ok(true)
}

/// splitmix64.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }
}

fn cmd_crash_loop(a: &Args) -> Res<bool> {
    let kills_wanted: usize = a
        .positional
        .get(1)
        .ok_or("crash-loop needs N")
        .and_then(|s| num(s).map_err(|_| "bad N"))?;
    let state = safe_dir(a.state.as_ref().ok_or("--state is required")?, "state dir")?;
    let target = safe_dir(
        a.store_dir.as_ref().ok_or("--store-dir is required")?,
        "store dir",
    )?;
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let seed = a.seed.unwrap_or_else(|| {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(1, |d| d.as_nanos() as u64)
    });
    println!("crash-loop: seed {seed}, {kills_wanted} kills wanted");
    let mut rng = Rng(seed);
    let mut kills = 0usize;
    let mut completions = 0usize;
    let mut iteration = 0usize;
    let mut leftovers_seen = 0usize;
    let (mut pl_pack_bytes, mut pl_wal_bytes, mut pl_pack_cuts, mut pl_wal_cuts) =
        (0u64, 0u64, 0usize, 0usize);
    while kills < kills_wanted {
        iteration += 1;
        let mut cmd = Command::new(&exe);
        cmd.arg("crash-child")
            .arg("--state")
            .arg(&state)
            .arg("--store-dir")
            .arg(&target)
            .arg("--nix-db")
            .arg(&a.nix_db)
            .arg("--nix-store")
            .arg(&a.nix_store)
            .arg("--chunk")
            .arg(a.chunk.to_string());
        if a.power_loss {
            cmd.arg("--sync-log");
        }
        if let Some(n) = a.ingest_threads {
            cmd.arg("--ingest-threads").arg(n.to_string());
        }
        for p in &a.paths {
            cmd.arg("--paths").arg(p);
        }
        if let Some(j) = a.jobs {
            cmd.arg("--jobs").arg(j.to_string());
        }
        cmd.stdout(std::process::Stdio::null());
        let mut child = cmd.spawn().map_err(|e| format!("spawn: {e}"))?;
        let delay = Duration::from_millis(rng.next() % a.max_delay_ms.max(1));
        let t = Instant::now();
        let mut exited = None;
        while t.elapsed() < delay {
            if let Some(st) = child.try_wait().map_err(|e| e.to_string())? {
                exited = Some(st);
                break;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        let event = match exited {
            Some(st) if st.success() => {
                completions += 1;
                "completed".to_owned()
            }
            Some(st) => return Err(format!("child failed on its own: {st}")),
            None => {
                let pid =
                    rustix::process::Pid::from_raw(child.id() as i32).ok_or("bad child pid")?;
                rustix::process::kill_process(pid, rustix::process::Signal::KILL)
                    .map_err(|e| format!("kill: {e}"))?;
                let _ = child.wait();
                kills += 1;
                format!("killed after {} ms", delay.as_millis())
            }
        };
        let leftovers = std::fs::read_dir(state.join("cas/staging")).map_or(0, |d| d.count());
        leftovers_seen += leftovers;
        let mut loss = String::new();
        if a.power_loss && exited.is_none() {
            let r = simulate_power_loss(&state, &state.join(SYNC_LOG_DIR), &mut || rng.next())
                .map_err(|e| format!("power-loss simulation: {e}"))?;
            let cut: Vec<&_> = r.packs.iter().filter(|t| t.lost() > 0).collect();
            let pack_lost: u64 = cut.iter().map(|t| t.lost()).sum();
            let unsynced: u64 = r
                .packs
                .iter()
                .map(|t| t.len - t.durable.unwrap_or(0).min(t.len))
                .sum();
            pl_pack_bytes += pack_lost;
            let wal = r.wal.as_ref().map_or("no WAL".to_owned(), |w| {
                pl_wal_bytes += w.lost();
                if w.lost() > 0 {
                    pl_wal_cuts += 1;
                }
                format!(
                    "WAL {} -> {} (durable {})",
                    w.len,
                    w.new_len,
                    w.durable.map_or("-".into(), |d| d.to_string())
                )
            });
            if !cut.is_empty() {
                pl_pack_cuts += 1;
            }
            loss = format!(
                "; power loss: {}/{} packs cut, {pack_lost} of {unsynced} unsynced pack bytes lost, {wal}",
                cut.len(),
                r.packs.len()
            );
        }
        let cstart = Instant::now();
        let mut cfg = StoreConfig::isolated();
        if a.power_loss {
            // Note this process's syncs too, for the next simulation.
            cfg = cfg.with_sync_log(state.join(SYNC_LOG_DIR));
        }
        let store = Store::open(&state, cfg).map_err(|e| e.to_string())?;
        let mut r = check_invariants(&store, Some(&target)).map_err(|e| e.to_string())?;
        let rec = store.recovery_on_open();
        if rec.repaired() {
            // Truncation never goes below a durable extent, so rows past
            // the end of a pack mean the ordering contract was violated.
            r.problems.push(format!(
                "recovery dropped {} index rows ({} paths reset): pack bytes were indexed before being synced",
                rec.rows_dropped,
                rec.paths_reset.len()
            ));
        }
        let with_content = r.paths_rendered;
        println!(
            "[{iteration}] {event}{loss}; staging leftovers {leftovers} (cleaned {}); \
             integrity {:?}; {with_content} paths rendered OK, {} objects OK, \
             {} materialised OK; {} problems ({:.1} s)",
            store.staging_cleaned_on_open(),
            r.integrity,
            r.objects_read,
            r.materialised_checked,
            r.problems.len(),
            cstart.elapsed().as_secs_f64()
        );
        for p in &r.problems {
            println!("PROBLEM {p}");
        }
        if !r.is_clean() {
            return Ok(false);
        }
        drop(store);
        if exited.is_some() {
            // Start over from scratch so later kills hit an early phase again.
            remove_tree(&state).map_err(|e| e.to_string())?;
            remove_tree(&target).map_err(|e| e.to_string())?;
            std::fs::create_dir_all(&target).map_err(|e| e.to_string())?;
            std::fs::create_dir_all(&state).map_err(|e| e.to_string())?;
        }
    }
    if a.power_loss {
        println!(
            "power loss: packs cut after {pl_pack_cuts} kills ({pl_pack_bytes} bytes), \
             WAL cut after {pl_wal_cuts} kills ({pl_wal_bytes} bytes)"
        );
    }
    println!(
        "crash-loop: {iteration} runs, {kills} kills, {completions} completions, \
         {leftovers_seen} staging leftovers cleaned in total, all checks clean"
    );
    Ok(true)
}

// ---------------------------------------------------------------------------
// Owner mode on the real store: takeover import and rollback export.

/// Refuses to write the daemon's state as anyone but its owner: files
/// created as root would lock the unprivileged daemon out.
fn check_state_owner(state: &Path) -> Res<()> {
    use std::os::unix::fs::MetadataExt as _;
    let mut p = state;
    let meta = loop {
        match std::fs::metadata(p) {
            Ok(m) => break m,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                p = p
                    .parent()
                    .ok_or_else(|| format!("{}: {e}", state.display()))?;
            }
            Err(e) => return Err(format!("{}: {e}", p.display())),
        }
    };
    let me = rustix::process::geteuid().as_raw();
    if meta.uid() != me {
        return Err(format!(
            "'{}' belongs to uid {}, not to this process (uid {me}): run as the daemon's \
             user, e.g. 'runuser -u ekabuild -- ekabuild-store-check ...'",
            p.display(),
            meta.uid()
        ));
    }
    Ok(())
}

fn cmd_import_nix_db(a: &Args) -> Res<bool> {
    let nix_state = a
        .nix_state
        .clone()
        .unwrap_or_else(|| PathBuf::from("/nix/var/nix"));
    let state = a
        .state
        .clone()
        .unwrap_or_else(|| nix_state.join("ekabuild"));
    let nix_db = if a.nix_db_set {
        a.nix_db.clone()
    } else {
        nix_state.join("db/db.sqlite")
    };
    check_state_owner(&state)?;
    let detect = DetectOptions {
        systemd: !a.no_systemd,
        ..DetectOptions::default()
    };
    // The daemon's own coexistence rules: owner mode, the fence held.
    let mut cfg = StoreConfig::default().with_coexist(Coexistence::Nix(
        NixCoexist::new(NixStateDir::new(&nix_state), Requested::Owner)
            .with_store_dir(&a.nix_store)
            .with_detect(detect),
    ));
    if let Some(n) = a.ingest_threads {
        cfg = cfg.with_ingest_threads(n);
    }
    let store = Store::open(&state, cfg).map_err(|e| {
        format!(
            "opening '{}' in owner mode: {e} (stop nix-daemon and ekabuildd first)",
            state.display()
        )
    })?;
    eprintln!("store mode: {}", store.mode());
    for w in store.coexist_warnings() {
        eprintln!("  warning: {w}");
    }
    let nix = {
        let sd = a.nix_store.to_str().ok_or("--nix-store must be UTF-8")?;
        NixDb::open(
            &nix_db,
            NixDbOptions {
                store_dir: StoreDir::new(sd),
                ..NixDbOptions::default()
            },
        )
        .map_err(|e| format!("opening {}: {e}", nix_db.display()))?
    };
    let total = nix.path_count().map_err(|e| e.to_string())?;
    let progress = Arc::new(ImportProgress::default());
    let start = Instant::now();
    let ticker = {
        let p = Arc::clone(&progress);
        Ticker::new(Duration::from_secs(15), move || {
            let b = p.nar_bytes.load(Ordering::Relaxed);
            format!(
                "  {}/{total} paths adopted or failed, {} failed, {:.2} GiB, {:.0} MiB/s",
                p.done.load(Ordering::Relaxed),
                p.failed.load(Ordering::Relaxed),
                gib(b),
                b as f64 / (1 << 20) as f64 / start.elapsed().as_secs_f64()
            )
        })
    };
    let mut opts = TakeoverOptions {
        accept_failures: a.accept_failures,
        progress: Some(progress),
        ..TakeoverOptions::default()
    };
    if let Some(j) = a.jobs {
        opts.jobs = j;
    }
    if let Some(b) = a.batch {
        opts.batch = b;
    }
    let r = store
        .takeover_import(&nix, &a.nix_store, &opts)
        .map_err(|e| e.to_string())?;
    drop(ticker);
    let secs = r.elapsed.as_secs_f64();
    println!(
        "import-nix-db: {} valid in Nix's DB, {} already valid, {} adopted in place, {} failed, \
         {} realisations; {:.2} GiB NAR read, {} new objects, {:.2} GiB new pack bytes; \
         {:.1} s, {:.0} MiB/s",
        r.nix_paths,
        r.already_valid,
        r.adopted,
        r.failed.len(),
        r.realisations,
        gib(r.nar_bytes),
        r.new_objects,
        gib(r.new_bytes),
        secs,
        r.nar_bytes as f64 / (1 << 20) as f64 / secs.max(1e-9)
    );
    for f in &r.failed {
        println!(
            "FAILED {}\t{}\texpected {}\tgot {}",
            f.path,
            f.reason,
            f.expected.as_ref().map_or("-".into(), |d| d.to_string()),
            f.actual.as_ref().map_or("-".into(), |d| d.to_string())
        );
    }
    if !r.complete {
        eprintln!(
            "the import is incomplete: '{}' stays, so ekabuildd refuses deleting GCs; fix the \
             failed paths and rerun, or rerun with --accept-failures (their trees are then \
             collected by the next GC)",
            state.join(INCOMPLETE_MARKER).display()
        );
    }
    print_stats(&store)?;
    Ok(r.failed.is_empty())
}

/// `makeValidityRegistration(…, showDerivers, showHash)`
/// (`nix:src/libstore/store-api.cc`): what `nix-store --load-db` reads.
fn validity_registration(sd: &StoreDir, info: &ValidPathInfo) -> String {
    let i = &info.info;
    let mut s = format!(
        "{}\n{}\n{}\n{}\n{}\n",
        sd.display(&info.path),
        i.nar_hash.to_string_as(HashFormat::Base16, false),
        i.nar_size,
        i.deriver
            .as_ref()
            .map(|d| sd.display(d))
            .unwrap_or_default(),
        i.references.len()
    );
    for r in &i.references {
        s.push_str(&sd.display(r));
        s.push('\n');
    }
    s
}

/// A narinfo with no NAR behind it: enough for `nix store copy-sigs`
/// (which compares narHash, narSize and references, then takes `Sig:`).
fn metadata_narinfo(sd: &StoreDir, info: &ValidPathInfo) -> String {
    let i = &info.info;
    let refs: Vec<String> = i.references.iter().map(|r| r.to_string()).collect();
    let mut s = format!(
        "StorePath: {}\nURL: nar/{}.nar\nCompression: none\nNarHash: {}\nNarSize: {}\nReferences: {}\n",
        sd.display(&info.path),
        info.path.hash_part(),
        i.nar_hash.to_string_as(HashFormat::Nix32, true),
        i.nar_size,
        refs.join(" ")
    );
    if let Some(d) = &i.deriver {
        s.push_str(&format!("Deriver: {d}\n"));
    }
    for sig in &i.sigs {
        s.push_str(&format!("Sig: {sig}\n"));
    }
    if let Some(ca) = &i.ca {
        s.push_str(&format!("CA: {ca}\n"));
    }
    s
}

fn cmd_export_validity(a: &Args) -> Res<bool> {
    let state = a
        .state
        .clone()
        .unwrap_or_else(|| PathBuf::from("/nix/var/nix/ekabuild"));
    let to = a.to.clone().ok_or("--to is required")?;
    let sd = StoreDir::new(a.nix_store.to_str().ok_or("--nix-store must be UTF-8")?);
    let db = ekabuild_db::Db::open_read_only(state.join("db/ekabuild.sqlite"), 1)
        .map_err(|e| format!("opening the daemon's DB in '{}': {e}", state.display()))?;
    let infos: Vec<ValidPathInfo> = db
        .read(|r| {
            let names: Vec<String> = {
                let mut stmt = r
                    .conn()
                    .prepare("select base_name from paths where state = 1 order by base_name")?;
                let rows = stmt.query_map([], |row| row.get::<_, String>(0))?;
                rows.collect::<Result<_, _>>()?
            };
            let mut out = Vec::with_capacity(names.len());
            for n in names {
                let p =
                    StorePath::from_base_name(&n).map_err(|e| ekabuild_db::DbError::Corrupt {
                        table: "paths",
                        key: n.clone(),
                        reason: e.to_string(),
                    })?;
                if let Some(rec) = r.path_info(&p)? {
                    out.push(rec.info);
                }
            }
            Ok(out)
        })
        .map_err(|e| e.to_string())?;
    // What C++ Nix's DB already has unchanged keeps its row (and with it
    // its signatures and CA): `--load-db` would reset them.
    let mut unchanged: HashSet<StorePath> = HashSet::new();
    if a.nix_db.exists() {
        let nix = open_nix(a)?;
        let paths: Vec<StorePath> = infos.iter().map(|i| i.path.clone()).collect();
        let by_path: std::collections::HashMap<&StorePath, &ValidPathInfo> =
            infos.iter().map(|i| (&i.path, i)).collect();
        for chunk in paths.chunks(1000) {
            for row in nix.paths_by_name(chunk).map_err(|e| e.to_string())? {
                let (n, e) = (&row.info.info, &by_path[&row.info.path].info);
                if n.nar_hash == e.nar_hash
                    && n.nar_size == e.nar_size
                    && n.references == e.references
                {
                    unchanged.insert(row.info.path.clone());
                }
            }
        }
    }
    let cache = to.join("cache");
    std::fs::create_dir_all(&cache).map_err(|e| format!("{}: {e}", cache.display()))?;
    std::fs::write(
        cache.join("nix-cache-info"),
        format!(
            "StoreDir: {}\nWantMassQuery: 0\nPriority: 90\n",
            sd.as_str()
        ),
    )
    .map_err(|e| format!("{}: {e}", cache.display()))?;
    let mut dump = String::new();
    let (mut listed, mut narinfos) = (0u64, 0u64);
    for info in &infos {
        if !unchanged.contains(&info.path) {
            dump.push_str(&validity_registration(&sd, info));
            listed += 1;
        }
        if !info.info.sigs.is_empty() || info.info.ca.is_some() {
            let f = cache.join(format!("{}.narinfo", info.path.hash_part()));
            std::fs::write(&f, metadata_narinfo(&sd, info))
                .map_err(|e| format!("{}: {e}", f.display()))?;
            narinfos += 1;
        }
    }
    let f = to.join("validity.dump");
    std::fs::write(&f, dump).map_err(|e| format!("{}: {e}", f.display()))?;
    println!(
        "export-validity: {} valid paths; {listed} in '{}' for nix-store --load-db \
         ({} unchanged in C++ Nix's DB keep their row); {narinfos} narinfos with signatures \
         or CA in '{}' for nix store copy-sigs",
        infos.len(),
        f.display(),
        unchanged.len(),
        cache.display()
    );
    Ok(true)
}

fn main() -> ExitCode {
    let mut it = std::env::args().skip(1);
    let Some(cmd) = it.next() else {
        eprintln!(
            "usage: ekabuild-store-check <dump-verify|import|render-verify|materialise|check|stats|compact|last-compaction|forget|crash-loop|import-nix-db|export-validity> ..."
        );
        return ExitCode::from(2);
    };
    let args = match parse_args(std::iter::once(cmd.clone()).chain(it)) {
        Ok(a) => a,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::from(2);
        }
    };
    let res = match cmd.as_str() {
        "dump-verify" => cmd_dump_verify(&args),
        "import" => cmd_import(&args),
        "render-verify" => cmd_render_verify(&args),
        "materialise" => cmd_materialise(&args),
        "check" => cmd_check(&args),
        "stats" => open_store(&args)
            .and_then(|s| print_stats(&s))
            .map(|()| true),
        "content-digest" => cmd_content_digest(&args),
        "compact" => cmd_compact(&args),
        "last-compaction" => cmd_last_compaction(&args),
        "forget" => cmd_forget(&args),
        "crash-loop" => cmd_crash_loop(&args),
        "crash-child" => cmd_crash_child(&args),
        "import-nix-db" => cmd_import_nix_db(&args),
        "export-validity" => cmd_export_validity(&args),
        other => Err(format!("unknown command {other}")),
    };
    match res {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::FAILURE,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use ekabuild_core::{ContentAddress, Hash, HashAlgo, Signature, UnkeyedValidPathInfo};

    fn info() -> ValidPathInfo {
        let p = |s: &str| StorePath::from_base_name(s).unwrap();
        let mut i = UnkeyedValidPathInfo::new(Hash::compute(HashAlgo::Sha256, b"nar"));
        i.nar_size = 120;
        i.deriver = Some(p("7rjj86a15146cq1d3qy068lml7n8ykzm-a.drv"));
        i.references = [
            p("0rjj86a15146cq1d3qy068lml7n8ykzm-b"),
            p("1rjj86a15146cq1d3qy068lml7n8ykzm-a"),
        ]
        .into();
        i.sigs = [Signature::parse("k-1:c2lnYg==").unwrap()].into();
        i.ca = Some(
            ContentAddress::parse(
                "fixed:r:sha256:1b8m03r63zqhnjf7l5wnldhh7c134ap5vpj0850ymkq1iyzicy5s",
            )
            .unwrap(),
        );
        ValidPathInfo {
            path: p("1rjj86a15146cq1d3qy068lml7n8ykzm-a"),
            info: i,
        }
    }

    #[test]
    fn load_db_format() {
        let sd = StoreDir::default();
        let i = info();
        assert_eq!(
            validity_registration(&sd, &i),
            format!(
                "/nix/store/1rjj86a15146cq1d3qy068lml7n8ykzm-a\n{}\n120\n\
                 /nix/store/7rjj86a15146cq1d3qy068lml7n8ykzm-a.drv\n2\n\
                 /nix/store/0rjj86a15146cq1d3qy068lml7n8ykzm-b\n\
                 /nix/store/1rjj86a15146cq1d3qy068lml7n8ykzm-a\n",
                i.info.nar_hash.to_string_as(HashFormat::Base16, false)
            )
        );
    }

    #[test]
    fn narinfo_has_sigs_and_ca() {
        let n = metadata_narinfo(&StoreDir::default(), &info());
        assert!(n.starts_with("StorePath: /nix/store/1rjj86a15146cq1d3qy068lml7n8ykzm-a\nURL: nar/1rjj86a15146cq1d3qy068lml7n8ykzm.nar\nCompression: none\nNarHash: sha256:"), "{n}");
        assert!(n.contains("\nNarSize: 120\nReferences: 0rjj86a15146cq1d3qy068lml7n8ykzm-b 1rjj86a15146cq1d3qy068lml7n8ykzm-a\nDeriver: 7rjj86a15146cq1d3qy068lml7n8ykzm-a.drv\nSig: k-1:c2lnYg==\nCA: fixed:r:sha256:"), "{n}");
    }
}
