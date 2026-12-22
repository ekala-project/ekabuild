//! `ekabuild-store-check`: M1 exit-criteria tool for ekabuild-store.
//!
//! ```text
//! ekabuild-store-check dump-verify (--all | --paths FILE...) [--jobs N] [--out FILE]
//! ekabuild-store-check import --state DIR (--paths FILE... | --closure PATH...) [--jobs N]
//! ekabuild-store-check render-verify --state DIR
//! ekabuild-store-check materialise --state DIR --store-dir DIR --paths FILE... [--limit N]
//! ekabuild-store-check check --state DIR [--store-dir DIR]
//! ekabuild-store-check stats --state DIR
//! ekabuild-store-check crash-loop N --state DIR --store-dir DIR --paths FILE... [--max-delay-ms MS]
//! ```
//!
//! Common options: `--nix-db PATH` (default `/nix/var/nix/db/db.sqlite`,
//! always opened read-only), `--nix-store DIR` (default `/nix/store`, only
//! ever read). Paths files hold one store path (or base name) per line.
//!
//! Safety: the tool never writes under `/nix`; `--state` and `--store-dir`
//! are refused there.

use std::collections::{BTreeSet, HashSet, VecDeque};
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use ekabuild_core::{StoreDir, StorePath};
use ekabuild_db::nixdb::{NixDb, NixDbOptions};
use ekabuild_store::check::check_invariants;
use ekabuild_store::objects::list_packs;
use ekabuild_store::{
    ImportOptions, ImportProgress, NarDigest, Store, StoreConfig, dump_digest, remove_tree,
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
            "--nix-db" => a.nix_db = val()?.into(),
            "--nix-store" => a.nix_store = val()?.into(),
            "--jobs" => a.jobs = Some(num(&val()?)?),
            "--out" => a.out = Some(val()?.into()),
            "--limit" => a.limit = Some(num(&val()?)?),
            "--max-delay-ms" => a.max_delay_ms = num(&val()?)? as u64,
            "--chunk" => a.chunk = num(&val()?)?,
            "--seed" => a.seed = Some(num(&val()?)? as u64),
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

fn open_store(a: &Args) -> Res<Store> {
    let state = a.state.as_ref().ok_or("--state is required")?;
    let state = safe_dir(state, "state dir")?;
    Store::open(&state, StoreConfig::default()).map_err(|e| e.to_string())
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
        let cstart = Instant::now();
        let store = Store::open(&state, StoreConfig::default()).map_err(|e| e.to_string())?;
        let r = check_invariants(&store, Some(&target)).map_err(|e| e.to_string())?;
        let with_content = r.paths_rendered;
        println!(
            "[{iteration}] {event}; staging leftovers {leftovers} (cleaned {}); \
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
    println!(
        "crash-loop: {iteration} runs, {kills} kills, {completions} completions, \
         {leftovers_seen} staging leftovers cleaned in total, all checks clean"
    );
    Ok(true)
}

fn main() -> ExitCode {
    let mut it = std::env::args().skip(1);
    let Some(cmd) = it.next() else {
        eprintln!(
            "usage: ekabuild-store-check <dump-verify|import|render-verify|materialise|check|stats|crash-loop> ..."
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
        "crash-loop" => cmd_crash_loop(&args),
        "crash-child" => cmd_crash_child(&args),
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
