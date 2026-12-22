//! Ingest/read throughput of the object layer on real files.
//!
//! ```sh
//! cargo run --release --example objects_bench -- <out-dir> <budget-MiB> <dir>...
//! ```
//!
//! Collects regular files of at most 64 MiB under the given directories
//! (read-only, never following symlinks) up to the budget, warms the page cache, then ingests
//! them into a fresh store under `<out-dir>` single-threaded and with rayon,
//! and reads everything back verified.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Instant;

use ekabuild_store::objects::{MemoryIndex, ObjectStore, list_packs};
use rayon::prelude::*;

/// Files above this are skipped, so one huge image can't dominate the
/// sample (a single file is ingested serially).
const MAX_FILE: u64 = 64 << 20;

fn collect(dir: &Path, budget: u64, out: &mut Vec<(PathBuf, u64)>, total: &mut u64) {
    let Ok(rd) = fs::read_dir(dir) else { return };
    let mut entries: Vec<_> = rd.filter_map(Result::ok).collect();
    entries.sort_by_key(|e| e.file_name());
    for e in entries {
        if *total >= budget {
            return;
        }
        let Ok(md) = fs::symlink_metadata(e.path()) else {
            continue;
        };
        if md.is_dir() {
            collect(&e.path(), budget, out, total);
        } else if md.is_file() && md.len() <= MAX_FILE {
            *total += md.len();
            out.push((e.path(), md.len()));
        }
    }
}

fn gib_s(bytes: u64, secs: f64) -> String {
    format!("{:.2} GiB/s", bytes as f64 / secs / (1u64 << 30) as f64)
}

fn run(
    label: &str,
    out: &Path,
    files: &[(PathBuf, u64)],
    total: u64,
    parallel: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    let cas = out.join(label);
    let _ = fs::remove_dir_all(&cas);
    let store = ObjectStore::open(&cas, Arc::new(MemoryIndex::new()))?;
    let t = Instant::now();
    let ingest = |(p, len): &(PathBuf, u64)| {
        let f = fs::File::open(p)?;
        Ok::<_, Box<dyn std::error::Error + Send + Sync>>(store.put_file(f, *len)?.digest)
    };
    let digests: Vec<_> = if parallel {
        files.par_iter().map(ingest).collect::<Result<_, _>>()
    } else {
        files.iter().map(ingest).collect::<Result<_, _>>()
    }
    .map_err(|e| e.to_string())?;
    let objects = store.commit()?;
    let secs = t.elapsed().as_secs_f64();
    let packed: u64 = list_packs(store.packs_dir())?
        .iter()
        .map(|(_, p)| fs::metadata(p).map(|m| m.len()).unwrap_or(0))
        .sum();
    println!(
        "{label}: ingest {} ({secs:.2}s, {objects} objects, packs {:.0} MiB = {:.1}% of input)",
        gib_s(total, secs),
        packed as f64 / (1u64 << 20) as f64,
        100.0 * packed as f64 / total as f64
    );

    let t = Instant::now();
    let read = |d: &ekacas::BlobDigest| -> Result<u64, String> {
        let mut r = store.read_file(*d).map_err(|e| e.to_string())?;
        std::io::copy(&mut r, &mut std::io::sink()).map_err(|e| e.to_string())
    };
    let n: u64 = if parallel {
        digests.par_iter().map(read).sum::<Result<_, _>>()?
    } else {
        digests.iter().map(read).sum::<Result<_, _>>()?
    };
    let secs = t.elapsed().as_secs_f64();
    println!("{label}: read   {} ({secs:.2}s, verified)", gib_s(n, secs));
    fs::remove_dir_all(&cas)?;
    Ok(())
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 4 {
        return Err("usage: objects_bench <out-dir> <budget-MiB> <dir>...".into());
    }
    let out = PathBuf::from(&args[1]);
    let budget: u64 = args[2].parse::<u64>()? << 20;
    let mut files = Vec::new();
    let mut total = 0;
    for d in &args[3..] {
        collect(Path::new(d), budget, &mut files, &mut total);
    }
    // Warm the page cache so the numbers measure the store, not the disk.
    files.par_iter().for_each(|(p, _)| {
        let _ = fs::read(p);
    });
    println!(
        "{} files, {:.0} MiB, {} threads",
        files.len(),
        total as f64 / (1u64 << 20) as f64,
        rayon::current_num_threads()
    );
    run("1-thread", &out, &files, total, false)?;
    run("parallel", &out, &files, total, true)?;
    Ok(())
}
