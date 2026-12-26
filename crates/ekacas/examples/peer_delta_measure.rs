//! The M6c peer-delta experiment (`docs/m6-design.md` §7, D3, gate E5;
//! `research/experiments/delta-measure/peer-delta.sh` drives it).
//!
//! A receiver holds closure A (unpacked under `A_DIR/<hash-name>`) and
//! stages the rebuilt paths of B (`B_DIR/<hash-name>`) from a peer that
//! holds both. For every regular file of B, in path order, the chunks the
//! receiver lacks (not in A, not sent earlier in the update) cost their
//! local-store records (zstd 3, what `CasFetchStream` sends) or, for the
//! M4b reference, published records (zstd 19). Files with a base (the same
//! file of the A path with the same name, or equal once 16-hex hashes are
//! masked, as `ekabuild push --delta-base`) also get an on-demand
//! `delta.v1` at `LEVEL`, computed with [`ekacas::delta::Delta::compute`];
//! its sender CPU is the computing thread's `schedstat` time.
//!
//!   peer_delta_measure A_DIR B_DIR LEVEL THREADS OUT.tsv
//!
//! Prints totals per policy; writes one row per file with missing chunks.

use std::collections::{HashMap, HashSet};
use std::error::Error;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Instant;

use ekacas::chunking::{ChunkRange, chunk_boundaries};
use ekacas::delta::{Delta, MAX_DELTA_BLOB};
use ekacas::digest::Digest;
use ekacas::pack::{ObjectKind, prepare_record_level};

type Res<T> = Result<T, Box<dyn Error + Send + Sync>>;

/// A transfer policy: name, which files try a delta, the chunk cost a
/// delta must beat, and the margin.
type Policy<'a> = (
    &'a str,
    &'a dyn Fn(&Row) -> bool,
    &'a dyn Fn(&Row) -> u64,
    f64,
);

/// D3's eligibility: targets of at least 256 KiB with at least half of
/// their chunk bytes missing.
const MIN_TARGET: u64 = 256 << 10;

fn files(root: &Path, out: &mut Vec<PathBuf>) -> Res<()> {
    let mut stack = vec![root.to_path_buf()];
    while let Some(d) = stack.pop() {
        let md = fs::symlink_metadata(&d)?;
        if md.is_file() {
            out.push(d);
        } else if md.is_dir() {
            for e in fs::read_dir(&d)? {
                stack.push(e?.path());
            }
        }
    }
    Ok(())
}

/// Replaces every `-<16 hex digits>` followed by `.` or the end with `-HASH`.
fn mask(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = String::with_capacity(s.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'-'
            && i + 17 <= b.len()
            && b[i + 1..i + 17].iter().all(u8::is_ascii_hexdigit)
            && (i + 17 == b.len() || b[i + 17] == b'.')
        {
            out.push_str("-HASH");
            i += 17;
        } else {
            out.push(b[i] as char);
            i += 1;
        }
    }
    out
}

/// This thread's CPU time in nanoseconds (`/proc/thread-self/schedstat`).
fn thread_cpu_ns() -> u64 {
    fs::read_to_string("/proc/thread-self/schedstat")
        .ok()
        .and_then(|s| s.split_whitespace().next()?.parse().ok())
        .unwrap_or(0)
}

fn par<T: Send + Sync, R: Send>(threads: usize, items: &[T], f: impl Fn(&T) -> R + Sync) -> Vec<R> {
    let next = AtomicUsize::new(0);
    let out: Mutex<Vec<(usize, R)>> = Mutex::new(Vec::with_capacity(items.len()));
    std::thread::scope(|s| {
        for _ in 0..threads {
            s.spawn(|| {
                loop {
                    let i = next.fetch_add(1, Ordering::Relaxed);
                    let Some(it) = items.get(i) else { break };
                    let r = f(it);
                    if let Ok(mut o) = out.lock() {
                        o.push((i, r));
                    }
                }
            });
        }
    });
    let mut v = out.into_inner().unwrap_or_default();
    v.sort_by_key(|(i, _)| *i);
    v.into_iter().map(|(_, r)| r).collect()
}

fn chunks_of(path: &Path) -> Res<Vec<(Digest, ChunkRange)>> {
    let data = fs::read(path)?;
    Ok(chunk_boundaries(&data)
        .into_iter()
        .filter_map(|c| Some((Digest::of(&data[c.as_range()?]), c)))
        .collect())
}

struct Target {
    file: PathBuf,
    size: u64,
    base: Option<PathBuf>,
    missing: Vec<ChunkRange>,
}

#[derive(Default, Clone)]
struct Row {
    size: u64,
    missing_raw: u64,
    chunk3: u64,
    chunk19: u64,
    delta: Option<u64>,
    cpu_ns: u64,
}

fn main() -> Res<()> {
    let args: Vec<String> = std::env::args().collect();
    let [_, a_dir, b_dir, level, threads, out] = &args[..] else {
        return Err("usage: peer_delta_measure A_DIR B_DIR LEVEL THREADS OUT.tsv".into());
    };
    let (a_dir, b_dir) = (Path::new(a_dir), Path::new(b_dir));
    let level: i32 = level.parse()?;
    let threads: usize = threads.parse()?;
    let t0 = Instant::now();

    // The receiver's chunks: everything in A.
    let mut a_files = Vec::new();
    files(a_dir, &mut a_files)?;
    let mut have: HashSet<Digest> = HashSet::new();
    for r in par(threads, &a_files, |p| chunks_of(p)) {
        have.extend(r?.into_iter().map(|(d, _)| d));
    }
    eprintln!(
        "A: {} files, {} chunks ({:.0?})",
        a_files.len(),
        have.len(),
        t0.elapsed()
    );

    // A paths by name (the hash part stripped).
    let mut a_by_name: HashMap<String, PathBuf> = HashMap::new();
    for e in fs::read_dir(a_dir)? {
        let p = e?.path();
        if let Some(n) = p.file_name().and_then(|n| n.to_str()) {
            a_by_name.insert(n.get(33..).unwrap_or("").to_owned(), p.clone());
        }
    }
    let mut masked_cache: HashMap<PathBuf, HashMap<String, PathBuf>> = HashMap::new();

    let mut b_files = Vec::new();
    files(b_dir, &mut b_files)?;
    b_files.sort();
    let b_chunks = par(threads, &b_files, |p| chunks_of(p));
    let mut targets = Vec::new();
    for (f, ch) in b_files.iter().zip(b_chunks) {
        let ch = ch?;
        let mut missing = Vec::new();
        let mut size = 0;
        for (d, c) in ch {
            size += u64::from(c.length);
            if have.insert(d) {
                missing.push(c);
            }
        }
        if missing.is_empty() {
            continue;
        }
        let rel = f.strip_prefix(b_dir)?;
        let mut comps = rel.components();
        let top = comps
            .next()
            .ok_or("empty path")?
            .as_os_str()
            .to_string_lossy();
        let inner: PathBuf = comps.collect();
        let base = a_by_name.get(top.get(33..).unwrap_or("")).and_then(|bp| {
            if inner.as_os_str().is_empty() {
                return Some(bp.clone()); // a single-file path
            }
            let same = bp.join(&inner);
            if same.is_file() {
                return Some(same);
            }
            let m = masked_cache.entry(bp.clone()).or_insert_with(|| {
                let mut fs_ = Vec::new();
                let _ = files(bp, &mut fs_);
                fs_.into_iter()
                    .filter_map(|p| {
                        let r = p.strip_prefix(bp).ok()?.to_string_lossy().into_owned();
                        Some((mask(&r), p))
                    })
                    .collect()
            });
            m.get(&mask(&inner.to_string_lossy())).cloned()
        });
        targets.push(Target {
            file: f.clone(),
            size,
            base,
            missing,
        });
    }
    eprintln!(
        "B: {} files, {} with missing chunks ({:.0?})",
        b_files.len(),
        targets.len(),
        t0.elapsed()
    );

    // Largest first, for balance.
    let mut order: Vec<usize> = (0..targets.len()).collect();
    order.sort_by_key(|&i| std::cmp::Reverse(targets[i].size));
    let rows = par(threads, &order, |&i| -> Res<Row> {
        let t = &targets[i];
        let data = fs::read(&t.file)?;
        let mut row = Row {
            size: t.size,
            ..Row::default()
        };
        for c in &t.missing {
            let raw = &data[c.as_range().ok_or("range")?];
            let d = Digest::of(raw);
            row.missing_raw += raw.len() as u64;
            row.chunk3 += prepare_record_level(ObjectKind::Chunk, d, raw, 3)?
                .bytes
                .len() as u64;
            row.chunk19 += prepare_record_level(ObjectKind::Chunk, d, raw, 19)?
                .bytes
                .len() as u64;
        }
        if let Some(b) = &t.base {
            let base = fs::read(b)?;
            if !base.is_empty()
                && base.len() as u64 <= MAX_DELTA_BLOB
                && t.size <= MAX_DELTA_BLOB
                && base != data
            {
                let c0 = thread_cpu_ns();
                let d = Delta::compute(&base, &data, level);
                row.cpu_ns = thread_cpu_ns().saturating_sub(c0);
                row.delta = d.ok().map(|d| d.record().bytes.len() as u64);
            }
        }
        Ok(row)
    });
    let mut by_idx = vec![Row::default(); targets.len()];
    for (&i, r) in order.iter().zip(rows) {
        by_idx[i] = r?;
    }

    let mut w = std::io::BufWriter::new(fs::File::create(out)?);
    writeln!(
        w,
        "file\tsize\tmissing_raw\tchunk3\tchunk19\tbase\tdelta\tcpu_ns"
    )?;
    for (t, r) in targets.iter().zip(&by_idx) {
        writeln!(
            w,
            "{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}",
            t.file.strip_prefix(b_dir)?.display(),
            r.size,
            r.missing_raw,
            r.chunk3,
            r.chunk19,
            t.base
                .as_ref()
                .and_then(|b| b.strip_prefix(a_dir).ok())
                .map_or("-".into(), |b| b.display().to_string()),
            r.delta.map_or("-".into(), |d| d.to_string()),
            r.cpu_ns
        )?;
    }
    w.flush()?;

    let mib = |b: u64| b as f64 / 1048576.0;
    let sum = |f: &dyn Fn(&Row) -> u64| by_idx.iter().map(f).sum::<u64>();
    println!(
        "level {level}: {} files with missing chunks; missing raw {:.1} MiB; chunks at zstd 3 {:.1} MiB, at zstd 19 {:.1} MiB",
        by_idx.len(),
        mib(sum(&|r| r.missing_raw)),
        mib(sum(&|r| r.chunk3)),
        mib(sum(&|r| r.chunk19)),
    );
    // policy: (name, eligible, chunk cost, margin)
    let d3 = |r: &Row| r.size >= MIN_TARGET && 2 * r.missing_raw >= r.size;
    let any = |_: &Row| true;
    let policies: [Policy<'_>; 3] = [
        (
            "D3 peer (>=256K, >=50% missing; vs zstd-3 chunks)",
            &d3,
            &|r| r.chunk3,
            1.0,
        ),
        (
            "every file with a base (vs zstd-3 chunks)",
            &any,
            &|r| r.chunk3,
            1.0,
        ),
        (
            "M4b-like (vs zstd-19 chunks, margin 50%)",
            &any,
            &|r| r.chunk19,
            0.5,
        ),
    ];
    for (name, elig, chunk, margin) in policies {
        let (mut bytes, mut cpu, mut tried, mut used, mut replaced, mut maxcpu) =
            (0u64, 0u64, 0u64, 0u64, 0u64, 0u64);
        for r in &by_idx {
            let c = chunk(r);
            match r.delta {
                Some(d) if elig(r) => {
                    tried += 1;
                    cpu += r.cpu_ns;
                    maxcpu = maxcpu.max(r.cpu_ns);
                    if (d as f64) < margin * c as f64 {
                        used += 1;
                        bytes += d;
                        replaced += c;
                    } else {
                        bytes += c;
                    }
                }
                _ => bytes += c,
            }
        }
        println!(
            "  {name}: transfer {:.1} MiB; deltas tried {tried}, used {used} ({:.1} MiB of chunks replaced); sender CPU {:.1} s (largest {:.1} s)",
            mib(bytes),
            mib(replaced),
            cpu as f64 / 1e9,
            maxcpu as f64 / 1e9,
        );
    }
    let hwm = fs::read_to_string("/proc/self/status")?
        .lines()
        .find(|l| l.starts_with("VmHWM"))
        .unwrap_or("")
        .to_owned();
    println!("  wall {:.0?}, {hwm}", t0.elapsed());
    Ok(())
}
