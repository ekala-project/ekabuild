//! Measure how well different dedup strategies compress a set of Nix store paths.
//!
//! Usage: dedup-measure < paths.txt   (one /nix/store/... path per line)
//!
//! Strategies (all over regular-file *contents*; NAR framing, dirs and symlinks ignored):
//!   file        whole-file dedup (what `nix-store --optimise` hardlinking achieves)
//!   file-mask   whole-file dedup after masking embedded store hashes
//!   cdc16       FastCDC 2020, min/avg/max = 4/16/64 KiB
//!   cdc16-mask  same, after masking embedded store hashes
//!   cdc64       FastCDC 2020, min/avg/max = 16/64/256 KiB (ekapkgs-cli castore params)
//!   cdc64-mask  same, after masking embedded store hashes
//!
//! "Masking" replaces the 32-char nix-base32 hash following every `/nix/store/` with a
//! fixed placeholder, simulating a store that keeps reference-normalised content plus a
//! small per-file patch list (offset, reference index) to restore the real bytes.
//! The patch-list cost is reported separately as `hash occurrences`.
//!
//! zstd -3 sizes are computed for the unique objects of selected strategies to estimate
//! on-disk size with per-chunk compression.

use rayon::prelude::*;
use std::collections::HashSet;
use std::io::{self, BufRead};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::sync::Mutex;

const SHARDS: usize = 256;
const NIX32: &[u8] = b"0123456789abcdfghijklmnpqrsvwxyz";
const PREFIX: &[u8] = b"/nix/store/";

struct Variant {
    name: &'static str,
    compress: bool,
    shards: Vec<Mutex<HashSet<[u8; 32]>>>,
    total_items: AtomicU64,
    unique_items: AtomicU64,
    unique_bytes: AtomicU64,
    unique_zstd: AtomicU64,
}

impl Variant {
    fn new(name: &'static str, compress: bool) -> Self {
        Variant {
            name,
            compress,
            shards: (0..SHARDS).map(|_| Mutex::new(HashSet::new())).collect(),
            total_items: AtomicU64::new(0),
            unique_items: AtomicU64::new(0),
            unique_bytes: AtomicU64::new(0),
            unique_zstd: AtomicU64::new(0),
        }
    }

    fn add(&self, data: &[u8]) {
        self.total_items.fetch_add(1, Relaxed);
        let key: [u8; 32] = *blake3::hash(data).as_bytes();
        let fresh = self.shards[key[0] as usize].lock().unwrap().insert(key);
        if fresh {
            self.unique_items.fetch_add(1, Relaxed);
            self.unique_bytes.fetch_add(data.len() as u64, Relaxed);
            if self.compress {
                let c = zstd::bulk::compress(data, 3).map(|v| v.len()).unwrap_or(data.len());
                self.unique_zstd.fetch_add(c.min(data.len()) as u64, Relaxed);
            }
        }
    }

    fn add_cdc(&self, data: &[u8], min: u32, avg: u32, max: u32) {
        if data.is_empty() {
            return self.add(data);
        }
        for c in fastcdc::v2020::FastCDC::new(data, min, avg, max) {
            self.add(&data[c.offset..c.offset + c.length]);
        }
    }
}

/// Replace hashes after `/nix/store/` with a placeholder; returns occurrence count.
fn mask(data: &mut [u8]) -> u64 {
    let mut n = 0;
    let mut i = 0;
    while i + PREFIX.len() + 32 <= data.len() {
        if data[i] == b'/' && &data[i..i + PREFIX.len()] == PREFIX {
            let h = i + PREFIX.len();
            if data[h..h + 32].iter().all(|b| NIX32.contains(b)) {
                data[h..h + 32].fill(b'e');
                n += 1;
                i = h + 32;
                continue;
            }
        }
        i += 1;
    }
    n
}

fn main() {
    let roots: Vec<PathBuf> = io::stdin()
        .lock()
        .lines()
        .map_while(Result::ok)
        .filter(|l| !l.trim().is_empty())
        .map(|l| PathBuf::from(l.trim()))
        .collect();

    let mut files: Vec<PathBuf> = Vec::new();
    let (mut symlinks, mut dirs) = (0u64, 0u64);
    for r in &roots {
        for e in walkdir::WalkDir::new(r).follow_links(false).into_iter().flatten() {
            let ft = e.file_type();
            if ft.is_file() {
                files.push(e.into_path());
            } else if ft.is_symlink() {
                symlinks += 1;
            } else if ft.is_dir() {
                dirs += 1;
            }
        }
    }

    let v = [
        Variant::new("file", true),
        Variant::new("file-mask", true),
        Variant::new("cdc16", true),
        Variant::new("cdc16-mask", true),
        Variant::new("cdc64", true),
        Variant::new("cdc64-mask", true),
    ];
    let logical = AtomicU64::new(0);
    let occurrences = AtomicU64::new(0);
    let masked_files = AtomicU64::new(0);
    let small = [AtomicU64::new(0), AtomicU64::new(0), AtomicU64::new(0)]; // <1K, <16K, <64K count
    let small_bytes = [AtomicU64::new(0), AtomicU64::new(0), AtomicU64::new(0)];
    let errors = AtomicU64::new(0);

    files.par_iter().for_each(|p| {
        let Ok(mut data) = std::fs::read(p) else {
            errors.fetch_add(1, Relaxed);
            return;
        };
        let len = data.len() as u64;
        logical.fetch_add(len, Relaxed);
        for (i, lim) in [1024u64, 16384, 65536].iter().enumerate() {
            if len < *lim {
                small[i].fetch_add(1, Relaxed);
                small_bytes[i].fetch_add(len, Relaxed);
            }
        }
        v[0].add(&data);
        v[2].add_cdc(&data, 4096, 16384, 65536);
        v[4].add_cdc(&data, 16384, 65536, 262144);
        let n = mask(&mut data);
        occurrences.fetch_add(n, Relaxed);
        if n > 0 {
            masked_files.fetch_add(1, Relaxed);
        }
        v[1].add(&data);
        v[3].add_cdc(&data, 4096, 16384, 65536);
        v[5].add_cdc(&data, 16384, 65536, 262144);
    });

    let gib = |b: u64| b as f64 / (1u64 << 30) as f64;
    let mib = |b: u64| b as f64 / (1u64 << 20) as f64;
    let lg = logical.load(Relaxed);
    println!("store paths: {}  regular files: {}  dirs: {}  symlinks: {}  read errors: {}",
        roots.len(), files.len(), dirs, symlinks, errors.load(Relaxed));
    println!("logical file bytes: {:.2} GiB", gib(lg));
    println!("files containing store hashes: {}  hash occurrences: {} (~{:.1} MiB patch list at 6 B each)",
        masked_files.load(Relaxed), occurrences.load(Relaxed),
        occurrences.load(Relaxed) as f64 * 6.0 / (1u64 << 20) as f64);
    for (i, lim) in ["1 KiB", "16 KiB", "64 KiB"].iter().enumerate() {
        println!("files < {lim}: {} ({:.2} GiB)", small[i].load(Relaxed), gib(small_bytes[i].load(Relaxed)));
    }
    println!();
    println!("{:<11} {:>12} {:>12} {:>11} {:>9} {:>11} {:>9}",
        "strategy", "items", "unique", "uniq MiB", "% of log", "zstd3 MiB", "% of log");
    for x in &v {
        let ub = x.unique_bytes.load(Relaxed);
        let z = x.unique_zstd.load(Relaxed);
        let (zs, zp) = if x.compress {
            (format!("{:.1}", mib(z)), format!("{:.1}", 100.0 * z as f64 / lg as f64))
        } else {
            ("-".into(), "-".into())
        };
        println!("{:<11} {:>12} {:>12} {:>11.1} {:>9.1} {:>11} {:>9}",
            x.name, x.total_items.load(Relaxed), x.unique_items.load(Relaxed),
            mib(ub), 100.0 * ub as f64 / lg as f64, zs, zp);
    }
}
