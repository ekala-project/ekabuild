//! Measures `ekm.v2` against `ekm.v1` on a published cache (M7c WP9,
//! `research/experiments/dedup-results.md` "M7c manifests").
//!
//! Usage: `manifest_v2_measure CACHE A-PATHS B-PATHS [LEVEL]`, or
//! `manifest_v2_measure --rewrite CACHE` (regenerates a cache's based
//! manifests with this build's `ManifestV2::based`, as `ekabuild push`
//! would write them).
//!
//! For each path of B not in A (the paths a client on A fetches), reads
//! its `ekm.v1` manifest from `CACHE/cas/v1/m/`, picks the base a client
//! holding A would ask for (the first candidate by name,
//! `ekacas::delta_base::NameIndex`, among A's paths), and prints the
//! compressed sizes of the v1 manifest, the complete v2 one, and the v2
//! one relative to that base (complete v2 when there is none), with what
//! the based ones carry.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::{BTreeSet, HashMap};
use std::path::Path;

use ekacas::delta_base::NameIndex;
use ekacas::{BaseContent, ManifestV2, PathManifest};

fn read_list(p: &str) -> BTreeSet<String> {
    std::fs::read_to_string(p)
        .unwrap()
        .lines()
        .map(str::to_owned)
        .collect()
}

fn base_name(p: &str) -> &str {
    p.rsplit('/').next().unwrap()
}

fn manifest(cache: &Path, p: &str) -> Option<(PathManifest, usize)> {
    let hp = &base_name(p)[..32];
    let b = std::fs::read(cache.join(format!("cas/v1/m/{hp}.ekm"))).ok()?;
    Some((PathManifest::decode(&b).unwrap(), b.len()))
}

/// `--rewrite CACHE`: rewrites every based `ekm.v2` manifest of CACHE from
/// the `ekm.v1` manifests of its path and base (with this build's
/// `ManifestV2::based`), each through a new file (safe in a hard-linked
/// copy of a cache).
fn rewrite(cache: &Path) {
    let dir = cache.join("cas/v1/m2");
    let mut n = 0;
    for e in std::fs::read_dir(&dir).unwrap() {
        let name = e.unwrap().file_name().to_string_lossy().into_owned();
        let Some((h, b)) = name.strip_suffix(".ekm").and_then(|s| s.split_once('-')) else {
            continue;
        };
        let read = |hp: &str| {
            PathManifest::decode(&std::fs::read(cache.join(format!("cas/v1/m/{hp}.ekm"))).unwrap())
                .unwrap()
        };
        let old = ManifestV2::decode(&std::fs::read(dir.join(&name)).unwrap()).unwrap();
        let (m, bm) = (read(h), read(b));
        let v = ManifestV2::based(
            &m,
            old.base.as_deref().unwrap(),
            &BaseContent::of(&bm.tree, &bm.statement.root),
        )
        .unwrap();
        let tmp = dir.join(format!(".{name}.tmp"));
        std::fs::write(&tmp, v.encode_level(19).unwrap()).unwrap();
        std::fs::rename(&tmp, dir.join(&name)).unwrap();
        n += 1;
    }
    println!("rewrote {n} based manifests");
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args[1] == "--rewrite" {
        return rewrite(Path::new(&args[2]));
    }
    let cache = Path::new(&args[1]);
    let a = read_list(&args[2]);
    let b = read_list(&args[3]);
    let level: i32 = args.get(4).map_or(19, |l| l.parse().unwrap());
    let names: Vec<(String, String)> = a
        .iter()
        .map(|p| (base_name(p)[33..].to_owned(), p.clone()))
        .collect();
    let index = NameIndex::new(names.iter().map(|(n, p)| (n.as_str(), p.clone())));
    let mut bases: HashMap<String, Option<(PathManifest, BaseContent)>> = HashMap::new();
    let (mut n, mut with_base) = (0, 0);
    let (mut v1, mut v2_full, mut v2) = (0usize, 0usize, 0usize);
    let (mut dirs, mut dir_bytes, mut idx, mut idx_bytes, mut locs, mut deltas) =
        (0usize, 0usize, 0usize, 0usize, 0usize, 0usize);
    let (mut all_dirs, mut all_idx, mut all_locs) = (0usize, 0usize, 0usize);
    for p in b.difference(&a) {
        let Some((m, len)) = manifest(cache, p) else {
            eprintln!("no manifest for {p}");
            continue;
        };
        n += 1;
        v1 += len;
        all_dirs += m.tree.directories().len();
        all_idx += m.tree.blob_indexes().len();
        all_locs += m.layout.len();
        let full = ManifestV2::full(&m).unwrap();
        let full_len = full.encode_level(level).unwrap().len();
        v2_full += full_len;
        let cands = index.candidates(&base_name(p)[33..], p);
        let based = cands.first().and_then(|c| {
            let e = bases.entry(c.clone()).or_insert_with(|| {
                manifest(cache, c).map(|(bm, _)| {
                    let bc = BaseContent::of(&bm.tree, &bm.statement.root);
                    (bm, bc)
                })
            });
            e.as_ref()
                .map(|(_, bc)| ManifestV2::based(&m, c, bc).unwrap())
        });
        match based {
            Some(v) => {
                with_base += 1;
                dirs += v.directories.len();
                dir_bytes += v
                    .directories
                    .values()
                    .map(|d| d.encode().len())
                    .sum::<usize>();
                idx += v.blob_indexes.len();
                idx_bytes += v
                    .blob_indexes
                    .values()
                    .map(|i| i.encode().len())
                    .sum::<usize>();
                locs += v.layout.len();
                deltas += v.layout.deltas().len();
                let enc = v.encode_level(level).unwrap();
                // Round trip.
                assert_eq!(ManifestV2::decode(&enc).unwrap(), v);
                v2 += enc.len();
            }
            None => v2 += full_len,
        }
    }
    let mib = |b: usize| b as f64 / 1048576.0;
    println!("paths {n} (with a base {with_base}), level {level}");
    println!(
        "v1 {:.2} MiB, v2 complete {:.2} MiB, v2 based {:.2} MiB",
        mib(v1),
        mib(v2_full),
        mib(v2)
    );
    println!("v1 carries {all_dirs} directories, {all_idx} blob indexes, {all_locs} locations");
    println!(
        "based carry {dirs} directories ({:.2} MiB raw), {idx} blob indexes ({:.2} MiB raw), \
         {locs} locations, {deltas} deltas",
        mib(dir_bytes),
        mib(idx_bytes)
    );
}
