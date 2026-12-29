//! Publisher-computed byte deltas for `ekabuild push --delta-base`
//! (M4b, `docs/m4-design.md` §7, Decision 30; the object format is
//! [`ekacas::delta`]).
//!
//! # Base selection (shared with peers: [`ekacas::delta_base`])
//!
//! A client can only use a delta whose base blob it holds, and the blob it
//! holds is, overwhelmingly, the *same file of the previous generation* of
//! the same package: hash-only rebuilds rewrite a few dozen bytes of each
//! binary, and version bumps keep most of a file's code. So bases are
//! chosen by name, not by content search, exactly as the M4b experiment
//! (`research/experiments/delta-measure/`) did:
//!
//! 1. **Base paths.** The publisher names the generations clients are
//!    expected to update *from* (`--delta-base ROOT`, repeatable: e.g. the
//!    last channel releases). For a pushed path, the candidate base paths
//!    are the paths of those closures with the same name (`name-version`:
//!    a rebuild), else with the same name once the version component is
//!    dropped (`foo-1.2-dev` ↔ `foo-1.3-dev`: a version change), else with
//!    the same `pname` (the name up to the first `-<digit>`). Each base
//!    generation contributes its own candidate, so a client on any of them
//!    finds a delta from what it has.
//! 2. **Base file.** Within a candidate path, the file at the same relative
//!    path; else the file whose relative path is equal once 16-hex-digit
//!    hashes (`librustc_driver-<hash>.so`, `*.rmeta`) are masked and the
//!    path's own version string is replaced (`share/doc/foo-1.2/` ↔
//!    `foo-1.3/`).
//! 3. **Margin.** A delta is published only if its record, plus its
//!    manifest entry, is smaller than `margin` × the published bytes of the
//!    target's chunks that the base does not already contain (what a client
//!    holding the base would otherwise fetch). Targets smaller than
//!    [`MIN_TARGET`] are skipped.
//!
//! Deltas are written to their own packs (records of kind 4 only), after
//! the object packs and before the manifests, which list them in their
//! delta section.
//!
//! # Per-generation packs (M7c WP10, concern 158)
//!
//! Each `--delta-base` names one **generation** (one or more roots). A
//! delta belongs to the generations whose closure holds its base path,
//! and the delta packs are written **grouped by those generations**: a
//! client updating from one generation wants only that generation's
//! deltas, which are then contiguous (a few long ranges) instead of
//! interleaved with deltas from the other bases (one range per delta). For
//! chained releases a base path is in a contiguous run of generations, so
//! groups are ordered newest generation first: a client on the newest
//! generation reads one run, one on an older one a few.
//!
//! # Journal (concern 160 (b))
//!
//! Every computed pair goes to the push journal ([`crate::journal`]) as it
//! completes: a rerun of an interrupted push reuses the records computed
//! (or published) and skips the pairs rejected at the same level.

use std::cmp::Reverse;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::os::unix::ffi::OsStrExt as _;
use std::path::{Path, PathBuf};
use std::sync::{Condvar, Mutex};

use ekabuild_core::store_path::{StoreDir, StorePath};
use ekabuild_store::objects::ObjectKey;
use ekacas::delta::{DELTA_ZSTD_LEVEL, Delta, MAX_DELTA_BLOB};
use ekacas::delta_base::{FileMatcher, NameIndex, tree_files, version_of};
use ekacas::pack::{ObjectKind, PackBuilder};
use ekacas::{BlobDigest, BlobIndex, Digest, Location, Node, Tree};

use crate::error::{Error, Result};
use crate::journal::{DeltaRow, Journal};

/// Targets smaller than this get no delta: the record and manifest
/// overhead (~210 bytes) eats most of what a delta of a small file saves.
pub(crate) const MIN_TARGET: u64 = 2048;

/// Default margin: publish a delta only below half the bytes it replaces
/// (`docs/m4-design.md` §7 step 4).
pub(crate) const DEFAULT_MARGIN: f64 = 0.5;

/// Bytes of a manifest's delta entry (`[32] target | [32] base | u32 pack |
/// u64 offset | u32 len`).
const MANIFEST_ENTRY_LEN: u64 = 80;

/// Memory budget for deltas computed in parallel (each needs its base and
/// target in memory plus the zstd tables).
const MEMORY_BUDGET: u64 = 8 << 30;

/// zstd tables of one level-19 context with long-distance matching, as
/// accounted against [`MEMORY_BUDGET`].
const CONTEXT_MEMORY: u64 = 256 << 20;

/// One published delta: its target and base blobs and where it is.
pub(crate) type Published = (BlobDigest, BlobDigest, Location);

/// A computed delta to publish.
pub(crate) struct DeltaRecord {
    pub(crate) target: BlobDigest,
    pub(crate) base: BlobDigest,
    pub(crate) record: Vec<u8>,
    /// The generations (bit *i*: the *i*-th `--delta-base`) whose closure
    /// holds a base path the base blob was taken from.
    pub(crate) generations: u64,
    /// The position of the target's path in the push.
    pub(crate) order: usize,
}

/// What one pair gave.
enum Outcome {
    /// Nothing to publish.
    None,
    /// A record to publish, and the chunk record bytes it replaces.
    Record(DeltaRecord, u64),
    /// Published by an earlier, interrupted run (from the journal).
    Published(BlobDigest, BlobDigest, Location, u64),
}

/// Most generations [`Bases`] tells apart (one bit each).
const MAX_GENERATIONS: usize = 64;

/// The generations to compute deltas from, indexed by name
/// ([`ekacas::delta_base::NameIndex`]), with the generations each base
/// path belongs to.
pub(crate) struct Bases {
    index: NameIndex<StorePath>,
    generations: HashMap<StorePath, u64>,
}

impl Bases {
    /// The closures of the generations, in `--delta-base` order (the
    /// 65th and later share the 64th's bit).
    pub(crate) fn new(generations: Vec<Vec<StorePath>>) -> Self {
        let mut gens: HashMap<StorePath, u64> = HashMap::new();
        for (i, g) in generations.iter().enumerate() {
            let bit = 1u64 << i.min(MAX_GENERATIONS - 1);
            for p in g {
                *gens.entry(p.clone()).or_default() |= bit;
            }
        }
        let paths: Vec<&StorePath> = generations.iter().flatten().collect();
        Bases {
            index: NameIndex::new(paths.into_iter().map(|p| (p.name(), p.clone()))),
            generations: gens,
        }
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.index.is_empty()
    }

    /// The candidate base paths of `p`: none if `p` is itself one of the
    /// base generations' paths.
    pub(crate) fn candidates(&self, p: &StorePath) -> Vec<StorePath> {
        self.index.candidates(p.name(), p)
    }

    fn generations_of(&self, p: &StorePath) -> u64 {
        self.generations.get(p).copied().unwrap_or(1)
    }
}

/// The pack order of a delta's generation set: groups holding the newest
/// generation first, then by oldest generation, so that each generation's
/// deltas form few runs (one for the newest).
fn group_key(generations: u64) -> (Reverse<u32>, u32, u64) {
    let newest = 63 - generations.leading_zeros();
    let oldest = generations.trailing_zeros();
    (Reverse(newest), oldest, generations)
}

/// Regular files under `dir` on disk (or `dir` itself), by relative path.
fn disk_files(dir: &Path) -> Vec<(Vec<u8>, PathBuf, u64)> {
    let mut out = Vec::new();
    let mut stack = vec![(Vec::new(), dir.to_path_buf())];
    while let Some((rel, path)) = stack.pop() {
        let Ok(meta) = std::fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.is_file() {
            out.push((rel, path, meta.len()));
        } else if meta.is_dir() {
            let Ok(rd) = std::fs::read_dir(&path) else {
                continue;
            };
            for e in rd.flatten() {
                let mut r = rel.clone();
                if !r.is_empty() {
                    r.push(b'/');
                }
                r.extend_from_slice(e.file_name().as_bytes());
                stack.push((r, e.path()));
            }
        }
    }
    out
}

/// One delta to try: a target file and a base file on disk.
struct Task {
    target: BlobDigest,
    target_size: u64,
    target_file: PathBuf,
    base_file: PathBuf,
    base_size: u64,
    /// Generations of the base path(s) the base file was found in.
    generations: u64,
    /// Position of the target's path in the push.
    order: usize,
}

/// What a push computes deltas for: the pushed paths' trees and where
/// their contents (and their bases') are on disk.
pub(crate) struct Input<'a> {
    pub(crate) store_dir: &'a StoreDir,
    pub(crate) store_root: Option<&'a Path>,
    /// Each new path with its tree and root.
    pub(crate) paths: Vec<(&'a StorePath, &'a Tree, &'a Node)>,
    /// Published record lengths of the objects (chunks) of those trees.
    pub(crate) known: &'a HashMap<ObjectKey, Location>,
    pub(crate) margin: f64,
    pub(crate) level: i32,
    /// Whether a pack URL (of a journaled delta) still exists.
    pub(crate) pack_exists: &'a (dyn Fn(&str) -> bool + Sync),
}

impl Input<'_> {
    fn on_disk(&self, p: &StorePath) -> PathBuf {
        let full = self.store_dir.display(p);
        match self.store_root {
            // `DIR/nix/store`, as `local?root=DIR` (see `push::prepare`).
            Some(root) => root.join("nix/store").join(p.base_name()),
            None => PathBuf::from(full),
        }
    }
}

/// Counters of a delta computation.
#[derive(Debug, Default, Clone, Copy)]
pub(crate) struct Stats {
    /// (target, base file) pairs tried.
    pub(crate) tried: usize,
    /// Deltas published.
    pub(crate) published: usize,
    /// Their record bytes.
    pub(crate) bytes: u64,
    /// The chunk record bytes they stand in for.
    pub(crate) replaced: u64,
    /// Of the published ones, how many came from the journal.
    pub(crate) journaled: usize,
}

/// A byte budget for work running in parallel.
struct Budget {
    free: Mutex<u64>,
    cv: Condvar,
}

impl Budget {
    fn take(&self, n: u64) -> u64 {
        let n = n.min(MEMORY_BUDGET);
        let mut free = self.free.lock().unwrap_or_else(|e| e.into_inner());
        while *free < n {
            free = self.cv.wait(free).unwrap_or_else(|e| e.into_inner());
        }
        *free -= n;
        n
    }

    fn give(&self, n: u64) {
        *self.free.lock().unwrap_or_else(|e| e.into_inner()) += n;
        self.cv.notify_all();
    }
}

/// The published record bytes of `target`'s chunks that `base_chunks`
/// does not contain, or `None` if a chunk has no known record.
fn new_chunk_cost(
    tree: &Tree,
    target: BlobDigest,
    target_size: u64,
    base_chunks: &HashSet<Digest>,
    known: &HashMap<ObjectKey, Location>,
) -> Option<u64> {
    let chunks: Vec<Digest> = match tree.blob_indexes().get(&target) {
        Some(idx) => idx.chunks().iter().map(|c| c.digest.digest()).collect(),
        None if target_size <= ekacas::chunking::CHUNK_THRESHOLD => vec![target.digest()],
        None => return None,
    };
    let mut seen = HashSet::new();
    let mut cost = 0u64;
    for c in chunks {
        if base_chunks.contains(&c) || !seen.insert(c) {
            continue;
        }
        let loc = known.get(&ObjectKey {
            kind: ObjectKind::Chunk,
            digest: c,
        })?;
        cost += u64::from(loc.record_len);
    }
    Some(cost)
}

/// The chunk digests of `contents`.
fn chunk_set(contents: &[u8]) -> HashSet<Digest> {
    match BlobIndex::from_contents(contents) {
        Some((_, idx)) => idx.chunks().iter().map(|c| c.digest.digest()).collect(),
        None => std::iter::once(Digest::of(contents)).collect(),
    }
}

/// Computes the deltas of `input`'s paths and returns their records (in a
/// stable order) with the target and base of each.
pub(crate) fn compute(
    input: &Input<'_>,
    bases: &Bases,
    journal: Option<&Mutex<Journal>>,
) -> Result<(Vec<DeltaRecord>, Vec<Published>, Stats)> {
    use rayon::prelude::*;

    // Plan: (target, base file) pairs, deduplicated.
    let mut tasks: Vec<Task> = Vec::new();
    let mut seen: HashMap<(BlobDigest, PathBuf), usize> = HashMap::new();
    let mut tree_of: HashMap<BlobDigest, &Tree> = HashMap::new();
    let mut base_listing: HashMap<StorePath, Vec<(Vec<u8>, PathBuf, u64)>> = HashMap::new();
    for (order, (p, tree, root)) in input.paths.iter().enumerate() {
        let cands = bases.candidates(p);
        if cands.is_empty() {
            continue;
        }
        let files: Vec<_> = tree_files(tree, root)
            .into_iter()
            .filter(|(_, _, size)| (MIN_TARGET..=MAX_DELTA_BLOB).contains(size))
            .collect();
        if files.is_empty() {
            continue;
        }
        let pv = version_of(p.name());
        let target_dir = input.on_disk(p);
        for b in cands {
            let generations = bases.generations_of(&b);
            let listing = base_listing
                .entry(b.clone())
                .or_insert_with(|| disk_files(&input.on_disk(&b)));
            if listing.is_empty() {
                continue;
            }
            let matcher = FileMatcher::new(
                listing.iter().map(|(r, f, s)| (r.clone(), (f, *s))),
                version_of(b.name()),
            );
            for (rel, digest, size) in &files {
                let hit = matcher.find(rel, pv).copied();
                let Some((bf, bsize)) = hit else { continue };
                if bsize == 0 || bsize > MAX_DELTA_BLOB {
                    continue;
                }
                if let Some(&i) = seen.get(&(*digest, bf.clone())) {
                    tasks[i].generations |= generations;
                    continue;
                }
                seen.insert((*digest, bf.clone()), tasks.len());
                tree_of.entry(*digest).or_insert(tree);
                let target_file = if rel.is_empty() {
                    target_dir.clone()
                } else {
                    target_dir.join(std::ffi::OsStr::from_bytes(rel))
                };
                tasks.push(Task {
                    target: *digest,
                    target_size: *size,
                    target_file,
                    base_file: bf.clone(),
                    base_size: bsize,
                    generations,
                    order,
                });
            }
        }
    }
    // Large ones first, so they do not end up alone at the tail.
    tasks.sort_by(|a, b| {
        (b.target_size + b.base_size)
            .cmp(&(a.target_size + a.base_size))
            .then_with(|| a.target.cmp(&b.target))
            .then_with(|| a.base_file.cmp(&b.base_file))
    });
    let budget = Budget {
        free: Mutex::new(MEMORY_BUDGET),
        cv: Condvar::new(),
    };
    let results: Vec<Outcome> = tasks
        .par_iter()
        .map(|t| -> Result<_> {
            let held = budget.take(t.base_size + t.target_size + CONTEXT_MEMORY);
            let r = one(input, t, tree_of[&t.target], journal);
            budget.give(held);
            r
        })
        .collect::<Result<_>>()?;
    let mut stats = Stats {
        tried: tasks.len(),
        ..Stats::default()
    };
    let mut out: Vec<DeltaRecord> = Vec::new();
    let mut published = Vec::new();
    let mut pairs: HashMap<(BlobDigest, BlobDigest), Option<usize>> = HashMap::new();
    for o in results {
        match o {
            Outcome::None => {}
            Outcome::Record(rec, replaced) => match pairs.get(&(rec.target, rec.base)) {
                // The same pair from another base path: one record, in
                // every generation of either.
                Some(Some(i)) => out[*i].generations |= rec.generations,
                Some(None) => {}
                None => {
                    pairs.insert((rec.target, rec.base), Some(out.len()));
                    stats.published += 1;
                    stats.bytes += rec.record.len() as u64;
                    stats.replaced += replaced;
                    out.push(rec);
                }
            },
            Outcome::Published(target, base, loc, replaced) => {
                if pairs.insert((target, base), None).is_none() {
                    stats.published += 1;
                    stats.journaled += 1;
                    stats.bytes += u64::from(loc.record_len);
                    stats.replaced += replaced;
                    published.push((target, base, loc));
                }
            }
        }
    }
    Ok((out, published, stats))
}

/// Tries one delta: a record if it beats the margin (or the journal's
/// outcome for the pair).
fn one(
    input: &Input<'_>,
    t: &Task,
    tree: &Tree,
    journal: Option<&Mutex<Journal>>,
) -> Result<Outcome> {
    let read = |f: &Path| {
        std::fs::read(f).map_err(|e| Error::new(format!("reading '{}': {e}", f.display())))
    };
    let base = read(&t.base_file)?;
    let base_digest = BlobDigest::of(&base);
    if base_digest == t.target {
        return Ok(Outcome::None);
    }
    let Some(cost) = new_chunk_cost(
        tree,
        t.target,
        t.target_size,
        &chunk_set(&base),
        input.known,
    ) else {
        return Ok(Outcome::None);
    };
    if cost == 0 {
        return Ok(Outcome::None);
    }
    let worth =
        |len: usize| ((len as u64 + MANIFEST_ENTRY_LEN) as f64) < input.margin * cost as f64;
    let lock = |j: &Mutex<Journal>| {
        j.lock()
            .unwrap_or_else(|e| e.into_inner())
            .delta(&t.target, &base_digest, input.level)
    };
    match journal.map(lock).transpose()?.flatten() {
        Some(DeltaRow::Published(loc)) if (input.pack_exists)(&loc.pack) => {
            return Ok(Outcome::Published(t.target, base_digest, loc, cost));
        }
        Some(DeltaRow::Computed(record)) => {
            return Ok(if worth(record.len()) {
                Outcome::Record(
                    DeltaRecord {
                        target: t.target,
                        base: base_digest,
                        record,
                        generations: t.generations,
                        order: t.order,
                    },
                    cost,
                )
            } else {
                Outcome::None
            });
        }
        Some(DeltaRow::Rejected { record_len }) if !worth(record_len as usize) => {
            return Ok(Outcome::None);
        }
        _ => {}
    }
    let target = read(&t.target_file)?;
    if BlobDigest::of(&target) != t.target {
        return Err(Error::new(format!(
            "'{}' changed while pushing",
            t.target_file.display()
        )));
    }
    let d = match Delta::compute(&base, &target, input.level) {
        Ok(d) => d,
        Err(e) => {
            eprintln!(
                "warning: no delta from '{}' to '{}': {e}",
                t.base_file.display(),
                t.target_file.display()
            );
            return Ok(Outcome::None);
        }
    };
    let rec = d.record().bytes;
    let keep = worth(rec.len());
    if let Some(j) = journal {
        j.lock().unwrap_or_else(|e| e.into_inner()).delta_computed(
            &t.target,
            &base_digest,
            input.level,
            &rec,
            keep,
        )?;
    }
    Ok(if keep {
        Outcome::Record(
            DeltaRecord {
                target: t.target,
                base: base_digest,
                record: rec,
                generations: t.generations,
                order: t.order,
            },
            cost,
        )
    } else {
        Outcome::None
    })
}

/// The zstd level deltas are computed at.
pub(crate) const LEVEL: i32 = DELTA_ZSTD_LEVEL;

/// Packs `records` into published delta packs of about `pack_size` bytes,
/// one pack sequence per generation group ([`group_key`]; within a group,
/// in push order); `write` stores each pack (given its bytes and its
/// deltas) and returns its URL.
pub(crate) fn pack(
    mut records: Vec<DeltaRecord>,
    pack_size: u64,
    mut write: impl FnMut(Vec<u8>) -> Result<String>,
) -> Result<(Vec<Published>, usize, u64)> {
    records.sort_by(|a, b| {
        group_key(a.generations)
            .cmp(&group_key(b.generations))
            .then(a.order.cmp(&b.order))
            .then(a.target.cmp(&b.target))
            .then(a.base.cmp(&b.base))
    });
    let mut out = Vec::new();
    let mut packs = 0usize;
    let mut bytes = 0u64;
    let mut builder = PackBuilder::published();
    let mut rows: Vec<(BlobDigest, BlobDigest, u64, u32)> = Vec::new();
    let mut flush = |builder: PackBuilder,
                     rows: &mut Vec<(BlobDigest, BlobDigest, u64, u32)>,
                     out: &mut Vec<Published>|
     -> Result<()> {
        let b = builder.finish();
        packs += 1;
        bytes += b.len() as u64;
        let url: std::sync::Arc<str> = write(b)?.into();
        for (t, base, offset, len) in rows.drain(..) {
            out.push((
                t,
                base,
                Location {
                    pack: url.clone(),
                    offset,
                    record_len: len,
                },
            ));
        }
        Ok(())
    };
    let mut group = None;
    for DeltaRecord {
        target,
        base,
        record: rec,
        generations,
        ..
    } in records
    {
        let g = group_key(generations);
        let new_group = group.is_some_and(|p| p != g);
        group = Some(g);
        if !builder.is_empty() && (new_group || builder.len() + rec.len() as u64 > pack_size) {
            let full = std::mem::replace(&mut builder, PackBuilder::published());
            flush(full, &mut rows, &mut out)?;
        }
        let len = u32::try_from(rec.len()).map_err(|_| Error::new("delta record too large"))?;
        let off = builder.push_bytes(&rec);
        rows.push((target, base, off, len));
    }
    if !builder.is_empty() {
        flush(builder, &mut rows, &mut out)?;
    }
    Ok((out, packs, bytes))
}

/// The published deltas whose target is a file of `tree`.
pub(crate) fn for_tree<'a>(
    tree: &Tree,
    root: &Node,
    by_target: &'a BTreeMap<BlobDigest, Vec<(BlobDigest, Location)>>,
) -> Vec<(BlobDigest, &'a (BlobDigest, Location))> {
    let mut targets: Vec<BlobDigest> = tree_files(tree, root)
        .into_iter()
        .map(|(_, d, _)| d)
        .collect();
    targets.sort_unstable();
    targets.dedup();
    targets
        .into_iter()
        .flat_map(|t| by_target.get(&t).into_iter().flatten().map(move |e| (t, e)))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn candidate_tiers() {
        let sp = |s: &str| StorePath::from_base_name(s).unwrap();
        let rebuild_old = sp("00000000000000000000000000000000-foo-1.0");
        let dev_old = sp("11111111111111111111111111111111-foo-1.0-dev");
        let bases = Bases::new(vec![vec![rebuild_old.clone()], vec![dev_old.clone()]]);
        assert_eq!(bases.generations_of(&dev_old), 2);
        assert!(!bases.is_empty());
        // A rebuild: same name.
        assert_eq!(
            bases.candidates(&sp("22222222222222222222222222222222-foo-1.0")),
            vec![rebuild_old.clone()]
        );
        // A version change keeps the output.
        assert_eq!(
            bases.candidates(&sp("33333333333333333333333333333333-foo-1.1-dev")),
            vec![dev_old]
        );
        // A path of the base generations gets no delta.
        assert!(bases.candidates(&rebuild_old).is_empty());
        assert!(
            bases
                .candidates(&sp("44444444444444444444444444444444-bar-1.0"))
                .is_empty()
        );
    }
}

#[cfg(test)]
mod group_tests {
    use super::*;

    fn rec(generations: u64, order: usize) -> DeltaRecord {
        DeltaRecord {
            target: BlobDigest::of(format!("t{order}").as_bytes()),
            base: BlobDigest::of(b"b"),
            record: vec![0u8; 10],
            generations,
            order,
        }
    }

    #[test]
    fn packs_per_generation_group() {
        // Generations 0 (oldest) .. 2 (newest), interleaved in push order.
        let records = vec![
            rec(0b001, 0),
            rec(0b111, 1),
            rec(0b110, 2),
            rec(0b001, 3),
            rec(0b100, 4),
            rec(0b111, 5),
        ];
        let mut packs: Vec<usize> = Vec::new();
        let (out, n, _) = pack(records, 1 << 20, |b| {
            packs.push(b.len());
            Ok(format!("cas/v1/p/{}.ekbp", packs.len()))
        })
        .unwrap();
        // One pack per group: {0,1,2}, {1,2}, {2}, {0}.
        assert_eq!(n, 4);
        let url = |order: usize| {
            out.iter()
                .find(|(t, _, _)| *t == BlobDigest::of(format!("t{order}").as_bytes()))
                .map(|(_, _, l)| l.pack.to_string())
                .unwrap()
        };
        assert_eq!(url(1), url(5));
        assert_eq!(url(0), url(3));
        let order: Vec<String> = [1, 2, 4, 0].iter().map(|&o| url(o)).collect();
        assert_eq!(
            order,
            [
                "cas/v1/p/1.ekbp",
                "cas/v1/p/2.ekbp",
                "cas/v1/p/3.ekbp",
                "cas/v1/p/4.ekbp"
            ]
        );
    }
}
