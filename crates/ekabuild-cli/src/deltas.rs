//! Publisher-computed byte deltas for `ekabuild push --delta-base`
//! (M4b, `docs/m4-design.md` §7, Decision 30; the object format is
//! [`ekacas::delta`]).
//!
//! # Base selection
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
//! delta section. They are not journaled: a rerun recomputes the deltas of
//! the paths it publishes.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::os::unix::ffi::OsStrExt as _;
use std::path::{Path, PathBuf};
use std::sync::{Condvar, Mutex};

use ekabuild_core::store_path::{StoreDir, StorePath};
use ekabuild_store::objects::ObjectKey;
use ekacas::delta::{DELTA_ZSTD_LEVEL, Delta, MAX_DELTA_BLOB};
use ekacas::pack::{ObjectKind, PackBuilder};
use ekacas::{BlobDigest, BlobIndex, Digest, DirectoryDigest, Location, Node, Tree};

use crate::error::{Error, Result};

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

/// A computed delta: target and base blobs and its record.
pub(crate) type DeltaRecord = (BlobDigest, BlobDigest, Vec<u8>);

/// A delta worth publishing: target, base, record, and the chunk record
/// bytes it replaces.
type Worth = (BlobDigest, BlobDigest, Vec<u8>, u64);

/// The generations to compute deltas from, indexed by name.
pub(crate) struct Bases {
    by_name: HashMap<String, Vec<StorePath>>,
    by_key: HashMap<String, Vec<StorePath>>,
    by_pname: HashMap<String, Vec<StorePath>>,
}

/// The name of a store path's base name (after the hash).
fn name_of(p: &StorePath) -> &str {
    p.name()
}

/// The version component of a name: the first `-`-separated component
/// starting with a digit (`foo-1.2-dev` → `1.2`).
fn version_of(name: &str) -> Option<&str> {
    name.split('-')
        .skip(1)
        .find(|c| c.as_bytes().first().is_some_and(u8::is_ascii_digit))
}

/// The name without its version component (`foo-1.2-dev` → `foo-dev`).
fn versionless(name: &str) -> String {
    let mut first = true;
    let mut skipped = false;
    let mut out = Vec::new();
    for c in name.split('-') {
        if !first && !skipped && c.as_bytes().first().is_some_and(u8::is_ascii_digit) {
            skipped = true;
            continue;
        }
        first = false;
        out.push(c);
    }
    out.join("-")
}

/// The name up to the first `-<digit>` (the experiment's `pname`).
fn pname(name: &str) -> &str {
    let b = name.as_bytes();
    for i in 0..b.len().saturating_sub(1) {
        if b[i] == b'-' && b[i + 1].is_ascii_digit() {
            return &name[..i];
        }
    }
    name
}

impl Bases {
    pub(crate) fn new(paths: impl IntoIterator<Item = StorePath>) -> Self {
        let mut b = Bases {
            by_name: HashMap::new(),
            by_key: HashMap::new(),
            by_pname: HashMap::new(),
        };
        let mut seen = HashSet::new();
        for p in paths {
            if !seen.insert(p.clone()) {
                continue;
            }
            let n = name_of(&p).to_owned();
            b.by_key.entry(versionless(&n)).or_default().push(p.clone());
            b.by_pname
                .entry(pname(&n).to_owned())
                .or_default()
                .push(p.clone());
            b.by_name.entry(n).or_default().push(p);
        }
        b
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.by_name.is_empty()
    }

    /// The candidate base paths of `p`: none if `p` is itself one of the
    /// base generations' paths.
    fn candidates(&self, p: &StorePath) -> Vec<StorePath> {
        let n = name_of(p);
        if self.by_name.get(n).is_some_and(|v| v.contains(p)) {
            return Vec::new();
        }
        let tiers = [
            self.by_name.get(n),
            self.by_key.get(&versionless(n)),
            self.by_pname.get(pname(n)),
        ];
        for t in tiers.into_iter().flatten() {
            let c: Vec<StorePath> = t.iter().filter(|b| *b != p).cloned().collect();
            if !c.is_empty() {
                return c;
            }
        }
        Vec::new()
    }
}

/// Every regular file of a tree: relative path (`""` for a file root),
/// blob and size.
fn tree_files(tree: &Tree, root: &Node) -> Vec<(Vec<u8>, BlobDigest, u64)> {
    let dirs: HashMap<DirectoryDigest, &ekacas::Directory> =
        tree.directories().iter().map(|d| (d.digest(), d)).collect();
    let mut out = Vec::new();
    let mut stack: Vec<(Vec<u8>, &Node)> = vec![(Vec::new(), root)];
    while let Some((rel, node)) = stack.pop() {
        match node {
            Node::File { digest, size, .. } => out.push((rel, *digest, *size)),
            Node::Directory { digest, .. } => {
                if let Some(d) = dirs.get(digest) {
                    for (name, child) in d.iter() {
                        let mut r = rel.clone();
                        if !r.is_empty() {
                            r.push(b'/');
                        }
                        r.extend_from_slice(name.as_bytes());
                        stack.push((r, child));
                    }
                }
            }
            Node::Symlink { .. } => {}
        }
    }
    out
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

/// `rel` with 16-hex-digit hashes masked (`-<16 hex>` before `.`, `/`, `-`
/// or the end) and `version` (if at least 3 bytes) replaced.
fn normalise(rel: &[u8], version: Option<&str>) -> Vec<u8> {
    let mut s = rel.to_vec();
    if let Some(v) = version.filter(|v| v.len() >= 3) {
        s = replace_all(&s, v.as_bytes(), b"\0V");
    }
    let mut out = Vec::with_capacity(s.len());
    let mut i = 0;
    while i < s.len() {
        if s[i] == b'-'
            && i + 17 <= s.len()
            && s[i + 1..i + 17]
                .iter()
                .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(c))
            && s.get(i + 17)
                .is_none_or(|c| matches!(c, b'.' | b'/' | b'-'))
        {
            out.extend_from_slice(b"-\0H");
            i += 17;
            continue;
        }
        out.push(s[i]);
        i += 1;
    }
    out
}

fn replace_all(s: &[u8], from: &[u8], to: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(s.len());
    let mut i = 0;
    while i < s.len() {
        if s[i..].starts_with(from) {
            out.extend_from_slice(to);
            i += from.len();
        } else {
            out.push(s[i]);
            i += 1;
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
}

impl Input<'_> {
    fn on_disk(&self, p: &StorePath) -> PathBuf {
        let full = self.store_dir.display(p);
        match self.store_root {
            Some(root) => root.join(full.trim_start_matches('/')),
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
pub(crate) fn compute(input: &Input<'_>, bases: &Bases) -> Result<(Vec<DeltaRecord>, Stats)> {
    use rayon::prelude::*;

    // Plan: (target, base file) pairs, deduplicated.
    let mut tasks: Vec<Task> = Vec::new();
    let mut seen: HashSet<(BlobDigest, PathBuf)> = HashSet::new();
    let mut tree_of: HashMap<BlobDigest, &Tree> = HashMap::new();
    let mut base_listing: HashMap<StorePath, Vec<(Vec<u8>, PathBuf, u64)>> = HashMap::new();
    for (p, tree, root) in &input.paths {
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
        let pv = version_of(name_of(p));
        let target_dir = input.on_disk(p);
        for b in cands {
            let listing = base_listing
                .entry(b.clone())
                .or_insert_with(|| disk_files(&input.on_disk(&b)));
            if listing.is_empty() {
                continue;
            }
            let bv = version_of(name_of(&b));
            let exact: HashMap<&[u8], (&PathBuf, u64)> = listing
                .iter()
                .map(|(r, f, s)| (r.as_slice(), (f, *s)))
                .collect();
            let norm: HashMap<Vec<u8>, (&PathBuf, u64)> = listing
                .iter()
                .map(|(r, f, s)| (normalise(r, bv), (f, *s)))
                .collect();
            for (rel, digest, size) in &files {
                let hit = exact
                    .get(rel.as_slice())
                    .copied()
                    .or_else(|| norm.get(&normalise(rel, pv)).copied());
                let Some((bf, bsize)) = hit else { continue };
                if bsize == 0 || bsize > MAX_DELTA_BLOB {
                    continue;
                }
                if !seen.insert((*digest, bf.clone())) {
                    continue;
                }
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
    let results: Vec<Option<Worth>> = tasks
        .par_iter()
        .map(|t| -> Result<_> {
            let held = budget.take(t.base_size + t.target_size + CONTEXT_MEMORY);
            let r = one(input, t, tree_of[&t.target]);
            budget.give(held);
            r
        })
        .collect::<Result<_>>()?;
    let mut stats = Stats {
        tried: tasks.len(),
        ..Stats::default()
    };
    let mut out = Vec::new();
    let mut pairs = HashSet::new();
    for (target, base, rec, replaced) in results.into_iter().flatten() {
        if pairs.insert((target, base)) {
            stats.published += 1;
            stats.bytes += rec.len() as u64;
            stats.replaced += replaced;
            out.push((target, base, rec));
        }
    }
    Ok((out, stats))
}

/// Tries one delta; `Some((target, base, record, replaced bytes))` if it
/// beats the margin.
fn one(input: &Input<'_>, t: &Task, tree: &Tree) -> Result<Option<Worth>> {
    let read = |f: &Path| {
        std::fs::read(f).map_err(|e| Error::new(format!("reading '{}': {e}", f.display())))
    };
    let base = read(&t.base_file)?;
    let base_digest = BlobDigest::of(&base);
    if base_digest == t.target {
        return Ok(None);
    }
    let Some(cost) = new_chunk_cost(
        tree,
        t.target,
        t.target_size,
        &chunk_set(&base),
        input.known,
    ) else {
        return Ok(None);
    };
    if cost == 0 {
        return Ok(None);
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
            return Ok(None);
        }
    };
    let rec = d.record().bytes;
    if ((rec.len() as u64 + MANIFEST_ENTRY_LEN) as f64) < input.margin * cost as f64 {
        Ok(Some((t.target, base_digest, rec, cost)))
    } else {
        Ok(None)
    }
}

/// The zstd level deltas are computed at.
pub(crate) const LEVEL: i32 = DELTA_ZSTD_LEVEL;

/// Packs `records` into published delta packs of about `pack_size` bytes;
/// `write` stores each pack (given its bytes) and returns its URL.
pub(crate) fn pack(
    records: Vec<DeltaRecord>,
    pack_size: u64,
    mut write: impl FnMut(Vec<u8>) -> Result<String>,
) -> Result<(Vec<Published>, usize, u64)> {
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
    for (target, base, rec) in records {
        if !builder.is_empty() && builder.len() + rec.len() as u64 > pack_size {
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
    fn names() {
        assert_eq!(version_of("foo-1.2-dev"), Some("1.2"));
        assert_eq!(version_of("python3.14-foo-0.10.0"), Some("0.10.0"));
        assert_eq!(version_of("foo"), None);
        assert_eq!(versionless("foo-1.2-dev"), "foo-dev");
        assert_eq!(versionless("python3.14-foo-0.10.0"), "python3.14-foo");
        assert_eq!(versionless("foo-bar"), "foo-bar");
        assert_eq!(pname("glibc-2.40-66-bin"), "glibc");
        assert_eq!(pname("hello"), "hello");
    }

    #[test]
    fn normalised_paths() {
        assert_eq!(
            normalise(b"lib/librustc_driver-0123456789abcdef.so", None),
            b"lib/librustc_driver-\0H.so".to_vec()
        );
        assert_eq!(
            normalise(b"lib/rustlib/libstd-0123456789abcdef.rlib", None),
            normalise(b"lib/rustlib/libstd-fedcba9876543210.rlib", None)
        );
        // Not 16 hex digits: unchanged.
        assert_eq!(
            normalise(b"a-0123456789abcde.so", None),
            b"a-0123456789abcde.so"
        );
        assert_eq!(
            normalise(b"share/doc/foo-1.2.3/README", Some("1.2.3")),
            normalise(b"share/doc/foo-1.2.4/README", Some("1.2.4"))
        );
        // Short versions are not replaced.
        assert_eq!(normalise(b"bin/x-1", Some("1")), b"bin/x-1".to_vec());
    }

    #[test]
    fn candidate_tiers() {
        let sp = |s: &str| StorePath::from_base_name(s).unwrap();
        let rebuild_old = sp("00000000000000000000000000000000-foo-1.0");
        let dev_old = sp("11111111111111111111111111111111-foo-1.0-dev");
        let bases = Bases::new([rebuild_old.clone(), dev_old.clone()]);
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
