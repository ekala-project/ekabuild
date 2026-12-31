//! Base selection for byte deltas (`delta.v1`, [`crate::delta`]): which
//! file of which older path a target file is diffed against.
//!
//! A receiver can only use a delta whose base blob it holds, and the blob
//! it holds is, overwhelmingly, the *same file of the previous generation*
//! of the same package: hash-only rebuilds rewrite a few dozen bytes of
//! each binary, and version bumps keep most of a file's code. So bases are
//! chosen by name, not by content search, as the M4b experiment
//! (`research/experiments/delta-measure/`) did. Shared by the publisher
//! (`ekabuild push --delta-base`, M4b) and by peers asking for on-demand
//! deltas (`CasDeltas`, M6c), so both pick the same bases.
//!
//! 1. **Base paths** ([`NameIndex`]): the paths with the same name
//!    (`name-version`: a rebuild), else with the same name once the version
//!    component is dropped (`foo-1.2-dev` ↔ `foo-1.3-dev`: a version
//!    change), else with the same [`pname`] (the name up to the first
//!    `-<digit>`). Only paths of the same kind are candidates: a `.drv`
//!    for a `.drv`, an output for an output (`foo-1.0.drv` has the
//!    versionless name `foo`, as `foo-1.1` does, but its file never
//!    matches an output's; concern 301).
//! 2. **Base file** ([`FileMatcher`]): within a base path, the file at the
//!    same relative path; else the file whose relative path is equal once
//!    16-hex-digit hashes (`librustc_driver-<hash>.so`, `*.rmeta`) are
//!    masked and the path's own version string is replaced
//!    (`share/doc/foo-1.2/` ↔ `foo-1.3/`).

use std::collections::{HashMap, HashSet};
use std::hash::Hash;

use crate::digest::{BlobDigest, DirectoryDigest};
use crate::manifest::Tree;
use crate::node::Node;

/// The version component of a name: the first `-`-separated component
/// starting with a digit (`foo-1.2-dev` → `1.2`).
pub fn version_of(name: &str) -> Option<&str> {
    name.split('-')
        .skip(1)
        .find(|c| c.as_bytes().first().is_some_and(u8::is_ascii_digit))
}

/// The name without its version component (`foo-1.2-dev` → `foo-dev`).
pub fn versionless(name: &str) -> String {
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
pub fn pname(name: &str) -> &str {
    let b = name.as_bytes();
    for i in 0..b.len().saturating_sub(1) {
        if b[i] == b'-' && b[i + 1].is_ascii_digit() {
            return &name[..i];
        }
    }
    name
}

/// Whether `name` is a derivation's (`.drv`): such a path is a base only
/// of another derivation, and an output only of another output.
pub fn is_drv(name: &str) -> bool {
    name.ends_with(".drv")
}

/// A tier key: the kind ([`is_drv`]) and the name part.
type Key = (bool, String);

/// Candidate base paths by name (step 1), over items `T` (store paths).
#[derive(Debug, Clone)]
pub struct NameIndex<T> {
    by_name: HashMap<String, Vec<T>>,
    by_key: HashMap<Key, Vec<T>>,
    by_pname: HashMap<Key, Vec<T>>,
}

impl<T> Default for NameIndex<T> {
    fn default() -> Self {
        Self {
            by_name: HashMap::new(),
            by_key: HashMap::new(),
            by_pname: HashMap::new(),
        }
    }
}

impl<T: Clone + Eq + Hash> NameIndex<T> {
    /// An index of `items`, each with its name (the store path's name,
    /// after the hash). Duplicates are kept once.
    pub fn new<'a>(items: impl IntoIterator<Item = (&'a str, T)>) -> Self {
        let mut b = Self::default();
        let mut seen = HashSet::new();
        for (n, p) in items {
            if !seen.insert(p.clone()) {
                continue;
            }
            b.by_key
                .entry((is_drv(n), versionless(n)))
                .or_default()
                .push(p.clone());
            b.by_pname
                .entry((is_drv(n), pname(n).to_owned()))
                .or_default()
                .push(p.clone());
            b.by_name.entry(n.to_owned()).or_default().push(p);
        }
        b
    }

    /// Adds `p`, named `name` (no-op if present).
    pub fn insert(&mut self, name: &str, p: T) {
        let v = self.by_name.entry(name.to_owned()).or_default();
        if v.contains(&p) {
            return;
        }
        v.push(p.clone());
        self.by_key
            .entry((is_drv(name), versionless(name)))
            .or_default()
            .push(p.clone());
        self.by_pname
            .entry((is_drv(name), pname(name).to_owned()))
            .or_default()
            .push(p);
    }

    /// Whether the index is empty.
    pub fn is_empty(&self) -> bool {
        self.by_name.is_empty()
    }

    /// The candidate base paths of `p` named `name`: the first non-empty
    /// tier, without `p` itself, of the same kind ([`is_drv`]); none if
    /// `p` is itself indexed.
    pub fn candidates(&self, name: &str, p: &T) -> Vec<T> {
        if self.by_name.get(name).is_some_and(|v| v.contains(p)) {
            return Vec::new();
        }
        let drv = is_drv(name);
        let tiers = [
            self.by_name.get(name),
            self.by_key.get(&(drv, versionless(name))),
            self.by_pname.get(&(drv, pname(name).to_owned())),
        ];
        for t in tiers.into_iter().flatten() {
            let c: Vec<T> = t.iter().filter(|b| *b != p).cloned().collect();
            if !c.is_empty() {
                return c;
            }
        }
        Vec::new()
    }
}

/// `rel` with 16-hex-digit hashes masked (`-<16 hex>` before `.`, `/`, `-`
/// or the end) and `version` (if at least 3 bytes) replaced.
pub fn normalise(rel: &[u8], version: Option<&str>) -> Vec<u8> {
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

/// Every regular file of a tree: relative path (`""` for a file root),
/// blob and size.
pub fn tree_files(tree: &Tree, root: &Node) -> Vec<(Vec<u8>, BlobDigest, u64)> {
    let dirs: HashMap<DirectoryDigest, &crate::Directory> =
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

/// The files of one base path, for finding a target file's base (step 2).
#[derive(Debug, Clone)]
pub struct FileMatcher<F> {
    exact: HashMap<Vec<u8>, F>,
    norm: HashMap<Vec<u8>, F>,
}

impl<F: Clone> FileMatcher<F> {
    /// `files` are the base path's regular files by relative path;
    /// `base_version` is [`version_of`] the base path's name.
    pub fn new(files: impl IntoIterator<Item = (Vec<u8>, F)>, base_version: Option<&str>) -> Self {
        let mut exact = HashMap::new();
        let mut norm = HashMap::new();
        for (rel, f) in files {
            norm.insert(normalise(&rel, base_version), f.clone());
            exact.insert(rel, f);
        }
        Self { exact, norm }
    }

    /// Whether the base path has no files.
    pub fn is_empty(&self) -> bool {
        self.exact.is_empty()
    }

    /// The base file of the target file at `rel` in a path whose name has
    /// version `target_version`.
    pub fn find(&self, rel: &[u8], target_version: Option<&str>) -> Option<&F> {
        self.exact
            .get(rel)
            .or_else(|| self.norm.get(&normalise(rel, target_version)))
    }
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
        let old = "foo-1.0";
        let dev_old = "foo-1.0-dev";
        let idx = NameIndex::new([(old, 1), (dev_old, 2)]);
        assert!(!idx.is_empty());
        // A rebuild: same name.
        assert_eq!(idx.candidates("foo-1.0", &3), vec![1]);
        // A version change keeps the output.
        assert_eq!(idx.candidates("foo-1.1-dev", &4), vec![2]);
        // A path of the base generations gets no delta.
        assert!(idx.candidates(old, &1).is_empty());
        assert!(idx.candidates("bar-1.0", &5).is_empty());
    }

    #[test]
    fn a_drv_is_a_base_only_of_a_drv() {
        // Concern 301: `foo-1.0.drv` is versionless `foo`, as `foo-1.1` is.
        let idx = NameIndex::new([("foo-1.0.drv", 1), ("foo-1.0", 2), ("foo-1.0-dev.drv", 3)]);
        assert_eq!(idx.candidates("foo-1.1", &4), vec![2]);
        assert_eq!(idx.candidates("foo-1.1.drv", &5), vec![1]);
        assert_eq!(idx.candidates("foo-2", &6), vec![2]);
        assert_eq!(idx.candidates("foo-1.1-dev.drv", &7), vec![3]);
        let drvs = NameIndex::new([("foo-1.0.drv", 1)]);
        assert!(drvs.candidates("foo-1.1", &2).is_empty());
        assert!(drvs.candidates("foo-2.0-dev", &2).is_empty());
    }

    #[test]
    fn file_matching() {
        let m = FileMatcher::new(
            [
                (b"bin/foo".to_vec(), 1),
                (b"lib/libx-0123456789abcdef.so".to_vec(), 2),
                (b"share/doc/foo-1.2.3/README".to_vec(), 3),
            ],
            Some("1.2.3"),
        );
        assert_eq!(m.find(b"bin/foo", Some("1.2.4")), Some(&1));
        assert_eq!(
            m.find(b"lib/libx-fedcba9876543210.so", Some("1.2.4")),
            Some(&2)
        );
        assert_eq!(
            m.find(b"share/doc/foo-1.2.4/README", Some("1.2.4")),
            Some(&3)
        );
        assert_eq!(m.find(b"bin/bar", None), None);
    }
}
