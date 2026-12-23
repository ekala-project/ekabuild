//! The reference scanner (upstream `RefScanSink` and `PathRefScanSink`,
//! `nix:src/libstore/references.cc:17-56`, `path-references.cc:14-58`).
//!
//! It looks for the 32-character nix32 hash parts of candidate store paths
//! anywhere in a byte stream (the output's NAR), including a hash split
//! across two writes. The search is upstream's: a window of 32 bytes is a
//! candidate only if every byte is a nix32 digit, tested right to left so
//! that a non-digit skips the window past it.

use std::collections::{BTreeMap, BTreeSet, HashSet};

use ekabuild_core::StorePath;
use ekabuild_nar::NarTap;

/// `StorePath::HashLen`.
pub const REF_LEN: usize = 32;

/// `BaseNix32::lookupReverse(c)` is set: `0-9`, `a-z` without `e o t u`.
const fn is_nix32(c: u8) -> bool {
    matches!(c, b'0'..=b'9' | b'a'..=b'd' | b'f'..=b'n' | b'p'..=b's' | b'v'..=b'z')
}

/// `search`: every window of `s` that is in `hashes` moves to `seen`.
fn search(s: &[u8], hashes: &mut HashSet<[u8; REF_LEN]>, seen: &mut BTreeSet<[u8; REF_LEN]>) {
    let mut i = 0;
    'outer: while i + REF_LEN <= s.len() {
        for j in (0..REF_LEN).rev() {
            if !is_nix32(s[i + j]) {
                i += j + 1;
                continue 'outer;
            }
        }
        let mut w = [0u8; REF_LEN];
        w.copy_from_slice(&s[i..i + REF_LEN]);
        if hashes.remove(&w) {
            seen.insert(w);
        }
        i += 1;
    }
}

/// Upstream `RefScanSink`: finds which of a set of hash parts occur in the
/// stream.
#[derive(Debug, Clone, Default)]
pub struct RefScanner {
    hashes: HashSet<[u8; REF_LEN]>,
    seen: BTreeSet<[u8; REF_LEN]>,
    tail: Vec<u8>,
}

impl RefScanner {
    /// Scans for `hashes` (each must be 32 bytes; others are ignored).
    pub fn new<'a>(hashes: impl IntoIterator<Item = &'a [u8]>) -> Self {
        Self {
            hashes: hashes
                .into_iter()
                .filter_map(|h| <[u8; REF_LEN]>::try_from(h).ok())
                .collect(),
            seen: BTreeSet::new(),
            tail: Vec::new(),
        }
    }

    /// `operator()`: scans the next fragment. A reference may span the
    /// previous fragment and this one, so the concatenation of the
    /// previous tail and the start of `data` is searched too.
    pub fn feed(&mut self, data: &[u8]) {
        let tail_len = data.len().min(REF_LEN);
        let mut s = std::mem::take(&mut self.tail);
        s.extend_from_slice(&data[..tail_len]);
        search(&s, &mut self.hashes, &mut self.seen);
        search(data, &mut self.hashes, &mut self.seen);
        let rest = REF_LEN - tail_len;
        // `s` still starts with the old tail.
        let old_tail_len = s.len() - tail_len;
        s.truncate(old_tail_len);
        if rest < s.len() {
            s.drain(..s.len() - rest);
        }
        s.extend_from_slice(&data[data.len() - tail_len..]);
        self.tail = s;
    }

    /// `getResult`: the hash parts found.
    pub fn found(&self) -> &BTreeSet<[u8; REF_LEN]> {
        &self.seen
    }
}

impl NarTap for RefScanner {
    fn tap(&mut self, data: &[u8]) {
        self.feed(data);
    }
}

/// Upstream `PathRefScanSink`: a [`RefScanner`] over store paths, mapping
/// the hashes found back to their paths.
#[derive(Debug, Clone, Default)]
pub struct PathRefScanner {
    inner: RefScanner,
    back: BTreeMap<[u8; REF_LEN], StorePath>,
}

impl PathRefScanner {
    /// `PathRefScanSink::fromPaths`.
    pub fn from_paths<'a>(refs: impl IntoIterator<Item = &'a StorePath>) -> Self {
        let mut back = BTreeMap::new();
        for p in refs {
            if let Ok(h) = <[u8; REF_LEN]>::try_from(p.hash_part().as_bytes()) {
                back.insert(h, p.clone());
            }
        }
        Self {
            inner: RefScanner::new(back.keys().map(|k| &k[..])),
            back,
        }
    }

    /// `getResultPaths`: the paths whose hash part was found.
    pub fn result_paths(&self) -> BTreeSet<StorePath> {
        self.inner
            .found()
            .iter()
            .filter_map(|h| self.back.get(h).cloned())
            .collect()
    }
}

impl NarTap for PathRefScanner {
    fn tap(&mut self, data: &[u8]) {
        self.inner.feed(data);
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use super::*;
    use proptest::prelude::*;

    const H1: &str = "dc04vv14dak1c1r48qa0m23vr9jy8sm0";
    const H2: &str = "zc842j0rz61mjsp3h3wp5ly71ak6qgdn";

    fn found(s: &RefScanner) -> BTreeSet<String> {
        s.found()
            .iter()
            .map(|h| String::from_utf8(h.to_vec()).unwrap())
            .collect()
    }

    fn set(v: &[&str]) -> BTreeSet<String> {
        v.iter().map(|s| (*s).to_owned()).collect()
    }

    /// Upstream `TEST(references, scan)` (`nix:src/libstore-tests/references.cc`).
    #[test]
    fn upstream_scan() {
        let mut s = RefScanner::new([H1.as_bytes()]);
        s.feed(b"foobar");
        assert!(found(&s).is_empty());

        let mut s = RefScanner::new([H1.as_bytes()]);
        s.feed(format!("foobar{H1}xyzzy").as_bytes());
        assert_eq!(found(&s), set(&[H1]));

        let data = format!("foobar{H1}xyzzy{H2}");
        let b = data.as_bytes();
        let mut s = RefScanner::new([H1.as_bytes(), H2.as_bytes()]);
        s.feed(&b[..10]);
        s.feed(&b[10..15]);
        s.feed(&b[15..20]);
        s.feed(&b[20..]);
        assert_eq!(found(&s), set(&[H1, H2]));

        let mut s = RefScanner::new([H1.as_bytes(), H2.as_bytes()]);
        for c in b {
            s.feed(std::slice::from_ref(c));
        }
        assert_eq!(found(&s), set(&[H1, H2]));
    }

    #[test]
    fn path_scanner_maps_back() {
        let p1 = StorePath::from_base_name(&format!("{H1}-foo")).unwrap();
        let p2 = StorePath::from_base_name(&format!("{H2}-bar")).unwrap();
        let mut s = PathRefScanner::from_paths([&p1, &p2]);
        s.tap(format!("/nix/store/{H2}-bar/bin").as_bytes());
        assert_eq!(s.result_paths(), [p2].into_iter().collect());
    }

    /// The naive definition: every 32-byte window that is a candidate.
    fn naive(data: &[u8], hashes: &[Vec<u8>]) -> BTreeSet<Vec<u8>> {
        hashes
            .iter()
            .filter(|h| data.windows(REF_LEN).any(|w| w == &h[..]))
            .cloned()
            .collect()
    }

    fn nix32_byte() -> impl Strategy<Value = u8> {
        prop::sample::select(b"0123456789abcdfghijklmnpqrsvwxyz".to_vec())
    }

    proptest! {
        /// Hashes embedded at random offsets in random data (mostly nix32
        /// digits, so windows are hard to skip), fed in random fragments,
        /// are found exactly as by a naive search.
        #[test]
        fn chunked_matches_naive(
            hashes in prop::collection::vec(prop::collection::vec(nix32_byte(), REF_LEN), 1..5),
            filler in prop::collection::vec(prop_oneof![nix32_byte(), any::<u8>()], 0..400),
            inserts in prop::collection::vec((any::<prop::sample::Index>(), any::<prop::sample::Index>()), 0..6),
            cuts in prop::collection::vec(1usize..70, 0..40),
        ) {
            let mut data = filler.clone();
            for (pos, which) in &inserts {
                let at = pos.index(data.len() + 1);
                let h = &hashes[which.index(hashes.len())];
                data.splice(at..at, h.iter().copied());
            }
            let want = naive(&data, &hashes);
            let mut s = RefScanner::new(hashes.iter().map(|h| &h[..]));
            let mut rest = &data[..];
            let mut cuts = cuts.into_iter();
            while !rest.is_empty() {
                let n = cuts.next().unwrap_or(rest.len()).min(rest.len());
                s.feed(&rest[..n]);
                rest = &rest[n..];
            }
            let got: BTreeSet<Vec<u8>> = s.found().iter().map(|h| h.to_vec()).collect();
            prop_assert_eq!(got, want);
        }
    }
}
