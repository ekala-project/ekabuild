//! Hash rewriting and self-reference masking (upstream `RewritingSink` and
//! `MaskedHashSink`, `nix:src/libstore/references.cc:58-130`, with
//! `rewriteStrings` from `nix:src/libutil/util.cc:122-136`).

use std::collections::{BTreeMap, BTreeSet};
use std::io::{self, Read};

use ekabuild_core::hash::{Hash, HashAlgo};
use ekabuild_nar::{AnyHasher, NarTap};

/// `rewriteStrings` with match recording: each rewrite, in map order, over
/// the whole buffer, resuming the search at the replacement (`from` and
/// `to` have the same length here). Match offsets are recorded shifted by
/// `shift`.
fn rewrite_in_place(
    s: &mut [u8],
    rewrites: &BTreeMap<Vec<u8>, Vec<u8>>,
    matches: &mut BTreeSet<u64>,
    shift: u64,
) {
    for (from, to) in rewrites {
        if from == to || from.is_empty() {
            continue;
        }
        let mut j = 0;
        while let Some(off) = memchr::memmem::find(&s[j..], from) {
            let at = j + off;
            matches.insert(at as u64 + shift);
            s[at..at + from.len()].copy_from_slice(to);
            // Same length and `to != from`, so `to` does not match at `at`.
            j = at;
        }
    }
}

/// Upstream `RewritingSink`: replaces strings in a stream, including
/// occurrences split across writes, and records where they were. Output is
/// pushed to `next`.
#[derive(Debug)]
pub struct RewritingSink<T> {
    rewrites: BTreeMap<Vec<u8>, Vec<u8>>,
    max: usize,
    prev: Vec<u8>,
    /// Bytes passed on so far (`pos`).
    pos: u64,
    /// Stream offsets of the matches (`matches`).
    matches: BTreeSet<u64>,
    next: T,
}

impl<T: NarTap> RewritingSink<T> {
    /// Rewrites `from → to` pairs. Every `to` must be as long as its
    /// `from` (upstream asserts this).
    pub fn new(rewrites: BTreeMap<Vec<u8>, Vec<u8>>, next: T) -> Self {
        assert!(
            rewrites.iter().all(|(f, t)| f.len() == t.len()),
            "rewrites must preserve length"
        );
        let max = rewrites.keys().map(Vec::len).max().unwrap_or(0);
        Self {
            rewrites,
            max,
            prev: Vec::new(),
            pos: 0,
            matches: BTreeSet::new(),
            next,
        }
    }

    /// `operator()`.
    pub fn feed(&mut self, data: &[u8]) {
        let mut s = std::mem::take(&mut self.prev);
        s.extend_from_slice(data);
        rewrite_in_place(&mut s, &self.rewrites, &mut self.matches, self.pos);
        let keep = if s.len() < self.max {
            s.len()
        } else if self.max == 0 {
            0
        } else {
            self.max - 1
        };
        let consumed = s.len() - keep;
        self.prev = s[consumed..].to_vec();
        self.pos += consumed as u64;
        if consumed > 0 {
            self.next.tap(&s[..consumed]);
        }
    }

    /// `flush`: passes on the held-back tail.
    pub fn flush(&mut self) {
        if self.prev.is_empty() {
            return;
        }
        self.pos += self.prev.len() as u64;
        let prev = std::mem::take(&mut self.prev);
        self.next.tap(&prev);
    }

    pub fn matches(&self) -> &BTreeSet<u64> {
        &self.matches
    }

    /// Bytes passed on so far.
    pub fn pos(&self) -> u64 {
        self.pos
    }

    pub fn into_next(self) -> T {
        self.next
    }
}

impl<T: NarTap> NarTap for RewritingSink<T> {
    fn tap(&mut self, data: &[u8]) {
        self.feed(data);
    }
}

/// Upstream `MaskedHashSink`: the hash of a stream with every occurrence of
/// `modulus` (the scratch path's hash part) zeroed, followed by `|<pos>`
/// for each occurrence's offset, so that content with self-references and
/// the same content with them already zeroed do not collide.
#[derive(Debug)]
pub struct MaskedHashSink {
    inner: RewritingSink<AnyHasher>,
}

impl MaskedHashSink {
    pub fn new(algo: HashAlgo, modulus: &[u8]) -> Self {
        let mut rw = BTreeMap::new();
        rw.insert(modulus.to_vec(), vec![0u8; modulus.len()]);
        Self {
            inner: RewritingSink::new(rw, AnyHasher::new(algo)),
        }
    }

    /// `finish`: the hash and the number of bytes digested (before the
    /// position suffixes).
    pub fn finish(mut self) -> (Hash, u64) {
        self.inner.flush();
        let matches: Vec<u64> = self.inner.matches().iter().copied().collect();
        let size = self.inner.pos();
        let mut h = self.inner.into_next();
        for pos in matches {
            h.update(format!("|{pos}").as_bytes());
        }
        (h.finish(), size)
    }
}

impl NarTap for MaskedHashSink {
    fn tap(&mut self, data: &[u8]) {
        self.inner.feed(data);
    }
}

/// A [`Read`] adapter applying a [`RewritingSink`] to a stream.
#[derive(Debug)]
pub struct RewritingReader<R> {
    inner: R,
    sink: RewritingSink<Vec<u8>>,
    out_pos: usize,
    eof: bool,
    buf: Vec<u8>,
}

impl<R: Read> RewritingReader<R> {
    pub fn new(inner: R, rewrites: BTreeMap<Vec<u8>, Vec<u8>>) -> Self {
        Self {
            inner,
            sink: RewritingSink::new(rewrites, Vec::new()),
            out_pos: 0,
            eof: false,
            buf: vec![0u8; 256 * 1024],
        }
    }
}

impl<R: Read> Read for RewritingReader<R> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        loop {
            let pending = &self.sink.next[self.out_pos..];
            if !pending.is_empty() {
                let n = out.len().min(pending.len());
                out[..n].copy_from_slice(&pending[..n]);
                self.out_pos += n;
                if self.out_pos == self.sink.next.len() {
                    self.sink.next.clear();
                    self.out_pos = 0;
                }
                return Ok(n);
            }
            if self.eof {
                return Ok(0);
            }
            let n = self.inner.read(&mut self.buf)?;
            if n == 0 {
                self.eof = true;
                self.sink.flush();
            } else {
                self.sink.feed(&self.buf[..n]);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use super::*;
    use proptest::prelude::*;

    fn map(v: &[(&str, &str)]) -> BTreeMap<Vec<u8>, Vec<u8>> {
        v.iter()
            .map(|(a, b)| (a.as_bytes().to_vec(), b.as_bytes().to_vec()))
            .collect()
    }

    fn rewrite_all(
        input: &[u8],
        rw: BTreeMap<Vec<u8>, Vec<u8>>,
        cuts: &[usize],
    ) -> (Vec<u8>, BTreeSet<u64>) {
        let mut s = RewritingSink::new(rw, Vec::new());
        let mut rest = input;
        let mut cuts = cuts.iter();
        while !rest.is_empty() {
            let n = cuts
                .next()
                .copied()
                .unwrap_or(rest.len())
                .clamp(1, rest.len());
            s.feed(&rest[..n]);
            rest = &rest[n..];
        }
        s.flush();
        let m = s.matches().clone();
        (s.into_next(), m)
    }

    /// Upstream `RewriteTest` (`nix:src/libstore-tests/references.cc`).
    #[test]
    fn upstream_rewrite_params() {
        for (orig, fin, rw) in [
            ("foooo", "baroo", map(&[("foo", "bar"), ("bar", "baz")])),
            ("foooo", "bazoo", map(&[("fou", "bar"), ("foo", "baz")])),
            ("foooo", "foooo", map(&[])),
        ] {
            assert_eq!(rewrite_all(orig.as_bytes(), rw, &[]).0, fin.as_bytes());
        }
    }

    /// Upstream `rewritingSinkChunking`, with our own random keys: chunked
    /// and whole input give the same output and match offsets.
    #[test]
    fn chunking_matches_whole() {
        let keys = ["abcdefghij", "klmnopqrstuvwxyz", "qwertyuiopasdf"];
        let rw: BTreeMap<Vec<u8>, Vec<u8>> = keys
            .iter()
            .map(|k| (k.as_bytes().to_vec(), k.to_uppercase().into_bytes()))
            .collect();
        let mut input = Vec::new();
        let mut expected = Vec::new();
        let mut matches = BTreeSet::new();
        let mut x: u64 = 42;
        while input.len() < 200_000 {
            x = x.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
            if x >> 61 == 0 {
                let k = keys[(x as usize >> 8) % keys.len()];
                matches.insert(input.len() as u64);
                input.extend_from_slice(k.as_bytes());
                expected.extend_from_slice(k.to_uppercase().as_bytes());
            }
            let d = b'0' + (x >> 40) as u8 % 10;
            input.push(d);
            expected.push(d);
        }
        let cuts: Vec<usize> = (0..input.len()).map(|i| 1 + (i * 7919) % 128).collect();
        let (whole, m1) = rewrite_all(&input, rw.clone(), &[]);
        let (chunked, m2) = rewrite_all(&input, rw, &cuts);
        assert_eq!(whole, expected);
        assert_eq!(chunked, expected);
        assert_eq!(m1, matches);
        assert_eq!(m2, matches);
    }

    #[test]
    fn masked_hash_known_answer() {
        // No occurrence: the plain hash.
        let mut s = MaskedHashSink::new(HashAlgo::Sha256, b"abc");
        s.tap(b"hello world");
        let (h, n) = s.finish();
        assert_eq!(h, Hash::compute(HashAlgo::Sha256, b"hello world"));
        assert_eq!(n, 11);
        // Occurrences at 2 and 9, split across writes.
        let mut s = MaskedHashSink::new(HashAlgo::Sha256, b"abc");
        s.tap(b"xxab");
        s.tap(b"cyyyya");
        s.tap(b"bc");
        let (h, n) = s.finish();
        assert_eq!(
            h,
            Hash::compute(HashAlgo::Sha256, b"xx\0\0\0yyyy\0\0\0|2|9")
        );
        assert_eq!(n, 12);
    }

    proptest! {
        #[test]
        fn reader_equals_sink(
            data in prop::collection::vec(prop::sample::select(b"abcx".to_vec()), 0..2000),
        ) {
            let rw = map(&[("abc", "XYZ"), ("ca", "QQ")]);
            let (want, _) = rewrite_all(&data, rw.clone(), &[]);
            let mut r = RewritingReader::new(&data[..], rw);
            let mut got = Vec::new();
            r.read_to_end(&mut got).unwrap();
            prop_assert_eq!(got, want);
        }
    }
}
