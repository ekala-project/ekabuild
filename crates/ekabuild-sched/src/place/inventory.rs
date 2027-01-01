//! Path inventories (`docs/m5-design.md` §3.1; OR §3.2–3.3, §6 (a)): what
//! each remote holds, and which remote-only outputs exist (Decision 8's
//! `AvailableRemote`). M6c (`docs/m6-design.md` §5): the chunk samples an
//! ekabuildd peer pushes ([`ChunkSamples`]) and the missing-bytes
//! estimate built on them ([`estimate_missing`]).

use std::collections::{BTreeSet, HashMap, HashSet};
use std::sync::Arc;
use std::time::Duration;

use ekabuild_core::{DrvOutput, StorePath};
use parking_lot::RwLock;
use tokio::time::Instant;

use crate::executor::ExecutorId;

/// Size and references of a path, from home or a holder's path info.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PathMeta {
    pub nar_size: u64,
    pub references: BTreeSet<StorePath>,
    /// The path's sampled chunks at home (`K_p`, M6c), when known.
    pub samples: Option<Arc<[ChunkSample]>>,
}

/// A sampled chunk's BLAKE3 digest (`ekacas::Digest::is_sampled`).
pub type SampleKey = [u8; 32];

/// One sampled chunk and its stored (compressed) size.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ChunkSample {
    pub key: SampleKey,
    pub stored_len: u64,
}

/// The sample divisor `k` every party uses (`docs/m6-design.md` §5).
pub const SAMPLE_K: u64 = 64;

/// Below this many sampled chunks in a job's needed set the estimate's
/// error (∝ 1/√n) is too large; placement uses `ρ(e)` (§5).
pub const MIN_SAMPLES: usize = 32;

#[derive(Debug, Default)]
struct SampleState {
    /// Whether a full sample was received (and not invalidated since).
    ready: bool,
    present: HashMap<SampleKey, u64>,
    /// Sampled chunks of the paths the peer pushed (`+paths`).
    paths: HashMap<StorePath, Arc<[SampleKey]>>,
    /// Bumped by every change, for caches.
    generation: u64,
}

/// An ekabuildd peer's chunk sample (`InventoryWatch` with `samples`):
/// the sampled chunks its CAS holds, and the sampled chunks of the paths
/// it holds. A hint for placement like the path inventory.
#[derive(Debug, Default)]
pub struct ChunkSamples {
    state: RwLock<SampleState>,
}

impl ChunkSamples {
    pub fn new() -> Self {
        Self::default()
    }

    /// Whether a full sample has arrived: until then nothing is estimated.
    pub fn is_ready(&self) -> bool {
        self.state.read().ready
    }

    /// Sampled chunks the peer holds.
    pub fn len(&self) -> usize {
        self.state.read().present.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Changes whenever the sample does.
    pub fn generation(&self) -> u64 {
        self.state.read().generation
    }

    /// Apply a pushed entry: with `full`, `added` and `paths` replace
    /// everything; otherwise they are changes. `gone` are paths the peer no
    /// longer holds (its `−paths`).
    pub fn apply(
        &self,
        full: bool,
        added: impl IntoIterator<Item = ChunkSample>,
        removed: impl IntoIterator<Item = SampleKey>,
        paths: impl IntoIterator<Item = (StorePath, Vec<SampleKey>)>,
        gone: impl IntoIterator<Item = StorePath>,
    ) {
        let mut st = self.state.write();
        if full {
            st.present.clear();
            st.paths.clear();
            st.ready = true;
        }
        for c in added {
            st.present.insert(c.key, c.stored_len);
        }
        for k in removed {
            st.present.remove(&k);
        }
        for p in gone {
            st.paths.remove(&p);
        }
        for (p, ks) in paths {
            st.paths.insert(p, ks.into());
        }
        st.generation += 1;
    }

    /// Optimistically, after a staging: these chunks are there now.
    pub fn mark_present(&self, chunks: impl IntoIterator<Item = ChunkSample>) {
        let mut st = self.state.write();
        for c in chunks {
            st.present.insert(c.key, c.stored_len);
        }
        st.generation += 1;
    }

    /// A lost watch or a new epoch: nothing is estimated until the next
    /// full sample.
    pub fn invalidate(&self) {
        let mut st = self.state.write();
        st.ready = false;
        st.generation += 1;
    }

    pub fn contains(&self, key: &SampleKey) -> bool {
        self.state.read().present.contains_key(key)
    }

    /// The sampled chunks of `path` as the peer pushed them, with the
    /// peer's stored sizes (`K_p` for a path home does not hold).
    pub fn path_samples(&self, path: &StorePath) -> Option<Vec<ChunkSample>> {
        let st = self.state.read();
        let ks = st.paths.get(path)?;
        Some(
            ks.iter()
                .filter_map(|k| {
                    st.present.get(k).map(|&stored_len| ChunkSample {
                        key: *k,
                        stored_len,
                    })
                })
                .collect(),
        )
    }

    /// Run `f` with a membership test that holds the read lock once.
    pub fn with<R>(&self, f: impl FnOnce(&dyn Fn(&SampleKey) -> bool) -> R) -> R {
        let st = self.state.read();
        f(&|k| st.present.contains_key(k))
    }
}

/// A sample estimate of missing CAS bytes (`docs/m6-design.md` §5).
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct SampleEstimate {
    /// `k · Σ stored_size(c)` over the needed sampled chunks `c` the
    /// executor lacks.
    pub missing_bytes: f64,
    /// Distinct sampled chunks in the needed set (`n`; the relative error
    /// is about `1/√n`).
    pub needed: usize,
    /// Of those, the ones the executor lacks.
    pub missing: usize,
}

impl SampleEstimate {
    /// Whether the estimate has enough samples to be used ([`MIN_SAMPLES`]).
    pub fn usable(&self) -> bool {
        self.needed >= MIN_SAMPLES
    }
}

/// `est_missing_bytes(N, e) = k · Σ_{c ∈ N ∩ S, c ∉ sample(e)} stored(c)`
/// (OR §3.2): `needed` are the sampled chunks of the job's missing inputs
/// (`K_p` for each), counted once each however many paths share them;
/// `has` is the executor's sample. Unbiased for the stored bytes of the
/// missing chunks, because sampling is uniform in the digest.
pub fn estimate_missing<'a>(
    needed: impl IntoIterator<Item = &'a ChunkSample>,
    has: impl Fn(&SampleKey) -> bool,
    k: u64,
) -> SampleEstimate {
    let mut seen: HashSet<SampleKey> = HashSet::new();
    let mut e = SampleEstimate::default();
    for c in needed {
        if !seen.insert(c.key) {
            continue;
        }
        e.needed += 1;
        if !has(&c.key) {
            e.missing += 1;
            e.missing_bytes += c.stored_len as f64;
        }
    }
    e.missing_bytes *= k as f64;
    e
}

/// How an inventory entry was learnt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ObservedSource {
    /// `QueryValidPaths`.
    Probe,
    /// Optimistically, from a staging to the executor.
    Staged,
    /// Optimistically, from a build on the executor.
    Built,
    /// An ekabuildd remote's `InventorySince` delta.
    Delta,
}

#[derive(Debug, Clone, Copy)]
pub struct Observed {
    pub at: Instant,
    pub source: ObservedSource,
}

/// What an inventory says about one path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Presence {
    Present,
    Absent,
    /// Never seen, stale, or from before a lost connection or a new
    /// remote epoch: costed at a 50% prior.
    Unknown,
}

#[derive(Debug, Default)]
struct InvState {
    present: HashMap<[u8; 20], Observed>,
    absent: HashMap<[u8; 20], Instant>,
    /// Entries observed before this instant are unknown (invalidation
    /// without purging).
    valid_since: Option<Instant>,
    /// Paths the remote's `QueryMissing` said it would substitute, and
    /// when (`remote-query-missing-threshold`).
    substitutable: HashMap<[u8; 20], Instant>,
    /// When each path was last asked about with `QueryMissing`.
    missing_asked: HashMap<[u8; 20], Instant>,
    /// `downloadSize / narSize` of its last `QueryMissing` that would
    /// substitute something.
    download_ratio: Option<f64>,
}

/// One executor's inventory. Nothing here is trusted for correctness:
/// staging always re-queries.
#[derive(Debug, Default)]
pub struct PathInventory {
    state: RwLock<InvState>,
}

impl PathInventory {
    pub fn new() -> Self {
        Self::default()
    }

    /// Paths recorded as present (fresh or not), for the status.
    pub fn len(&self) -> usize {
        self.state.read().present.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// What is known about `path`, with entries older than `ttl` unknown.
    pub fn presence(&self, path: &StorePath, ttl: Duration, now: Instant) -> Presence {
        let st = self.state.read();
        let key = path.hash_bytes();
        let fresh = |at: Instant| {
            st.valid_since.is_none_or(|v| at >= v) && now.saturating_duration_since(at) <= ttl
        };
        match (st.present.get(&key), st.absent.get(&key)) {
            (Some(o), Some(a)) if *a > o.at => {
                if fresh(*a) {
                    Presence::Absent
                } else {
                    Presence::Unknown
                }
            }
            (Some(o), _) if fresh(o.at) => Presence::Present,
            (None, Some(a)) if fresh(*a) => Presence::Absent,
            _ => Presence::Unknown,
        }
    }

    /// Record paths as present.
    pub fn mark_present<'a>(
        &self,
        paths: impl IntoIterator<Item = &'a StorePath>,
        source: ObservedSource,
        now: Instant,
    ) {
        let mut st = self.state.write();
        for p in paths {
            let k = p.hash_bytes();
            st.absent.remove(&k);
            st.present.insert(k, Observed { at: now, source });
        }
    }

    /// Record paths as absent (a probe or a failed staging overwrites).
    pub fn mark_absent<'a>(&self, paths: impl IntoIterator<Item = &'a StorePath>, now: Instant) {
        let mut st = self.state.write();
        for p in paths {
            let k = p.hash_bytes();
            st.present.remove(&k);
            st.absent.insert(k, now);
        }
    }

    /// The result of a probe of `asked`: `valid` present, the rest absent.
    pub fn record_probe(&self, asked: &[StorePath], valid: &BTreeSet<StorePath>, now: Instant) {
        let (yes, no): (Vec<&StorePath>, Vec<&StorePath>) =
            asked.iter().partition(|p| valid.contains(*p));
        self.mark_present(yes, ObservedSource::Probe, now);
        self.mark_absent(no, now);
    }

    /// A lost connection or a new remote epoch: everything known so far
    /// becomes unknown, without purging it.
    pub fn invalidate(&self, now: Instant) {
        self.state.write().valid_since = Some(now);
    }

    /// The answer of a `QueryMissing` of `asked`: the remote would
    /// substitute `will` (`download` bytes to fetch for `nar` NAR bytes).
    pub fn record_missing(
        &self,
        asked: &[StorePath],
        will: &BTreeSet<StorePath>,
        download: u64,
        nar: u64,
        now: Instant,
    ) {
        let mut st = self.state.write();
        for p in asked {
            let k = p.hash_bytes();
            st.missing_asked.insert(k, now);
            if will.contains(p) {
                st.substitutable.insert(k, now);
            } else {
                st.substitutable.remove(&k);
            }
        }
        if nar > 0 && !will.is_empty() {
            st.download_ratio = Some((download as f64 / nar as f64).clamp(0.0, 1.0));
        }
    }

    /// Whether the remote's last `QueryMissing` (within `ttl`, after the
    /// last invalidation) said it would substitute `path`.
    pub fn substitutable(&self, path: &StorePath, ttl: Duration, now: Instant) -> bool {
        let st = self.state.read();
        st.substitutable.get(&path.hash_bytes()).is_some_and(|at| {
            st.valid_since.is_none_or(|v| *at >= v) && now.saturating_duration_since(*at) <= ttl
        })
    }

    /// Paths of `paths` not asked about with `QueryMissing` within `ttl`.
    pub fn missing_to_ask<'a>(
        &self,
        paths: impl IntoIterator<Item = &'a StorePath>,
        ttl: Duration,
        now: Instant,
    ) -> Vec<StorePath> {
        let st = self.state.read();
        paths
            .into_iter()
            .filter(|p| {
                st.missing_asked.get(&p.hash_bytes()).is_none_or(|at| {
                    st.valid_since.is_some_and(|v| *at < v)
                        || now.saturating_duration_since(*at) > ttl
                })
            })
            .cloned()
            .collect()
    }

    /// Download bytes per NAR byte of what the remote substitutes (from
    /// its last `QueryMissing`; 1 before any).
    pub fn download_ratio(&self) -> f64 {
        self.state.read().download_ratio.unwrap_or(1.0)
    }

    /// Paths of `paths` that are unknown or stale and should be probed.
    pub fn to_probe<'a>(
        &self,
        paths: impl IntoIterator<Item = &'a StorePath>,
        ttl: Duration,
        now: Instant,
    ) -> Vec<StorePath> {
        paths
            .into_iter()
            .filter(|p| self.presence(p, ttl, now) == Presence::Unknown)
            .cloned()
            .collect()
    }
}

/// A remote-only output (`AvailableRemote`): valid on its holders, not
/// at home.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Held {
    pub holders: Vec<ExecutorId>,
    pub meta: PathMeta,
    /// The derivation output that produced it, to rebuild it when every
    /// holder is gone (the `Rebuild` transition).
    pub producer: Option<DrvOutput>,
}

/// Every remote-only output the scheduler knows of (§3.1's `holders`).
/// Holders are not GC roots at home.
#[derive(Debug, Default)]
pub struct Holders {
    paths: RwLock<HashMap<StorePath, Held>>,
}

impl Holders {
    pub fn is_empty(&self) -> bool {
        self.paths.read().is_empty()
    }

    /// `path` was built (or found) on `exec`.
    pub fn add(
        &self,
        path: &StorePath,
        exec: &ExecutorId,
        meta: PathMeta,
        producer: Option<DrvOutput>,
    ) {
        let mut m = self.paths.write();
        let e = m.entry(path.clone()).or_insert_with(|| Held {
            holders: Vec::new(),
            meta: meta.clone(),
            producer: producer.clone(),
        });
        if !e.holders.contains(exec) {
            e.holders.push(exec.clone());
        }
        e.meta = meta;
        if producer.is_some() {
            e.producer = producer;
        }
    }

    pub fn get(&self, path: &StorePath) -> Option<Held> {
        self.paths.read().get(path).cloned()
    }

    /// Whether some holder has `path`.
    pub fn holds(&self, path: &StorePath) -> bool {
        self.paths
            .read()
            .get(path)
            .is_some_and(|h| !h.holders.is_empty())
    }

    /// The paths `exec` is the only holder of, sorted: lost if it leaves
    /// (a draining dial-in builder copies them home first, concern 462).
    pub fn sole(&self, exec: &ExecutorId) -> Vec<StorePath> {
        let mut out: Vec<StorePath> = self
            .paths
            .read()
            .iter()
            .filter(|(_, h)| h.holders.len() == 1 && h.holders[0] == *exec)
            .map(|(p, _)| p.clone())
            .collect();
        out.sort();
        out
    }

    /// `exec` no longer has `path` (a failed fetch, a GC race).
    pub fn drop_holder(&self, path: &StorePath, exec: &ExecutorId) {
        let mut m = self.paths.write();
        if let Some(h) = m.get_mut(path) {
            h.holders.retain(|e| e != exec);
        }
    }

    /// Forget `path` (it is home now, or lost everywhere).
    pub fn forget(&self, path: &StorePath) -> Option<Held> {
        self.paths.write().remove(path)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    /// SplitMix64, for uniform pseudo-random digests.
    fn mix(x: u64) -> u64 {
        let mut z = x.wrapping_add(0x9e37_79b9_7f4a_7c15);
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    /// A generated store: chunk `i` of universe `seed` has a uniform
    /// digest and a stored size of 1–64 KiB (FastCDC-like bounds).
    fn chunk(seed: u64, i: u64) -> (SampleKey, u64) {
        let mut k = [0u8; 32];
        for (j, part) in k.chunks_mut(8).enumerate() {
            part.copy_from_slice(&mix(seed ^ mix(i * 4 + j as u64)).to_le_bytes());
        }
        let size = 1024 + mix(seed.wrapping_add(i).wrapping_mul(31)) % (63 * 1024);
        (k, size)
    }

    /// The sample rule (`ekacas::Digest::is_sampled`, k = 64).
    fn sampled(k: &SampleKey) -> bool {
        let mut b = [0u8; 8];
        b.copy_from_slice(&k[..8]);
        u64::from_le_bytes(b) <= u64::MAX / SAMPLE_K
    }

    /// One trial: `n` needed chunks, each held by the executor with
    /// probability `held`. Returns (estimate, exact missing bytes).
    fn trial(seed: u64, n: u64, held: f64) -> (SampleEstimate, f64) {
        let mut exact = 0.0;
        let mut needed = Vec::new();
        let mut has: HashSet<SampleKey> = HashSet::new();
        for i in 0..n {
            let (key, stored_len) = chunk(seed, i);
            let holds = (mix(seed ^ 0x5555 ^ i) as f64 / u64::MAX as f64) < held;
            if holds {
                has.insert(key);
            } else {
                exact += stored_len as f64;
            }
            if sampled(&key) {
                needed.push(ChunkSample { key, stored_len });
            }
        }
        // Duplicates (shared chunks of several paths) count once.
        let dup = needed.first().copied();
        needed.extend(dup);
        (
            estimate_missing(&needed, |k| has.contains(k), SAMPLE_K),
            exact,
        )
    }

    #[test]
    fn estimate_is_unbiased() {
        // Mean relative error over many generated stores: no bias beyond
        // the noise of the mean (σ ≈ 7%/√300 ≈ 0.4%).
        let trials = 300;
        let mut sum = 0.0;
        for seed in 0..trials {
            let (e, exact) = trial(seed, 20_000, 0.6);
            assert!(e.usable());
            sum += (e.missing_bytes - exact) / exact;
        }
        let bias = sum / trials as f64;
        assert!(bias.abs() < 0.02, "bias {bias}");
    }

    proptest! {
        /// The estimate is within 6σ of the exact missing bytes, where
        /// σ ≈ √((1 + cv²) / m) relative for m sampled missing chunks
        /// (cv ≤ 0.6 for sizes uniform in 1–64 KiB); it falls back below
        /// [`MIN_SAMPLES`].
        #[test]
        fn estimate_error_is_bounded(seed in any::<u64>(), n in 100u64..40_000, held in 0.0f64..0.95) {
            let (e, exact) = trial(seed, n, held);
            prop_assert_eq!(e.usable(), e.needed >= MIN_SAMPLES);
            let m = (n as f64 * (1.0 - held) / SAMPLE_K as f64).max(1.0);
            if e.usable() && m >= 16.0 {
                let sigma = (1.36 / m).sqrt();
                let rel = (e.missing_bytes - exact).abs() / exact;
                prop_assert!(rel < 6.0 * sigma, "rel {} sigma {} m {}", rel, sigma, m);
            }
            if exact == 0.0 {
                prop_assert_eq!(e.missing_bytes, 0.0);
            }
        }
    }

    #[test]
    fn samples_apply_and_invalidate() {
        let s = ChunkSamples::new();
        assert!(!s.is_ready());
        let c = |i: u8, n: u64| ChunkSample {
            key: [i; 32],
            stored_len: n,
        };
        let p = |n: &str| StorePath::from_base_name(&format!("{}-{n}", "1".repeat(32))).unwrap();
        s.apply(
            true,
            [c(1, 10), c(2, 20)],
            [],
            [(p("a"), vec![[1; 32], [9; 32]])],
            [],
        );
        assert!(s.is_ready() && s.len() == 2 && s.contains(&[2; 32]));
        // Per-path samples carry the peer's sizes; unknown keys drop.
        assert_eq!(s.path_samples(&p("a")), Some(vec![c(1, 10)]));
        s.apply(false, [c(3, 30)], [[1; 32]], [], [p("a")]);
        assert!(!s.contains(&[1; 32]) && s.contains(&[3; 32]));
        assert_eq!(s.path_samples(&p("a")), None);
        let g = s.generation();
        s.mark_present([c(4, 1)]);
        assert!(s.contains(&[4; 32]) && s.generation() > g);
        s.invalidate();
        assert!(!s.is_ready());
        s.apply(true, [c(5, 5)], [], [], []);
        assert!(s.is_ready() && s.len() == 1);
    }

    fn p(n: &str) -> StorePath {
        StorePath::from_base_name(&format!("{}-{n}", "0".repeat(32))).unwrap()
    }

    #[test]
    fn presence_ttl_and_invalidation() {
        let inv = PathInventory::new();
        let t0 = Instant::now();
        let a = p("a");
        let ttl = Duration::from_secs(600);
        assert_eq!(inv.presence(&a, ttl, t0), Presence::Unknown);
        inv.mark_present([&a], ObservedSource::Probe, t0);
        assert_eq!(inv.presence(&a, ttl, t0), Presence::Present);
        assert_eq!(
            inv.presence(&a, ttl, t0 + Duration::from_secs(601)),
            Presence::Unknown
        );
        inv.mark_absent([&a], t0 + Duration::from_secs(1));
        assert_eq!(
            inv.presence(&a, ttl, t0 + Duration::from_secs(2)),
            Presence::Absent
        );
        inv.mark_present([&a], ObservedSource::Staged, t0 + Duration::from_secs(3));
        inv.invalidate(t0 + Duration::from_secs(4));
        assert_eq!(
            inv.presence(&a, ttl, t0 + Duration::from_secs(5)),
            Presence::Unknown
        );
    }
}
