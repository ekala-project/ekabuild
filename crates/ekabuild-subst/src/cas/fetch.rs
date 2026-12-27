//! The daemon-wide object fetcher (`docs/m4-design.md` §5.2 step 3).
//!
//! - Requests are keyed by `(kind, digest)`: an object already being
//!   fetched for another path (or another session) is waited for, never
//!   fetched twice. A key stays "in flight" until its record has been
//!   **ingested**, and a new fetch first re-checks the local CAS, so a
//!   record that arrived meanwhile is not fetched again.
//! - Needed records are grouped per (source, pack), sorted by offset and
//!   coalesced into runs ([`super::ranges`]); one `Range` GET per run.
//! - At most `cas-fetch-connections` runs are in flight daemon-wide, and
//!   `per_host_connections` per host. (`max-substitution-jobs` bounds the
//!   *paths* in download; see [`super::plan`].)
//! - Every record is verified ([`super::ranges::verify_record`]) before it
//!   is ingested. Verification (decompression and BLAKE3) and ingestion of
//!   each run happen on a blocking thread, at most one run per CPU at
//!   once, so the runs of a closure are verified in parallel rather than
//!   on the task that awaits them (M7 WP11). A source whose records fail verification
//!   `demote_after` times is demoted for `demote_for`; a source that
//!   answers a large pack with a full `200` is marked non-ranging. Both
//!   then only serve NARs.
//! - A key whose fetch fails is retried from its next candidate source
//!   (level A paths may list several).

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::Instant;

use ekacas::Location;
use futures::future::join_all;
use parking_lot::Mutex;
use tokio::sync::{Semaphore, oneshot};
use tracing::{debug, warn};

use super::CasConfig;
use super::ranges::{self, Item};
use crate::cache::BinaryCache;
use crate::error::SubstError;
use crate::sink::{CasSession, ObjectKey, VerifiedRecord};
use crate::transfer::RangeBody;

/// Why an object could not be fetched.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum FetchError {
    /// The pack is gone (404): the manifest is stale.
    #[error("pack '{pack}' is missing from '{cache}'")]
    Gone { cache: String, pack: String },
    /// The source ignored `Range` for a pack larger than accepted.
    #[error("'{0}' does not support range requests")]
    NonRanging(String),
    /// The record failed verification.
    #[error("bad record for {key} from '{cache}': {reason}")]
    Corrupt {
        cache: String,
        key: String,
        reason: String,
    },
    #[error("{0}")]
    Transfer(String),
    /// No usable source has the object.
    #[error("no usable source for {0}")]
    NoSource(String),
    #[error("store: {0}")]
    Sink(String),
    #[error("object fetch was cancelled")]
    Cancelled,
}

/// One place an object can be fetched from.
#[derive(Debug, Clone)]
pub struct Candidate {
    pub source: Arc<BinaryCache>,
    pub loc: Location,
}

/// One object to fetch.
#[derive(Debug, Clone)]
pub struct Want {
    pub key: ObjectKey,
    /// The object's length, when the authenticated tree (or a blob index)
    /// says it.
    pub raw_len: Option<u32>,
    /// Where to fetch it, in order of preference.
    pub candidates: Vec<Candidate>,
}

/// Counters, for tests and metrics.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CasStats {
    /// Range requests made.
    pub ranges: u64,
    /// Bytes requested by them.
    pub bytes: u64,
    /// Records verified and ingested.
    pub records: u64,
    /// Most range requests in flight at once.
    pub max_in_flight: u64,
}

#[derive(Debug, Default)]
struct SourceState {
    failures: u32,
    demoted_at: Option<Instant>,
    non_ranging: bool,
}

type Waiter = oneshot::Sender<Result<(), FetchError>>;

/// The wants of one pack of one source, with each want's candidate index.
type Group = (Arc<BinaryCache>, Vec<(Want, usize)>);

struct Inner {
    max_gap: u64,
    max_run: u64,
    max_unranged: u64,
    demote_after: u32,
    demote_for: std::time::Duration,
    per_host: usize,
    global: Arc<Semaphore>,
    /// Runs being verified and ingested at once (one per CPU).
    cpu: Arc<Semaphore>,
    hosts: Mutex<HashMap<String, Arc<Semaphore>>>,
    inflight: Mutex<HashMap<ObjectKey, Vec<Waiter>>>,
    sources: Mutex<HashMap<Arc<str>, SourceState>>,
    ranges: AtomicU64,
    bytes: AtomicU64,
    records: AtomicU64,
    in_flight: AtomicUsize,
    max_in_flight: AtomicUsize,
}

/// The daemon-wide fetcher. Cheap to clone.
#[derive(Clone)]
pub struct CasFetcher {
    inner: Arc<Inner>,
}

impl fmt::Debug for CasFetcher {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CasFetcher")
            .field("stats", &self.stats())
            .finish_non_exhaustive()
    }
}

impl CasFetcher {
    pub fn new(config: &CasConfig) -> Self {
        Self {
            inner: Arc::new(Inner {
                max_gap: config.max_gap,
                max_run: config.max_run.max(1),
                max_unranged: config.max_unranged_pack,
                demote_after: config.demote_after.max(1),
                demote_for: config.demote_for,
                per_host: config.per_host_connections.max(1),
                global: Arc::new(Semaphore::new(config.fetch_connections.max(1))),
                cpu: Arc::new(Semaphore::new(
                    std::thread::available_parallelism().map_or(4, |n| n.get()),
                )),
                hosts: Mutex::new(HashMap::new()),
                inflight: Mutex::new(HashMap::new()),
                sources: Mutex::new(HashMap::new()),
                ranges: AtomicU64::new(0),
                bytes: AtomicU64::new(0),
                records: AtomicU64::new(0),
                in_flight: AtomicUsize::new(0),
                max_in_flight: AtomicUsize::new(0),
            }),
        }
    }

    pub fn stats(&self) -> CasStats {
        let i = &self.inner;
        CasStats {
            ranges: i.ranges.load(Ordering::Relaxed),
            bytes: i.bytes.load(Ordering::Relaxed),
            records: i.records.load(Ordering::Relaxed),
            max_in_flight: i.max_in_flight.load(Ordering::Relaxed) as u64,
        }
    }

    /// Whether the source `uri` may serve objects (not demoted, not
    /// non-ranging).
    pub fn source_usable(&self, uri: &str) -> bool {
        self.inner.source_usable(uri)
    }

    /// Fetch `wants` and ingest them into `session`. Returns one result per
    /// distinct key. Keys already in flight are waited for.
    pub async fn fetch(
        &self,
        session: Arc<dyn CasSession>,
        wants: Vec<Want>,
    ) -> HashMap<ObjectKey, Result<(), FetchError>> {
        let mut receivers = Vec::new();
        let mut mine = Vec::new();
        {
            let mut inflight = self.inner.inflight.lock();
            let mut seen = HashSet::new();
            for w in wants {
                if !seen.insert(w.key) {
                    continue;
                }
                let (tx, rx) = oneshot::channel();
                receivers.push((w.key, rx));
                match inflight.get_mut(&w.key) {
                    Some(waiters) => waiters.push(tx),
                    None => {
                        inflight.insert(w.key, vec![tx]);
                        mine.push(w);
                    }
                }
            }
        }
        if !mine.is_empty() {
            let inner = self.inner.clone();
            let guard = Resolver {
                inner: inner.clone(),
                keys: mine.iter().map(|w| w.key).collect(),
            };
            tokio::spawn(async move { inner.work(session, mine, guard).await });
        }
        let mut out = HashMap::new();
        for (k, rx) in receivers {
            out.insert(k, rx.await.unwrap_or(Err(FetchError::Cancelled)));
        }
        out
    }
}

/// Resolves keys a worker owns; on drop (a panic or cancellation), every
/// key not yet resolved fails, so no waiter hangs.
struct Resolver {
    inner: Arc<Inner>,
    keys: HashSet<ObjectKey>,
}

impl Resolver {
    fn resolve(&mut self, key: ObjectKey, r: Result<(), FetchError>) {
        if self.keys.remove(&key) {
            self.inner.resolve(key, r);
        }
    }
}

impl Drop for Resolver {
    fn drop(&mut self) {
        for k in std::mem::take(&mut self.keys) {
            self.inner.resolve(k, Err(FetchError::Cancelled));
        }
    }
}

/// Decrements the in-flight counter on drop.
struct InFlight<'a>(&'a AtomicUsize);

impl Drop for InFlight<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

impl Inner {
    fn resolve(&self, key: ObjectKey, r: Result<(), FetchError>) {
        let waiters = self.inflight.lock().remove(&key).unwrap_or_default();
        for w in waiters {
            let _ = w.send(r.clone());
        }
    }

    fn source_usable(&self, uri: &str) -> bool {
        let mut sources = self.sources.lock();
        let Some(s) = sources.get_mut(uri) else {
            return true;
        };
        if s.non_ranging {
            return false;
        }
        match s.demoted_at {
            Some(at) if at.elapsed() < self.demote_for => false,
            Some(_) => {
                s.demoted_at = None;
                s.failures = 0;
                true
            }
            None => true,
        }
    }

    fn source_failed(&self, source: &BinaryCache) {
        let mut sources = self.sources.lock();
        let s = sources.entry(source.uri_arc().clone()).or_default();
        s.failures += 1;
        if s.failures >= self.demote_after && s.demoted_at.is_none() {
            warn!(
                "demoting CAS source '{}' after {} bad objects",
                source.uri(),
                s.failures
            );
            s.demoted_at = Some(Instant::now());
        }
    }

    fn mark_non_ranging(&self, source: &BinaryCache) {
        warn!(
            "'{}' ignores range requests for large packs; using its NARs",
            source.uri()
        );
        self.sources
            .lock()
            .entry(source.uri_arc().clone())
            .or_default()
            .non_ranging = true;
    }

    fn host_slots(&self, source: &BinaryCache) -> Arc<Semaphore> {
        self.hosts
            .lock()
            .entry(source.host_key())
            .or_insert_with(|| Arc::new(Semaphore::new(self.per_host)))
            .clone()
    }

    async fn work(self: Arc<Self>, session: Arc<dyn CasSession>, mine: Vec<Want>, mut r: Resolver) {
        // Re-check the CAS: a fetch that completed after the caller's diff
        // has ingested its records before leaving the in-flight map.
        let keys: Vec<ObjectKey> = mine.iter().map(|w| w.key).collect();
        let s = session.clone();
        let present = tokio::task::spawn_blocking(move || s.contains(&keys))
            .await
            .ok()
            .and_then(Result::ok);
        let mut pending: Vec<(Want, usize)> = Vec::new();
        for (i, w) in mine.into_iter().enumerate() {
            if present.as_ref().is_some_and(|p| p.get(i) == Some(&true)) {
                r.resolve(w.key, Ok(()));
            } else {
                pending.push((w, 0));
            }
        }
        let mut last_err: HashMap<ObjectKey, FetchError> = HashMap::new();
        while !pending.is_empty() {
            // Pick each want's next usable candidate; group by pack.
            let mut groups: HashMap<(Arc<str>, Arc<str>), Group> = HashMap::new();
            for (w, mut ci) in pending.drain(..) {
                while ci < w.candidates.len() && !self.source_usable(w.candidates[ci].source.uri())
                {
                    ci += 1;
                }
                let Some(c) = w.candidates.get(ci) else {
                    let e = last_err.remove(&w.key).unwrap_or_else(|| {
                        FetchError::NoSource(format!("{} {}", w.key.0, w.key.1))
                    });
                    r.resolve(w.key, Err(e));
                    continue;
                };
                let g = (c.source.uri_arc().clone(), c.loc.pack.clone());
                let source = c.source.clone();
                groups
                    .entry(g)
                    .or_insert_with(|| (source, Vec::new()))
                    .1
                    .push((w, ci));
            }
            let mut runs = Vec::new();
            for ((_, pack), (source, wants)) in groups {
                let items = wants
                    .iter()
                    .enumerate()
                    .map(|(idx, (w, ci))| {
                        let loc = &w.candidates[*ci].loc;
                        Item {
                            offset: loc.offset,
                            len: u64::from(loc.record_len),
                            idx,
                        }
                    })
                    .collect();
                let wants = Arc::new(wants);
                for run in ranges::coalesce(items, self.max_gap, self.max_run) {
                    runs.push(self.clone().run(
                        session.clone(),
                        source.clone(),
                        pack.clone(),
                        wants.clone(),
                        run,
                    ));
                }
            }
            for results in join_all(runs).await {
                for ((w, ci), res) in results {
                    match res {
                        Ok(()) => r.resolve(w.key, Ok(())),
                        Err(e @ (FetchError::Sink(_) | FetchError::Cancelled)) => {
                            r.resolve(w.key, Err(e))
                        }
                        Err(e) => {
                            debug!("{e}");
                            last_err.insert(w.key, e);
                            pending.push((w, ci + 1));
                        }
                    }
                }
            }
        }
    }

    /// Fetch one run and verify and ingest its records. Returns a result
    /// per want of the run.
    async fn run(
        self: Arc<Self>,
        session: Arc<dyn CasSession>,
        source: Arc<BinaryCache>,
        pack: Arc<str>,
        wants: Arc<Vec<(Want, usize)>>,
        run: ranges::Run,
    ) -> Vec<((Want, usize), Result<(), FetchError>)> {
        let all = |e: FetchError| {
            run.items
                .iter()
                .map(|i| (wants[i.idx].clone(), Err(e.clone())))
                .collect::<Vec<_>>()
        };
        let body = {
            let host = self.host_slots(&source);
            let (Ok(_g), Ok(_h)) = (
                self.global.clone().acquire_owned().await,
                host.acquire_owned().await,
            ) else {
                return all(FetchError::Cancelled);
            };
            let n = self.in_flight.fetch_add(1, Ordering::Relaxed) + 1;
            let _in_flight = InFlight(&self.in_flight);
            self.max_in_flight.fetch_max(n, Ordering::Relaxed);
            self.ranges.fetch_add(1, Ordering::Relaxed);
            self.bytes.fetch_add(run.len(), Ordering::Relaxed);
            source
                .get_range(&pack, run.start, run.len(), self.max_unranged)
                .await
        };
        let body = match body {
            Ok(RangeBody::Partial(b)) => b,
            Ok(RangeBody::Full(b)) => {
                if (b.len() as u64) < run.end {
                    return all(FetchError::Transfer(format!(
                        "pack '{pack}' in '{}' is shorter than its manifest says",
                        source.uri()
                    )));
                }
                b.slice(run.start as usize..run.end as usize)
            }
            Ok(RangeBody::Unranged) => {
                self.mark_non_ranging(&source);
                return all(FetchError::NonRanging(source.uri().to_owned()));
            }
            Err(SubstError::Gone { file, cache }) => {
                return all(FetchError::Gone { cache, pack: file });
            }
            Err(e) => return all(FetchError::Transfer(e.to_string())),
        };
        // Verify and ingest off the async workers, bounded by the CPUs.
        let Ok(_cpu) = self.cpu.clone().acquire_owned().await else {
            return all(FetchError::Cancelled);
        };
        let checks: Vec<(usize, ObjectKey, Option<u32>, bytes::Bytes)> = run
            .items
            .iter()
            .map(|it| {
                let (w, _) = &wants[it.idx];
                let from = (it.offset - run.start) as usize;
                (
                    it.idx,
                    w.key,
                    w.raw_len,
                    body.slice(from..from + it.len as usize),
                )
            })
            .collect();
        let work = tokio::task::spawn_blocking(move || {
            let mut bad = Vec::new();
            let mut verified = Vec::new();
            for (idx, key, raw_len, rec) in checks {
                match ranges::verify_record(key, raw_len, rec) {
                    Ok(v) => verified.push((idx, v)),
                    Err(reason) => bad.push((idx, reason)),
                }
            }
            let res = if verified.is_empty() {
                Ok(())
            } else {
                let recs: Vec<VerifiedRecord> = verified.iter().map(|(_, v)| v.clone()).collect();
                session
                    .ingest_records(&recs)
                    .map_err(|e| FetchError::Sink(e.to_string()))
            };
            let ok: Vec<usize> = verified.into_iter().map(|(i, _)| i).collect();
            (bad, ok, res)
        })
        .await;
        let (bad, ok, res) = match work {
            Ok(r) => r,
            Err(e) => return all(FetchError::Sink(e.to_string())),
        };
        let mut out = Vec::with_capacity(run.items.len());
        for (idx, reason) in bad {
            let (w, ci) = &wants[idx];
            self.source_failed(&source);
            out.push((
                (w.clone(), *ci),
                Err(FetchError::Corrupt {
                    cache: source.uri().to_owned(),
                    key: format!("{} {}", w.key.0, w.key.1),
                    reason,
                }),
            ));
        }
        if res.is_ok() {
            self.records.fetch_add(ok.len() as u64, Ordering::Relaxed);
        }
        for idx in ok {
            out.push((wants[idx].clone(), res.clone()));
        }
        out
    }
}
