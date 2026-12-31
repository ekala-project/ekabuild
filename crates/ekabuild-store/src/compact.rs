//! CAS object reclamation: liveness, retention and pack compaction
//! ([`Store::compact_objects`]).
//!
//! The CAS is a second copy of the store's content, kept so that closures
//! and paths can be transferred and updated cheaply. The store dir stays the
//! authoritative store: nothing here touches it, and nothing here changes
//! which paths are valid or registered. It only decides which pack bytes
//! are still worth keeping.
//!
//! # Liveness: mark from the registered roots
//!
//! An object is **live** if it is reachable from the root node of any
//! registered path (valid or cas-only) through directory and blob-index
//! objects. Each run computes this afresh (mark, no refcounts):
//!
//! 1. every index row is loaded into one sorted array (about 60 bytes per
//!    object, so ~180 MiB for 3 M objects), with one mark byte each;
//! 2. every registered root is walked in parallel; a directory or blob
//!    index is read (verified) only by the walker that marks it first, so
//!    each is read once per run however many paths share it;
//! 3. a chunk is only marked, never read.
//!
//! Cost at ~70 k paths / a few million objects: one sequential scan of the
//! `objects` table, plus one verified read of each reachable directory and
//! blob index (a small fraction of the objects; chunks dominate). Refcounts
//! were rejected: they would put a read-modify-write of every object row on
//! the ingest hot path, need the old tree walked on every delete anyway,
//! and are the classic source of leaks after crashes (attic #64/#66/#361);
//! a mark has no state to get wrong (`research/cas/design-space.md` §5).
//!
//! # Retention: dead objects worth keeping
//!
//! Objects of recently deleted paths are what make the next update or
//! transfer cheap (Decision 3): the new generation shares most chunks with
//! the old one. Triggers on the `paths` table journal the root node of every
//! path that is deleted or whose root is replaced (`cas_dead_roots`). A
//! journalled root younger than [`CompactOptions::retention_period`] is
//! walked like a live root, newest first, marking objects *retained* until
//! [`CompactOptions::retention_max_bytes`] of retained-only record bytes is
//! reached. Older entries are pruned. Dead objects with no journal entry
//! (pre-existing garbage, abandoned ingests) are not retained.
//!
//! The **cold tier** (`crate::cold`) follows retention: before any object
//! is dropped, the cold rows whose root this run does not retain (expired,
//! over budget, or unreadable, unless a registered path shares the root)
//! are deleted in one durable write, so a cold row never outlives its
//! objects.
//!
//! # Compaction
//!
//! A pack is rewritten if at least [`CompactOptions::min_dead_percent`] of
//! its bytes are neither live nor retained (a fully dead pack is just
//! deleted). Only *sealed* packs are candidates: not the active pack, and
//! holding no pending object, so no index row can be added to them while
//! compaction runs. Candidates are processed in batches of at most one
//! pack's worth of kept records:
//!
//! 1. the kept records are copied, verified and byte-for-byte, into a new
//!    pack (fresh id, `O_EXCL`), which is fdatasynced, then the pack
//!    directory is fsynced;
//! 2. under the exclusive reclamation gate, one **durable** transaction
//!    moves the kept rows and deletes the dropped ones;
//! 3. the old packs are unlinked (and the directory fsynced).
//!
//! A crash before 2 leaves an orphan pack with no rows; after 2, old packs
//! with no rows. Both are fully dead and deleted by the next run. A power
//! loss can only lose unsynced bytes of the new pack, which no row points
//! into until step 2 commits.
//!
//! # Concurrency
//!
//! - **Reads** hold the gate shared across lookup and pack read, so after
//!   step 2 releases the gate no read holds an old location; old packs can
//!   be unlinked (readers' cached fds of unlinked packs are dropped too).
//! - **Ingest** may deduplicate against a committed object that this run
//!   found dead. While a run is active every dedup hit on a committed
//!   object is recorded (*touched*); touched objects are kept, and a batch
//!   whose dropped rows were touched after it was copied is abandoned and
//!   retried. Hits from before the run started are covered by
//!   [`IngestLease`](crate::objects::IngestLease)s: the run waits (up to
//!   [`CompactOptions::lease_timeout`]) for ingests older than itself to
//!   finish before it loads the index; if they don't, it is skipped.
//! - One run at a time.

use std::collections::{BTreeMap, HashSet};
use std::fmt;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use ekabuild_db::Durability;
use ekacas::chunking::is_chunked;
use ekacas::{BlobDigest, BlobIndex, Digest, Directory, DirectoryDigest, Node};
use parking_lot::Mutex;
use rayon::prelude::*;
use rusqlite::params;

use crate::error::StoreError;
use crate::index_db;
use crate::objects::{
    ObjectEntry, ObjectError, ObjectKey, ObjectKind, ObjectLocation, ObjectStore, PACK_HEADER_LEN,
    Tracking, list_packs,
};
use crate::store::Store;

/// Default [`CompactOptions::retention_period`]: 14 days, two weekly
/// update cycles.
pub const DEFAULT_RETENTION_PERIOD: Duration = Duration::from_secs(14 * 24 * 3600);

/// Default [`CompactOptions::retention_max_bytes`]: 4 GiB, a few weekly
/// update deltas (`research/experiments/dedup-results.md`: 0.9–1.8 GiB per
/// mass-rebuild week, compressed).
pub const DEFAULT_RETENTION_MAX_BYTES: u64 = 4 << 30;

/// Default [`CompactOptions::min_dead_percent`] (casita uses the same).
pub const DEFAULT_MIN_DEAD_PERCENT: u8 = 50;

/// One step of a compaction run, for progress reporting and crash tests.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum CompactStep {
    /// Liveness is computed.
    Marked,
    /// A kept record was copied into the new pack `pack`.
    Copied {
        /// The new pack.
        pack: u32,
    },
    /// The new pack `pack` and the pack directory are synced.
    Synced {
        /// The new pack.
        pack: u32,
    },
    /// A batch's index rows are committed (durably).
    Committed,
    /// An old pack was unlinked.
    Removed {
        /// The old pack.
        pack: u32,
    },
}

/// A progress callback ([`CompactOptions::progress`]).
pub type CompactHook = Arc<dyn Fn(CompactStep) + Send + Sync>;

/// The policy and tunables of [`Store::compact_objects`].
#[derive(Clone)]
#[non_exhaustive]
pub struct CompactOptions {
    /// Objects of a path deleted less than this long ago are retained
    /// (see the [module docs](self)). Zero retains nothing.
    pub retention_period: Duration,
    /// At most this many bytes of pack records are retained for deleted
    /// paths (newest deletions first).
    pub retention_max_bytes: u64,
    /// A pack is rewritten once at least this percentage of its bytes is
    /// reclaimable (1–100).
    pub min_dead_percent: u8,
    /// How long to wait for ingests that started before the run.
    pub lease_timeout: Duration,
    /// Only compute and report; write nothing.
    pub dry_run: bool,
    /// "Now" in unix seconds for the retention window (tests); default the
    /// clock.
    pub now: Option<i64>,
    /// Called at every [`CompactStep`].
    pub progress: Option<CompactHook>,
    /// Set to stop the run early (e.g. at daemon shutdown). Checked before
    /// the mark, during it and between batches; a batch in progress is
    /// finished first. Stopping is as safe as a crash, only tidier.
    pub cancel: Option<Arc<AtomicBool>>,
    /// Before choosing the sealed packs, expire pending objects unused for
    /// this long that no running ingest can commit
    /// ([`ObjectStore::expire_pending`], `cas-pending-expiry`), so that the
    /// packs of abandoned ingests and pushes can be compacted. `None`
    /// (the default) keeps every pending object.
    pub pending_expiry: Option<Duration>,
    /// Blobs whose liveness the caller wants to know (ekabuildd's served
    /// delta packs, concern 199): those neither live, retained nor touched
    /// by ingest when the mark completes are listed in
    /// [`CompactReport::watched_dead`]. Nothing is kept or dropped because
    /// of this list.
    pub watch_blobs: Vec<BlobDigest>,
}

impl fmt::Debug for CompactOptions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CompactOptions")
            .field("retention_period", &self.retention_period)
            .field("retention_max_bytes", &self.retention_max_bytes)
            .field("min_dead_percent", &self.min_dead_percent)
            .field("lease_timeout", &self.lease_timeout)
            .field("dry_run", &self.dry_run)
            .field("now", &self.now)
            .field("progress", &self.progress.is_some())
            .field("cancel", &self.cancel)
            .field("pending_expiry", &self.pending_expiry)
            .field("watch_blobs", &self.watch_blobs.len())
            .finish()
    }
}

impl Default for CompactOptions {
    fn default() -> Self {
        Self {
            retention_period: DEFAULT_RETENTION_PERIOD,
            retention_max_bytes: DEFAULT_RETENTION_MAX_BYTES,
            min_dead_percent: DEFAULT_MIN_DEAD_PERCENT,
            lease_timeout: Duration::from_secs(60),
            dry_run: false,
            now: None,
            progress: None,
            cancel: None,
            pending_expiry: None,
            watch_blobs: Vec::new(),
        }
    }
}

impl CompactOptions {
    /// Sets the retention window.
    pub fn with_retention_period(mut self, d: Duration) -> Self {
        self.retention_period = d;
        self
    }

    /// Sets the retention byte budget.
    pub fn with_retention_max_bytes(mut self, n: u64) -> Self {
        self.retention_max_bytes = n;
        self
    }

    /// Sets the rewrite threshold (clamped to 1–100).
    pub fn with_min_dead_percent(mut self, p: u8) -> Self {
        self.min_dead_percent = p.clamp(1, 100);
        self
    }

    /// Sets how long to wait for older ingests.
    pub fn with_lease_timeout(mut self, d: Duration) -> Self {
        self.lease_timeout = d;
        self
    }

    /// Only report.
    pub fn with_dry_run(mut self, dry_run: bool) -> Self {
        self.dry_run = dry_run;
        self
    }

    /// Overrides "now" (unix seconds).
    pub fn with_now(mut self, now: i64) -> Self {
        self.now = Some(now);
        self
    }

    /// Sets the progress callback.
    pub fn with_progress(mut self, hook: CompactHook) -> Self {
        self.progress = Some(hook);
        self
    }

    /// Sets [`CompactOptions::pending_expiry`].
    pub fn with_pending_expiry(mut self, d: Option<Duration>) -> Self {
        self.pending_expiry = d;
        self
    }

    /// Sets [`CompactOptions::watch_blobs`].
    pub fn with_watch_blobs(mut self, blobs: Vec<BlobDigest>) -> Self {
        self.watch_blobs = blobs;
        self
    }

    /// Sets the cancellation flag ([`CompactOptions::cancel`]).
    pub fn with_cancel(mut self, flag: Arc<AtomicBool>) -> Self {
        self.cancel = Some(flag);
        self
    }

    fn cancelled(&self) -> bool {
        self.cancel
            .as_ref()
            .is_some_and(|c| c.load(Ordering::Relaxed))
    }

    fn step(&self, s: CompactStep) {
        if let Some(h) = &self.progress {
            h(s);
        }
    }
}

/// What [`Store::compact_objects`] found and did.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CompactReport {
    /// Why nothing was done, if the run was skipped.
    pub skipped: Option<String>,
    /// The run was stopped early through [`CompactOptions::cancel`]; what
    /// it did up to then is reported.
    pub cancelled: bool,
    /// Packs on disk at the start.
    pub packs: usize,
    /// Pack bytes on disk at the start.
    pub pack_bytes: u64,
    /// Index rows at the start.
    pub objects: u64,
    /// Rows reachable from registered paths.
    pub live_objects: u64,
    /// Record bytes of live objects.
    pub live_bytes: u64,
    /// Rows only reachable from retained (recently deleted) roots.
    pub retained_objects: u64,
    /// Record bytes of retained-only objects.
    pub retained_bytes: u64,
    /// Journalled dead roots walked for retention.
    pub retained_roots: u64,
    /// Journalled dead roots inside the window but over the byte budget.
    pub roots_over_budget: u64,
    /// Expired journal entries pruned.
    pub roots_expired: u64,
    /// Cold-tier rows pruned because their objects are no longer retained
    /// ([`crate::cold`]).
    pub cold_pruned: u64,
    /// Packs rewritten into new packs or deleted.
    pub packs_compacted: Vec<u32>,
    /// New packs written.
    pub packs_written: Vec<u32>,
    /// Rows moved to new packs.
    pub objects_moved: u64,
    /// Rows dropped from the index.
    pub objects_dropped: u64,
    /// Pack bytes freed: old pack sizes minus new pack sizes (for a dry
    /// run, what would be).
    pub reclaimed_bytes: u64,
    /// Dead bytes left in packs below the rewrite threshold (or unsealed).
    pub dead_bytes_left: u64,
    /// Batches abandoned because ingest revived one of their objects.
    pub batches_retried: u64,
    /// Pending objects expired ([`CompactOptions::pending_expiry`]).
    pub pending_expired: u64,
    /// The [`CompactOptions::watch_blobs`] that no registered path holds
    /// and no retained root or ingest keeps (whether or not their records
    /// are dropped by this run). Empty if the run was skipped before its
    /// mark completed.
    pub watched_dead: Vec<BlobDigest>,
    /// Time spent computing liveness.
    pub mark_time: Duration,
    /// Total time.
    pub elapsed: Duration,
}

impl CompactReport {
    /// One line for logs.
    pub fn summary(&self) -> String {
        if let Some(why) = &self.skipped {
            return format!("CAS compaction skipped: {why}");
        }
        format!(
            "CAS compaction{}: {} of {} packs compacted, {} objects dropped, {} moved, \
             {:.1} MiB reclaimed; {:.1} MiB retained for {} recently deleted paths, \
             {:.1} MiB dead left in place ({:.1}s)",
            if self.cancelled { " (cancelled)" } else { "" },
            self.packs_compacted.len(),
            self.packs,
            self.objects_dropped,
            self.objects_moved,
            mib(self.reclaimed_bytes),
            mib(self.retained_bytes),
            self.retained_roots,
            mib(self.dead_bytes_left),
            self.elapsed.as_secs_f64(),
        ) + &if self.pending_expired > 0 {
            format!(
                "; {} abandoned pending objects expired",
                self.pending_expired
            )
        } else {
            String::new()
        }
    }
}

fn mib(b: u64) -> f64 {
    b as f64 / f64::from(1u32 << 20)
}

const UNMARKED: u8 = 0;
const LIVE: u8 = 1;
const RETAINED: u8 = 2;
/// Dead, but kept because ingest found it.
const TOUCHED: u8 = 3;

/// The loaded index and its marks.
struct Marker<'a> {
    objects: &'a ObjectStore,
    rows: &'a [ObjectEntry],
    marks: &'a [AtomicU8],
}

enum Claim {
    /// Not in the loaded index (committed after it was loaded).
    NotLoaded,
    /// Already marked.
    Already,
    /// Newly marked: row index.
    New(usize),
}

impl Marker<'_> {
    fn find(&self, key: &ObjectKey) -> Option<usize> {
        self.rows.binary_search_by(|e| e.key().cmp(key)).ok()
    }

    fn claim(&self, key: &ObjectKey, level: u8) -> Claim {
        match self.find(key) {
            None => Claim::NotLoaded,
            Some(i) => match self.marks[i].compare_exchange(
                UNMARKED,
                level,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => Claim::New(i),
                Err(_) => Claim::Already,
            },
        }
    }

    /// Reads a directory or blob index: from the loaded location (stable,
    /// only this run moves rows), or through the index if it was committed
    /// after the index was loaded.
    fn read(&self, key: &ObjectKey, row: Option<usize>) -> Result<Vec<u8>, ObjectError> {
        match row {
            Some(i) => self
                .objects
                .packs()
                .read(key.kind, key.digest, &self.rows[i].location),
            None => self.objects.get(key.digest, key.kind),
        }
    }

    /// Marks everything below `node` with `level`, adding the record bytes
    /// of newly marked rows to `bytes`.
    fn mark(&self, node: &Node, level: u8, bytes: &AtomicU64) -> Result<(), ObjectError> {
        let add = |i: usize| {
            bytes.fetch_add(self.rows[i].record_len(), Ordering::Relaxed);
        };
        match node {
            Node::Symlink { .. } => Ok(()),
            Node::File { digest, size, .. } => {
                let d = digest.digest();
                if !is_chunked(*size) {
                    if let Claim::New(i) = self.claim(&chunk_key(d), level) {
                        add(i);
                    }
                    return Ok(());
                }
                let key = ObjectKey {
                    kind: ObjectKind::BlobIndex,
                    digest: d,
                };
                let row = match self.claim(&key, level) {
                    Claim::Already => return Ok(()),
                    Claim::New(i) => {
                        add(i);
                        Some(i)
                    }
                    Claim::NotLoaded => None,
                };
                let raw = self.read(&key, row)?;
                let index = BlobIndex::decode(&raw).map_err(|e| ObjectError::Invalid {
                    kind: ObjectKind::BlobIndex,
                    digest: d,
                    reason: e.to_string(),
                })?;
                for c in index.chunks() {
                    if let Claim::New(i) = self.claim(&chunk_key(c.digest.digest()), level) {
                        add(i);
                    }
                }
                Ok(())
            }
            Node::Directory { digest, .. } => {
                let key = ObjectKey {
                    kind: ObjectKind::Directory,
                    digest: digest.digest(),
                };
                let row = match self.claim(&key, level) {
                    Claim::Already => return Ok(()),
                    Claim::New(i) => {
                        add(i);
                        Some(i)
                    }
                    Claim::NotLoaded => None,
                };
                let raw = self.read(&key, row)?;
                let dir = Directory::decode(&raw).map_err(|e| ObjectError::Invalid {
                    kind: ObjectKind::Directory,
                    digest: digest.digest(),
                    reason: e.to_string(),
                })?;
                for (_, child) in dir.iter() {
                    self.mark(child, level, bytes)?;
                }
                Ok(())
            }
        }
    }
}

impl Marker<'_> {
    /// The blobs of `watch` that this run neither marked nor saw touched:
    /// an unchunked blob is its chunk row, a chunked one its blob index
    /// row. A blob in neither loaded row is dead unless it was committed
    /// (or is pending) since the index was loaded.
    fn dead_blobs(&self, watch: &[BlobDigest]) -> Vec<BlobDigest> {
        let mut dead = Vec::new();
        for b in watch {
            let d = b.digest();
            let keys = [
                chunk_key(d),
                ObjectKey {
                    kind: ObjectKind::BlobIndex,
                    digest: d,
                },
            ];
            let found: Vec<usize> = keys.iter().filter_map(|k| self.find(k)).collect();
            let alive = if found.is_empty() {
                // Unknown (an error) counts as alive: nothing is reported.
                keys.iter()
                    .any(|k| self.objects.contains(k.digest, k.kind).unwrap_or(true))
            } else {
                found
                    .iter()
                    .any(|&i| self.marks[i].load(Ordering::Relaxed) != UNMARKED)
            };
            if !alive {
                dead.push(*b);
            }
        }
        dead
    }
}

fn chunk_key(digest: Digest) -> ObjectKey {
    ObjectKey {
        kind: ObjectKind::Chunk,
        digest,
    }
}

/// A root node from the `paths` or `cas_dead_roots` columns.
fn root_node(kind: i64, digest: &[u8], size: i64) -> Option<Node> {
    let digest: [u8; 32] = digest.try_into().ok()?;
    let size = u64::try_from(size).ok()?;
    match kind {
        0 => Some(Node::File {
            digest: BlobDigest::from_bytes(digest),
            size,
            executable: false,
        }),
        1 => Some(Node::Directory {
            digest: DirectoryDigest::from_bytes(digest),
            size,
        }),
        _ => None,
    }
}

/// `(paths.root_kind, digest)` of a root that holds objects.
fn root_key(node: &Node) -> Option<(u8, Digest)> {
    match node {
        Node::File { digest, .. } => Some((0, digest.digest())),
        Node::Directory { digest, .. } => Some((1, digest.digest())),
        Node::Symlink { .. } => None,
    }
}

/// A journalled dead root.
struct DeadRoot {
    node: Node,
    time: i64,
}

/// Per-pack accounting.
#[derive(Debug, Default)]
struct PackStat {
    len: u64,
    kept_bytes: u64,
    rows: Vec<usize>,
}

impl Store {
    /// Reclaims pack space held by objects that no registered path needs,
    /// according to the retention policy in `opts` (see [`crate::compact`]).
    ///
    /// Never changes what is registered or valid, and never touches the
    /// store dir: every registered path renders exactly as before. Safe to
    /// run while the store is in use (reads, ingests and commits continue);
    /// runs are serialised.
    pub fn compact_objects(&self, opts: &CompactOptions) -> Result<CompactReport, StoreError> {
        let start = Instant::now();
        let objects = self.objects();
        let tracking = objects.begin_tracking();
        let mut report = CompactReport::default();
        // Abandoned pending objects first, so that their packs can be
        // sealed (also when the run is then skipped: running ingests'
        // objects never expire).
        if let Some(age) = opts.pending_expiry
            && !opts.dry_run
        {
            report.pending_expired = objects.expire_pending(age) as u64;
        }
        if !tracking.wait_for_older_ingests(opts.lease_timeout) {
            report.skipped = Some(format!(
                "ingests that started earlier did not finish within {:?}",
                opts.lease_timeout
            ));
            report.elapsed = start.elapsed();
            return Ok(report);
        }

        if opts.cancelled() {
            report.skipped = Some("cancelled".into());
            report.cancelled = true;
            report.elapsed = start.elapsed();
            return Ok(report);
        }

        // Sealed packs: no index row can be added to them from now on.
        // The active pack is a candidate too, if it holds no pending object
        // now; it is sealed later, only if it is worth compacting and
        // nothing was appended to it meanwhile.
        let (pending_packs, active, next_id) = objects.unsealed_packs();
        let mut packs: BTreeMap<u32, PackStat> = BTreeMap::new();
        for (id, path) in list_packs(objects.packs_dir())? {
            let len = std::fs::metadata(&path)
                .map_err(StoreError::io("stat", &path))?
                .len();
            report.packs += 1;
            report.pack_bytes += len;
            let len = match active {
                // Only what the snapshot saw (a concurrent append may
                // already have grown the file).
                Some((a, alen)) if a == id => alen,
                _ => len,
            };
            if id < next_id && !pending_packs.contains(&id) {
                packs.insert(
                    id,
                    PackStat {
                        len,
                        ..PackStat::default()
                    },
                );
            }
        }

        // The index, sorted by key, and the roots.
        let mut rows = self.db().read(|r| index_db::all_objects(r.conn()))?;
        rows.sort_unstable_by_key(ObjectEntry::key);
        report.objects = rows.len() as u64;
        let live_roots: Vec<Node> = self
            .db()
            .read(|r| {
                let mut stmt = r.conn().prepare(
                    "select root_kind, root_digest, root_size from paths where root_kind in (0, 1)",
                )?;
                let rows = stmt.query_map([], |row| {
                    Ok((
                        row.get::<_, i64>(0)?,
                        row.get::<_, Vec<u8>>(1)?,
                        row.get::<_, i64>(2)?,
                    ))
                })?;
                let mut out = Vec::new();
                for r in rows {
                    let (k, d, s) = r?;
                    out.push((k, d, s));
                }
                Ok(out)
            })?
            .into_iter()
            .map(|(k, d, s)| {
                root_node(k, &d, s).ok_or_else(|| {
                    StoreError::Other(format!("bad root node in DB: kind {k}, size {s}"))
                })
            })
            .collect::<Result<_, _>>()?;
        let dead_roots: Vec<DeadRoot> = self.db().read(|r| {
            let mut stmt = r
                .conn()
                .prepare("select kind, digest, size, time from cas_dead_roots order by seq desc")?;
            let rows = stmt.query_map([], |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, Vec<u8>>(1)?,
                    row.get::<_, i64>(2)?,
                    row.get::<_, i64>(3)?,
                ))
            })?;
            let mut out = Vec::new();
            for r in rows {
                let (k, d, s, t) = r?;
                if let Some(node) = root_node(k, &d, s) {
                    out.push(DeadRoot { node, time: t });
                }
            }
            Ok(out)
        })?;

        // Mark.
        let mark_start = Instant::now();
        let marks: Vec<AtomicU8> = (0..rows.len()).map(|_| AtomicU8::new(UNMARKED)).collect();
        let marker = Marker {
            objects,
            rows: &rows,
            marks: &marks,
        };
        let live_bytes = AtomicU64::new(0);
        let first_err: Mutex<Option<ObjectError>> = Mutex::new(None);
        live_roots.par_iter().with_max_len(16).for_each(|n| {
            if first_err.lock().is_some() || opts.cancelled() {
                return;
            }
            if let Err(e) = marker.mark(n, LIVE, &live_bytes) {
                first_err.lock().get_or_insert(e);
            }
        });
        if let Some(e) = first_err.into_inner() {
            // A registered path whose objects cannot be read: what lies
            // below is unknown, so nothing may be dropped.
            return Err(StoreError::Other(format!(
                "CAS compaction aborted: a registered path's objects are unreadable: {e}"
            )));
        }
        report.live_bytes = live_bytes.into_inner();
        // An incomplete mark must not drop anything.
        if opts.cancelled() {
            report.skipped = Some("cancelled".into());
            report.cancelled = true;
            report.elapsed = start.elapsed();
            return Ok(report);
        }

        let now = opts.now.unwrap_or_else(unix_now);
        let cutoff =
            now.saturating_sub(i64::try_from(opts.retention_period.as_secs()).unwrap_or(i64::MAX));
        let retained_bytes = AtomicU64::new(0);
        // The cold tier (`crate::cold`): rows whose root is not retained
        // by this run go, `(kind, digest, died at or before)`. An expired
        // root always goes (its journal entry is pruned below); one over
        // budget, or unreadable, unless a registered path shares it.
        let live_keys: HashSet<(u8, Digest)> = live_roots.iter().filter_map(root_key).collect();
        let mut cold_prune: Vec<(u8, Digest, i64)> = Vec::new();
        for root in &dead_roots {
            let key = root_key(&root.node);
            let mut drop_cold = |expired: bool| {
                if let Some((k, d)) = key
                    && (expired || !live_keys.contains(&(k, d)))
                {
                    cold_prune.push((k, d, root.time));
                }
            };
            if root.time < cutoff || opts.retention_period.is_zero() {
                drop_cold(true);
                continue;
            }
            if retained_bytes.load(Ordering::Relaxed) >= opts.retention_max_bytes {
                report.roots_over_budget += 1;
                drop_cold(false);
                continue;
            }
            report.retained_roots += 1;
            // Objects of a dead root may already be gone (dropped by an
            // earlier run, over budget then): retain what is left.
            if marker.mark(&root.node, RETAINED, &retained_bytes).is_err() {
                drop_cold(false);
            }
        }
        report.retained_bytes = retained_bytes.into_inner();
        report.mark_time = mark_start.elapsed();
        opts.step(CompactStep::Marked);

        for (i, e) in rows.iter().enumerate() {
            match marks[i].load(Ordering::Relaxed) {
                LIVE => report.live_objects += 1,
                RETAINED => report.retained_objects += 1,
                _ => {}
            }
            if let Some(p) = packs.get_mut(&e.location.pack) {
                p.rows.push(i);
            }
        }

        // Dedup hits so far count as live.
        apply_touched(&tracking, &rows, &marks);
        report.watched_dead = marker.dead_blobs(&opts.watch_blobs);
        for p in packs.values_mut() {
            p.kept_bytes = p
                .rows
                .iter()
                .filter(|&&i| marks[i].load(Ordering::Relaxed) != UNMARKED)
                .map(|&i| rows[i].record_len())
                .sum();
        }
        let pct = u64::from(opts.min_dead_percent.clamp(1, 100));
        let mut candidates = Vec::new();
        for (&id, p) in &packs {
            let used = PACK_HEADER_LEN + p.kept_bytes;
            let dead = p.len.saturating_sub(used);
            if p.kept_bytes == 0 || dead * 100 >= p.len * pct {
                candidates.push(id);
            } else {
                report.dead_bytes_left += dead;
            }
        }
        if let Some((a, alen)) = active
            && let Some(pos) = candidates.iter().position(|&id| id == a)
            && !opts.dry_run
            && !objects.retire_active(a, alen)
        {
            candidates.remove(pos);
            let p = &packs[&a];
            report.dead_bytes_left += p.len.saturating_sub(PACK_HEADER_LEN + p.kept_bytes);
        }
        if opts.dry_run {
            for id in &candidates {
                let p = &packs[id];
                report.reclaimed_bytes += if p.kept_bytes == 0 {
                    p.len
                } else {
                    p.len.saturating_sub(PACK_HEADER_LEN + p.kept_bytes)
                };
            }
            report.packs_compacted = candidates;
            report.elapsed = start.elapsed();
            return Ok(report);
        }

        // The cold tier first: no cold row outlives its objects (a crash
        // after this leaves fewer cold rows, never one without objects).
        // Symlink roots hold no objects; they expire with the window.
        let symlink_before = if opts.retention_period.is_zero() {
            i64::MAX
        } else {
            cutoff
        };
        let durability = if cold_prune.is_empty() {
            Durability::Relaxed
        } else {
            Durability::Durable
        };
        report.cold_pruned = self.db().write(durability, move |t| {
            let mut stmt = t.conn().prepare_cached(
                "delete from cold_paths where root_kind = ?1 and root_digest = ?2 \
                 and died_at <= ?3",
            )?;
            let mut n = 0u64;
            for (k, d, time) in &cold_prune {
                n += stmt.execute(params![k, &d.as_bytes()[..], time])? as u64;
            }
            n += t.conn().execute(
                "delete from cold_paths where root_kind = 2 and died_at < ?1",
                params![symlink_before],
            )? as u64;
            Ok(n)
        })?;

        // Batches of at most one pack's worth of kept records.
        let target = self.config().pack_target_size.max(1);
        let mut batches: Vec<Vec<u32>> = Vec::new();
        let mut cur: Vec<u32> = Vec::new();
        let mut cur_bytes = 0u64;
        for id in candidates {
            let kept = packs[&id].kept_bytes;
            if !cur.is_empty() && cur_bytes + kept > target {
                batches.push(std::mem::take(&mut cur));
                cur_bytes = 0;
            }
            cur.push(id);
            cur_bytes += kept;
        }
        if !cur.is_empty() {
            batches.push(cur);
        }

        for batch in batches {
            if opts.cancelled() {
                report.cancelled = true;
                for id in &batch {
                    let p = &packs[id];
                    report.dead_bytes_left += p.len.saturating_sub(PACK_HEADER_LEN + p.kept_bytes);
                }
                continue;
            }
            let mut attempts = 0;
            loop {
                attempts += 1;
                match self.compact_batch(&tracking, &batch, &packs, &rows, &marks, opts)? {
                    BatchOutcome::Done {
                        written,
                        moved,
                        dropped,
                        freed,
                    } => {
                        report.packs_compacted.extend(&batch);
                        report.packs_written.extend(written);
                        report.objects_moved += moved;
                        report.objects_dropped += dropped;
                        report.reclaimed_bytes += freed;
                        break;
                    }
                    BatchOutcome::Revived => {
                        report.batches_retried += 1;
                        if attempts >= 3 {
                            for id in &batch {
                                let p = &packs[id];
                                report.dead_bytes_left +=
                                    p.len.saturating_sub(PACK_HEADER_LEN + p.kept_bytes);
                            }
                            break;
                        }
                    }
                }
            }
        }

        // Prune expired journal entries.
        let expire_before = if opts.retention_period.is_zero() {
            i64::MAX
        } else {
            cutoff
        };
        report.roots_expired = self.db().write(Durability::Relaxed, move |t| {
            Ok(t.conn().execute(
                "delete from cas_dead_roots where time < ?1",
                params![expire_before],
            )? as u64)
        })?;
        drop(tracking);
        report.elapsed = start.elapsed();
        Ok(report)
    }

    /// Rewrites one batch of packs (steps 1–3 of the module docs).
    #[allow(clippy::too_many_arguments)]
    fn compact_batch(
        &self,
        tracking: &Tracking<'_>,
        batch: &[u32],
        packs: &BTreeMap<u32, PackStat>,
        rows: &[ObjectEntry],
        marks: &[AtomicU8],
        opts: &CompactOptions,
    ) -> Result<BatchOutcome, StoreError> {
        let objects = self.objects();
        let store_packs = objects.packs();
        apply_touched(tracking, rows, marks);
        let mut kept: Vec<usize> = Vec::new();
        let mut dropped: Vec<usize> = Vec::new();
        for id in batch {
            let mut r = packs[id].rows.clone();
            r.sort_unstable_by_key(|&i| rows[i].location.offset);
            for i in r {
                if marks[i].load(Ordering::Relaxed) == UNMARKED {
                    dropped.push(i);
                } else {
                    kept.push(i);
                }
            }
        }

        // 1. Copy the kept records into a new pack.
        let mut moved: Vec<(ObjectEntry, ObjectLocation)> = Vec::with_capacity(kept.len());
        let mut written = None;
        if !kept.is_empty() {
            let (id, path, file) = store_packs.writer().allocate_pack()?;
            written = Some((id, path.clone()));
            let res = (|| -> Result<u64, StoreError> {
                use std::os::unix::fs::FileExt;
                let mut len = PACK_HEADER_LEN;
                for &i in &kept {
                    let e = &rows[i];
                    let bytes = store_packs.read_record(e.kind, e.digest, &e.location)?;
                    file.write_all_at(&bytes, len)
                        .map_err(StoreError::io("writing pack", &path))?;
                    moved.push((
                        *e,
                        ObjectLocation {
                            pack: id,
                            offset: len,
                            ..e.location
                        },
                    ));
                    len += bytes.len() as u64;
                    opts.step(CompactStep::Copied { pack: id });
                }
                store_packs.sync_pack_file(id, &path, &file, len)?;
                store_packs.sync_dir()?;
                opts.step(CompactStep::Synced { pack: id });
                Ok(len)
            })();
            if let Err(e) = res {
                let _ = store_packs.remove_pack(id);
                return Err(e);
            }
        }
        let new_len = match &written {
            Some((_, p)) => std::fs::metadata(p)
                .map_err(StoreError::io("stat", p))?
                .len(),
            None => 0,
        };

        // 2. Commit, unless ingest revived a dropped object meanwhile.
        {
            let _gate = tracking.exclusive();
            let touched = tracking.touched();
            let revived: Vec<usize> = dropped
                .iter()
                .copied()
                .filter(|&i| touched.contains(&rows[i].key()))
                .collect();
            if !revived.is_empty() {
                drop(_gate);
                for i in revived {
                    marks[i].store(TOUCHED, Ordering::Relaxed);
                }
                if let Some((id, _)) = written {
                    store_packs.remove_pack(id)?;
                }
                return Ok(BatchOutcome::Revived);
            }
            let moved_rows = moved.clone();
            let dropped_rows: Vec<ObjectEntry> = dropped.iter().map(|&i| rows[i]).collect();
            self.db().write(Durability::Durable, move |t| {
                index_db::move_object_rows(t.conn(), &moved_rows)?;
                index_db::delete_object_rows(t.conn(), &dropped_rows)?;
                Ok(())
            })?;
        }
        opts.step(CompactStep::Committed);

        // 3. No row points into the old packs, and no reader holds a
        // location in them: unlink.
        let old_len: u64 = batch.iter().map(|id| packs[id].len).sum();
        for &id in batch {
            store_packs.remove_pack(id)?;
            opts.step(CompactStep::Removed { pack: id });
        }
        store_packs.sync_dir()?;
        Ok(BatchOutcome::Done {
            written: written.map(|(id, _)| id),
            moved: moved.len() as u64,
            dropped: dropped.len() as u64,
            freed: old_len.saturating_sub(new_len),
        })
    }

    /// Bytes of all pack files on disk (one `stat` per pack): the
    /// denominator of cheap "is compaction worth it" estimates.
    pub fn pack_bytes(&self) -> Result<u64, StoreError> {
        let mut total = 0u64;
        for (_, path) in list_packs(self.objects().packs_dir())? {
            total += std::fs::metadata(&path)
                .map_err(StoreError::io("stat", &path))?
                .len();
        }
        Ok(total)
    }

    /// Records `line` (a [`CompactReport::summary`] or an error) as the
    /// outcome of the latest compaction run, in
    /// [`LAST_COMPACTION_FILE`] under the state dir, replaced atomically.
    pub fn record_last_compaction(&self, line: &str) -> Result<(), StoreError> {
        self.record_status_line(LAST_COMPACTION_FILE, line)
    }

    /// Records the daemon's CAS substitution counters (one line) for
    /// `ekabuild-store-check stats` ([`read_cas_substitution`]).
    pub fn record_cas_substitution(&self, line: &str) -> Result<(), StoreError> {
        self.record_status_line(CAS_SUBSTITUTION_FILE, line)
    }

    fn record_status_line(&self, file: &str, line: &str) -> Result<(), StoreError> {
        let path = self.state_dir().join(file);
        let tmp = path.with_extension("tmp");
        std::fs::write(&tmp, format!("{} {}\n", unix_now(), line.trim_end()))
            .map_err(StoreError::io("write", &tmp))?;
        std::fs::rename(&tmp, &path).map_err(StoreError::io("rename", &path))?;
        Ok(())
    }

    /// The journal of dead roots (for tests and tools): `(kind, digest,
    /// time)`, newest first.
    pub fn dead_roots(&self) -> Result<Vec<(u8, Digest, i64)>, StoreError> {
        Ok(self.db().read(|r| {
            let mut stmt = r
                .conn()
                .prepare("select kind, digest, time from cas_dead_roots order by seq desc")?;
            let rows = stmt.query_map([], |row| {
                Ok((
                    row.get::<_, u8>(0)?,
                    row.get::<_, Vec<u8>>(1)?,
                    row.get::<_, i64>(2)?,
                ))
            })?;
            let mut out = Vec::new();
            for r in rows {
                let (k, d, t) = r?;
                if let Ok(d) = Digest::try_from(&d[..]) {
                    out.push((k, d, t));
                }
            }
            Ok(out)
        })?)
    }
}

enum BatchOutcome {
    Done {
        written: Option<u32>,
        moved: u64,
        dropped: u64,
        freed: u64,
    },
    Revived,
}

/// Marks every touched, otherwise dead row as kept.
fn apply_touched(tracking: &Tracking<'_>, rows: &[ObjectEntry], marks: &[AtomicU8]) {
    let touched: HashSet<ObjectKey> = tracking.touched();
    if touched.is_empty() {
        return;
    }
    for k in &touched {
        if let Ok(i) = rows.binary_search_by(|e| e.key().cmp(k)) {
            let _ =
                marks[i].compare_exchange(UNMARKED, TOUCHED, Ordering::AcqRel, Ordering::Acquire);
        }
    }
}

/// Where [`Store::record_last_compaction`] keeps the latest run's outcome,
/// relative to the state dir: one line, `<unix seconds> <summary>`.
pub const LAST_COMPACTION_FILE: &str = "cas/last-compaction";

/// The latest compaction run's outcome recorded under `state_dir`, as
/// `(unix seconds, summary)`; `None` if no run was recorded. Needs no lock,
/// so it works while a daemon holds the store.
pub fn read_last_compaction(
    state_dir: &std::path::Path,
) -> Result<Option<(i64, String)>, StoreError> {
    read_status_line(state_dir, LAST_COMPACTION_FILE)
}

/// Where [`Store::record_cas_substitution`] keeps the daemon's latest CAS
/// substitution counters, relative to the state dir: one line,
/// `<unix seconds> <summary>`.
pub const CAS_SUBSTITUTION_FILE: &str = "cas/substitution";

/// The CAS substitution counters a daemon recorded under `state_dir`, as
/// `(unix seconds, summary)`; `None` if none were recorded. Needs no lock.
pub fn read_cas_substitution(
    state_dir: &std::path::Path,
) -> Result<Option<(i64, String)>, StoreError> {
    read_status_line(state_dir, CAS_SUBSTITUTION_FILE)
}

fn read_status_line(
    state_dir: &std::path::Path,
    file: &str,
) -> Result<Option<(i64, String)>, StoreError> {
    let path = state_dir.join(file);
    let text = match std::fs::read_to_string(&path) {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(StoreError::io("read", &path)(e)),
    };
    let line = text.trim_end();
    let (time, summary) = line.split_once(' ').unwrap_or((line, ""));
    let time = time
        .parse()
        .map_err(|_| StoreError::Other(format!("'{}' is malformed", path.display())))?;
    Ok(Some((time, summary.to_owned())))
}

fn unix_now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
}
