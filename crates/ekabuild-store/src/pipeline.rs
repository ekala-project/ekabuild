//! Intra-path parallel ingest: an ordered pipeline from the NAR parser to
//! the pack writer.
//!
//! [`Store::add_nar`](crate::Store::add_nar) reads one NAR sequentially. The
//! sequential sink ([`SeqSink`]) does all object work on the parsing
//! thread, so one large path ingests at the speed of one core. The
//! [`ParSink`] keeps only the order-defining work on the parsing thread
//! and moves the rest to other threads:
//!
//! - **narHash thread:** SHA-256 of the raw NAR stream ([`HashTee`] copies
//!   the bytes the parser consumes to it, 1 MiB at a time).
//! - **Parsing thread (NAR order):** NAR parsing, FastCDC cutting
//!   ([`chunk_file`], the same cut rule as [`ekacas::blob::chunk_reader`]),
//!   whole-file BLAKE3 (needed for the directory entry), `directory.v1`
//!   encoding; objects are queued as jobs in batches of up to
//!   [`BATCH_BYTES`].
//! - **Workers (any order):** chunk BLAKE3, the dedup *precheck* (pending
//!   set, then index), and for absent objects zstd plus record encoding
//!   ([`prepare_record`], a pure function).
//! - **Applier thread (NAR order):** finished batches are *applied* in
//!   submission order: the dedup check is redone as the sequential path
//!   would do it at that point and the record appended
//!   ([`ObjectStore::apply_prepared`]); a chunked file's `blob.v1` is built
//!   from its applied chunks and written after them, as `put_file` does.
//!
//! Applying in order is what keeps the result identical to the sequential
//! path: the same objects with the same bytes, the same [`CommitSet`]
//! order, and, without concurrent ingests, the same pack bytes at the same
//! offsets (tested in `tests/store.rs`).
//!
//! **Backpressure.** Raw bytes queued but not yet applied are counted per
//! pipeline and store-wide ([`StoreConfig::ingest_inflight_cap`]); a
//! parser over the cap waits until its own applier has applied a batch
//! before queueing more (it never waits with nothing in flight). A
//! pipeline only waits for its own batches, workers never block, and the
//! applier only waits for workers, so concurrent pipelines cannot
//! deadlock; the store-wide total exceeds the cap by at most one batch per
//! pipeline. The narHash channel holds at most 8 MiB.
//!
//! [`StoreConfig::ingest_inflight_cap`]: crate::StoreConfig::ingest_inflight_cap

use std::collections::HashMap;
use std::io::{self, Read};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc;
use std::thread::{JoinHandle, Scope, ScopedJoinHandle};

use ekabuild_core::Hash;
use ekabuild_nar::NarHasher;
use ekacas::chunking::{CHUNK_AVG, CHUNK_MAX, CHUNK_MIN, is_chunked};
use ekacas::{BlobChunk, BlobDigest, BlobIndex, ChunkDigest, Digest, Directory, DirectoryDigest};
use parking_lot::{Condvar, Mutex};

use crate::error::StoreError;
use crate::objects::{
    CommitSet, EncodedRecord, ObjectError, ObjectKey, ObjectKind, ObjectStore, Precheck,
    prepare_record,
};

/// A batch is queued once it holds this many raw bytes ...
pub(crate) const BATCH_BYTES: usize = 1 << 20;
/// ... or this many objects.
const BATCH_OBJECTS: usize = 512;
/// The chunker's window (as in `ekacas::blob::chunk_reader`).
const WINDOW: usize = 1 << 20;

/// Object writes made by one ingest, and the stats it reports.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub(crate) struct SinkStats {
    pub(crate) new_objects: u64,
    pub(crate) new_bytes: u64,
}

/// Where [`Store::ingest_tree`](crate::Store) puts file and directory
/// objects.
pub(crate) trait TreeSink {
    /// Ingests exactly `size` bytes of file content; returns the blob digest.
    fn file<R: Read>(&mut self, reader: R, size: u64) -> Result<BlobDigest, StoreError>;
    /// Stores a directory; returns its digest.
    fn directory(&mut self, dir: &Directory) -> Result<DirectoryDigest, StoreError>;
    /// Waits for everything queued; returns the stats.
    fn finish(self) -> Result<SinkStats, StoreError>;
}

/// The sequential sink: [`ObjectStore::put_file_tracked`] and
/// [`ObjectStore::put_directory_counted`] on the parsing thread.
#[derive(Debug)]
pub(crate) struct SeqSink<'a> {
    pub(crate) objects: &'a ObjectStore,
    pub(crate) set: &'a mut CommitSet,
    pub(crate) stats: SinkStats,
}

impl TreeSink for SeqSink<'_> {
    fn file<R: Read>(&mut self, reader: R, size: u64) -> Result<BlobDigest, StoreError> {
        let f = self.objects.put_file_tracked(reader, size, self.set)?;
        self.stats.new_objects += f.new_objects as u64;
        self.stats.new_bytes += f.new_bytes;
        Ok(f.digest)
    }

    fn directory(&mut self, dir: &Directory) -> Result<DirectoryDigest, StoreError> {
        let (digest, written) = self.objects.put_directory_counted(dir, self.set)?;
        if let Some(n) = written {
            self.stats.new_objects += 1;
            self.stats.new_bytes += n;
        }
        Ok(digest)
    }

    fn finish(self) -> Result<SinkStats, StoreError> {
        Ok(self.stats)
    }
}

/// One step of the ordered write sequence.
#[derive(Debug)]
enum Job {
    /// Store `raw` as `kind`; `digest` is computed by the worker if `None`
    /// (chunks of chunked files). `part_of_file` marks chunks whose
    /// digests make up the next [`Job::BlobIndex`].
    Object {
        kind: ObjectKind,
        digest: Option<Digest>,
        raw: Vec<u8>,
        part_of_file: bool,
    },
    /// Write the `blob.v1` of the chunks applied since the last one.
    BlobIndex { blob: BlobDigest },
}

/// A job after the worker.
#[derive(Debug)]
enum Done {
    Object {
        key: ObjectKey,
        len: u32,
        pre: Precheck,
        /// Prepared iff `pre` is `Absent`.
        rec: Option<EncodedRecord>,
        part_of_file: bool,
    },
    BlobIndex {
        blob: BlobDigest,
    },
}

type BatchResult = Result<Vec<Done>, ObjectError>;

/// State shared by a pipeline's parsing thread, its applier thread and
/// the workers.
#[derive(Debug, Default)]
struct State {
    /// Finished batches by sequence number, with their raw byte counts.
    done: HashMap<u64, (BatchResult, usize)>,
    /// Batches queued so far.
    submitted: u64,
    /// No more batches will be queued.
    finished: bool,
    /// Stop: the parser gave up, or applying failed.
    abort: bool,
    /// This pipeline's raw bytes queued and not yet applied.
    inflight: usize,
    /// The first apply error.
    error: Option<ObjectError>,
}

#[derive(Debug, Default)]
struct Shared {
    state: Mutex<State>,
    /// Signalled when a batch finishes (for the applier).
    ready: Condvar,
    /// Signalled when a batch was applied or applying stopped (for the
    /// parser's backpressure).
    space: Condvar,
}

/// The worker pool and store-wide budget the parallel sinks share (one
/// per [`Store`](crate::Store)).
///
/// Plain threads blocking on one FIFO queue (idle workers sleep in the
/// kernel; batches start in submission order).
#[derive(Debug)]
pub(crate) struct IngestPool {
    queue: Mutex<Option<mpsc::Sender<Task>>>,
    threads: Vec<JoinHandle<()>>,
    /// Tasks queued or running.
    load: Arc<AtomicUsize>,
    /// [`Store::add_nar`](crate::Store::add_nar) calls parsing a NAR now
    /// (sequential or parallel), each keeping about one core busy.
    active: AtomicUsize,
    /// Raw bytes queued and not yet applied, over all pipelines.
    inflight: AtomicUsize,
    /// Store-wide cap on `inflight`.
    cap: usize,
}

type Task = Box<dyn FnOnce() + Send>;

impl IngestPool {
    pub(crate) fn new(threads: usize, cap: usize) -> Result<Self, StoreError> {
        let (tx, rx) = mpsc::channel::<Task>();
        let rx = Arc::new(Mutex::new(rx));
        let load = Arc::new(AtomicUsize::new(0));
        let mut handles = Vec::with_capacity(threads.max(1));
        for i in 0..threads.max(1) {
            let rx = Arc::clone(&rx);
            let load = Arc::clone(&load);
            let h = std::thread::Builder::new()
                .name(format!("ekabuild-ingest-{i}"))
                .spawn(move || {
                    loop {
                        // Hold the lock only while waiting for the next task.
                        let task = rx.lock().recv();
                        match task {
                            Ok(t) => {
                                t();
                                load.fetch_sub(1, Ordering::Relaxed);
                            }
                            Err(_) => return,
                        }
                    }
                })
                .map_err(|e| StoreError::Other(format!("ingest worker thread: {e}")))?;
            handles.push(h);
        }
        Ok(Self {
            queue: Mutex::new(Some(tx)),
            threads: handles,
            load,
            active: AtomicUsize::new(0),
            inflight: AtomicUsize::new(0),
            cap: cap.max(BATCH_BYTES),
        })
    }

    /// Counts an ingest as active until the guard is dropped; returns the
    /// guard and the number of active ingests including this one.
    pub(crate) fn enter(&self) -> (ActiveGuard<'_>, usize) {
        let n = self.active.fetch_add(1, Ordering::Relaxed) + 1;
        (ActiveGuard(&self.active), n)
    }

    /// Whether a NAR whose ingest made `active` ingests should use the
    /// pipeline: only while at most half the cores are taken by ingests.
    /// When many paths are ingested at once (an import), every core is
    /// already busy and the hand-offs would only cost CPU.
    pub(crate) fn has_room(&self, active: usize) -> bool {
        active <= self.threads.len().div_ceil(2)
    }

    /// Whether the workers are all busy (with the active ingests counted
    /// as busy cores): then a batch is prepared on the parsing thread.
    fn saturated(&self) -> bool {
        self.active.load(Ordering::Relaxed) + self.load.load(Ordering::Relaxed) > self.threads.len()
    }

    fn spawn(&self, task: Task) -> Result<(), ObjectError> {
        self.load.fetch_add(1, Ordering::Relaxed);
        self.queue
            .lock()
            .as_ref()
            .and_then(|q| q.send(task).ok())
            .ok_or_else(|| ObjectError::Input("ingest worker pool is gone".into()))
    }
}

/// See [`IngestPool::enter`].
#[derive(Debug)]
pub(crate) struct ActiveGuard<'a>(&'a AtomicUsize);

impl Drop for ActiveGuard<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

impl Drop for IngestPool {
    fn drop(&mut self) {
        drop(self.queue.lock().take());
        for h in self.threads.drain(..) {
            let _ = h.join();
        }
    }
}

/// The parallel sink (see the [module docs](self)). Lives inside a
/// [`std::thread::scope`], which also runs its applier thread.
#[derive(Debug)]
pub(crate) struct ParSink<'scope, 'a> {
    objects: &'a Arc<ObjectStore>,
    pool: &'a IngestPool,
    shared: Arc<Shared>,
    applier: Option<ScopedJoinHandle<'scope, Result<SinkStats, ObjectError>>>,
    batch: Vec<Job>,
    batch_bytes: usize,
    window: Vec<u8>,
}

impl<'scope, 'a: 'scope> ParSink<'scope, 'a> {
    /// Starts the applier thread in `scope`; it records into `set`.
    pub(crate) fn new<'env>(
        scope: &'scope Scope<'scope, 'env>,
        objects: &'a Arc<ObjectStore>,
        pool: &'a IngestPool,
        set: &'a mut CommitSet,
    ) -> Result<Self, StoreError> {
        let shared = Arc::new(Shared::default());
        let applier = Applier {
            objects: objects.as_ref(),
            pool,
            set,
            shared: Arc::clone(&shared),
            file_chunks: Vec::new(),
            stats: SinkStats::default(),
        };
        let handle = std::thread::Builder::new()
            .name("ekabuild-apply".into())
            .spawn_scoped(scope, move || applier.run())
            .map_err(|e| StoreError::Other(format!("spawning the applier thread: {e}")))?;
        Ok(Self {
            objects,
            pool,
            shared,
            applier: Some(handle),
            batch: Vec::new(),
            batch_bytes: 0,
            window: Vec::new(),
        })
    }
}

impl ParSink<'_, '_> {
    fn push(&mut self, job: Job) -> Result<(), ObjectError> {
        if let Job::Object { raw, .. } = &job {
            self.batch_bytes += raw.len();
        }
        self.batch.push(job);
        if self.batch_bytes >= BATCH_BYTES || self.batch.len() >= BATCH_OBJECTS {
            self.submit()?;
        }
        Ok(())
    }

    /// Queues the current batch, first waiting while this pipeline is over
    /// the per-pipeline or store-wide cap and has batches in flight.
    fn submit(&mut self) -> Result<(), ObjectError> {
        if self.batch.is_empty() {
            return Ok(());
        }
        let bytes = self.batch_bytes;
        let seq = {
            let mut st = self.shared.state.lock();
            loop {
                if let Some(e) = st.error.take() {
                    return Err(e);
                }
                if st.abort {
                    return Err(ObjectError::Input("ingest pipeline stopped".into()));
                }
                let over = st.inflight + bytes > self.pool.cap
                    || self.pool.inflight.load(Ordering::Relaxed) + bytes > self.pool.cap;
                if st.inflight == 0 || !over {
                    break;
                }
                self.shared.space.wait(&mut st);
            }
            st.inflight += bytes;
            st.submitted += 1;
            st.submitted - 1
        };
        self.pool.inflight.fetch_add(bytes, Ordering::Relaxed);
        let jobs = std::mem::take(&mut self.batch);
        self.batch_bytes = 0;
        let shared = Arc::clone(&self.shared);
        if self.pool.saturated() {
            // Every core is busy: prepare the batch here, as the
            // sequential path would, and only hand the ordered apply to
            // the applier.
            let out = prepare_batch(self.objects, jobs);
            shared.state.lock().done.insert(seq, (out, bytes));
            shared.ready.notify_all();
            return Ok(());
        }
        let objects = Arc::clone(self.objects);
        let r = self.pool.spawn(Box::new(move || {
            let out = prepare_batch(&objects, jobs);
            shared.state.lock().done.insert(seq, (out, bytes));
            shared.ready.notify_all();
        }));
        if r.is_err() {
            self.stop();
        }
        r
    }

    fn stop(&mut self) {
        let mut st = self.shared.state.lock();
        st.abort = true;
        self.shared.ready.notify_all();
    }
}

impl Drop for ParSink<'_, '_> {
    fn drop(&mut self) {
        // Early error: stop the applier (the scope joins it). Workers still
        // finish their batches; the results are discarded.
        if self.applier.is_some() {
            self.stop();
        }
    }
}

/// The applier thread: applies finished batches in order.
#[derive(Debug)]
struct Applier<'a> {
    objects: &'a ObjectStore,
    pool: &'a IngestPool,
    set: &'a mut CommitSet,
    shared: Arc<Shared>,
    /// Chunks of the chunked file being applied.
    file_chunks: Vec<BlobChunk>,
    stats: SinkStats,
}

impl Applier<'_> {
    fn run(mut self) -> Result<SinkStats, ObjectError> {
        let mut next = 0u64;
        loop {
            let (res, bytes) = {
                let mut st = self.shared.state.lock();
                loop {
                    if st.abort {
                        return Ok(self.stats);
                    }
                    if let Some(d) = st.done.remove(&next) {
                        break d;
                    }
                    if st.finished && next == st.submitted {
                        return Ok(self.stats);
                    }
                    self.shared.ready.wait(&mut st);
                }
            };
            let r = res.and_then(|done| done.into_iter().try_for_each(|d| self.apply(d)));
            {
                let mut st = self.shared.state.lock();
                st.inflight -= bytes;
                self.pool.inflight.fetch_sub(bytes, Ordering::Relaxed);
                if let Err(e) = r {
                    st.abort = true;
                    // Give back the budget of batches that will never be
                    // applied.
                    self.pool.inflight.fetch_sub(st.inflight, Ordering::Relaxed);
                    st.inflight = 0;
                    self.shared.space.notify_all();
                    return Err(e);
                }
                self.shared.space.notify_all();
            }
            next += 1;
        }
    }

    fn apply(&mut self, d: Done) -> Result<(), ObjectError> {
        let written = match d {
            Done::Object {
                key,
                len,
                pre,
                rec,
                part_of_file,
            } => {
                if part_of_file {
                    self.file_chunks.push(BlobChunk {
                        digest: ChunkDigest::new(key.digest),
                        len,
                    });
                }
                match (pre, rec) {
                    (Precheck::Absent { generation }, Some(rec)) => {
                        self.objects
                            .apply_prepared(key, generation, &rec, Some(&mut *self.set))?
                    }
                    (Precheck::Committed, _) => None,
                    _ => {
                        self.objects.apply_existing(key, Some(&mut *self.set));
                        None
                    }
                }
            }
            Done::BlobIndex { blob } => {
                let chunks = std::mem::take(&mut self.file_chunks);
                let index = BlobIndex::new(chunks).map_err(|e| ObjectError::Invalid {
                    kind: ObjectKind::BlobIndex,
                    digest: blob.digest(),
                    reason: e.to_string(),
                })?;
                self.objects.put_raw_tracked(
                    ObjectKind::BlobIndex,
                    blob.digest(),
                    &index.encode(),
                    self.set,
                )?
            }
        };
        if let Some(n) = written {
            self.stats.new_objects += 1;
            self.stats.new_bytes += n;
        }
        Ok(())
    }
}

fn prepare_batch(objects: &ObjectStore, jobs: Vec<Job>) -> BatchResult {
    jobs.into_iter()
        .map(|j| match j {
            Job::Object {
                kind,
                digest,
                raw,
                part_of_file,
            } => {
                let digest = digest.unwrap_or_else(|| Digest::of(&raw));
                let key = ObjectKey { kind, digest };
                let pre = objects.precheck(&key)?;
                let rec = match pre {
                    Precheck::Absent { .. } => Some(prepare_record(kind, digest, &raw)?),
                    _ => None,
                };
                Ok(Done::Object {
                    key,
                    len: u32::try_from(raw.len()).map_err(|_| ObjectError::TooLarge {
                        kind,
                        len: raw.len() as u64,
                    })?,
                    pre,
                    rec,
                    part_of_file,
                })
            }
            Job::BlobIndex { blob } => Ok(Done::BlobIndex { blob }),
        })
        .collect()
}

impl TreeSink for ParSink<'_, '_> {
    fn file<R: Read>(&mut self, mut reader: R, size: u64) -> Result<BlobDigest, StoreError> {
        let input = |e: String| StoreError::Object(ObjectError::Input(e));
        if !is_chunked(size) {
            // size <= CHUNK_THRESHOLD = 64 KiB fits in usize.
            let mut buf = vec![0u8; size as usize];
            let got = read_full(&mut reader, &mut buf).map_err(|e| input(e.to_string()))?;
            if got < buf.len() {
                return Err(input(format!(
                    "file content ended after {got} bytes, expected {size}"
                )));
            }
            ensure_eof(&mut reader, size).map_err(input)?;
            let digest = Digest::of(&buf);
            self.push(Job::Object {
                kind: ObjectKind::Chunk,
                digest: Some(digest),
                raw: buf,
                part_of_file: false,
            })?;
            return Ok(BlobDigest::new(digest));
        }
        let mut window = std::mem::take(&mut self.window);
        let r = chunk_file(&mut reader, size, &mut window, |bytes| {
            self.push(Job::Object {
                kind: ObjectKind::Chunk,
                digest: None,
                raw: bytes.to_vec(),
                part_of_file: true,
            })
        });
        self.window = window;
        let blob = r.map_err(|e| match e {
            ChunkError::Sink(e) => StoreError::Object(e),
            ChunkError::Input(e) => input(e),
        })?;
        self.push(Job::BlobIndex { blob })?;
        Ok(blob)
    }

    fn directory(&mut self, dir: &Directory) -> Result<DirectoryDigest, StoreError> {
        let bytes = dir.encode();
        let digest = Digest::of(&bytes);
        self.push(Job::Object {
            kind: ObjectKind::Directory,
            digest: Some(digest),
            raw: bytes,
            part_of_file: false,
        })?;
        Ok(DirectoryDigest::new(digest))
    }

    fn finish(mut self) -> Result<SinkStats, StoreError> {
        let r = self.submit();
        {
            let mut st = self.shared.state.lock();
            st.finished = true;
            if r.is_err() {
                st.abort = true;
            }
            self.shared.ready.notify_all();
        }
        let applied = self
            .applier
            .take()
            .map(|h| h.join())
            .ok_or_else(|| StoreError::Other("applier already joined".into()))?
            .map_err(|_| StoreError::Other("the applier thread panicked".into()))?;
        r?;
        Ok(applied?)
    }
}

/// Errors from [`chunk_file`].
#[derive(Debug)]
pub(crate) enum ChunkError<E> {
    Input(String),
    Sink(E),
}

/// Streams exactly `size` (> `CHUNK_THRESHOLD`) bytes from `reader`, cut
/// with the frozen FastCDC parameters, calling `sink` for each chunk in
/// order; returns the whole-file BLAKE3. The cut rule and window are those
/// of [`ekacas::blob::chunk_reader`] (a cut is taken only once `CHUNK_MAX`
/// bytes after the chunk start are buffered, or at end of input), so the
/// chunks are identical; unlike it, chunk digests are left to the caller
/// (the workers). `window` is reused across calls.
pub(crate) fn chunk_file<R: Read, E>(
    reader: &mut R,
    size: u64,
    window: &mut Vec<u8>,
    mut sink: impl FnMut(&[u8]) -> Result<(), E>,
) -> Result<BlobDigest, ChunkError<E>> {
    let input = |e: io::Error| ChunkError::Input(e.to_string());
    window.resize(WINDOW, 0);
    let buf = &mut window[..];
    let mut hasher = blake3::Hasher::new();
    let mut filled = 0usize;
    let mut total = 0u64;
    loop {
        let want = usize::try_from(size - total)
            .unwrap_or(usize::MAX)
            .min(WINDOW - filled);
        let got = read_full(reader, &mut buf[filled..filled + want]).map_err(input)?;
        filled += got;
        total += got as u64;
        if got < want {
            return Err(ChunkError::Input(format!(
                "file content ended after {total} bytes, expected {size}"
            )));
        }
        let eof = total == size;
        let cdc = fastcdc::v2020::FastCDC::new(&buf[..filled], CHUNK_MIN, CHUNK_AVG, CHUNK_MAX);
        let mut start = 0usize;
        while start < filled && (eof || filled - start >= CHUNK_MAX as usize) {
            let (_, end) = cdc.cut(start, filled - start);
            let bytes = &buf[start..end];
            hasher.update(bytes);
            sink(bytes).map_err(ChunkError::Sink)?;
            start = end;
        }
        buf.copy_within(start..filled, 0);
        filled -= start;
        if eof {
            break;
        }
    }
    ensure_eof(reader, size).map_err(ChunkError::Input)?;
    Ok(BlobDigest::new(Digest::from(hasher.finalize())))
}

/// Reads until `buf` is full or EOF; returns the bytes read.
fn read_full<R: Read>(reader: &mut R, buf: &mut [u8]) -> io::Result<usize> {
    let mut n = 0;
    while n < buf.len() {
        match reader.read(&mut buf[n..]) {
            Ok(0) => break,
            Ok(k) => n += k,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok(n)
}

fn ensure_eof<R: Read>(reader: &mut R, size: u64) -> Result<(), String> {
    let mut probe = [0u8; 1];
    match read_full(reader, &mut probe) {
        Ok(0) => Ok(()),
        Ok(_) => Err(format!(
            "file content is longer than the declared {size} bytes"
        )),
        Err(e) => Err(e.to_string()),
    }
}

/// A reader tee that computes narHash/narSize ([`NarHasher`]) of the bytes
/// it returns on a separate thread.
#[derive(Debug)]
pub(crate) struct HashTee<R> {
    inner: R,
    buf: Vec<u8>,
    tx: Option<mpsc::SyncSender<Vec<u8>>>,
    thread: Option<JoinHandle<(Hash, u64)>>,
}

const TEE_BUF: usize = 1 << 20;

impl<R: Read> HashTee<R> {
    pub(crate) fn new(inner: R) -> Result<Self, StoreError> {
        let (tx, rx) = mpsc::sync_channel::<Vec<u8>>(8);
        let thread = std::thread::Builder::new()
            .name("ekabuild-narhash".into())
            .spawn(move || {
                let mut h = NarHasher::new(io::sink());
                for buf in rx {
                    // Writing to a sink cannot fail.
                    let _ = io::Write::write_all(&mut h, &buf);
                }
                let (_, hash, size) = h.finish();
                (hash, size)
            })
            .map_err(|e| StoreError::Other(format!("spawning the narHash thread: {e}")))?;
        Ok(Self {
            inner,
            buf: Vec::with_capacity(TEE_BUF),
            tx: Some(tx),
            thread: Some(thread),
        })
    }

    fn send(&mut self) {
        if let Some(tx) = &self.tx {
            let full = std::mem::replace(&mut self.buf, Vec::with_capacity(TEE_BUF));
            if tx.send(full).is_err() {
                // The hasher thread is gone; `finish` reports it.
                self.tx = None;
            }
        }
    }

    /// The SHA-256 and length of everything returned so far.
    pub(crate) fn finish(mut self) -> Result<(Hash, u64), StoreError> {
        self.send();
        drop(self.tx.take());
        self.thread
            .take()
            .and_then(|t| t.join().ok())
            .ok_or_else(|| StoreError::Other("the narHash thread failed".into()))
    }
}

impl<R: Read> Read for HashTee<R> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read(out)?;
        self.buf.extend_from_slice(&out[..n]);
        if self.buf.len() >= TEE_BUF {
            self.send();
        }
        Ok(n)
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    fn data(len: usize, seed: u8) -> Vec<u8> {
        let mut h = blake3::Hasher::new_keyed(&[seed; 32]);
        h.update(b"pipeline chunker test");
        let mut out = vec![0u8; len];
        h.finalize_xof().fill(&mut out);
        // Some long runs, so FastCDC also cuts at CHUNK_MAX.
        for b in out.iter_mut().skip(len / 3).take(len / 5) {
            *b = 0;
        }
        out
    }

    /// `chunk_file` cuts exactly like `ekacas::blob::chunk_reader`, for
    /// sizes around the window and chunk limits, with short reads.
    #[test]
    fn chunk_file_matches_chunk_reader() {
        struct Dribble<'a>(&'a [u8], usize);
        impl Read for Dribble<'_> {
            fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
                // Odd-sized short reads.
                self.1 = (self.1 * 7 + 13) % 70_001 + 1;
                let n = out.len().min(self.0.len()).min(self.1);
                out[..n].copy_from_slice(&self.0[..n]);
                self.0 = &self.0[n..];
                Ok(n)
            }
        }
        let mut window = Vec::new();
        for len in [
            65_537usize,
            200_000,
            WINDOW - 1,
            WINDOW,
            WINDOW + 1,
            WINDOW + CHUNK_MAX as usize,
            3 * WINDOW + 12_345,
        ] {
            let d = data(len, len as u8);
            let mut want = Vec::new();
            let blob = ekacas::blob::chunk_reader(&d[..], len as u64, |digest, bytes: &[u8]| {
                want.push((digest, bytes.len()));
                Ok::<(), ()>(())
            })
            .unwrap();
            let mut got = Vec::new();
            let digest = chunk_file(&mut Dribble(&d, 0), len as u64, &mut window, |bytes| {
                got.push((ChunkDigest::of(bytes), bytes.len()));
                Ok::<(), ()>(())
            })
            .unwrap();
            assert_eq!(digest, blob.digest, "len {len}");
            assert_eq!(got, want, "len {len}");
            // Size mismatches are input errors.
            assert!(matches!(
                chunk_file(&mut &d[..], len as u64 + 1, &mut window, |_| Ok::<(), ()>(
                    ()
                )),
                Err(ChunkError::Input(_))
            ));
            assert!(matches!(
                chunk_file(&mut &d[..], len as u64 - 1, &mut window, |_| Ok::<(), ()>(
                    ()
                )),
                Err(ChunkError::Input(_))
            ));
        }
    }
}
