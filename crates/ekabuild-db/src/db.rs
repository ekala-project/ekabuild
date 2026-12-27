//! The ekabuild metadata DB: one writer thread with group commit, plus a
//! pool of reader connections.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::ops::Deref;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc;
use std::thread::JoinHandle;
use std::time::Duration;

use ekabuild_core::{DrvOutput, Realisation, StorePath};
use parking_lot::{Condvar, Mutex};
use rusqlite::{Connection, OpenFlags, Transaction, TransactionBehavior};

use crate::error::DbError;
use crate::model::{Durability, NewPath, PathRecord, PathState, RealisationRecord, RootNode};
use crate::ops;
use crate::schema::{CORE_MIGRATIONS, Migration, apply_migrations};

/// Options for [`Db::open`].
#[derive(Debug, Clone)]
pub struct DbOptions {
    /// Migration sets of other domains, applied after [`CORE_MIGRATIONS`]
    /// in this order (e.g. ekabuild-store's object index).
    pub migrations: Vec<&'static [Migration]>,
    /// Number of reader connections.
    pub readers: usize,
    /// SQLite busy timeout of every connection.
    pub busy_timeout: Duration,
    /// Most batches committed in one transaction.
    pub max_group: usize,
    /// Capacity of the writer's queue; submitters block when it is full.
    pub queue_capacity: usize,
    /// Test hook for power-loss simulation: maintain a [`sync_note`] at
    /// this path bounding how much of the WAL may be durable.
    ///
    /// SQLite's automatic checkpoints run inside `COMMIT`, where the
    /// writer cannot note them first, so with the hook the writer turns
    /// `wal_autocheckpoint` off and runs the same `PASSIVE` checkpoint
    /// itself whenever the WAL file has grown by 1000 pages (SQLite's
    /// default) since the last one, noting the WAL length before it. A
    /// `synchronous=FULL` commit is noted right after it commits, before
    /// any ticket resolves. Every point at which SQLite syncs the WAL is
    /// thus covered by a note. When a (relaxed) commit restarts the WAL
    /// (its header's checkpoint sequence number changes), the note drops
    /// to the 32-byte header: the restart required a complete checkpoint,
    /// so the older frames are already in the synced database file.
    ///
    /// [`sync_note`]: crate::sync_note
    pub sync_log: Option<PathBuf>,
}

impl Default for DbOptions {
    fn default() -> Self {
        Self {
            migrations: Vec::new(),
            readers: 4,
            busy_timeout: Duration::from_secs(60),
            max_group: 256,
            queue_capacity: 1024,
            sync_log: None,
        }
    }
}

/// Writer counters, for tests and metrics.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct WriterStats {
    /// Batches executed (successful or not).
    pub batches: u64,
    /// Transactions committed (one per group).
    pub commits: u64,
    /// Groups that ran with `synchronous=FULL`.
    pub durable_commits: u64,
}

#[derive(Debug, Default)]
struct Counters {
    batches: AtomicU64,
    commits: AtomicU64,
    durable_commits: AtomicU64,
}

type Completion = Box<dyn FnOnce(Result<(), String>) + Send>;
/// Runs the batch inside the group transaction (`None`: the transaction
/// could not be started; the batch is not run) and returns its completion.
type Job = Box<dyn FnOnce(Option<&Transaction<'_>>) -> Completion + Send>;

enum Request {
    Batch { durability: Durability, job: Job },
    Checkpoint(mpsc::SyncSender<Result<(), DbError>>),
}

/// The pending result of a submitted batch; resolves after its group
/// commits (and, for [`Durability::Durable`], is synced).
#[derive(Debug)]
pub struct WriteTicket<R> {
    rx: mpsc::Receiver<Result<R, DbError>>,
}

impl<R> WriteTicket<R> {
    /// Block until the batch's transaction committed or failed.
    pub fn wait(self) -> Result<R, DbError> {
        self.rx.recv().unwrap_or(Err(DbError::WriterGone))
    }
}

/// A read view: a read transaction on a pooled connection, or the writer's
/// open transaction (through [`WriteTx`]).
#[derive(Debug, Clone, Copy)]
pub struct ReadTx<'a> {
    conn: &'a Connection,
}

impl<'a> ReadTx<'a> {
    /// The raw connection, for queries on tables owned by other crates.
    pub fn conn(&self) -> &'a Connection {
        self.conn
    }

    /// Full record of a path, with references; `None` if not registered.
    pub fn path_info(&self, path: &StorePath) -> Result<Option<PathRecord>, DbError> {
        ops::path_info(self.conn, path)
    }

    /// `paths.id` of a path.
    pub fn path_id(&self, path: &StorePath) -> Result<Option<i64>, DbError> {
        ops::path_id(self.conn, path)
    }

    /// State of every given path that is registered, in batches.
    pub fn query_states(
        &self,
        paths: &[StorePath],
    ) -> Result<HashMap<StorePath, PathState>, DbError> {
        ops::query_states(self.conn, paths)
    }

    /// The subset of `paths` that is valid to Nix clients, i.e. materialised
    /// (`queryValidPaths`). `cas-only` paths are substitutable, not valid.
    pub fn query_valid(&self, paths: &[StorePath]) -> Result<BTreeSet<StorePath>, DbError> {
        Ok(self
            .query_states(paths)?
            .into_iter()
            .filter(|(_, s)| *s == PathState::Materialised)
            .map(|(p, _)| p)
            .collect())
    }

    /// Whether every one of `paths` (distinct) is valid, without reading
    /// them back.
    pub fn all_valid(&self, paths: &[StorePath]) -> Result<bool, DbError> {
        Ok(ops::count_in_state(self.conn, paths, PathState::Materialised)? == paths.len())
    }

    /// The subset of `paths` that is registered in any state.
    pub fn query_registered(&self, paths: &[StorePath]) -> Result<BTreeSet<StorePath>, DbError> {
        Ok(self.query_states(paths)?.into_keys().collect())
    }

    pub fn references(&self, path: &StorePath) -> Result<BTreeSet<StorePath>, DbError> {
        ops::references(self.conn, path)
    }

    pub fn referrers(&self, path: &StorePath) -> Result<BTreeSet<StorePath>, DbError> {
        ops::referrers(self.conn, path)
    }

    /// `queryPathFromHashPart`.
    pub fn query_path_from_hash_part(&self, hash_part: &str) -> Result<Option<StorePath>, DbError> {
        ops::query_path_from_hash_part(self.conn, hash_part)
    }

    pub fn path_count(&self) -> Result<u64, DbError> {
        ops::path_count(self.conn)
    }

    /// Statically known outputs of a registered derivation.
    pub fn derivation_outputs(
        &self,
        drv: &StorePath,
    ) -> Result<BTreeMap<String, StorePath>, DbError> {
        ops::derivation_outputs(self.conn, drv)
    }

    /// `queryValidDerivers`.
    pub fn valid_derivers(&self, out: &StorePath) -> Result<BTreeSet<StorePath>, DbError> {
        ops::valid_derivers(self.conn, out)
    }

    pub fn realisation(&self, id: &DrvOutput) -> Result<Option<RealisationRecord>, DbError> {
        ops::realisation(self.conn, id)
    }

    /// Import watermark of `source` (0 if never imported).
    pub fn watermark(&self, source: &str) -> Result<i64, DbError> {
        ops::watermark(self.conn, source)
    }
}

/// A write batch's view of the writer's transaction. Each batch runs in
/// its own savepoint: if it returns an error (or panics), only its own
/// changes are rolled back. Derefs to [`ReadTx`] (reads see the batch's own
/// writes and those of earlier batches in the group).
#[derive(Debug, Clone, Copy)]
pub struct WriteTx<'a> {
    read: ReadTx<'a>,
}

impl<'a> Deref for WriteTx<'a> {
    type Target = ReadTx<'a>;
    fn deref(&self) -> &ReadTx<'a> {
        &self.read
    }
}

impl WriteTx<'_> {
    /// `registerValidPaths`: references may point into the same batch.
    pub fn register_valid_paths(&self, paths: &[NewPath]) -> Result<(), DbError> {
        ops::register_valid_paths(self.conn, paths)
    }

    /// Insert paths copied from another store DB, skipping any that are
    /// already registered. Returns how many were inserted.
    pub fn import_paths(&self, paths: &[NewPath]) -> Result<u64, DbError> {
        ops::import_paths(self.conn, paths)
    }

    /// Overwrite an existing row completely (metadata, root, state,
    /// references, derivation outputs), e.g. a cas-only row registered
    /// again with other metadata. Fails with `InvalidPath` if absent.
    pub fn replace_path(&self, path: &NewPath) -> Result<(), DbError> {
        ops::replace_path(self.conn, path)
    }

    pub fn set_state(&self, path: &StorePath, state: PathState) -> Result<(), DbError> {
        ops::set_state(self.conn, path, state)
    }

    pub fn set_root(&self, path: &StorePath, root: Option<&RootNode>) -> Result<(), DbError> {
        ops::set_root(self.conn, path, root)
    }

    /// Delete paths; fails with `PathInUse` if something outside the set
    /// refers to them. Returns the number deleted.
    pub fn delete_paths(&self, paths: &[StorePath]) -> Result<u64, DbError> {
        ops::delete_paths(self.conn, paths)
    }

    pub fn register_realisation(
        &self,
        r: &Realisation,
        dependencies: &BTreeSet<DrvOutput>,
    ) -> Result<(), DbError> {
        ops::register_realisation(self.conn, r, dependencies)
    }

    pub fn delete_realisation(&self, id: &DrvOutput) -> Result<bool, DbError> {
        ops::delete_realisation(self.conn, id)
    }

    /// Raise the import watermark of `source` to `last_id` (never lowers).
    pub fn set_watermark(&self, source: &str, last_id: i64) -> Result<(), DbError> {
        ops::set_watermark(self.conn, source, last_id)
    }
}

#[derive(Debug)]
struct Pool {
    conns: Mutex<Vec<Connection>>,
    available: Condvar,
}

struct PooledConn<'a> {
    pool: &'a Pool,
    conn: Option<Connection>,
}

impl Drop for PooledConn<'_> {
    fn drop(&mut self) {
        if let Some(c) = self.conn.take() {
            self.pool.conns.lock().push(c);
            self.pool.available.notify_one();
        }
    }
}

impl Pool {
    fn get(&self) -> PooledConn<'_> {
        let mut conns = self.conns.lock();
        loop {
            if let Some(c) = conns.pop() {
                return PooledConn {
                    pool: self,
                    conn: Some(c),
                };
            }
            self.available.wait(&mut conns);
        }
    }
}

/// The ekabuild metadata DB. `Sync`: share it with `Arc`.
#[derive(Debug)]
pub struct Db {
    path: PathBuf,
    tx: Option<mpsc::SyncSender<Request>>,
    writer: Option<JoinHandle<()>>,
    readers: Pool,
    counters: Arc<Counters>,
}

fn apply_common_pragmas(c: &Connection, busy: Duration) -> Result<(), DbError> {
    c.busy_timeout(busy)?;
    c.pragma_update(None, "temp_store", "memory")?;
    c.pragma_update(None, "cache_size", -16384)?;
    Ok(())
}

fn open_writer(path: &Path, busy: Duration) -> Result<Connection, DbError> {
    let c = Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_WRITE
            | OpenFlags::SQLITE_OPEN_CREATE
            | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?;
    apply_common_pragmas(&c, busy)?;
    let mode: String = c.query_row("pragma journal_mode = wal", [], |r| r.get(0))?;
    if !mode.eq_ignore_ascii_case("wal") {
        return Err(DbError::Setup(format!(
            "{}: journal_mode is {mode}, expected wal",
            path.display()
        )));
    }
    c.pragma_update(None, "synchronous", "normal")?;
    c.pragma_update(None, "foreign_keys", true)?;
    // Keep the WAL from growing without bound after big imports.
    c.pragma_update(None, "journal_size_limit", 64 * 1024 * 1024)?;
    Ok(c)
}

fn open_reader(path: &Path, busy: Duration) -> Result<Connection, DbError> {
    let c = Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?;
    apply_common_pragmas(&c, busy)?;
    c.pragma_update(None, "query_only", true)?;
    Ok(c)
}

impl Db {
    /// Open (creating if needed) the DB at `path`, apply migrations, start
    /// the writer thread and open the reader pool.
    pub fn open(path: impl AsRef<Path>, opts: DbOptions) -> Result<Self, DbError> {
        let path = path.as_ref().to_path_buf();
        let mut wconn = open_writer(&path, opts.busy_timeout)?;
        let mut sets: Vec<&'static [Migration]> = vec![CORE_MIGRATIONS];
        sets.extend(opts.migrations.iter().copied());
        apply_migrations(&mut wconn, &sets)?;

        let hook = match &opts.sync_log {
            None => {
                // Checkpoints run on their own connection and thread
                // (`Checkpointer`), not inside the writer's commits.
                wconn.pragma_update(None, "wal_autocheckpoint", 0)?;
                None
            }
            Some(note) => {
                wconn.pragma_update(None, "wal_autocheckpoint", 0)?;
                let page_size: i64 = wconn.query_row("pragma page_size", [], |r| r.get(0))?;
                let mut wal = path.as_os_str().to_owned();
                wal.push("-wal");
                Some(SyncHook {
                    note: note.clone(),
                    wal: PathBuf::from(wal),
                    checkpoint_every: 1000 * (page_size.max(512) as u64 + 24),
                    last_checkpoint_len: 0,
                    last_seq: None,
                })
            }
        };
        let mut conns = Vec::with_capacity(opts.readers.max(1));
        for _ in 0..opts.readers.max(1) {
            conns.push(open_reader(&path, opts.busy_timeout)?);
        }

        let counters = Arc::new(Counters::default());
        let (tx, rx) = mpsc::sync_channel::<Request>(opts.queue_capacity.max(1));
        let c2 = Arc::clone(&counters);
        let max_group = opts.max_group.max(1);
        let checkpointer = match &hook {
            Some(_) => None,
            None => Some(Checkpointer::start(open_writer(&path, opts.busy_timeout)?)?),
        };
        let writer = std::thread::Builder::new()
            .name("ekabuild-db-writer".into())
            .spawn(move || writer_loop(wconn, rx, max_group, &c2, hook, checkpointer))
            .map_err(|e| DbError::Io {
                path: path.clone(),
                source: e,
            })?;
        Ok(Self {
            path,
            tx: Some(tx),
            writer: Some(writer),
            readers: Pool {
                conns: Mutex::new(conns),
                available: Condvar::new(),
            },
            counters,
        })
    }

    /// Open an existing DB for reading only (another process may be
    /// writing it): no migrations, no writer thread, `readers` read-only
    /// connections. Every write fails with [`DbError::WriterGone`]. Used by
    /// the `ekacas+file://` substituter, which reads another store's state
    /// (`docs/m4-design.md` §5.5).
    pub fn open_read_only(path: impl AsRef<Path>, readers: usize) -> Result<Self, DbError> {
        let path = path.as_ref().to_path_buf();
        if !path.is_file() {
            return Err(DbError::Io {
                path,
                source: std::io::ErrorKind::NotFound.into(),
            });
        }
        let busy = DbOptions::default().busy_timeout;
        let mut conns = Vec::with_capacity(readers.max(1));
        for _ in 0..readers.max(1) {
            conns.push(open_reader(&path, busy)?);
        }
        Ok(Self {
            path,
            tx: None,
            writer: None,
            readers: Pool {
                conns: Mutex::new(conns),
                available: Condvar::new(),
            },
            counters: Arc::new(Counters::default()),
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn stats(&self) -> WriterStats {
        WriterStats {
            batches: self.counters.batches.load(Ordering::Relaxed),
            commits: self.counters.commits.load(Ordering::Relaxed),
            durable_commits: self.counters.durable_commits.load(Ordering::Relaxed),
        }
    }

    /// Run `f` in a read transaction on a pooled connection. The snapshot
    /// is taken at the first read and includes every batch whose ticket has
    /// resolved before `read` was called.
    pub fn read<R>(&self, f: impl FnOnce(&ReadTx<'_>) -> Result<R, DbError>) -> Result<R, DbError> {
        let mut guard = self.readers.get();
        let conn = guard.conn.as_mut().ok_or(DbError::WriterGone)?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Deferred)?;
        let r = f(&ReadTx { conn: &tx });
        // Read-only: ending it either way is fine; commit to release quickly.
        tx.commit()?;
        r
    }

    /// Queue a batch. Batches run in submission order; several queued
    /// batches share one transaction (group commit), each in its own
    /// savepoint. The ticket resolves once that transaction committed.
    pub fn submit<R, F>(&self, durability: Durability, f: F) -> Result<WriteTicket<R>, DbError>
    where
        R: Send + 'static,
        F: FnOnce(&WriteTx<'_>) -> Result<R, DbError> + Send + 'static,
    {
        let (rtx, rrx) = mpsc::sync_channel::<Result<R, DbError>>(1);
        let job: Job = Box::new(move |t: Option<&Transaction<'_>>| {
            let res = match t {
                Some(t) => run_in_savepoint(t, f),
                None => Err(DbError::CommitFailed(
                    "could not begin the transaction".into(),
                )),
            };
            Box::new(move |commit: Result<(), String>| {
                let out = match (res, commit) {
                    (Err(e), _) => Err(e),
                    (Ok(_), Err(e)) => Err(DbError::CommitFailed(e)),
                    (Ok(v), Ok(())) => Ok(v),
                };
                let _ = rtx.send(out);
            })
        });
        self.tx
            .as_ref()
            .ok_or(DbError::WriterGone)?
            .send(Request::Batch { durability, job })
            .map_err(|_| DbError::WriterGone)?;
        Ok(WriteTicket { rx: rrx })
    }

    /// [`Db::submit`] and wait.
    pub fn write<R, F>(&self, durability: Durability, f: F) -> Result<R, DbError>
    where
        R: Send + 'static,
        F: FnOnce(&WriteTx<'_>) -> Result<R, DbError> + Send + 'static,
    {
        self.submit(durability, f)?.wait()
    }

    /// Run `PRAGMA wal_checkpoint(TRUNCATE)` on the writer, after every
    /// batch queued before it.
    pub fn checkpoint(&self) -> Result<(), DbError> {
        let (rtx, rrx) = mpsc::sync_channel(1);
        self.tx
            .as_ref()
            .ok_or(DbError::WriterGone)?
            .send(Request::Checkpoint(rtx))
            .map_err(|_| DbError::WriterGone)?;
        rrx.recv().unwrap_or(Err(DbError::WriterGone))
    }

    // --- Typed convenience wrappers (each one batch) -----------------------

    pub fn register_valid_paths(
        &self,
        paths: Vec<NewPath>,
        durability: Durability,
    ) -> Result<(), DbError> {
        self.write(durability, move |t| t.register_valid_paths(&paths))
    }

    pub fn set_state(
        &self,
        path: StorePath,
        state: PathState,
        durability: Durability,
    ) -> Result<(), DbError> {
        self.write(durability, move |t| t.set_state(&path, state))
    }

    /// Set the root node and state together.
    pub fn set_content(
        &self,
        path: StorePath,
        root: Option<RootNode>,
        state: PathState,
        durability: Durability,
    ) -> Result<(), DbError> {
        self.write(durability, move |t| {
            t.set_root(&path, root.as_ref())?;
            t.set_state(&path, state)
        })
    }

    pub fn delete_paths(
        &self,
        paths: Vec<StorePath>,
        durability: Durability,
    ) -> Result<u64, DbError> {
        self.write(durability, move |t| t.delete_paths(&paths))
    }

    pub fn register_realisation(
        &self,
        r: Realisation,
        dependencies: BTreeSet<DrvOutput>,
        durability: Durability,
    ) -> Result<(), DbError> {
        self.write(durability, move |t| {
            t.register_realisation(&r, &dependencies)
        })
    }

    pub fn delete_realisation(
        &self,
        id: DrvOutput,
        durability: Durability,
    ) -> Result<bool, DbError> {
        self.write(durability, move |t| t.delete_realisation(&id))
    }

    pub fn path_info(&self, path: &StorePath) -> Result<Option<PathRecord>, DbError> {
        self.read(|r| r.path_info(path))
    }

    pub fn query_states(
        &self,
        paths: &[StorePath],
    ) -> Result<HashMap<StorePath, PathState>, DbError> {
        self.read(|r| r.query_states(paths))
    }

    pub fn query_valid(&self, paths: &[StorePath]) -> Result<BTreeSet<StorePath>, DbError> {
        self.read(|r| r.query_valid(paths))
    }

    /// [`ReadTx::all_valid`].
    pub fn all_valid(&self, paths: &[StorePath]) -> Result<bool, DbError> {
        self.read(|r| r.all_valid(paths))
    }

    pub fn references(&self, path: &StorePath) -> Result<BTreeSet<StorePath>, DbError> {
        self.read(|r| r.references(path))
    }

    pub fn referrers(&self, path: &StorePath) -> Result<BTreeSet<StorePath>, DbError> {
        self.read(|r| r.referrers(path))
    }

    pub fn realisation(&self, id: &DrvOutput) -> Result<Option<RealisationRecord>, DbError> {
        self.read(|r| r.realisation(id))
    }

    pub fn path_count(&self) -> Result<u64, DbError> {
        self.read(|r| r.path_count())
    }
}

impl Drop for Db {
    fn drop(&mut self) {
        // Closing the queue lets the writer drain and exit.
        drop(self.tx.take());
        if let Some(h) = self.writer.take() {
            let _ = h.join();
        }
    }
}

fn run_in_savepoint<R, F>(t: &Transaction<'_>, f: F) -> Result<R, DbError>
where
    F: FnOnce(&WriteTx<'_>) -> Result<R, DbError>,
{
    t.execute_batch("savepoint ekabuild_batch")?;
    let w = WriteTx {
        read: ReadTx { conn: t },
    };
    let res = match catch_unwind(AssertUnwindSafe(|| f(&w))) {
        Ok(r) => r,
        Err(_) => Err(DbError::BatchPanicked),
    };
    if res.is_err() {
        t.execute_batch("rollback to ekabuild_batch")?;
    }
    t.execute_batch("release ekabuild_batch")?;
    res
}

/// The writer side of [`DbOptions::sync_log`].
#[derive(Debug)]
struct SyncHook {
    note: PathBuf,
    wal: PathBuf,
    checkpoint_every: u64,
    last_checkpoint_len: u64,
    /// The WAL header's checkpoint sequence number when last seen.
    last_seq: Option<u32>,
}

impl SyncHook {
    /// The WAL header's checkpoint sequence number (big-endian `u32` at
    /// offset 12), which SQLite bumps whenever it restarts the WAL.
    fn wal_seq(&self) -> Option<u32> {
        use std::os::unix::fs::FileExt;
        let f = std::fs::File::open(&self.wal).ok()?;
        let mut b = [0u8; 4];
        f.read_exact_at(&mut b, 12).ok()?;
        Some(u32::from_be_bytes(b))
    }

    fn wal_len(&self) -> u64 {
        std::fs::metadata(&self.wal).map_or(0, |m| m.len())
    }

    fn note(&self, len: u64) {
        // A failed note only weakens the simulation; never fail the commit.
        let _ = crate::sync_note::write_note(&self.note, len);
    }

    /// After a committed group: note a FULL commit, then checkpoint like
    /// `wal_autocheckpoint` would, noting first.
    fn after_commit(&mut self, conn: &Connection, durable: bool) {
        let len = self.wal_len();
        let seq = self.wal_seq();
        if durable {
            self.note(len);
        } else if seq != self.last_seq && self.last_seq.is_some() {
            // This commit restarted the WAL: it rewrote the header (synced)
            // and wrote new, unsynced frames from the start. A restart needs
            // a complete checkpoint, so every older frame is already in the
            // synced DB file: only the 32-byte header must survive.
            self.note(32);
        }
        self.last_seq = seq;
        if len < self.last_checkpoint_len {
            // The WAL was truncated (restart with journal_size_limit).
            self.last_checkpoint_len = len;
        }
        if len >= self.last_checkpoint_len + self.checkpoint_every {
            // A failed passive checkpoint is retried after a later commit,
            // as with wal_autocheckpoint.
            let _ = self.checkpoint(conn, "passive");
        }
    }

    fn checkpoint(&mut self, conn: &Connection, mode: &str) -> rusqlite::Result<()> {
        let len = self.wal_len();
        self.note(len);
        self.last_checkpoint_len = len;
        conn.query_row(&format!("pragma wal_checkpoint({mode})"), [], |_| Ok(()))
    }
}

/// SQLite's automatic checkpoint (`wal_autocheckpoint`, every 1000 WAL
/// pages) runs inside the `COMMIT` that crosses the threshold, on the
/// writer thread: two fsyncs and the copy of the WAL into the DB file,
/// a few milliseconds that every queued write waits for. Without the
/// power-loss hook the writer turns it off and asks this thread instead,
/// which runs the same `PASSIVE` checkpoint on its own connection (a
/// passive checkpoint never blocks the writer; SQLite allows one
/// concurrent checkpointer). Durability is unchanged: a checkpoint only
/// copies committed frames, syncing the WAL first and the DB after.
struct Checkpointer {
    shared: Arc<(Mutex<CheckpointState>, Condvar)>,
    thread: Option<JoinHandle<()>>,
    /// Commits since the last request.
    commits: u32,
}

#[derive(Default)]
struct CheckpointState {
    requested: bool,
    stop: bool,
}

/// Committed groups between checkpoint requests.
const CHECKPOINT_EVERY_COMMITS: u32 = 16;

impl Checkpointer {
    fn start(conn: Connection) -> Result<Self, DbError> {
        let shared: Arc<(Mutex<CheckpointState>, Condvar)> = Arc::default();
        let s = Arc::clone(&shared);
        let thread = std::thread::Builder::new()
            .name("ekabuild-db-checkpoint".into())
            .spawn(move || {
                loop {
                    {
                        let (m, cv) = &*s;
                        let mut st = m.lock();
                        while !st.requested && !st.stop {
                            cv.wait(&mut st);
                        }
                        if st.stop {
                            return;
                        }
                        st.requested = false;
                    }
                    // Best effort, as an automatic checkpoint is.
                    let _ = conn.query_row("pragma wal_checkpoint(passive)", [], |_| Ok(()));
                }
            })
            .map_err(|e| DbError::Setup(format!("starting the checkpoint thread: {e}")))?;
        Ok(Self {
            shared,
            thread: Some(thread),
            commits: 0,
        })
    }

    /// After a committed group of `batches`.
    fn committed(&mut self, batches: usize) {
        self.commits += 1 + (batches as u32) / 16;
        if self.commits >= CHECKPOINT_EVERY_COMMITS {
            self.commits = 0;
            let (m, cv) = &*self.shared;
            m.lock().requested = true;
            cv.notify_one();
        }
    }
}

impl Drop for Checkpointer {
    fn drop(&mut self) {
        let (m, cv) = &*self.shared;
        m.lock().stop = true;
        cv.notify_one();
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

fn writer_loop(
    mut conn: Connection,
    rx: mpsc::Receiver<Request>,
    max_group: usize,
    counters: &Counters,
    mut hook: Option<SyncHook>,
    mut checkpointer: Option<Checkpointer>,
) {
    let mut carry: Option<Request> = None;
    loop {
        let first = match carry.take() {
            Some(r) => r,
            None => match rx.recv() {
                Ok(r) => r,
                Err(_) => {
                    // Its connection closes before the writer's, which
                    // then checkpoints and removes the WAL as the last.
                    drop(checkpointer.take());
                    return;
                }
            },
        };
        let mut group: Vec<(Durability, Job)> = Vec::new();
        match first {
            Request::Checkpoint(reply) => {
                let r = match &mut hook {
                    Some(h) => h.checkpoint(&conn, "truncate"),
                    None => conn.query_row("pragma wal_checkpoint(truncate)", [], |_| Ok(())),
                }
                .map_err(DbError::from);
                let _ = reply.send(r);
                continue;
            }
            Request::Batch { durability, job } => group.push((durability, job)),
        }
        while group.len() < max_group {
            match rx.try_recv() {
                Ok(Request::Batch { durability, job }) => group.push((durability, job)),
                Ok(other) => {
                    carry = Some(other);
                    break;
                }
                Err(_) => break,
            }
        }
        let durable = group.iter().any(|(d, _)| *d == Durability::Durable);
        let batches = group.len();
        commit_group(&mut conn, group, counters, &mut |c| {
            if let Some(h) = &mut hook {
                h.after_commit(c, durable);
            }
            if let Some(cp) = &mut checkpointer {
                cp.committed(batches);
            }
        });
    }
}

/// Runs and commits one group; `after_commit` runs after a successful
/// commit and before any ticket resolves.
fn commit_group(
    conn: &mut Connection,
    group: Vec<(Durability, Job)>,
    counters: &Counters,
    after_commit: &mut dyn FnMut(&Connection),
) {
    let durable = group.iter().any(|(d, _)| *d == Durability::Durable);
    let n = group.len() as u64;
    let mut completions: Vec<Completion> = Vec::with_capacity(group.len());
    let outcome: Result<(), String> = (|| {
        if durable {
            conn.pragma_update(None, "synchronous", "full")
                .map_err(|e| e.to_string())?;
        }
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| e.to_string());
        let tx = match tx {
            Ok(tx) => tx,
            Err(e) => {
                for (_, job) in group {
                    completions.push(job(None));
                }
                return Err(e);
            }
        };
        for (_, job) in group {
            completions.push(job(Some(&tx)));
        }
        tx.commit().map_err(|e| e.to_string())
    })();
    if durable {
        // Restore the default; failure here only affects later durability
        // and is retried by the next durable group.
        let _ = conn.pragma_update(None, "synchronous", "normal");
    }
    counters.batches.fetch_add(n, Ordering::Relaxed);
    if outcome.is_ok() {
        after_commit(conn);
        counters.commits.fetch_add(1, Ordering::Relaxed);
        if durable {
            counters.durable_commits.fetch_add(1, Ordering::Relaxed);
        }
    }
    for c in completions {
        c(outcome.clone());
    }
}
