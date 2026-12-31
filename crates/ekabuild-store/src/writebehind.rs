//! Write-behind durability for single adds (concern 203):
//! [`Store::add_deferred`] (one step), or
//! [`Store::register_ingested_deferred`] then [`Store::materialise_deferred`].
//!
//! A serial client (an evaluation sends thousands of `AddToStore`, one at a
//! time) cannot be group-committed by batching requests: each waits for its
//! reply. Making every add durable before replying cost one pack
//! `fdatasync`, two `syncfs` and one WAL `fsync` per path; upstream pays
//! none of them (`nix:src/libstore/local-store.cc`: `fsync-store-paths`
//! defaults to false and the DB runs `synchronous = normal` in WAL mode, so
//! neither the tree nor the registration is synced when the add returns).
//!
//! A deferred add instead replies once it is **crash-consistent**: the pack
//! bytes are written, the tree staged and published (`rename`), and one
//! relaxed transaction stores the object rows, the path (valid) and an
//! `unsynced_paths` row for it, all without any sync. A background flusher
//! then makes a whole window of completed adds durable at once:
//!
//! 1. one `fdatasync` of the active pack (older packs were synced when they
//!    were rotated);
//! 2. one `syncfs` of each store dir's filesystem (shared with concurrent
//!    commits, [`crate::syncfs`]);
//! 3. a relaxed write deleting those paths' `unsynced_paths` rows: it comes
//!    after the syncs, and it need not be durable itself (a lost deletion
//!    only makes the open-time check verify intact paths).
//!
//! It runs [`WriteBehindConfig::window`] after the first add it covers, or
//! at once when [`WriteBehindConfig::max_paths`] adds or
//! [`WriteBehindConfig::max_bytes`] of NAR are waiting, and when the store
//! is closed. Every durable commit that can make a path valid
//! ([`Store::materialise`], [`Store::commit_outputs`],
//! [`Store::commit_staged`], [`Store::replace_valid_content`]) first
//! flushes every deferred add completed before it; its own WAL sync then
//! covers their registrations, so a durable path never refers to a
//! deferred one that a power loss could still take away.
//!
//! **Guarantee.** A process crash loses nothing that was acknowledged (the
//! data is in the page cache). After a power loss, the DB is a prefix of
//! its commits (SQLite WAL), so a path's `unsynced_paths` row survives
//! whenever its registration does, until a flush synced its data. On open,
//! [`Store::open`] first drops index rows past the end of a pack
//! ([`crate::recovery`]), then checks every path that still has a row: a
//! valid path whose CAS content renders to its narHash and whose tree
//! hashes to its narHash stays valid; one whose tree is missing or damaged
//! has it removed and re-materialised from the CAS; one whose CAS content
//! is lost becomes invalid ("registered, no content", as in
//! [`crate::recovery`]), and so does every valid path referring to an
//! invalid one (re-materialised if its own content is intact); the
//! referrers of paths [`crate::recovery`] reset are invalidated the same
//! way, even when no row is left. Then the trees and **every** pack are
//! synced, and only then the rows deleted.
//!
//! **Ordering after a crash (concern 240).** A deferred add may store no
//! new pack bytes at all: its objects can deduplicate against those of an
//! earlier add, whose bytes sit in a pack written by a process that has
//! since crashed, not synced (the flusher syncs only its own process's
//! active pack). If the open-time check deleted that earlier add's row
//! after verifying it from the page cache, without syncing the dead
//! process's packs, then a later add sharing its objects and its flusher
//! would both treat them as durable, and a power loss could cut them: the
//! path would be reset with no row left to invalidate its referrers. So
//! the check fdatasyncs every pack on disk
//! ([`ObjectStore::sync_all_packs`]) before deleting any row: an object
//! with an index row and no `unsynced_paths` row covering it is then
//! always durable. So "valid ⇒
//! materialised" and the closure invariant hold after any crash, which
//! upstream does not guarantee after a power loss (it may keep a
//! registration whose files never reached the disk); what a power loss can
//! lose is the adds not yet covered by a WAL sync (a durable commit or a
//! checkpoint), as upstream can lose its WAL tail.
//!
//! Set `fsync-store-paths` (or `sync-before-registering`) to get the
//! synchronous commit per add instead (ekabuildd).

use std::collections::{BTreeSet, HashMap, HashSet};
use std::os::fd::AsFd;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use ekabuild_core::StorePath;
use ekabuild_db::{Db, Durability, PathState};
use parking_lot::{Condvar, Mutex};
use rusqlite::params;

use crate::error::{NarDigest, StoreError};
use crate::fsutil;
use crate::index_db::{IngestFailureRecord, record_failure};
use crate::ingest::{AddOutcome, IngestedNar, Registration};
use crate::objects::ObjectStore;
use crate::store::Store;
use crate::syncfs::SyncFs;
use crate::verify::dump_digest;

/// Migration v7 of ekabuild-store: the paths whose data may not be durable.
pub(crate) const WRITE_BEHIND_SCHEMA: &str = r#"
-- A deferred add's path until the flush that synced its pack bytes and
-- tree: checked on open after a crash (crate::writebehind).
create table unsynced_paths (
    base_name text    primary key,
    store_dir text    not null,
    seq       integer not null
) without rowid;
"#;

/// Name of the power-loss simulation's list of unsynced trees, inside the
/// sync-log directory ([`crate::powerloss`]): one `<store dir>\t<base
/// name>` line per tree published by a deferred add and not yet covered by
/// a `syncfs`.
pub const TREE_SYNC_LOG: &str = "trees.unsynced";

/// Tunables of the write-behind flusher.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct WriteBehindConfig {
    /// How long after the first add of a window it is flushed.
    pub window: Duration,
    /// Flush at once when this many adds are waiting.
    pub max_paths: usize,
    /// Flush at once when this much NAR is waiting.
    pub max_bytes: u64,
}

impl Default for WriteBehindConfig {
    fn default() -> Self {
        Self {
            window: Duration::from_millis(50),
            max_paths: 2048,
            max_bytes: 256 << 20,
        }
    }
}

impl WriteBehindConfig {
    /// Sets the flush window.
    pub fn with_window(mut self, window: Duration) -> Self {
        self.window = window;
        self
    }
}

/// What the open-time check of deferred adds found ([`Store::open`]).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WriteBehindRecovery {
    /// Paths that had an `unsynced_paths` row.
    pub unsynced: usize,
    /// Valid paths checked and found intact (CAS and tree).
    pub verified: usize,
    /// Paths made invalid: their CAS content was lost, or they refer to
    /// such a path, and they could not be made valid again.
    pub invalidated: Vec<StorePath>,
    /// Paths whose tree was missing or damaged and was written again from
    /// the CAS (or that were invalidated with a reference and became valid
    /// again with it).
    pub rematerialised: Vec<StorePath>,
}

/// A tree staged for a one-step deferred add ([`Store::stage_deferred`]),
/// not yet published; dropping it removes it.
#[derive(Debug)]
pub struct DeferredStage {
    tmp: crate::tmpdir::StoreTmpDir,
    store_dir: PathBuf,
    todo: Vec<(StorePath, ekacas::Node)>,
    root_is_dir: Vec<bool>,
}

/// A tree staged while its NAR was hashed, before its store path is known
/// ([`Store::stage_tree_hashing`], concern 213); dropping it removes it.
/// [`name`](Self::name) turns it into a [`DeferredStage`] for the path
/// computed from that hash.
#[derive(Debug)]
pub struct UnnamedStage {
    tmp: crate::tmpdir::StoreTmpDir,
    store_dir: PathBuf,
    root: ekacas::Node,
}

/// The name of an [`UnnamedStage`]'s tree in its private staging directory.
const UNNAMED: &str = "tree";

impl UnnamedStage {
    /// Gives the staged tree the name of `path` (a rename inside the
    /// private staging directory), for
    /// [`Store::commit_deferred`]. `None` if `path` is already in the store
    /// dir (the staged tree is removed; use the two-step path then).
    pub fn name(self, path: &StorePath) -> Result<Option<DeferredStage>, StoreError> {
        match rustix::fs::statat(
            self.tmp.store_fd(),
            path.base_name(),
            rustix::fs::AtFlags::SYMLINK_NOFOLLOW,
        ) {
            Err(rustix::io::Errno::NOENT) => {}
            _ => return Ok(None),
        }
        rustix::fs::renameat(self.tmp.fd(), UNNAMED, self.tmp.fd(), path.base_name())
            .map_err(|e| StoreError::io("rename", "staged tree")(e.into()))?;
        let root_is_dir = matches!(self.root, ekacas::Node::Directory { .. });
        Ok(Some(DeferredStage {
            tmp: self.tmp,
            store_dir: self.store_dir,
            todo: vec![(path.clone(), self.root)],
            root_is_dir: vec![root_is_dir],
        }))
    }
}

impl Store {
    /// Stages the tree `root` from the CAS in a private staging directory
    /// of `store_dir` **while** rendering its NAR into SHA-256, from the
    /// same verified reads: one pass where computing the narHash and then
    /// staging took two (concern 213, a tree upload by root). The narHash
    /// is also noted in the `(root → narHash)` cache. Nothing is synced (a
    /// deferred add leaves that to the write-behind flusher).
    pub fn stage_tree_hashing(
        &self,
        root: &ekacas::Node,
        store_dir: &Path,
    ) -> Result<(UnnamedStage, NarDigest), StoreError> {
        self.check_writable_store_dir(store_dir)?;
        self.sweep_staging_once(store_dir);
        let tmp = crate::tmpdir::StoreTmpDir::new(store_dir)
            .map_err(StoreError::io("create a staging directory in", store_dir))?;
        let (_, nar) = self.stage_render_path(UNNAMED.as_bytes(), root, tmp.fd())?;
        self.note_root_nar(root, &nar);
        Ok((
            UnnamedStage {
                tmp,
                store_dir: store_dir.to_path_buf(),
                root: root.clone(),
            },
            nar,
        ))
    }
}

/// One completed deferred add waiting for the flusher.
#[derive(Debug, Clone)]
struct Ready {
    base_name: String,
    seq: u64,
    store_dir: PathBuf,
}

#[derive(Debug, Default)]
struct State {
    ready: Vec<Ready>,
    ready_bytes: u64,
    first_ready: Option<Instant>,
    /// Adds completed so far.
    completed: u64,
    /// Of those, the ones made durable.
    durable: u64,
    stop: bool,
    /// Trees published and not yet synced (only with a sync log).
    tree_log: Vec<(PathBuf, String)>,
}

#[derive(Debug)]
struct Shared {
    db: Arc<Db>,
    objects: Arc<ObjectStore>,
    syncfs: Arc<SyncFs>,
    cfg: WriteBehindConfig,
    sync_log: Option<PathBuf>,
    seq: AtomicU64,
    state: Mutex<State>,
    cv: Condvar,
    flush_lock: Mutex<()>,
    /// Test hook: the flusher stops without flushing (a simulated crash).
    abandoned: AtomicBool,
}

/// The write-behind state of a [`Store`].
#[derive(Debug)]
pub(crate) struct WriteBehind {
    shared: Arc<Shared>,
    thread: Mutex<Option<JoinHandle<()>>>,
}

/// A deferred add in progress, from its registration
/// ([`Store::register_ingested_deferred`]) until it is dropped: drop it
/// once the path is materialised (or its registration rolled back); the
/// flusher then covers it.
#[derive(Debug)]
pub struct WriteBehindTicket {
    shared: Arc<Shared>,
    base_name: String,
    seq: u64,
    store_dir: PathBuf,
    bytes: u64,
}

impl WriteBehindTicket {
    pub(crate) fn base_name(&self) -> &str {
        &self.base_name
    }

    pub(crate) fn seq(&self) -> u64 {
        self.seq
    }

    /// The store dir, as stored in the row (checked UTF-8 at creation).
    pub(crate) fn store_dir_str(&self) -> &str {
        self.store_dir.to_str().unwrap_or_default()
    }

    pub(crate) fn set_bytes(&mut self, bytes: u64) {
        self.bytes = bytes;
    }
}

impl Drop for WriteBehindTicket {
    fn drop(&mut self) {
        let mut st = self.shared.state.lock();
        st.ready.push(Ready {
            base_name: std::mem::take(&mut self.base_name),
            seq: self.seq,
            store_dir: std::mem::take(&mut self.store_dir),
        });
        st.ready_bytes += self.bytes;
        st.first_ready.get_or_insert_with(Instant::now);
        st.completed += 1;
        self.shared.cv.notify_all();
    }
}

impl WriteBehind {
    pub(crate) fn new(
        db: Arc<Db>,
        objects: Arc<ObjectStore>,
        syncfs: Arc<SyncFs>,
        cfg: WriteBehindConfig,
        sync_log: Option<PathBuf>,
    ) -> Self {
        Self {
            shared: Arc::new(Shared {
                db,
                objects,
                syncfs,
                cfg,
                sync_log,
                seq: AtomicU64::new(0),
                state: Mutex::new(State::default()),
                cv: Condvar::new(),
                flush_lock: Mutex::new(()),
                abandoned: AtomicBool::new(false),
            }),
            thread: Mutex::new(None),
        }
    }

    /// Starts a deferred add of `base_name` into `store_dir` (`None` if the
    /// store dir is not UTF-8: the caller commits synchronously).
    pub(crate) fn begin(
        &self,
        base_name: &str,
        store_dir: &Path,
    ) -> Result<Option<WriteBehindTicket>, StoreError> {
        if store_dir.to_str().is_none() {
            return Ok(None);
        }
        {
            let mut t = self.thread.lock();
            if t.is_none() {
                let s = Arc::clone(&self.shared);
                *t = Some(
                    std::thread::Builder::new()
                        .name("ekabuild-write-behind".into())
                        .spawn(move || s.run())
                        .map_err(StoreError::io("spawn", "write-behind flusher"))?,
                );
            }
        }
        Ok(Some(WriteBehindTicket {
            shared: Arc::clone(&self.shared),
            base_name: base_name.to_owned(),
            seq: self.shared.seq.fetch_add(1, Ordering::Relaxed) + 1,
            store_dir: store_dir.to_path_buf(),
            bytes: 0,
        }))
    }

    /// Notes trees published without a sync (power-loss simulation only).
    pub(crate) fn note_trees(&self, store_dir: &Path, names: &[&str]) {
        let Some(log) = &self.shared.sync_log else {
            return;
        };
        let mut st = self.shared.state.lock();
        st.tree_log.extend(
            names
                .iter()
                .map(|n| (store_dir.to_path_buf(), (*n).to_owned())),
        );
        let _ = write_tree_log(log, &st.tree_log);
    }

    /// Makes every deferred add completed before this call durable.
    pub(crate) fn flush_completed(&self) -> Result<(), StoreError> {
        let target = {
            let st = self.shared.state.lock();
            if st.durable >= st.completed {
                return Ok(());
            }
            st.completed
        };
        for _ in 0..3 {
            self.shared.flush()?;
            if self.shared.state.lock().durable >= target {
                return Ok(());
            }
        }
        Err(StoreError::Other(
            "internal: write-behind flush did not cover the completed adds".into(),
        ))
    }

    /// Stops the flusher after a last flush (on close).
    pub(crate) fn shutdown(&self) {
        self.shared.state.lock().stop = true;
        self.shared.cv.notify_all();
        if let Some(t) = self.thread.lock().take() {
            let _ = t.join();
        }
        if !self.shared.abandoned.load(Ordering::Relaxed)
            && let Err(e) = self.shared.flush_as(Durability::Durable)
        {
            eprintln!("warning: write-behind flush on close failed: {e}");
        }
    }

    /// Test hook: stop the flusher without flushing, as a crash would.
    pub(crate) fn abandon(&self) {
        self.shared.abandoned.store(true, Ordering::Relaxed);
        self.shared.state.lock().stop = true;
        self.shared.cv.notify_all();
        if let Some(t) = self.thread.lock().take() {
            let _ = t.join();
        }
    }
}

impl Shared {
    fn run(&self) {
        loop {
            {
                let mut st = self.state.lock();
                loop {
                    if self.abandoned.load(Ordering::Relaxed) {
                        return;
                    }
                    if st.ready.is_empty() {
                        if st.stop {
                            return;
                        }
                        self.cv.wait(&mut st);
                        continue;
                    }
                    let full = st.ready.len() >= self.cfg.max_paths
                        || st.ready_bytes >= self.cfg.max_bytes;
                    let deadline = st.first_ready.unwrap_or_else(Instant::now) + self.cfg.window;
                    if st.stop || full || Instant::now() >= deadline {
                        break;
                    }
                    self.cv.wait_until(&mut st, deadline);
                }
            }
            if let Err(e) = self.flush() {
                eprintln!("warning: write-behind flush failed (retrying): {e}");
                if self.state.lock().stop {
                    return;
                }
                std::thread::sleep(self.cfg.window.max(Duration::from_millis(100)));
            }
        }
    }

    /// Flushes every add completed so far (see the [module docs](self)).
    fn flush(&self) -> Result<(), StoreError> {
        self.flush_as(Durability::Relaxed)
    }

    /// [`flush`](Self::flush); `durability` of the rows' deletion.
    fn flush_as(&self, durability: Durability) -> Result<(), StoreError> {
        let _serial = self.flush_lock.lock();
        let (batch, upto) = {
            let mut st = self.state.lock();
            if st.ready.is_empty() {
                return Ok(());
            }
            st.ready_bytes = 0;
            st.first_ready = None;
            (std::mem::take(&mut st.ready), st.completed)
        };
        match self.sync_and_clear(&batch, durability) {
            Ok(()) => {
                let mut st = self.state.lock();
                st.durable = st.durable.max(upto);
                self.cv.notify_all();
                Ok(())
            }
            Err(e) => {
                let mut st = self.state.lock();
                let newer = std::mem::replace(&mut st.ready, batch);
                st.ready.extend(newer);
                st.first_ready.get_or_insert_with(Instant::now);
                Err(e)
            }
        }
    }

    fn sync_and_clear(&self, batch: &[Ready], durability: Durability) -> Result<(), StoreError> {
        if let Some(log) = &self.sync_log {
            // Before the syncs: these trees may be durable from now on.
            let names: HashSet<&str> = batch.iter().map(|r| r.base_name.as_str()).collect();
            let mut st = self.state.lock();
            st.tree_log.retain(|(_, n)| !names.contains(n.as_str()));
            let _ = write_tree_log(log, &st.tree_log);
        }
        self.objects.sync()?;
        let dirs: BTreeSet<&Path> = batch.iter().map(|r| r.store_dir.as_path()).collect();
        for d in dirs {
            let fd = match fsutil::open_dir(d) {
                Ok(fd) => fd,
                // Nothing of it left to sync.
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                Err(e) => return Err(StoreError::io("open", d)(e)),
            };
            self.syncfs
                .sync(fd.as_fd())
                .map_err(StoreError::io("syncfs", d))?;
        }
        let rows: Vec<(String, i64)> = batch
            .iter()
            .map(|r| (r.base_name.clone(), r.seq as i64))
            .collect();
        // After the syncs, so the rows never go before the data is durable;
        // the deletion itself need not be durable (a lost one only makes
        // the open-time check verify paths that are intact).
        self.db.write(durability, move |t| {
            let mut stmt = t
                .conn()
                .prepare_cached("delete from unsynced_paths where base_name = ?1 and seq = ?2")?;
            for (n, s) in &rows {
                stmt.execute(params![n, s])?;
            }
            Ok(())
        })?;
        Ok(())
    }
}

fn write_tree_log(log_dir: &Path, entries: &[(PathBuf, String)]) -> std::io::Result<()> {
    use std::fmt::Write as _;
    let mut s = String::new();
    for (d, n) in entries {
        let _ = writeln!(s, "{}\t{n}", d.display());
    }
    std::fs::create_dir_all(log_dir)?;
    let path = log_dir.join(TREE_SYNC_LOG);
    let tmp = log_dir.join(format!("{TREE_SYNC_LOG}.tmp"));
    std::fs::write(&tmp, s)?;
    std::fs::rename(&tmp, path)
}

/// Reads the list of unsynced trees ([`TREE_SYNC_LOG`]) in `log_dir`.
pub fn read_tree_log(log_dir: &Path) -> Vec<(PathBuf, String)> {
    std::fs::read_to_string(log_dir.join(TREE_SYNC_LOG))
        .unwrap_or_default()
        .lines()
        .filter_map(|l| {
            let (d, n) = l.split_once('\t')?;
            Some((PathBuf::from(d), n.to_owned()))
        })
        .collect()
}

impl Store {
    /// A deferred add in one step, for a path that is not in `store_dir`
    /// yet: [`stage_deferred`](Self::stage_deferred), then
    /// [`commit_deferred`](Self::commit_deferred). `Err(ingested)` back if
    /// it does not apply: use the two-step path
    /// ([`register_ingested_deferred`](Self::register_ingested_deferred),
    /// [`materialise_deferred`](Self::materialise_deferred)) then.
    #[allow(clippy::result_large_err)]
    pub fn add_deferred(
        &self,
        ingested: IngestedNar,
        reg: &Registration,
        store_dir: &Path,
    ) -> Result<Result<(AddOutcome, WriteBehindTicket), IngestedNar>, StoreError> {
        match self.stage_deferred(&reg.path, ingested.root(), store_dir)? {
            Some(stage) => self.commit_deferred(stage, ingested, reg),
            None => Ok(Err(ingested)),
        }
    }

    /// The first half of a one-step deferred add: stages the tree `root`
    /// for `path` from the CAS in a private staging directory of
    /// `store_dir`, without syncing. `None` if `path` is already in the
    /// store dir or staging failed. It can run while the caller still
    /// checks the content (a `.drv`'s invariants); dropping the result
    /// removes the staged tree.
    pub fn stage_deferred(
        &self,
        path: &StorePath,
        root: &ekacas::Node,
        store_dir: &Path,
    ) -> Result<Option<DeferredStage>, StoreError> {
        self.check_writable_store_dir(store_dir)?;
        let store_fd = fsutil::open_dir(store_dir).map_err(StoreError::io("open", store_dir))?;
        match rustix::fs::statat(
            &store_fd,
            path.base_name(),
            rustix::fs::AtFlags::SYMLINK_NOFOLLOW,
        ) {
            Err(rustix::io::Errno::NOENT) => {}
            _ => return Ok(None),
        }
        self.sweep_staging_once(store_dir);
        let tmp = crate::tmpdir::StoreTmpDir::new(store_dir)
            .map_err(StoreError::io("create a staging directory in", store_dir))?;
        let todo = vec![(path.clone(), root.clone())];
        let mut report = crate::MaterialiseReport::default();
        let staged = self.stage_in(&todo, tmp.fd(), &mut report, None, false)?;
        if !staged.failures.is_empty() {
            return Ok(None);
        }
        Ok(Some(DeferredStage {
            tmp,
            store_dir: store_dir.to_path_buf(),
            todo,
            root_is_dir: staged.root_is_dir,
        }))
    }

    /// The second half of a one-step deferred add: publishes the staged
    /// tree (no sync), then **one** relaxed write registers the path
    /// valid, with its object rows and its `unsynced_paths` row (the
    /// two-step path takes two writes and a read). A crash between the
    /// publish and the write leaves a present-but-invalid tree, as a crash
    /// inside [`materialise`](Self::materialise) can. `stage` must be of
    /// `reg.path` and `ingested`'s root. Drop the ticket after the
    /// caller's own steps. `Err(ingested)` back if the tree could not be
    /// published (something appeared in the way) or `reg` has no
    /// metadata.
    #[allow(clippy::result_large_err)]
    pub fn commit_deferred(
        &self,
        stage: DeferredStage,
        ingested: IngestedNar,
        reg: &Registration,
    ) -> Result<Result<(AddOutcome, WriteBehindTicket), IngestedNar>, StoreError> {
        let name = reg.path.base_name();
        if reg.info.is_none()
            || stage.todo.first().map(|(p, n)| (p, n)) != Some((&reg.path, ingested.root()))
        {
            return Ok(Err(ingested));
        }
        let store_dir = stage.store_dir.clone();
        let Some(mut ticket) = self.write_behind().begin(name, &store_dir)? else {
            return Ok(Err(ingested));
        };
        ticket.set_bytes(ingested.nar().size);
        let mut report = crate::MaterialiseReport::default();
        let published = self.publish_from(
            &stage.todo,
            &stage.root_is_dir,
            &HashMap::new(),
            stage.tmp.fd(),
            stage.tmp.store_fd(),
            &mut report,
            false,
        )?;
        let _ = stage.tmp.remove();
        if published.is_empty() {
            return Ok(Err(ingested));
        }
        self.write_behind().note_trees(&store_dir, &[name]);
        let r = self
            .register_batch_inner(vec![(ingested, reg.clone())], Some(&ticket), true)
            .and_then(|mut out| {
                out.pop().unwrap_or_else(|| {
                    Err(StoreError::Other("internal: empty batch result".into()))
                })
            });
        match r {
            Ok(outcome) => Ok(Ok((outcome, ticket))),
            Err(e) => {
                // Not registered: the tree goes again.
                let t = store_dir.join(name);
                let _ = fsutil::make_tree_writable(&t);
                let _ = fsutil::remove_tree(&t);
                Err(e)
            }
        }
    }

    /// Makes every deferred add completed so far durable (one pack sync,
    /// one `syncfs` per store dir and one durable DB write), without
    /// waiting for the flusher's window. See [`crate::writebehind`].
    pub fn flush_write_behind(&self) -> Result<(), StoreError> {
        self.write_behind().flush_completed()
    }

    /// Test hook for crash tests: stops the write-behind flusher without
    /// flushing, so dropping the store leaves the deferred adds as a crash
    /// would.
    #[doc(hidden)]
    pub fn abandon_write_behind(&self) {
        self.write_behind().abandon();
    }

    /// The open-time check of deferred adds (see the [module docs](self)).
    pub(crate) fn recover_write_behind(&self) -> Result<WriteBehindRecovery, StoreError> {
        let mut report = WriteBehindRecovery::default();
        let rows: Vec<(String, String)> = self.db().read(|r| {
            let mut stmt = r
                .conn()
                .prepare("select base_name, store_dir from unsynced_paths order by seq")?;
            let rows = stmt.query_map([], |row| Ok((row.get(0)?, row.get(1)?)))?;
            Ok(rows.collect::<Result<Vec<_>, _>>()?)
        })?;
        // Paths `recovery` reset (their objects were lost) need the check
        // too, even with no unsynced row left: their valid referrers must
        // not stay valid (concern 240).
        if rows.is_empty() && self.recovery_on_open().paths_reset.is_empty() {
            return Ok(report);
        }
        report.unsynced = rows.len();
        // Every path checked, by store dir.
        let mut dir_of: HashMap<StorePath, PathBuf> = HashMap::new();
        let mut bad_tree: Vec<StorePath> = Vec::new();
        let mut lost: Vec<StorePath> = Vec::new();
        // Registered but not valid (the crash came before the add made it
        // valid, or `recovery` reset it): no valid path may refer to them.
        let mut gone: Vec<StorePath> = self.recovery_on_open().paths_reset.clone();
        for (name, dir) in &rows {
            let Ok(p) = StorePath::from_base_name(name) else {
                continue;
            };
            let dir = PathBuf::from(dir);
            let Some(rec) = self.path_record(&p)? else {
                continue;
            };
            if rec.state != PathState::Materialised {
                gone.push(p);
                continue;
            }
            let want = NarDigest {
                hash: rec.info.info.nar_hash.clone(),
                size: rec.info.info.nar_size,
            };
            let cas_ok = rec.root.is_some() && self.nar_digest(&p).is_ok_and(|d| d == want);
            let tree_ok = dump_digest(&dir.join(name)).is_ok_and(|d| d == want);
            if !tree_ok {
                bad_tree.push(p.clone());
            }
            if !cas_ok {
                lost.push(p.clone());
            }
            if cas_ok && tree_ok {
                report.verified += 1;
            }
            dir_of.insert(p, dir);
        }
        // Invalid: the damaged ones and, transitively, their valid
        // referrers.
        let mut invalid: BTreeSet<StorePath> = bad_tree.iter().chain(&lost).cloned().collect();
        let mut stack: Vec<StorePath> = invalid.iter().chain(&gone).cloned().collect();
        while let Some(p) = stack.pop() {
            for r in self.db().referrers(&p)? {
                if r != p
                    && !invalid.contains(&r)
                    && self
                        .path_record(&r)?
                        .is_some_and(|rec| rec.state == PathState::Materialised)
                {
                    invalid.insert(r.clone());
                    stack.push(r);
                }
            }
        }
        if !invalid.is_empty() {
            let demote: Vec<StorePath> = invalid.iter().cloned().collect();
            let reset = lost.clone();
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_secs() as i64);
            self.db().write(Durability::Durable, move |t| {
                for p in &demote {
                    t.set_state(p, PathState::CasOnly)?;
                }
                for p in &reset {
                    t.set_root(p, None)?;
                    record_failure(
                        t.conn(),
                        &IngestFailureRecord {
                            base_name: p.base_name().to_owned(),
                            expected_hash: None,
                            expected_size: None,
                            actual_hash: None,
                            actual_size: None,
                            reason: "recovery: a deferred add's content was lost to a crash \
                                     before it was synced; content must be re-ingested"
                                .into(),
                            time: now,
                        },
                    )?;
                }
                Ok(())
            })?;
        }
        // Remove the damaged trees, then write them again from the CAS
        // (referrers on disk intact are adopted after re-hashing): those
        // with content whose references are valid or among them.
        let fallback = rows.first().map(|(_, d)| PathBuf::from(d));
        let mut again_ok: BTreeSet<StorePath> = invalid
            .iter()
            .filter(|p| !lost.contains(p))
            .cloned()
            .collect();
        loop {
            let mut drop_one = None;
            'outer: for p in &again_ok {
                for r in self.db().references(p)? {
                    if r != *p
                        && !again_ok.contains(&r)
                        && !self
                            .path_record(&r)?
                            .is_some_and(|rec| rec.state == PathState::Materialised)
                    {
                        drop_one = Some(p.clone());
                        break 'outer;
                    }
                }
            }
            match drop_one {
                Some(p) => {
                    again_ok.remove(&p);
                }
                None => break,
            }
        }
        let mut by_dir: HashMap<PathBuf, Vec<StorePath>> = HashMap::new();
        for p in &invalid {
            let Some(dir) = dir_of.get(p).cloned().or_else(|| fallback.clone()) else {
                continue;
            };
            if bad_tree.contains(p) {
                let t = dir.join(p.base_name());
                if std::fs::symlink_metadata(&t).is_ok() {
                    let _ = fsutil::make_tree_writable(&t);
                    fsutil::remove_tree(&t).map_err(StoreError::io("remove", &t))?;
                }
            }
            if again_ok.contains(p) {
                by_dir.entry(dir).or_default().push(p.clone());
            }
        }
        let mut again: HashSet<StorePath> = HashSet::new();
        for (dir, paths) in &by_dir {
            match self.materialise(paths, dir) {
                Ok(m) => again.extend(m.materialised.into_iter().chain(m.adopted)),
                Err(e) => eprintln!(
                    "warning: re-materialising paths in '{}' after a crash: {e}",
                    dir.display()
                ),
            }
        }
        report.rematerialised = invalid
            .iter()
            .filter(|p| again.contains(*p))
            .cloned()
            .collect();
        report.invalidated = invalid.into_iter().filter(|p| !again.contains(p)).collect();
        // What survived is durable from here on. Every pack, not only this
        // process's (it has none yet): the checks above read the dead
        // process's unsynced pack tails back from the page cache, and once
        // the rows are gone a later add may deduplicate against those
        // objects and be flushed without them ever being synced, so a power
        // loss would then take away the content of paths with no row left
        // to check: a valid path referring to a reset one (concern 240).
        if let Some(log) = &self.config().sync_log {
            let _ = write_tree_log(log, &[]);
        }
        self.objects().sync_all_packs()?;
        let dirs: BTreeSet<PathBuf> = rows.iter().map(|(_, d)| PathBuf::from(d)).collect();
        for d in &dirs {
            if let Ok(fd) = fsutil::open_dir(d) {
                self.syncfs(fd.as_fd())
                    .map_err(StoreError::io("syncfs", d))?;
            }
        }
        self.db().write(Durability::Durable, |t| {
            t.conn().execute("delete from unsynced_paths", [])?;
            Ok(())
        })?;
        Ok(report)
    }
}
