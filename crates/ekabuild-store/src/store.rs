//! [`Store`]: a state directory with the metadata DB, the CAS and the
//! materialisation staging area.

use std::os::fd::{AsFd, OwnedFd};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use ekabuild_core::StorePath;
use ekabuild_db::{Db, DbOptions, Durability, PathRecord, PathState, RootNode};
use ekacas::{BlobDigest, DirectoryDigest, Node, SymlinkTarget};
use rustix::fs::{
    AtFlags, FileType, FlockOperation, Mode, OFlags, RenameFlags, chmodat, flock, open,
    renameat_with, statat,
};

use crate::coexist::{CoexistState, Coexistence, StoreMode};
use crate::error::{NarDigest, StoreError};
use crate::fsutil;
use crate::index_db::{self, IngestFailureRecord, STORE_MIGRATIONS, SqliteIndex};
use crate::materialise::MaterialiseReport;
use crate::objects::{ObjectStore, PACK_TARGET_SIZE, StoreOptions};
use crate::pipeline::IngestPool;
use crate::powerloss::WAL_SYNC_LOG;
use crate::recovery::RecoveryReport;

/// Tunables for [`Store::open`].
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct StoreConfig {
    /// Durability of ingest commits (object rows + path rows). Pack bytes
    /// are always fsynced first, so `Relaxed` (`synchronous=NORMAL`) is
    /// crash-consistent: a commit lost to power failure leaves only orphaned
    /// pack bytes.
    pub ingest_durability: Durability,
    /// Number of DB reader connections (object lookups happen on these
    /// during ingest, so it should cover the ingest parallelism).
    pub readers: usize,
    /// Pack rotation size (tests use small values).
    pub pack_target_size: u64,
    /// Worker threads for intra-path parallel ingest (zstd and record
    /// encoding, see `pipeline.rs`); 0 ingests every path sequentially on
    /// the calling thread. The stored result is identical either way.
    pub ingest_threads: usize,
    /// NARs smaller than this (by their expected size) are ingested
    /// sequentially.
    pub parallel_ingest_min: u64,
    /// Store-wide cap on raw bytes handed to ingest workers and not yet
    /// appended.
    pub ingest_inflight_cap: usize,
    /// Test hook for power-loss simulation: if set, the packs and the DB
    /// record, in files in this directory, how much of each pack and of the
    /// WAL may be durable (see [`crate::powerloss`]).
    pub sync_log: Option<PathBuf>,
    /// Coexistence with C++ Nix; the default is `Auto` against the system
    /// state dir (see [`crate::coexist`]).
    pub coexist: Coexistence,
    /// The flusher of deferred adds ([`crate::writebehind`]).
    pub write_behind: crate::writebehind::WriteBehindConfig,
}

impl Default for StoreConfig {
    fn default() -> Self {
        let cpus = std::thread::available_parallelism().map_or(8, |n| n.get());
        Self {
            ingest_durability: Durability::Relaxed,
            // Ingest threads and pipeline prechecks both look objects up.
            readers: 2 * cpus + 4,
            pack_target_size: PACK_TARGET_SIZE,
            ingest_threads: cpus,
            parallel_ingest_min: 64 << 20,
            ingest_inflight_cap: 256 << 20,
            sync_log: None,
            coexist: Coexistence::default(),
            write_behind: crate::writebehind::WriteBehindConfig::default(),
        }
    }
}

impl StoreConfig {
    /// Sets the pack rotation size.
    pub fn with_pack_target_size(mut self, size: u64) -> Self {
        self.pack_target_size = size;
        self
    }

    /// A private store: [`Coexistence::Isolated`] (tests, tools).
    pub fn isolated() -> Self {
        Self::default().with_coexist(Coexistence::Isolated)
    }

    /// Sets the coexistence configuration.
    pub fn with_coexist(mut self, c: Coexistence) -> Self {
        self.coexist = c;
        self
    }

    /// Sets the number of parallel ingest workers (0: sequential).
    pub fn with_ingest_threads(mut self, n: usize) -> Self {
        self.ingest_threads = n;
        self
    }

    /// Sets the store-wide cap on raw bytes queued for ingest workers.
    pub fn with_ingest_inflight_cap(mut self, bytes: usize) -> Self {
        self.ingest_inflight_cap = bytes;
        self
    }

    /// Sets the size from which NARs are ingested in parallel.
    pub fn with_parallel_ingest_min(mut self, size: u64) -> Self {
        self.parallel_ingest_min = size;
        self
    }

    /// Enables the power-loss test hook ([`StoreConfig::sync_log`]).
    pub fn with_sync_log(mut self, dir: impl Into<PathBuf>) -> Self {
        self.sync_log = Some(dir.into());
        self
    }

    /// Sets the write-behind flusher's tunables.
    pub fn with_write_behind(mut self, c: crate::writebehind::WriteBehindConfig) -> Self {
        self.write_behind = c;
        self
    }

    /// Sets the ingest commit durability.
    pub fn with_ingest_durability(mut self, d: Durability) -> Self {
        self.ingest_durability = d;
        self
    }
}

/// An ekabuild store state directory:
///
/// ```text
/// <state>/lock                    # flock held exclusively while open
/// <state>/db/ekabuild.sqlite      # metadata DB + object index
/// <state>/cas/packs/pack-*.ekp    # object packs
/// <state>/cas/staging/            # legacy staging (cleaned on open)
/// <store_dir>/tmp-ekabuild-*/     # materialisation staging (crate::tmpdir)
/// ```
///
/// Opening takes an exclusive `flock` on `<state>/lock` (released by the
/// kernel if the process dies) and then removes every leftover in the
/// staging directory: staging content is never referenced by the DB, so a
/// crash mid-materialisation leaves nothing to recover.
#[derive(Debug)]
pub struct Store {
    state_dir: PathBuf,
    db: Arc<Db>,
    objects: Arc<ObjectStore>,
    config: StoreConfig,
    staging: PathBuf,
    staging_cleaned: usize,
    /// Store dirs whose stale staging directories were swept.
    swept: parking_lot::Mutex<std::collections::HashSet<PathBuf>>,
    batch_seq: AtomicU64,
    /// `syncfs` group commit across concurrent commits.
    syncfs: Arc<crate::syncfs::SyncFs>,
    /// Deferred adds ([`crate::writebehind`]).
    write_behind: crate::writebehind::WriteBehind,
    write_behind_recovery: crate::writebehind::WriteBehindRecovery,
    /// Group commit of staged trees ([`Store::submit_staged`]).
    adopt_queue: crate::adopt::AdoptQueue,
    ingest_pool: Option<IngestPool>,
    /// The `(root → narHash)` cache ([`crate::manifest::RootHashCache`]).
    root_hashes: crate::manifest::RootHashCache,
    recovery: RecoveryReport,
    coexist: CoexistState,
    /// Served read-only (`local?read-only=true`): every write into a store
    /// dir is refused ([`Store::set_read_only`]).
    read_only: std::sync::atomic::AtomicBool,
    _lock: OwnedFd,
}

impl Store {
    /// Opens (creating if needed) the store state in `state_dir`.
    ///
    /// First the coexistence policy runs ([`crate::coexist`]): on Refuse
    /// this fails with [`StoreError::Refused`] before anything is created;
    /// in Owner mode the fence is held until the Store is dropped. Then the
    /// state dir is locked, staging is cleaned, and the object index is
    /// checked against the packs ([`Store::recovery_on_open`]).
    pub fn open(state_dir: impl AsRef<Path>, config: StoreConfig) -> Result<Self, StoreError> {
        let state_dir = state_dir.as_ref().to_path_buf();
        let coexist = crate::coexist::negotiate(&config.coexist)?;
        for d in ["db", "cas/packs", "cas/staging"] {
            let p = state_dir.join(d);
            std::fs::create_dir_all(&p).map_err(StoreError::io("create", &p))?;
        }
        let lock_path = state_dir.join("lock");
        let lock = open(
            &lock_path,
            OFlags::RDWR | OFlags::CREATE | OFlags::CLOEXEC,
            Mode::from_raw_mode(0o600),
        )
        .map_err(|e| StoreError::io("open", &lock_path)(e.into()))?;
        match flock(&lock, FlockOperation::NonBlockingLockExclusive) {
            Ok(()) => {}
            Err(rustix::io::Errno::WOULDBLOCK) => return Err(StoreError::Locked(state_dir)),
            Err(e) => return Err(StoreError::io("flock", &lock_path)(e.into())),
        }

        let staging = state_dir.join("cas/staging");
        let sfd = fsutil::open_dir(&staging).map_err(StoreError::io("open", &staging))?;
        let staging_cleaned =
            fsutil::clear_dir_fd(sfd.as_fd()).map_err(StoreError::io("clean", &staging))?;

        let db = Arc::new(Db::open(
            state_dir.join("db/ekabuild.sqlite"),
            DbOptions {
                // The lease tables are their own domain (M6b).
                migrations: vec![
                    STORE_MIGRATIONS,
                    crate::lease::LEASE_MIGRATIONS,
                    crate::dialin::DIALIN_MIGRATIONS,
                ],
                readers: config.readers.max(1),
                sync_log: config.sync_log.as_ref().map(|d| d.join(WAL_SYNC_LOG)),
                ..DbOptions::default()
            },
        )?);
        let index = Arc::new(SqliteIndex::new(Arc::clone(&db), config.ingest_durability));
        let objects = Arc::new(ObjectStore::open_with(
            &state_dir.join("cas"),
            index,
            StoreOptions::default()
                .with_pack_target_size(config.pack_target_size)
                .with_sync_log(config.sync_log.clone()),
        )?);
        let recovery = crate::recovery::recover_on_open(&db, &objects)?;
        let ingest_pool = match config.ingest_threads {
            0 => None,
            n => Some(IngestPool::new(n, config.ingest_inflight_cap)?),
        };
        let syncfs = Arc::new(crate::syncfs::SyncFs::default());
        let write_behind = crate::writebehind::WriteBehind::new(
            Arc::clone(&db),
            Arc::clone(&objects),
            Arc::clone(&syncfs),
            config.write_behind,
            config.sync_log.clone(),
        );
        let mut store = Self {
            state_dir,
            db,
            objects,
            config,
            staging,
            staging_cleaned,
            swept: parking_lot::Mutex::new(std::collections::HashSet::new()),
            batch_seq: AtomicU64::new(0),
            syncfs,
            write_behind,
            write_behind_recovery: Default::default(),
            adopt_queue: crate::adopt::AdoptQueue::default(),
            ingest_pool,
            root_hashes: crate::manifest::RootHashCache::default(),
            recovery,
            coexist,
            read_only: std::sync::atomic::AtomicBool::new(false),
            _lock: lock,
        };
        store.write_behind_recovery = store.recover_write_behind()?;
        Ok(store)
    }

    /// What the open-time check of deferred adds found
    /// ([`crate::writebehind`]).
    pub fn write_behind_recovery(&self) -> &crate::writebehind::WriteBehindRecovery {
        &self.write_behind_recovery
    }

    pub(crate) fn write_behind(&self) -> &crate::writebehind::WriteBehind {
        &self.write_behind
    }

    /// The state directory.
    pub fn state_dir(&self) -> &Path {
        &self.state_dir
    }

    /// The metadata DB.
    pub fn db(&self) -> &Arc<Db> {
        &self.db
    }

    /// The CAS object store.
    pub fn objects(&self) -> &ObjectStore {
        &self.objects
    }

    /// The configuration the store was opened with.
    pub fn config(&self) -> &StoreConfig {
        &self.config
    }

    /// The materialisation staging directory.
    pub fn staging_dir(&self) -> &Path {
        &self.staging
    }

    /// How many leftover staging entries [`open`](Self::open) removed.
    pub fn staging_cleaned_on_open(&self) -> usize {
        self.staging_cleaned
    }

    /// What the open-time consistency check found and repaired.
    pub fn recovery_on_open(&self) -> &RecoveryReport {
        &self.recovery
    }

    /// The coexistence mode the store was opened in.
    pub fn mode(&self) -> StoreMode {
        self.coexist.mode
    }

    /// Non-blocking coexistence findings of the open-time decision.
    pub fn coexist_warnings(&self) -> &[ekabuild_coexist::Finding] {
        &self.coexist.warnings
    }

    /// The fence, in Owner mode (e.g. to hand its fd to systemd's fd store).
    pub fn fence(&self) -> Option<&ekabuild_coexist::Fence> {
        self.coexist.fence.as_ref()
    }

    /// Fails unless this Store may write into `store_dir`: in Guest mode
    /// the shared store dir, and for an isolated Store `/nix/store`, are
    /// never written.
    pub fn check_writable_store_dir(&self, store_dir: &Path) -> Result<(), StoreError> {
        if self.is_read_only() {
            return Err(StoreError::ReadOnlyStore {
                path: store_dir.to_path_buf(),
            });
        }
        if let Some(p) = &self.coexist.protected_store_dir
            && crate::coexist::is_within(store_dir, p)
        {
            return Err(StoreError::ReadOnlyStoreDir {
                path: store_dir.to_path_buf(),
                mode: self.coexist.mode,
            });
        }
        Ok(())
    }

    /// Refuses (or again allows) every write into a store dir from now on
    /// ([`StoreError::ReadOnlyStore`]): the daemon serving
    /// `local?read-only=true`. Set after opening, so that recovery on open
    /// still runs.
    pub fn set_read_only(&self, on: bool) {
        self.read_only
            .store(on, std::sync::atomic::Ordering::Relaxed);
    }

    /// Whether [`Store::set_read_only`] is on.
    pub fn is_read_only(&self) -> bool {
        self.read_only.load(std::sync::atomic::Ordering::Relaxed)
    }

    pub(crate) fn objects_arc(&self) -> &Arc<ObjectStore> {
        &self.objects
    }

    pub(crate) fn root_hashes(&self) -> &crate::manifest::RootHashCache {
        &self.root_hashes
    }

    pub(crate) fn ingest_pool(&self) -> Option<&IngestPool> {
        self.ingest_pool.as_ref()
    }

    /// Records that `store_dir` is being swept; `false` if it was before.
    pub(crate) fn mark_store_dir_swept(&self, store_dir: &Path) -> bool {
        self.swept.lock().insert(store_dir.to_path_buf())
    }

    /// `syncfs(fd)`, shared with concurrent commits on the same
    /// filesystem ([`crate::syncfs`]).
    pub(crate) fn syncfs(&self, fd: std::os::fd::BorrowedFd<'_>) -> std::io::Result<()> {
        self.syncfs.sync(fd)
    }

    pub(crate) fn adopt_queue(&self) -> &crate::adopt::AdoptQueue {
        &self.adopt_queue
    }

    pub(crate) fn next_batch_id(&self) -> u64 {
        self.batch_seq.fetch_add(1, Ordering::Relaxed)
    }

    /// The registered record of `path`, if any.
    pub fn path_record(&self, path: &StorePath) -> Result<Option<PathRecord>, StoreError> {
        Ok(self.db.path_info(path)?)
    }

    /// The CAS root node of `path`, or `None` if its content is not
    /// ingested (or it is not registered).
    pub fn root_node(&self, path: &StorePath) -> Result<Option<Node>, StoreError> {
        match self.path_record(path)? {
            Some(PathRecord { root: Some(r), .. }) => Ok(Some(node_from_root(&r)?)),
            _ => Ok(None),
        }
    }

    /// Every registered path that has a root node (content in the CAS).
    pub fn paths_with_content(&self) -> Result<Vec<StorePath>, StoreError> {
        self.paths_where("root_kind is not null")
    }

    /// Every registered path in state `materialised`.
    pub fn materialised_paths(&self) -> Result<Vec<StorePath>, StoreError> {
        self.paths_where("state = 1")
    }

    fn paths_where(&self, cond: &'static str) -> Result<Vec<StorePath>, StoreError> {
        let names = self.db.read(|r| {
            let mut stmt = r.conn().prepare(&format!(
                "select base_name from paths where {cond} order by base_name"
            ))?;
            let rows = stmt.query_map([], |row| row.get::<_, String>(0))?;
            Ok(rows.collect::<Result<Vec<_>, _>>()?)
        })?;
        names
            .iter()
            .map(|n| {
                StorePath::from_base_name(n)
                    .map_err(|e| StoreError::Other(format!("bad base name '{n}' in DB: {e}")))
            })
            .collect()
    }

    /// Recorded ingest failures (e.g. narHash mismatches during import).
    pub fn ingest_failures(&self) -> Result<Vec<IngestFailureRecord>, StoreError> {
        Ok(self.db.read(|r| index_db::list_failures(r.conn()))?)
    }

    /// Every object row of the index.
    pub fn indexed_objects(&self) -> Result<Vec<crate::objects::ObjectEntry>, StoreError> {
        Ok(self.db.read(|r| index_db::all_objects(r.conn()))?)
    }
}

impl Drop for Store {
    /// Flushes the deferred adds ([`crate::writebehind`]) before the store
    /// lock is released.
    fn drop(&mut self) {
        self.write_behind.shutdown();
    }
}

/// The result of [`Store::repair_from_cas`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CasRepair {
    /// The tree was rewritten from verified CAS content and is valid.
    Repaired,
    /// The path has no content in the CAS: rebuild or substitute it.
    NoContent,
    /// The CAS content does not verify (missing or corrupt objects, or a
    /// narHash mismatch): rebuild or substitute it.
    Corrupt(String),
}

impl Store {
    /// Present-but-invalid recovery: deletes whatever is at
    /// `<store_dir>/<path>` unless the path is valid (materialised), as
    /// upstream deletes an invalid output path before building it
    /// (`derivation-building-goal.cc`). Returns whether something was
    /// deleted. Fails for a valid path. A cas-only registration is kept
    /// (the next registration overwrites it).
    pub fn remove_invalid_path(
        &self,
        store_dir: &Path,
        path: &StorePath,
    ) -> Result<bool, StoreError> {
        self.check_writable_store_dir(store_dir)?;
        if let Some(rec) = self.path_record(path)?
            && rec.state == PathState::Materialised
        {
            return Err(StoreError::Other(format!(
                "refusing to delete '{path}': it is valid"
            )));
        }
        let sfd = fsutil::open_dir(store_dir).map_err(StoreError::io("open", store_dir))?;
        match fsutil::remove_tree_at(sfd.as_fd(), path.base_name().as_bytes()) {
            Ok(()) => Ok(true),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
            Err(e) => Err(StoreError::io("remove", store_dir.join(path.base_name()))(
                e,
            )),
        }
    }

    /// Re-registers the valid path `path` with new content, as a repairing
    /// substitution whose NAR differs from the registered one does
    /// upstream (`LocalStore::addToStore` with `repair`, then
    /// `registerValidPath` → `updatePathInfo`, which takes the new
    /// narHash, narSize, `ultimate`, signatures and content address; the
    /// references and deriver are kept), e.g. a non-reproducible
    /// input-addressed path (concern 202).
    ///
    /// `ingested` is the new content (checked by the caller), and `swap`
    /// puts its tree in place under `store_dir`. The order is that of
    /// [`commit_outputs`](Self::commit_outputs): the packs are synced,
    /// `swap` runs, `syncfs`, then one durable write stores the object
    /// rows and the new metadata and root node. A crash between the swap
    /// and the write leaves the new tree registered with the old narHash
    /// (as upstream, which also restores before it registers); the next
    /// `--repair` fixes it.
    pub fn replace_valid_content(
        &self,
        store_dir: &Path,
        path: &StorePath,
        ingested: crate::IngestedNar,
        new_info: &ekabuild_core::UnkeyedValidPathInfo,
        swap: impl FnOnce() -> Result<(), StoreError>,
    ) -> Result<(), StoreError> {
        self.check_writable_store_dir(store_dir)?;
        self.write_behind().flush_completed()?;
        let entries = self.objects().prepare_commit_set(ingested.commit_set())?;
        swap()?;
        let sfd = fsutil::open_dir(store_dir).map_err(StoreError::io("open", store_dir))?;
        self.syncfs(sfd.as_fd())
            .map_err(StoreError::io("syncfs", store_dir))?;
        let root = root_from_node(ingested.root());
        let nar = ingested.nar().clone();
        let p = path.clone();
        let info = new_info.clone();
        let entries = self.db().write(Durability::Durable, move |t| {
            let Some(rec) = t.path_info(&p)? else {
                return Err(ekabuild_db::DbError::InvalidPath(p.to_string()));
            };
            index_db::insert_object_rows(t.conn(), &entries)?;
            let mut i = rec.info.info.clone();
            i.nar_hash = nar.hash.clone();
            i.nar_size = nar.size;
            i.ultimate = info.ultimate;
            i.sigs = info.sigs.clone();
            i.ca = info.ca.clone();
            let mut np = ekabuild_db::NewPath::new(
                ekabuild_core::ValidPathInfo {
                    path: p.clone(),
                    info: i,
                },
                PathState::Materialised,
            );
            np.root = Some(root);
            np.drv_outputs = t.derivation_outputs(&p)?;
            t.replace_path(&np)?;
            index_db::clear_failure(t.conn(), p.base_name())?;
            Ok(entries)
        })?;
        self.objects().mark_committed(&entries);
        drop(ingested);
        Ok(())
    }

    /// CAS-first repair (`--repair`): if the path's content in the CAS
    /// verifies (every object, and the rendered NAR against the registered
    /// narHash), rewrites its tree under `store_dir` from the CAS, without
    /// rebuilding or substituting. Upstream cannot do this; it always
    /// rebuilds or re-substitutes (`replaceValidPath`).
    ///
    /// **No invalid window** (docs/concerns.md #64): the new tree is
    /// staged in a locked temporary directory in the store dir, made
    /// canonical and synced, then exchanged with the old tree atomically
    /// ([`crate::swap`]); the path stays materialised (valid) in the DB
    /// throughout, and every reader sees the old tree or the new one. A
    /// path that was not valid (cas-only) is marked materialised once its
    /// tree is in place. On a file system without `RENAME_EXCHANGE` it
    /// falls back to [`repair_from_cas_aside`](Self::repair_from_cas_aside).
    pub fn repair_from_cas(
        &self,
        store_dir: &Path,
        path: &StorePath,
    ) -> Result<CasRepair, StoreError> {
        self.check_writable_store_dir(store_dir)?;
        let rec = self
            .path_record(path)?
            .ok_or_else(|| StoreError::NotRegistered(path.to_string()))?;
        let node = match self.verified_cas_root(path, &rec)? {
            Ok(n) => n,
            Err(no) => return Ok(no),
        };
        let was_valid = rec.state == PathState::Materialised;
        let store_fd = fsutil::open_dir(store_dir).map_err(StoreError::io("open", store_dir))?;
        let batch = crate::tmpdir::StoreTmpDir::new(store_dir)
            .map_err(StoreError::io("create a staging directory in", store_dir))?;
        let mut report = MaterialiseReport::default();
        let staged = self.stage_in(
            &[(path.clone(), node.clone())],
            batch.fd(),
            &mut report,
            None,
            true,
        )?;
        if let Some(reason) = staged.failures.get(&0) {
            return Err(StoreError::Other(format!("repairing '{path}': {reason}")));
        }
        let name = path.base_name();
        match crate::swap::swap_into_place(store_fd.as_fd(), batch.fd(), name, name, &|fd| {
            self.syncfs(fd)
        }) {
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::Unsupported => {
                drop(batch);
                return self.repair_from_cas_aside(store_dir, path, &rec, node);
            }
            Err(e) => return Err(StoreError::io("replace", store_dir.join(name))(e)),
        }
        batch
            .remove()
            .map_err(StoreError::io("remove a staging directory in", store_dir))?;
        if !was_valid {
            let p = path.clone();
            self.db.write(Durability::Durable, move |t| {
                t.set_state(&p, PathState::Materialised)
            })?;
        }
        Ok(CasRepair::Repaired)
    }

    /// The root of `path`'s content in the CAS if it verifies against the
    /// registered narHash; otherwise why the CAS cannot repair it.
    fn verified_cas_root(
        &self,
        path: &StorePath,
        rec: &PathRecord,
    ) -> Result<Result<Node, CasRepair>, StoreError> {
        let Some(root) = &rec.root else {
            return Ok(Err(CasRepair::NoContent));
        };
        let want = NarDigest {
            hash: rec.info.info.nar_hash.clone(),
            size: rec.info.info.nar_size,
        };
        match self.nar_digest(path) {
            Ok(got) if got == want => {}
            Ok(got) => {
                return Ok(Err(CasRepair::Corrupt(format!(
                    "CAS content of '{path}' has {got}, registered {want}"
                ))));
            }
            Err(e) => return Ok(Err(CasRepair::Corrupt(e.to_string()))),
        }
        Ok(Ok(node_from_root(root)?))
    }

    /// The fallback of [`repair_from_cas`](Self::repair_from_cas) where the
    /// store dir's file system cannot exchange two paths: the path is
    /// marked cas-only (durably) before its old tree is moved into a
    /// locked temporary directory in the store dir ([`crate::tmpdir`]),
    /// and materialised again only after the new tree is published and
    /// synced, so it is never valid without a tree (but briefly invalid).
    /// A crash in between leaves it cas-only and the old tree in an
    /// unlocked temporary directory, which the next GC removes.
    fn repair_from_cas_aside(
        &self,
        store_dir: &Path,
        path: &StorePath,
        rec: &PathRecord,
        node: Node,
    ) -> Result<CasRepair, StoreError> {
        let was_valid = rec.state == PathState::Materialised;
        let store_fd = fsutil::open_dir(store_dir).map_err(StoreError::io("open", store_dir))?;
        let aside = crate::tmpdir::StoreTmpDir::new(store_dir)
            .map_err(StoreError::io("create a temporary directory in", store_dir))?;
        let staging_fd = aside.fd();
        let name = path.base_name();
        if was_valid {
            let p = path.clone();
            self.db.write(Durability::Durable, move |t| {
                t.set_state(&p, PathState::CasOnly)
            })?;
        }
        // Move the old tree (if any) aside, into staging.
        let old = format!("repair-old-{}-{}", std::process::id(), self.next_batch_id());
        let had_old = match statat(&store_fd, name, AtFlags::SYMLINK_NOFOLLOW) {
            Ok(st) => {
                if FileType::from_raw_mode(st.st_mode) == FileType::Directory {
                    // Renaming a directory to a new parent needs write
                    // permission on it (for `..`).
                    chmodat(
                        &store_fd,
                        name,
                        Mode::from_raw_mode(0o700),
                        AtFlags::empty(),
                    )
                    .map_err(|e| StoreError::io("chmod", store_dir.join(name))(e.into()))?;
                }
                renameat_with(
                    &store_fd,
                    name,
                    staging_fd,
                    old.as_str(),
                    RenameFlags::NOREPLACE,
                )
                .map_err(|e| StoreError::io("rename", store_dir.join(name))(e.into()))?;
                true
            }
            Err(rustix::io::Errno::NOENT) => false,
            Err(e) => return Err(StoreError::io("stat", store_dir.join(name))(e.into())),
        };
        let mut report = MaterialiseReport::default();
        let published = self.stage_and_publish(
            &[(path.clone(), node)],
            store_dir,
            store_fd.as_fd(),
            &mut report,
            true,
        );
        let ok = matches!(&published, Ok(p) if !p.is_empty());
        if !ok {
            // Put the old tree back, as it was.
            if had_old {
                let _ = renameat_with(
                    staging_fd,
                    old.as_str(),
                    &store_fd,
                    name,
                    RenameFlags::NOREPLACE,
                );
                // It was a canonical (0555) directory before the move.
                if let Ok(st) = statat(&store_fd, name, AtFlags::SYMLINK_NOFOLLOW)
                    && FileType::from_raw_mode(st.st_mode) == FileType::Directory
                {
                    let _ = chmodat(
                        &store_fd,
                        name,
                        Mode::from_raw_mode(0o555),
                        AtFlags::empty(),
                    );
                }
                let _ = fsutil::remove_tree_at(staging_fd, old.as_bytes());
                if was_valid {
                    let p = path.clone();
                    self.db.write(Durability::Durable, move |t| {
                        t.set_state(&p, PathState::Materialised)
                    })?;
                }
            }
            published?;
            let reason = report
                .failed
                .first()
                .map_or_else(|| "not published".to_owned(), |f| f.reason.clone());
            return Err(StoreError::Other(format!("repairing '{path}': {reason}")));
        }
        if had_old {
            fsutil::remove_tree_at(staging_fd, old.as_bytes())
                .map_err(StoreError::io("remove", aside.path().join(&old)))?;
        }
        let p = path.clone();
        self.db.write(Durability::Durable, move |t| {
            t.set_state(&p, PathState::Materialised)
        })?;
        Ok(CasRepair::Repaired)
    }
}

/// The DB form of a root node.
pub(crate) fn root_from_node(node: &Node) -> RootNode {
    match node {
        Node::File {
            digest,
            size,
            executable,
        } => RootNode::File {
            digest: *digest.as_bytes(),
            size: *size,
            executable: *executable,
        },
        Node::Directory { digest, size } => RootNode::Directory {
            digest: *digest.as_bytes(),
            size: *size,
        },
        Node::Symlink { target } => RootNode::Symlink {
            target: target.as_bytes().to_vec(),
        },
    }
}

/// The CAS node of a DB root node.
pub(crate) fn node_from_root(root: &RootNode) -> Result<Node, StoreError> {
    Ok(match root {
        RootNode::File {
            digest,
            size,
            executable,
        } => Node::File {
            digest: BlobDigest::from_bytes(*digest),
            size: *size,
            executable: *executable,
        },
        RootNode::Directory { digest, size } => Node::Directory {
            digest: DirectoryDigest::from_bytes(*digest),
            size: *size,
        },
        RootNode::Symlink { target } => Node::Symlink {
            target: SymlinkTarget::new(target.clone())
                .map_err(|e| StoreError::InvalidEntry(e.to_string()))?,
        },
    })
}
