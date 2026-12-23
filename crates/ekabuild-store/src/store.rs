//! [`Store`]: a state directory with the metadata DB, the CAS and the
//! materialisation staging area.

use std::os::fd::{AsFd, OwnedFd};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use ekabuild_core::StorePath;
use ekabuild_db::{Db, DbOptions, Durability, PathRecord, RootNode};
use ekacas::{BlobDigest, DirectoryDigest, Node, SymlinkTarget};
use rustix::fs::{FlockOperation, Mode, OFlags, flock, open};

use crate::coexist::{CoexistState, Coexistence, StoreMode};
use crate::error::StoreError;
use crate::fsutil;
use crate::index_db::{self, IngestFailureRecord, STORE_MIGRATIONS, SqliteIndex};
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
/// <state>/cas/staging/            # materialisation staging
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
    batch_seq: AtomicU64,
    ingest_pool: Option<IngestPool>,
    recovery: RecoveryReport,
    coexist: CoexistState,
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
                migrations: vec![STORE_MIGRATIONS],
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
        Ok(Self {
            state_dir,
            db,
            objects,
            config,
            staging,
            staging_cleaned,
            batch_seq: AtomicU64::new(0),
            ingest_pool,
            recovery,
            coexist,
            _lock: lock,
        })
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

    pub(crate) fn objects_arc(&self) -> &Arc<ObjectStore> {
        &self.objects
    }

    pub(crate) fn ingest_pool(&self) -> Option<&IngestPool> {
        self.ingest_pool.as_ref()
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
