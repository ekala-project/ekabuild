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

use crate::error::StoreError;
use crate::fsutil;
use crate::index_db::{self, IngestFailureRecord, STORE_MIGRATIONS, SqliteIndex};
use crate::objects::{ObjectStore, PACK_TARGET_SIZE, StoreOptions};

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
}

impl Default for StoreConfig {
    fn default() -> Self {
        let cpus = std::thread::available_parallelism().map_or(8, |n| n.get());
        Self {
            ingest_durability: Durability::Relaxed,
            readers: cpus + 4,
            pack_target_size: PACK_TARGET_SIZE,
        }
    }
}

impl StoreConfig {
    /// Sets the pack rotation size.
    pub fn with_pack_target_size(mut self, size: u64) -> Self {
        self.pack_target_size = size;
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
    objects: ObjectStore,
    config: StoreConfig,
    staging: PathBuf,
    staging_cleaned: usize,
    batch_seq: AtomicU64,
    _lock: OwnedFd,
}

impl Store {
    /// Opens (creating if needed) the store state in `state_dir`.
    pub fn open(state_dir: impl AsRef<Path>, config: StoreConfig) -> Result<Self, StoreError> {
        let state_dir = state_dir.as_ref().to_path_buf();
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
                ..DbOptions::default()
            },
        )?);
        let index = Arc::new(SqliteIndex::new(Arc::clone(&db), config.ingest_durability));
        let objects = ObjectStore::open_with(
            &state_dir.join("cas"),
            index,
            StoreOptions::default().with_pack_target_size(config.pack_target_size),
        )?;
        Ok(Self {
            state_dir,
            db,
            objects,
            config,
            staging,
            staging_cleaned,
            batch_seq: AtomicU64::new(0),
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
