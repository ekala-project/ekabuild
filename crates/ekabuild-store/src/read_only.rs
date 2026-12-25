//! Read access to a store's state for serving it as a cache
//! (`docs/m4-design.md` §5.5): [`StoreRead`] over the live [`Store`] (the
//! daemon's HTTP endpoint) or over a [`ReadOnlyStore`], another instance's
//! state dir opened read-only while that instance may keep running (the
//! `ekacas+file://` substituter).

use std::path::{Path, PathBuf};
use std::sync::Arc;

use ekabuild_db::{Db, Durability};

use crate::error::StoreError;
use crate::index_db::SqliteIndex;
use crate::objects::{ObjectEntry, ObjectKey, ObjectStore, pack_file_name};
use crate::store::Store;

/// What serving a store as a cache reads: its metadata DB and its objects.
pub trait StoreRead: Send + Sync + std::fmt::Debug {
    /// The metadata DB.
    fn db(&self) -> &Db;
    /// The object store.
    fn objects(&self) -> &ObjectStore;
}

impl StoreRead for Store {
    fn db(&self) -> &Db {
        Store::db(self)
    }

    fn objects(&self) -> &ObjectStore {
        Store::objects(self)
    }
}

/// Another store's state dir (`<state>/db/ekabuild.sqlite`,
/// `<state>/cas/packs`), opened for reading only: no lock, no recovery, no
/// migration, no writes. Its owner may be running; SQLite's WAL gives each
/// read a consistent snapshot, and a pack record read here is verified
/// like any other.
#[derive(Debug)]
pub struct ReadOnlyStore {
    state_dir: PathBuf,
    db: Arc<Db>,
    objects: ObjectStore,
}

impl ReadOnlyStore {
    /// Opens the state dir `state_dir` (e.g. `/nix/var/nix/ekabuild`).
    pub fn open(state_dir: impl AsRef<Path>) -> Result<Self, StoreError> {
        let state_dir = state_dir.as_ref().to_path_buf();
        let packs = state_dir.join("cas/packs");
        if !packs.is_dir() {
            return Err(StoreError::Other(format!(
                "'{}' is not an ekabuild state directory (no cas/packs)",
                state_dir.display()
            )));
        }
        let db = Arc::new(Db::open_read_only(state_dir.join("db/ekabuild.sqlite"), 4)?);
        let index = Arc::new(SqliteIndex::new(Arc::clone(&db), Durability::Relaxed));
        let objects = ObjectStore::open(&state_dir.join("cas"), index)?;
        Ok(Self {
            state_dir,
            db,
            objects,
        })
    }

    /// The state dir.
    pub fn state_dir(&self) -> &Path {
        &self.state_dir
    }
}

impl StoreRead for ReadOnlyStore {
    fn db(&self) -> &Db {
        &self.db
    }

    fn objects(&self) -> &ObjectStore {
        &self.objects
    }
}

/// Where a committed object's record lies in the store's packs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RecordLocation {
    /// Pack id (file [`pack_file_name`]).
    pub pack: u32,
    /// Offset of the record in the pack.
    pub offset: u64,
    /// Length of the whole record (header and data).
    pub record_len: u32,
}

/// The pack locations of the committed objects `keys` (`None`: not
/// indexed). Locations can go stale once compaction rewrites a pack; a
/// reader verifies every record anyway.
pub fn locate_records(
    objects: &ObjectStore,
    keys: &[ObjectKey],
) -> Result<Vec<Option<RecordLocation>>, StoreError> {
    let found = objects
        .index()
        .lookup_batch(keys)
        .map_err(crate::objects::ObjectError::from)?;
    keys.iter()
        .zip(found)
        .map(|(k, loc)| {
            let Some(location) = loc else {
                return Ok(None);
            };
            let entry = ObjectEntry {
                kind: k.kind,
                digest: k.digest,
                location,
            };
            let record_len = u32::try_from(entry.record_len())
                .map_err(|_| StoreError::Other(format!("record of {} is too long", k.digest)))?;
            Ok(Some(RecordLocation {
                pack: location.pack,
                offset: location.offset,
                record_len,
            }))
        })
        .collect()
}

/// The file of pack `id` of `objects`.
pub fn pack_file(objects: &ObjectStore, id: u32) -> PathBuf {
    objects.packs_dir().join(pack_file_name(id))
}

/// The pack id of a pack file name (`pack-0000000042.ekp`).
pub fn parse_pack_file_name(name: &str) -> Option<u32> {
    let digits = name.strip_prefix("pack-")?.strip_suffix(".ekp")?;
    if digits.len() != 10 || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    digits.parse().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pack_names() {
        assert_eq!(parse_pack_file_name(&pack_file_name(42)), Some(42));
        assert_eq!(parse_pack_file_name("pack-42.ekp"), None);
        assert_eq!(parse_pack_file_name("pack-000000004x.ekp"), None);
        assert_eq!(parse_pack_file_name("../pack-0000000042.ekp"), None);
    }
}
