//! The [`ObjectIndex`] trait and its in-memory implementation.

use std::collections::HashMap;
use std::error::Error as StdError;

use parking_lot::RwLock;

use super::{ObjectEntry, ObjectKey, ObjectLocation};

/// An error from an [`ObjectIndex`] backend.
#[derive(Debug, thiserror::Error)]
#[error("object index: {0}")]
pub struct IndexError(#[source] pub Box<dyn StdError + Send + Sync + 'static>);

impl IndexError {
    /// Wraps a backend error.
    pub fn new(e: impl Into<Box<dyn StdError + Send + Sync + 'static>>) -> Self {
        Self(e.into())
    }
}

/// Maps `(kind, digest)` to the record location of committed objects.
///
/// The trait is object-safe and batch-oriented so it can be implemented on a
/// single database writer thread: one call is one round-trip and, for a
/// durable backend, one transaction.
///
/// **Contract.** Callers insert only entries whose pack bytes are durable
/// (see the ordering contract in the [module docs](super)). Inserting an
/// existing key leaves the existing row unchanged (insert-or-ignore), so
/// re-inserting after a crash or a race is harmless.
pub trait ObjectIndex: Send + Sync + std::fmt::Debug {
    /// Looks up `keys`; the result has the same length and order.
    fn lookup_batch(&self, keys: &[ObjectKey]) -> Result<Vec<Option<ObjectLocation>>, IndexError>;

    /// Inserts `entries` atomically, ignoring keys that already exist.
    fn insert_batch(&self, entries: &[ObjectEntry]) -> Result<(), IndexError>;

    /// [`insert_batch`](Self::insert_batch), **durably**: when it returns,
    /// these rows and every row inserted before them are on stable
    /// storage (a power loss keeps them). For a backend with no weaker
    /// mode (in memory) it is `insert_batch`.
    fn insert_batch_durable(&self, entries: &[ObjectEntry]) -> Result<(), IndexError> {
        self.insert_batch(entries)
    }

    /// Makes every row inserted so far durable, as
    /// [`insert_batch_durable`](Self::insert_batch_durable) with nothing to
    /// insert.
    fn sync_durable(&self) -> Result<(), IndexError> {
        Ok(())
    }

    /// Looks up one key.
    fn lookup(&self, key: &ObjectKey) -> Result<Option<ObjectLocation>, IndexError> {
        Ok(self
            .lookup_batch(std::slice::from_ref(key))?
            .into_iter()
            .next()
            .flatten())
    }

    /// Whether each of `keys` is present.
    fn contains_batch(&self, keys: &[ObjectKey]) -> Result<Vec<bool>, IndexError> {
        Ok(self
            .lookup_batch(keys)?
            .iter()
            .map(Option::is_some)
            .collect())
    }

    /// Whether `key` is present.
    fn contains(&self, key: &ObjectKey) -> Result<bool, IndexError> {
        Ok(self.lookup(key)?.is_some())
    }
}

/// An in-memory [`ObjectIndex`], for tests and for rebuilding from packs.
#[derive(Debug, Default)]
pub struct MemoryIndex {
    map: RwLock<HashMap<ObjectKey, ObjectLocation>>,
}

impl MemoryIndex {
    /// An empty index.
    pub fn new() -> Self {
        Self::default()
    }

    /// Number of entries.
    pub fn len(&self) -> usize {
        self.map.read().len()
    }

    /// Whether the index is empty.
    pub fn is_empty(&self) -> bool {
        self.map.read().is_empty()
    }

    /// All entries, in unspecified order.
    pub fn entries(&self) -> Vec<ObjectEntry> {
        self.map
            .read()
            .iter()
            .map(|(k, l)| ObjectEntry {
                kind: k.kind,
                digest: k.digest,
                location: *l,
            })
            .collect()
    }
}

impl ObjectIndex for MemoryIndex {
    fn lookup_batch(&self, keys: &[ObjectKey]) -> Result<Vec<Option<ObjectLocation>>, IndexError> {
        let map = self.map.read();
        Ok(keys.iter().map(|k| map.get(k).copied()).collect())
    }

    fn insert_batch(&self, entries: &[ObjectEntry]) -> Result<(), IndexError> {
        let mut map = self.map.write();
        for e in entries {
            map.entry(e.key()).or_insert(e.location);
        }
        Ok(())
    }
}
